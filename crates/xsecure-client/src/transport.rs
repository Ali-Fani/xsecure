// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Cross-platform IPC transport (Windows Named Pipe + Unix socket stub).

use serde_json::Value;
use xsecure_ipc as ipc;

use crate::ClientError;

pub const DEFAULT_PIPE: &str = r"\\.\pipe\xsecure";
pub const DEFAULT_SOCKET: &str = "/run/xsecure.sock";

/// Default privileged endpoint for the current OS.
pub fn default_endpoint() -> String {
    if cfg!(windows) {
        DEFAULT_PIPE.to_string()
    } else {
        DEFAULT_SOCKET.to_string()
    }
}

/// Endpoint path for an unprivileged `--user-mode` child process owned by `pid`.
pub fn user_pipe_path(pid: u32) -> String {
    if cfg!(windows) {
        format!(r"\\.\pipe\xsecure-user-{pid}")
    } else {
        format!("/tmp/xsecure-user-{pid}.sock")
    }
}

/// One decoded NDJSON message received from the service.
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingMessage {
    Response(ipc::Response),
    Event(ipc::Event),
}

/// Parse one NDJSON line (without trailing newline) into a response or event.
pub(crate) fn parse_line(raw: &[u8]) -> Result<Option<IncomingMessage>, ClientError> {
    let no_nl = raw.strip_suffix(b"\n").unwrap_or(raw);
    let trimmed = no_nl.strip_suffix(b"\r").unwrap_or(no_nl);
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val: Value = serde_json::from_slice(trimmed)
        .map_err(|e| ClientError::Protocol(format!("invalid JSON line: {e}")))?;
    if val.get("event").is_some() {
        let ev: ipc::Event = serde_json::from_value(val)
            .map_err(|e| ClientError::Protocol(format!("invalid event envelope: {e}")))?;
        Ok(Some(IncomingMessage::Event(ev)))
    } else {
        let resp: ipc::Response = serde_json::from_value(val)
            .map_err(|e| ClientError::Protocol(format!("invalid response envelope: {e}")))?;
        Ok(Some(IncomingMessage::Response(resp)))
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, PeekNamedPipe};
    use xsecure_ipc::{MAX_LINE, Request};

    use super::{IncomingMessage, parse_line};
    use crate::trust::{ServerTrust, verify_server_pid};
    use crate::{ClientError, ConnectOptions};

    const ERROR_PIPE_BUSY: i32 = 231;
    const FILE_READ_DATA: u32 = 0x1;
    const FILE_WRITE_DATA: u32 = 0x2;
    const POLL_SLICE: Duration = Duration::from_millis(10);

    pub struct Connection {
        file: File,
        buf: Vec<u8>,
        server_pid: Option<u32>,
    }

    impl Connection {
        pub fn open(opts: &ConnectOptions) -> Result<Self, ClientError> {
            let mut tries = 0u32;
            let file = loop {
                // Exactly FILE_READ_DATA | FILE_WRITE_DATA: GENERIC_WRITE includes
                // FILE_APPEND_DATA (= FILE_CREATE_PIPE_INSTANCE), which the service pipe
                // ACL denies to interactive users.
                match OpenOptions::new()
                    .access_mode(FILE_READ_DATA | FILE_WRITE_DATA)
                    .open(&opts.endpoint)
                {
                    Ok(f) => break f,
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < opts.busy_retries => {
                        tries += 1;
                        thread::sleep(opts.retry_delay);
                    }
                    Err(e) => return Err(ClientError::Io(e)),
                }
            };

            let server_pid = match get_server_pid(file.as_raw_handle() as HANDLE) {
                Ok(pid) => {
                    verify_server_pid(pid, &opts.trust)?;
                    Some(pid)
                }
                Err(e) => match opts.trust {
                    ServerTrust::None => None,
                    _ => {
                        return Err(ClientError::UntrustedServer(format!(
                            "cannot query pipe server PID: {e}"
                        )));
                    }
                },
            };

            Ok(Self {
                file,
                buf: Vec::new(),
                server_pid,
            })
        }

        pub fn server_pid(&self) -> Option<u32> {
            self.server_pid
        }

        pub fn write_request(&mut self, req: &Request) -> Result<(), ClientError> {
            let mut line = serde_json::to_vec(req)
                .map_err(|e| ClientError::Protocol(format!("serialize request: {e}")))?;
            if line.len() > MAX_LINE {
                return Err(ClientError::Protocol("outbound request exceeds MAX_LINE".into()));
            }
            line.push(b'\n');
            self.file.write_all(&line)?;
            Ok(())
        }

        pub fn try_read_message(&mut self) -> Result<Option<IncomingMessage>, ClientError> {
            if let Some(msg) = self.take_buffered_line()? {
                return Ok(Some(msg));
            }
            let avail = peek_named_pipe(self.file.as_raw_handle() as HANDLE)?;
            if avail == 0 {
                return Ok(None);
            }
            self.read_available(avail as usize)?;
            self.take_buffered_line()
        }

        pub fn read_message_timeout(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<IncomingMessage>, ClientError> {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some(msg) = self.try_read_message()? {
                    return Ok(Some(msg));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(None);
                }
                thread::sleep(remaining.min(POLL_SLICE));
            }
        }

        pub fn read_message(&mut self) -> Result<IncomingMessage, ClientError> {
            loop {
                if let Some(msg) = self.take_buffered_line()? {
                    return Ok(msg);
                }
                let mut chunk = [0u8; 8192];
                let n = self.file.read(&mut chunk)?;
                if n == 0 {
                    return Err(ClientError::Closed);
                }
                self.append_bytes(&chunk[..n])?;
            }
        }

        fn read_available(&mut self, avail: usize) -> Result<(), ClientError> {
            let to_read = avail.min(65536);
            let mut chunk = vec![0u8; to_read];
            let n = self.file.read(&mut chunk)?;
            if n == 0 {
                return Err(ClientError::Closed);
            }
            self.append_bytes(&chunk[..n])
        }

        fn append_bytes(&mut self, bytes: &[u8]) -> Result<(), ClientError> {
            self.buf.extend_from_slice(bytes);
            if self.buf.len() > MAX_LINE && !self.buf.contains(&b'\n') {
                return Err(ClientError::Protocol("inbound line exceeds MAX_LINE".into()));
            }
            Ok(())
        }

        fn take_buffered_line(&mut self) -> Result<Option<IncomingMessage>, ClientError> {
            while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = self.buf.drain(..=pos).collect();
                if let Some(msg) = parse_line(&raw)? {
                    return Ok(Some(msg));
                }
            }
            Ok(None)
        }
    }

    fn peek_named_pipe(h: HANDLE) -> io::Result<u32> {
        let mut avail = 0u32;
        // SAFETY: `h` is an open named-pipe HANDLE owned by `Connection`.
        let ok = unsafe { PeekNamedPipe(h, null_mut(), 0, null_mut(), &mut avail, null_mut()) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(avail)
        }
    }

    fn get_server_pid(h: HANDLE) -> io::Result<u32> {
        let mut pid = 0u32;
        // SAFETY: `h` is an open named-pipe client HANDLE owned by `Connection`.
        let ok = unsafe { GetNamedPipeServerProcessId(h, &mut pid) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(pid)
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::time::Duration;

    use xsecure_ipc::Request;

    use super::IncomingMessage;
    use crate::{ClientError, ConnectOptions};

    pub struct Connection;

    impl Connection {
        pub fn open(_opts: &ConnectOptions) -> Result<Self, ClientError> {
            Err(ClientError::Unsupported(
                "Unix domain socket transport is not implemented yet",
            ))
        }

        pub fn server_pid(&self) -> Option<u32> {
            None
        }

        pub fn write_request(&mut self, _req: &Request) -> Result<(), ClientError> {
            Err(ClientError::Unsupported(
                "Unix domain socket transport is not implemented yet",
            ))
        }

        pub fn try_read_message(&mut self) -> Result<Option<IncomingMessage>, ClientError> {
            Err(ClientError::Unsupported(
                "Unix domain socket transport is not implemented yet",
            ))
        }

        pub fn read_message_timeout(
            &mut self,
            _timeout: Duration,
        ) -> Result<Option<IncomingMessage>, ClientError> {
            Err(ClientError::Unsupported(
                "Unix domain socket transport is not implemented yet",
            ))
        }

        pub fn read_message(&mut self) -> Result<IncomingMessage, ClientError> {
            Err(ClientError::Unsupported(
                "Unix domain socket transport is not implemented yet",
            ))
        }
    }
}

pub(crate) use imp::Connection;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_line_handles_responses_events_and_blank_lines() {
        assert_eq!(parse_line(b"\r\n").unwrap(), None);
        assert_eq!(parse_line(b"").unwrap(), None);

        let ev = parse_line(br#"{"event":"state","data":{"state":"running","detail":""}}"#)
            .unwrap()
            .expect("event");
        assert!(matches!(ev, IncomingMessage::Event(e) if e.event == "state"));

        let resp = parse_line(br#"{"id":7,"result":{"ok":true},"error":null}"#)
            .unwrap()
            .expect("response");
        assert!(matches!(resp, IncomingMessage::Response(r) if r.id == 7 && r.error.is_none()));

        assert!(parse_line(b"{not-json").is_err());
    }

    #[test]
    fn user_pipe_path_embeds_pid() {
        let p = user_pipe_path(4242);
        assert!(p.contains("xsecure-user-4242"), "{p}");
    }
}
