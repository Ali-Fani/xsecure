// SPDX-License-Identifier: GPL-2.0-or-later

//! Native messaging host bridging the browser extension (stdio) to `\\.\pipe\xsecure`.

#[cfg(not(windows))]
fn main() {
    eprintln!("xsecure-native-host: only the Windows named-pipe transport exists so far");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    win::run();
}

#[cfg(windows)]
mod win {
    use serde_json::{Value, json};
    use std::collections::HashSet;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    use xsecure_ipc as ipc;
    use xsecure_native_host::{
        PARSE_ERROR_ID, TRAFFIC_MIN_INTERVAL, forward_event_filter, is_allowed_caller,
        is_allowed_method, read_frame, scrub_connections_result, write_outbound_frame,
    };

    const PIPE_PATH: &str = r"\\.\pipe\xsecure";
    const IDLE_POLL_MS: u64 = 15;
    const RECONNECT_DELAY_MS: u64 = 500;

    struct PipeConn {
        file: File,
        buf: Vec<u8>,
        pending_connections: HashSet<u64>,
        last_traffic: Option<Instant>,
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().collect();
        let allow_dev = std::env::var("XSECURE_NATIVE_HOST_ALLOW_DEV")
            .ok()
            .as_deref()
            == Some("1");
        if !is_allowed_caller(&args, allow_dev) {
            eprintln!("xsecure-native-host: caller not in allowed extension origins");
            std::process::exit(2);
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let (req_tx, req_rx) = mpsc::channel::<ipc::Request>();
        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();

        let writer_handle = thread::spawn(move || stdout_writer_loop(out_rx));

        let pipe_shutdown = Arc::clone(&shutdown);
        let pipe_out_tx = out_tx.clone();
        let pipe_handle = thread::spawn(move || pipe_loop(req_rx, pipe_out_tx, pipe_shutdown));

        stdin_reader_loop(&req_tx, &out_tx, &shutdown);

        shutdown.store(true, Ordering::Release);
        drop(req_tx);
        let _ = pipe_handle.join();
        drop(out_tx);
        let _ = writer_handle.join();
    }

    fn stdin_reader_loop(
        req_tx: &Sender<ipc::Request>,
        out_tx: &Sender<Vec<u8>>,
        shutdown: &AtomicBool,
    ) {
        let mut stdin = io::stdin().lock();
        loop {
            match read_frame(&mut stdin) {
                Ok(None) => {
                    shutdown.store(true, Ordering::Release);
                    break;
                }
                Ok(Some(bytes)) => match serde_json::from_slice::<ipc::Request>(&bytes) {
                    Ok(req) => {
                        if !is_allowed_method(&req.method) {
                            send_error(out_tx, req.id, "method not allowed");
                            continue;
                        }
                        if req_tx.send(req).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        send_error(out_tx, PARSE_ERROR_ID, "invalid request");
                    }
                },
                Err(_) => {
                    shutdown.store(true, Ordering::Release);
                    break;
                }
            }
        }
    }

    fn stdout_writer_loop(out_rx: Receiver<Vec<u8>>) {
        let mut stdout = io::stdout().lock();
        while let Ok(frame) = out_rx.recv() {
            if write_outbound_frame(&mut stdout, &frame).is_err() {
                break;
            }
        }
    }

    fn pipe_loop(
        req_rx: Receiver<ipc::Request>,
        out_tx: Sender<Vec<u8>>,
        shutdown: Arc<AtomicBool>,
    ) {
        let mut pipe: Option<PipeConn> = None;
        let mut notified_down = false;

        while !shutdown.load(Ordering::Acquire) {
            if pipe.is_none() {
                drain_disconnected_requests(&req_rx, &out_tx);
                match connect_pipe(&shutdown) {
                    Ok(conn) => {
                        pipe = Some(conn);
                        notified_down = false;
                        send_pipe_event(&out_tx, true, None);
                    }
                    Err(_) => {
                        if !notified_down {
                            send_service_stopped_event(&out_tx);
                            send_pipe_event(&out_tx, false, Some("service not running"));
                            notified_down = true;
                        }
                        sleep_with_shutdown(&shutdown, Duration::from_millis(RECONNECT_DELAY_MS));
                        continue;
                    }
                }
            }

            let Some(conn) = pipe.as_mut() else {
                continue;
            };

            let mut did_work = false;

            loop {
                match req_rx.try_recv() {
                    Ok(req) => {
                        did_work = true;
                        if let Err(err) = write_request(conn, &req) {
                            send_error(&out_tx, req.id, "service not running");
                            let _ = err;
                            pipe = None;
                            send_service_stopped_event(&out_tx);
                            send_pipe_event(&out_tx, false, Some("service not running"));
                            notified_down = true;
                            break;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }

            let Some(conn) = pipe.as_mut() else {
                continue;
            };

            match peek_named_pipe(conn.file.as_raw_handle() as HANDLE) {
                Ok(0) => {}
                Ok(avail) => {
                    did_work = true;
                    if read_available(conn, avail as usize, &out_tx).is_err() {
                        pipe = None;
                        send_service_stopped_event(&out_tx);
                        send_pipe_event(&out_tx, false, Some("service not running"));
                        notified_down = true;
                        continue;
                    }
                }
                Err(_) => {
                    pipe = None;
                    send_service_stopped_event(&out_tx);
                    send_pipe_event(&out_tx, false, Some("service not running"));
                    notified_down = true;
                    continue;
                }
            }

            if !did_work {
                thread::sleep(Duration::from_millis(IDLE_POLL_MS));
            }
        }
    }

    fn drain_disconnected_requests(req_rx: &Receiver<ipc::Request>, out_tx: &Sender<Vec<u8>>) {
        while let Ok(req) = req_rx.try_recv() {
            send_error(out_tx, req.id, "service not running");
        }
    }

    fn connect_pipe(shutdown: &AtomicBool) -> io::Result<PipeConn> {
        let mut tries = 0;
        let mut file = loop {
            if shutdown.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "shutting down"));
            }
            // Exactly FILE_READ_DATA | FILE_WRITE_DATA: GENERIC_WRITE includes FILE_APPEND_DATA,
            // which the service pipe ACL denies to interactive users.
            match OpenOptions::new().access_mode(0x1 | 0x2).open(PIPE_PATH) {
                Ok(f) => break f,
                Err(e) if e.raw_os_error() == Some(231) && tries < 10 => {
                    tries += 1;
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        };

        let hello = ipc::Request {
            id: 0,
            method: "hello".to_string(),
            params: serde_json::to_value(ipc::HelloParams {
                protocol_version: ipc::PROTOCOL_VERSION,
            })
            .unwrap(),
        };
        let mut line = serde_json::to_string(&hello).unwrap();
        line.push('\n');
        file.write_all(line.as_bytes())?;

        let mut buf = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !shutdown.load(Ordering::Acquire) {
            let avail = peek_named_pipe(file.as_raw_handle() as HANDLE)?;
            if avail == 0 {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            let to_read = (avail as usize).min(65536);
            let mut chunk = vec![0u8; to_read];
            let n = file.read(&mut chunk)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
            }
            buf.extend_from_slice(&chunk[..n]);
            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = buf.drain(..=pos).collect();
                let Ok(val) = serde_json::from_slice::<Value>(&raw_line) else {
                    continue;
                };
                if val.get("id").and_then(Value::as_u64) == Some(0) {
                    if let Some(err) = val.get("error").and_then(Value::as_str) {
                        return Err(io::Error::other(err.to_string()));
                    }
                    return Ok(PipeConn {
                        file,
                        buf,
                        pending_connections: HashSet::new(),
                        last_traffic: None,
                    });
                }
            }
        }

        Err(io::Error::new(io::ErrorKind::TimedOut, "hello timed out"))
    }

    fn write_request(conn: &mut PipeConn, req: &ipc::Request) -> io::Result<()> {
        if req.method == "connections.list" {
            conn.pending_connections.insert(req.id);
        }
        let mut line = serde_json::to_string(req).map_err(io::Error::other)?;
        line.push('\n');
        conn.file.write_all(line.as_bytes())
    }

    fn read_available(
        conn: &mut PipeConn,
        avail: usize,
        out_tx: &Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let to_read = avail.min(65536);
        let mut chunk = vec![0u8; to_read];
        let n = conn.file.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
        }
        conn.buf.extend_from_slice(&chunk[..n]);

        while let Some(pos) = conn.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = conn.buf.drain(..=pos).collect();
            let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut val) = serde_json::from_slice::<Value>(trimmed) else {
                continue;
            };

            if val.get("event").is_some() {
                if let Some(filtered) =
                    forward_event_filter(&val, &mut conn.last_traffic, TRAFFIC_MIN_INTERVAL)
                {
                    if let Ok(bytes) = serde_json::to_vec(&filtered) {
                        let _ = out_tx.send(bytes);
                    }
                }
            } else if let Some(id) = val.get("id").and_then(Value::as_u64) {
                if conn.pending_connections.remove(&id) {
                    if let Some(res) = val.get("result").cloned() {
                        if !res.is_null() {
                            val["result"] = scrub_connections_result(res);
                        }
                    }
                }
                if let Ok(bytes) = serde_json::to_vec(&val) {
                    let _ = out_tx.send(bytes);
                }
            }
        }

        Ok(())
    }

    fn peek_named_pipe(h: HANDLE) -> io::Result<u32> {
        let mut avail = 0u32;
        // SAFETY: h is an open named-pipe HANDLE owned by PipeConn/connect_pipe.
        let ok = unsafe { PeekNamedPipe(h, null_mut(), 0, null_mut(), &mut avail, null_mut()) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(avail)
        }
    }

    fn send_error(out_tx: &Sender<Vec<u8>>, id: u64, msg: &str) {
        let payload = json!({
            "id": id,
            "result": Value::Null,
            "error": msg,
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = out_tx.send(bytes);
        }
    }

    fn send_service_stopped_event(out_tx: &Sender<Vec<u8>>) {
        let payload = json!({
            "event": "state",
            "data": {
                "state": "stopped",
                "detail": "service not running",
            }
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = out_tx.send(bytes);
        }
    }

    fn send_pipe_event(out_tx: &Sender<Vec<u8>>, connected: bool, detail: Option<&str>) {
        let mut data = serde_json::Map::new();
        data.insert("connected".to_string(), Value::Bool(connected));
        if let Some(d) = detail {
            data.insert("detail".to_string(), Value::String(d.to_string()));
        }
        let payload = json!({
            "event": "pipe",
            "data": Value::Object(data),
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = out_tx.send(bytes);
        }
    }

    fn sleep_with_shutdown(shutdown: &AtomicBool, total: Duration) {
        let step = Duration::from_millis(50);
        let mut elapsed = Duration::ZERO;
        while elapsed < total && !shutdown.load(Ordering::Acquire) {
            let d = step.min(total - elapsed);
            thread::sleep(d);
            elapsed += d;
        }
    }
}
