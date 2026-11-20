// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;

use serde_json::{Value, json};
use xsecure_service::ipc_server::{Config, Server};
use xsecure_service::store::{Store, new_id};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xsecure-ipc-{name}-{}", new_id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn start(pipe: &str) -> std::io::Result<Server> {
    start_with(pipe, true)
}

fn start_with(pipe: &str, dev_owner_access: bool) -> std::io::Result<Server> {
    Server::new(
        Store::open(tmp("state")).unwrap(),
        Config { pipe_name: pipe.to_string(), dev_owner_access, engine_dir: PathBuf::from(r"G:\projects\xsecure\engines\bin") },
    )
}

struct Conn {
    io: BufReader<File>,
    id: u64,
    events: Vec<Value>,
}

impl Conn {
    fn open(pipe: &str) -> Self {
        // Exactly FILE_READ_DATA | FILE_WRITE_DATA, as the pipe ACL requires for normal users.
        let f = OpenOptions::new().access_mode(0x1 | 0x2).open(pipe).unwrap();
        Self { io: BufReader::new(f), id: 0, events: vec![] }
    }

    fn send(&mut self, method: &str, params: Value) -> u64 {
        self.id += 1;
        let line = json!({ "id": self.id, "method": method, "params": params }).to_string() + "\n";
        self.io.get_mut().write_all(line.as_bytes()).unwrap();
        self.id
    }

    fn next_line(&mut self) -> Option<String> {
        let mut s = String::new();
        match self.io.read_line(&mut s) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(s),
        }
    }

    /// Returns the raw response line; events met on the way are stored.
    fn call_raw(&mut self, method: &str, params: Value) -> String {
        let id = self.send(method, params);
        loop {
            let line = self.next_line().expect("connection closed");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("event").is_some() {
                self.events.push(v);
            } else if v["id"] == id {
                return line;
            }
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let v: Value = serde_json::from_str(&self.call_raw(method, params)).unwrap();
        match v["error"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(v["result"].clone()),
        }
    }

    fn hello(&mut self) {
        let r = self.call("hello", json!({ "protocol_version": 1 })).unwrap();
        assert_eq!(r["protocol_version"], 1);
    }

    fn wait_state_event(&mut self, state: &str) {
        let seen = |evs: &[Value]| evs.iter().any(|e| e["event"] == "state" && e["data"]["state"] == state);
        while !seen(&self.events) {
            let line = self.next_line().expect("connection closed before event");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("event").is_some() {
                self.events.push(v);
            }
        }
    }
}

#[test]
fn second_server_on_same_name_is_refused() {
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let _first = start(&pipe).unwrap();
    assert!(start(&pipe).is_err(), "squatting must fail");
}

#[test]
fn pipe_end_to_end() {
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        return;
    }
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start(&pipe).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    // Anything before hello: error, then closed.
    let mut c = Conn::open(&pipe);
    let err = c.call("status", json!({})).unwrap_err();
    assert!(err.contains("hello"), "{err}");
    assert!(c.next_line().is_none(), "must be closed");

    // Major version mismatch: error, then closed.
    let mut c = Conn::open(&pipe);
    assert!(c.call("hello", json!({ "protocol_version": 99 })).is_err());
    assert!(c.next_line().is_none());

    let mut c = Conn::open(&pipe);
    c.hello();
    assert_eq!(c.call("status", json!({})).unwrap()["state"], "stopped");
    assert_eq!(c.call("nope", json!({})).unwrap_err(), "unknown method");

    let text = "trojan://pw-SECRET-UNIQUE@127.0.0.1:9?sni=example.com#ok\nbogus://x\n";
    let r = c.call("profiles.import", json!({ "text": text })).unwrap();
    assert_eq!((r["added"].as_array().unwrap().len(), r["errors"].as_array().unwrap().len()), (1, 1));
    let id = r["added"][0].as_str().unwrap().to_string();

    let raw = c.call_raw("profiles.list", json!({}));
    assert!(!raw.contains("pw-SECRET-UNIQUE"), "secret leaked: {raw}");
    assert!(raw.contains(r#""protocol":"trojan""#));

    assert!(c.call("connect", json!({ "profile_id": "nonexistent", "mode": "tun" })).is_err());
    assert!(c.call("connect", json!({ "profile_id": id, "mode": "bogus" })).is_err());

    c.call("connect", json!({ "profile_id": id, "mode": "system_proxy" })).unwrap();
    let mut state = String::new();
    for _ in 0..50 {
        state = c.call("status", json!({})).unwrap()["state"].as_str().unwrap().to_string();
        if state == "running" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert_eq!(state, "running");
    c.wait_state_event("running");

    c.call("disconnect", json!({})).unwrap();
    assert_eq!(c.call("status", json!({})).unwrap()["state"], "stopped");
    c.wait_state_event("stopped");

    // Oversized line: connection is closed (the write may fail midway once the server hangs up).
    let mut big = Conn::open(&pipe);
    big.hello();
    let chunk = vec![b'a'; 1024 * 1024];
    for _ in 0..9 {
        if big.io.get_mut().write_all(&chunk).is_err() {
            break;
        }
    }
    while big.next_line().is_some() {}

    handle.stop();
    t.join().unwrap();
}

#[test]
fn normal_user_cannot_add_pipe_instances() {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_UNLIMITED_INSTANCES};
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let _server = start_with(&pipe, false).unwrap();
    let w: Vec<u16> = pipe.encode_utf16().chain(Some(0)).collect();
    // SAFETY: w is NUL-terminated; default security attributes.
    let h = unsafe {
        CreateNamedPipeW(w.as_ptr(), PIPE_ACCESS_DUPLEX, 0, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, std::ptr::null())
    };
    if h != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(h) };
        eprintln!("test process is elevated (Administrators may add instances): skipped");
        return;
    }
    assert_eq!(unsafe { GetLastError() }, 5, "expected ERROR_ACCESS_DENIED");
}
