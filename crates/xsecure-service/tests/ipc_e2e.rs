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

fn engine_dir() -> PathBuf {
    std::env::var_os("XSECURE_ENGINE_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), r"\..\..\engines\bin")))
}

fn start_with(pipe: &str, dev_owner_access: bool) -> std::io::Result<Server> {
    Server::new(
        Store::open(tmp("state")).unwrap(),
        Config::privileged(pipe.to_string(), dev_owner_access, engine_dir()),
    )
}

fn start_in(pipe: &str, state: PathBuf, engine_dir: PathBuf) -> std::io::Result<Server> {
    Server::new(Store::open(state).unwrap(), Config::privileged(pipe.to_string(), true, engine_dir))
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

    fn recv_response(&mut self) -> (u64, Result<Value, String>) {
        loop {
            let line = self.next_line().expect("connection closed");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("event").is_some() {
                self.events.push(v);
            } else if let Some(id) = v["id"].as_u64() {
                let res = match v["error"].as_str() {
                    Some(e) => Err(e.to_string()),
                    None => Ok(v["result"].clone()),
                };
                return (id, res);
            }
        }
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
fn providers_are_listed_and_their_servers_cannot_be_read_back() {
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("providers");
    let (owned, own) = {
        let mut store = Store::open(state.clone()).unwrap();
        let link = "trojan://provider-KEY-UNIQUE@example.com:443?sni=example.com#warp";
        let owned = store.put_provider_server("warp", "main", xsecure_core::parse_link(link).unwrap()).unwrap();
        let (ids, _) = store.add_from_links("trojan://my-password@example.org:443#mine").unwrap();
        (owned, ids[0].clone())
    };
    let server = start_in(&pipe, state, engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());
    let mut c = Conn::open(&pipe);
    c.hello();

    let want: Vec<Value> = [("warp", true), ("vpngate", true), ("aether", false)]
        .map(|(id, available)| json!({ "id": id, "available": available, "busy": false }))
        .to_vec();
    assert_eq!(c.call("providers.list", json!({})).unwrap(), Value::Array(want));
    let vpngate = c.call("providers.get", json!({ "provider": "vpngate" })).unwrap();
    assert_eq!(vpngate["state"], json!({ "consented": false, "truncated": false, "relays": [] }));
    let params = json!({ "provider": "aether" });
    assert!(c.call("providers.get", params.clone()).unwrap_err().contains("not available"));
    assert_eq!(c.call("providers.cancel", params).unwrap(), Value::Null);
    assert_eq!(c.call("providers.get", json!({ "provider": "nope" })).unwrap_err(), "invalid params");
    let run = json!({ "provider": "warp", "action": { "type": "nonsense" } });
    assert_eq!(c.call("providers.run", run).unwrap_err(), "invalid params");

    let list = c.call("profiles.list", json!({})).unwrap();
    let source = |id: &str| list.as_array().unwrap().iter().find(|p| p["id"] == id).unwrap().get("source").cloned();
    assert_eq!(source(&owned), Some(json!("warp")));
    assert_eq!(source(&own), None);

    let edit = serde_json::to_value(xsecure_core::parse_link("trojan://x@example.net:443#e").unwrap()).unwrap();
    for (method, params) in [
        ("profiles.get", json!({ "id": owned })),
        ("profiles.export", json!({ "id": owned })),
        ("profiles.update", json!({ "id": owned, "profile": edit, "as_copy": false })),
        ("profiles.update", json!({ "id": owned, "profile": edit, "as_copy": true })),
    ] {
        let reply = c.call_raw(method, params);
        assert!(reply.contains("managed by its provider"), "{method}: {reply}");
        assert!(!reply.contains("provider-KEY-UNIQUE"), "{method} leaked: {reply}");
    }
    assert_eq!(c.call("profiles.list", json!({})).unwrap().as_array().unwrap().len(), 2, "no copy was made");
    assert!(c.call("profiles.get", json!({ "id": own })).is_ok(), "other servers are unaffected");

    c.call("profiles.remove", json!({ "id": owned })).unwrap();
    assert_eq!(c.call("profiles.list", json!({})).unwrap().as_array().unwrap().len(), 1);

    drop(c);
    handle.stop();
    t.join().unwrap();
}

#[test]
fn a_damaged_provider_record_refuses_access_to_servers() {
    use xsecure_service::store::{protect, unprotect};

    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("providers-damaged");
    let link = "trojan://provider-KEY-UNIQUE@example.com:443?sni=example.com#warp";
    let id = Store::open(state.clone())
        .unwrap()
        .put_provider_server("warp", "main", xsecure_core::parse_link(link).unwrap())
        .unwrap();
    let path = state.join("state.bin");
    let mut data: Value = serde_json::from_slice(&unprotect(&std::fs::read(&path).unwrap()).unwrap()).unwrap();
    data["providers"]["warp"]["servers"] = json!([id]);
    std::fs::write(path, protect(&serde_json::to_vec(&data).unwrap()).unwrap()).unwrap();

    let server = start_in(&pipe, state, engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());
    let mut c = Conn::open(&pipe);
    c.hello();
    let edit = serde_json::to_value(xsecure_core::parse_link("trojan://x@example.net:443#e").unwrap()).unwrap();
    for (method, params) in [
        ("profiles.get", json!({ "id": id })),
        ("profiles.export", json!({ "id": id })),
        ("profiles.update", json!({ "id": id, "profile": edit, "as_copy": false })),
        ("profiles.update", json!({ "id": id, "profile": edit, "as_copy": true })),
    ] {
        let reply = c.call_raw(method, params);
        assert!(reply.contains("managed by its provider"), "{method}: {reply}");
        assert!(!reply.contains("provider-KEY-UNIQUE"), "{method} leaked: {reply}");
    }
    drop(c);
    handle.stop();
    t.join().unwrap();
}

#[test]
fn pipe_end_to_end() {
    if !e2e_or_skip() {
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
        eprintln!("SKIP: test process is elevated (Administrators may add instances)");
        return;
    }
    assert_eq!(unsafe { GetLastError() }, 5, "expected ERROR_ACCESS_DENIED");
}

// ---- subscriptions, settings, ping, traffic, reconnecting -------------------------------------

/// Prints `SKIP: <reason>` and returns. Panics instead (`required prerequisite missing in CI`)
/// when `XSECURE_REQUIRE_E2E=1`, or when `ci_required` and `CI=true` with `XSECURE_E2E=1`.
/// Rules are documented in docs/testing.md ("Skipped tests"). Duplicated per test file on purpose.
fn skip_or_fail(reason: &str, ci_required: bool) {
    let env = |k: &str| std::env::var(k).ok();
    let strict = env("XSECURE_REQUIRE_E2E").as_deref() == Some("1")
        || (ci_required && env("CI").as_deref() == Some("true") && env("XSECURE_E2E").as_deref() == Some("1"));
    if strict {
        panic!("required prerequisite missing in CI: {reason}");
    }
    eprintln!("SKIP: {reason}");
}

/// True when E2E is enabled; otherwise prints the skip (or fails under the CI rules) and returns false.
fn e2e_or_skip() -> bool {
    if std::env::var("XSECURE_E2E").as_deref() == Ok("1") {
        return true;
    }
    skip_or_fail("XSECURE_E2E!=1 (ipc_e2e)", false);
    false
}

/// A hung test must fail, not block CI forever. Disarmed when the test's thread ends, so a short
/// limit cannot kill a longer test that is still running.
fn watchdog(secs: u64) {
    thread_local! {
        static ALIVE: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::RefCell::new(None) };
    }
    let (alive, ended) = std::sync::mpsc::channel::<()>();
    ALIVE.set(Some(alive));
    std::thread::spawn(move || {
        if ended.recv_timeout(std::time::Duration::from_secs(secs)) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            eprintln!("watchdog: test exceeded {secs}s");
            std::process::exit(3);
        }
    });
}

fn clash_secret(state: &std::path::Path) -> String {
    let cfg: Value = serde_json::from_slice(&std::fs::read(state.join("run").join("config.json")).unwrap()).unwrap();
    cfg["experimental"]["clash_api"]["secret"].as_str().unwrap().to_string()
}

#[test]
fn subscriptions_settings_ping() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(120);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start(&pipe).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());
    let mut c = Conn::open(&pipe);
    c.hello();

    // Validation.
    let good = "https://sub.example.com/PATH-SECRET/x?token=TOK-SECRET";
    for (name, url) in [
        ("", good.to_string()),
        (&"n".repeat(65), good.to_string()),
        ("ok", "http://sub.example.com/x".to_string()),
        ("ok", "https://127.0.0.1/x".to_string()),
        ("ok", format!("https://sub.example.com/{}", "a".repeat(2048))),
    ] {
        let err = c.call("subscriptions.add", json!({ "name": name, "url": url })).unwrap_err();
        assert!(!err.contains("TOK-SECRET") && !err.contains(r"\"), "{err}");
    }
    assert!(c.call("subscriptions.add", json!({ "name": "x" })).is_err());
    assert!(c.call("subscriptions.remove", json!({ "id": "../x" })).is_err());
    assert!(c.call("subscriptions.refresh", json!({ "id": "a b" })).is_err());
    assert_eq!(c.call("subscriptions.remove", json!({ "id": "nope" })).unwrap_err(), "unknown subscription");

    // add / list: only the host comes back.
    let id = c.call("subscriptions.add", json!({ "name": "main", "url": good })).unwrap()["id"].as_str().unwrap().to_string();
    let raw = c.call_raw("subscriptions.list", json!({}));
    assert!(raw.contains("sub.example.com"), "{raw}");
    for secret in ["PATH-SECRET", "TOK-SECRET", "https://", "token"] {
        assert!(!raw.contains(secret), "{secret} leaked: {raw}");
    }

    // A manual profile must survive a failed refresh.
    c.call("profiles.import", json!({ "text": "trojan://pw@127.0.0.1:9?sni=example.com#manual" })).unwrap();
    let before = c.call("profiles.list", json!({})).unwrap().as_array().unwrap().len();

    // Refresh against a real host that is not a subscription (needs internet; a network error also counts as an error).
    let ex = c.call("subscriptions.add", json!({ "name": "example", "url": "https://example.com/" })).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = c.call("subscriptions.refresh", json!({ "id": ex })).unwrap();
    assert_eq!(r[0]["profiles"], 0);
    assert!(r[0]["error"].is_string(), "{r}");
    let list = c.call("subscriptions.list", json!({})).unwrap();
    let e = list.as_array().unwrap().iter().find(|s| s["id"] == ex.as_str()).unwrap();
    assert!(e["last_error"].is_string() && e["last_updated_unix"].is_null(), "{e}");
    assert_eq!(c.call("profiles.list", json!({})).unwrap().as_array().unwrap().len(), before);
    // Refresh-all runs the same path and never fails the call.
    assert_eq!(c.call("subscriptions.refresh", json!({})).unwrap().as_array().unwrap().len(), 2);
    assert_eq!(c.call("subscriptions.refresh", json!({ "id": "unknownid" })).unwrap_err(), "unknown subscription");

    c.call("subscriptions.remove", json!({ "id": id })).unwrap();
    c.call("subscriptions.remove", json!({ "id": ex })).unwrap();
    assert!(c.call("subscriptions.list", json!({})).unwrap().as_array().unwrap().is_empty());

    // settings (kill switch is only persisted here: nothing is connected, no filters touched)
    assert_eq!(c.call("settings.get", json!({})).unwrap()["kill_switch"], false);
    assert_eq!(c.call("settings.get", json!({})).unwrap()["tun_ipv6"], false);
    c.call("settings.set", json!({ "kill_switch": true, "tun_ipv6": true })).unwrap();
    assert_eq!(c.call("settings.get", json!({})).unwrap()["kill_switch"], true);
    assert_eq!(c.call("settings.get", json!({})).unwrap()["tun_ipv6"], true);
    c.call("settings.set", json!({ "kill_switch": false, "tun_ipv6": false })).unwrap();
    assert_eq!(c.call("settings.get", json!({})).unwrap()["kill_switch"], false);
    assert_eq!(c.call("settings.get", json!({})).unwrap()["tun_ipv6"], false);
    assert!(c.call("settings.set", json!({ "kill_switch": "yes" })).is_err());

    // ping: 127.0.0.1:9 refuses; unknown ids report an error; bad ids and too many are rejected.
    let pid = c.call("profiles.list", json!({})).unwrap()[0]["id"].as_str().unwrap().to_string();
    let t0 = std::time::Instant::now();
    let r = c.call("profiles.ping", json!({ "ids": [pid, "unknownid"] })).unwrap();
    assert!(t0.elapsed() < std::time::Duration::from_secs(5), "ping too slow");
    assert!(r[0]["ms"].is_null() && r[0]["error"].is_string(), "{r}");
    assert_eq!(r[1]["error"], "unknown profile");
    assert!(c.call("profiles.ping", json!({ "ids": ["a/b"] })).is_err());
    assert!(c.call("profiles.ping", json!({ "ids": vec!["a"; 201] })).is_err());
    assert_eq!(c.call("profiles.ping", json!({ "ids": [] })).unwrap().as_array().unwrap().len(), 0);

    handle.stop();
    t.join().unwrap();
}

impl Conn {
    /// First event at or after index `from` matching `pred`, reading more lines if needed.
    fn wait_event(&mut self, from: usize, pred: impl Fn(&Value) -> bool) -> Value {
        let mut i = from;
        loop {
            while i < self.events.len() {
                if pred(&self.events[i]) {
                    return self.events[i].clone();
                }
                i += 1;
            }
            let line = self.next_line().expect("connection closed before event");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("event").is_some() {
                self.events.push(v);
            }
        }
    }
}

#[test]
fn traffic_status_and_reconnecting() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("state");
    let server = start_in(&pipe, state.clone(), engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());
    let mut c = Conn::open(&pipe);
    c.hello();
    let id = c.call("profiles.import", json!({ "text": "trojan://pw@127.0.0.1:9?sni=example.com#t" })).unwrap()["added"][0]
        .as_str()
        .unwrap()
        .to_string();
    c.call("connect", json!({ "profile_id": id, "mode": "system_proxy" })).unwrap();

    // Traffic event within 3 s of running.
    let from = c.events.len();
    let t0 = std::time::Instant::now();
    let ev = c.wait_event(from, |e| e["event"] == "traffic");
    assert!(t0.elapsed() < std::time::Duration::from_secs(3), "traffic event took {:?}", t0.elapsed());
    for k in ["up_bps", "down_bps", "up_total", "down_total"] {
        assert!(ev["data"][k].is_u64(), "{ev}");
    }

    // status: never carries the clash secret; delay_ms is absent or a number (the dead server gives no delay).
    let secret = clash_secret(&state);
    let raw = c.call_raw("status", json!({}));
    assert!(!raw.contains(&secret), "clash secret leaked: {raw}");
    assert!(raw.contains(r#""state":"running""#), "{raw}");
    assert!(c.events.iter().all(|e| !e.to_string().contains(&secret)));

    // Kill the engine: `reconnecting` (attempt in detail), then running again.
    let from = c.events.len();
    let dir = state.to_string_lossy().replace('\'', "''");
    let ps = format!(
        "Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" | Where-Object {{ $_.CommandLine -like '*{dir}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
    );
    assert!(std::process::Command::new("powershell").args(["-NoProfile", "-Command", &ps]).status().unwrap().success());
    let ev = c.wait_event(from, |e| e["event"] == "state" && e["data"]["state"] == "reconnecting");
    assert!(ev["data"]["detail"].as_str().unwrap().contains("attempt 1"), "{ev}");
    c.wait_event(from, |e| e["event"] == "state" && e["data"]["state"] == "running");

    c.call("disconnect", json!({})).unwrap();
    handle.stop();
    t.join().unwrap();
}

// ---- kill switch wiring (needs Administrator, CUTS THE NETWORK while active) -----------------

fn elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut tok: HANDLE = std::ptr::null_mut();
    let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: plain queries on the current process token.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let ok = GetTokenInformation(tok, TokenElevation, &mut el as *mut _ as *mut _, size_of::<TOKEN_ELEVATION>() as u32, &mut len);
        CloseHandle(tok);
        ok != 0 && el.TokenIsElevated != 0
    }
}

struct KsGuard;
impl Drop for KsGuard {
    fn drop(&mut self) {
        let _ = xsecure_service::killswitch::KillSwitch::disable();
    }
}

fn reach(addr: &str) -> bool {
    let a: std::net::SocketAddr = addr.parse().unwrap();
    std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(3)).is_ok()
}

#[test]
fn killswitch_wiring() {
    use xsecure_service::killswitch::KillSwitch;
    if !e2e_or_skip() {
        return;
    }
    if !elevated() {
        eprintln!("SKIP: not elevated (killswitch_wiring needs an Administrator shell)");
        return;
    }
    let _g = KsGuard;
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(20));
        let _ = KillSwitch::disable();
    });
    // The 20 s watchdog above only lifts the block; also fail a hung test.
    watchdog(60);
    KillSwitch::cleanup_stale().unwrap();
    assert!(reach("1.1.1.1:443"), "baseline: internet must work");

    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start_in(&pipe, tmp("state"), engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());
    let mut c = Conn::open(&pipe);
    c.hello();
    let id = c.call("profiles.import", json!({ "text": "trojan://pw@127.0.0.1:9?sni=example.com#t" })).unwrap()["added"][0]
        .as_str()
        .unwrap()
        .to_string();
    c.call("settings.set", json!({ "kill_switch": true })).unwrap();
    assert!(!KillSwitch::is_enabled(), "setting alone must not block anything while disconnected");

    // System-proxy mode: engine-only rules are up once connected; the direct path is blocked.
    c.call("connect", json!({ "profile_id": id, "mode": "system_proxy" })).unwrap();
    assert!(KillSwitch::is_enabled());
    assert!(!reach("1.1.1.1:443"), "blocked while the kill switch is on");
    c.call("disconnect", json!({})).unwrap();
    assert!(!KillSwitch::is_enabled());
    assert!(reach("1.1.1.1:443"));

    // TUN mode with an "everything direct" routing profile: the tunnel LUID is allowed, so traffic flows.
    let split = serde_json::to_value(xsecure_core::SplitTunnel {
        mode: xsecure_core::SplitMode::Include,
        apps: vec![],
        ips: vec![],
        domains: vec![],
        geoip: vec![],
        geosite: vec![],
        app_routes: vec![],
        rule_groups: Default::default(),
        groups: vec![],
    })
    .unwrap();
    c.call("routing.set", json!({ "routing": [{ "id": "all-direct", "name": "d", "split": split }], "active": "all-direct" })).unwrap();
    c.call("connect", json!({ "profile_id": id, "mode": "tun" })).unwrap();
    let detail = c.call("status", json!({})).unwrap()["detail"].as_str().unwrap().to_string();
    println!("TUN status detail: {detail:?}");
    assert!(detail.is_empty() || detail.starts_with("IPv6 unavailable"), "tunnel adapter must be found: {detail}");
    assert!(xsecure_service::netif::tun_luid().is_some());
    assert!(reach("1.1.1.1:443"), "traffic through the TUN must pass the kill switch");
    c.call("disconnect", json!({})).unwrap();
    assert!(!KillSwitch::is_enabled());

    // Failed engine start (tampered exe dir): the kill switch stays on and the detail says so.
    let bad = tmp("tamper");
    let mut exe = std::fs::read(engine_dir().join("sing-box.exe")).unwrap();
    exe[1000] ^= 1;
    std::fs::write(bad.join("sing-box.exe"), exe).unwrap();
    let pipe2 = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state2 = tmp("state2");
    {
        let mut st = Store::open(state2.clone()).unwrap();
        let ids = st.add_from_links("trojan://pw@127.0.0.1:9?sni=example.com#t").unwrap().0;
        st.set_kill_switch(true).unwrap();
        drop(st);
        let server2 = start_in(&pipe2, state2, bad).unwrap();
        let h2 = server2.handle();
        let t2 = std::thread::spawn(move || server2.run().unwrap());
        let mut c2 = Conn::open(&pipe2);
        c2.hello();
        let err = c2.call("connect", json!({ "profile_id": ids[0], "mode": "system_proxy" })).unwrap_err();
        assert!(err.contains("kill switch"), "{err}");
        assert!(KillSwitch::is_enabled(), "fail-closed: filters stay after a failed start");
        c2.call("disconnect", json!({})).unwrap();
        assert!(!KillSwitch::is_enabled());
        h2.stop();
        t2.join().unwrap();
    }

    handle.stop();
    t.join().unwrap();
}

#[test]
fn connect_does_not_block_other_requests_and_can_be_cancelled() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start(&pipe).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c1 = Conn::open(&pipe);
    c1.hello();
    let mut c2 = Conn::open(&pipe);
    c2.hello();

    let id = c1
        .call("profiles.import", json!({ "text": "trojan://pw@127.0.0.1:9?sni=example.com#t" }))
        .unwrap()["added"][0]
        .as_str()
        .unwrap()
        .to_string();

    let pipe_bg = pipe.clone();
    let id_bg = id.clone();
    let bg = std::thread::spawn(move || {
        let mut c = Conn::open(&pipe_bg);
        c.hello();
        c.call("connect", json!({ "profile_id": id_bg, "mode": "system_proxy" }))
    });

    // Give connect a moment to enter start_with, then verify profiles.list & status answer fast on c2.
    std::thread::sleep(std::time::Duration::from_millis(80));
    let t0 = std::time::Instant::now();
    assert!(c2.call("profiles.list", json!({})).is_ok());
    assert!(c2.call("status", json!({})).is_ok());
    assert!(t0.elapsed() < std::time::Duration::from_millis(500), "c2 stalled for {:?}", t0.elapsed());

    // Cancel via disconnect on c2 while c1's connect is in progress or finishing.
    c2.call("disconnect", json!({})).unwrap();
    assert_eq!(c2.call("status", json!({})).unwrap()["state"], "stopped");
    let _ = bg.join().unwrap();
    assert_eq!(c2.call("status", json!({})).unwrap()["state"], "stopped");

    handle.stop();
    t.join().unwrap();
}

#[test]
fn same_connection_status_and_disconnect_during_connect() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start(&pipe).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();

    let id = c
        .call("profiles.import", json!({ "text": "trojan://pw@127.0.0.1:9?sni=example.com#t" }))
        .unwrap()["added"][0]
        .as_str()
        .unwrap()
        .to_string();

    // Fire connect on this pipe connection
    let connect_id = c.send("connect", json!({ "profile_id": id, "mode": "system_proxy" }));
    // Wait for connect to enter in-flight execution
    std::thread::sleep(std::time::Duration::from_millis(100));
    // Now fire status and disconnect concurrently on the EXACT SAME pipe connection
    let status_id = c.send("status", json!({}));
    let disc_id = c.send("disconnect", json!({}));

    // Collect all 3 responses on this single connection
    let mut responses = std::collections::HashMap::new();
    for _ in 0..3 {
        let (resp_id, res) = c.recv_response();
        responses.insert(resp_id, res);
    }

    // Status request must have succeeded
    let status_res = responses.remove(&status_id).expect("status response received");
    assert!(status_res.is_ok(), "status must succeed: {status_res:?}");
    let st = status_res.unwrap();
    let state_str = st["state"].as_str().unwrap();
    assert!(
        state_str == "starting" || state_str == "running" || state_str == "stopped" || state_str == "failed",
        "unexpected state during connect: {state_str}"
    );

    // Disconnect request must succeed
    let disc_res = responses.remove(&disc_id).expect("disconnect response received");
    assert!(disc_res.is_ok(), "disconnect must succeed: {disc_res:?}");

    // Connect request must have completed
    let _ = responses.remove(&connect_id).expect("connect response received");

    // After disconnect, subsequent status call must report stopped
    let final_status = c.call("status", json!({})).unwrap();
    assert_eq!(final_status["state"], "stopped");

    handle.stop();
    t.join().unwrap();
}

#[test]
fn granular_routing_export_connections_logs_and_settings() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start(&pipe).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();

    // Duplicate detection on import + export round-trip.
    let imp = c
        .call(
            "profiles.import",
            json!({ "text": "trojan://pw@127.0.0.1:9?sni=a.example#A\ntrojan://pw@127.0.0.1:9?sni=a.example#B\n" }),
        )
        .unwrap();
    assert_eq!(imp["added"].as_array().unwrap().len(), 1);
    assert_eq!(imp["duplicates"], 1);
    let id1 = imp["added"][0].as_str().unwrap().to_string();

    let exported = c.call("profiles.export", json!({ "id": id1 })).unwrap()["link"].as_str().unwrap().to_string();
    assert!(exported.starts_with("trojan://"));
    assert!(xsecure_core::parse_link(&exported).is_ok());

    // Add a second distinct profile so __auto__ urltest exercises >1 nodes.
    c.call("profiles.import", json!({ "text": "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:10?security=none#V" }))
        .unwrap();

    // Granular routing mutations + split validation.
    let bad_split = json!({
        "id": "r1", "name": "Bad",
        "split": { "mode": "Exclude", "apps": [], "ips": ["not-an-ip"], "domains": [], "geoip": [], "geosite": [] }
    });
    assert!(c.call("routing.upsert", bad_split).is_err());

    let good_split = json!({
        "id": "r1", "name": "Bypass LAN",
        "split": { "mode": "Exclude", "apps": [], "ips": ["10.0.0.0/8"], "domains": [{"Exact": "local.test"}], "geoip": [], "geosite": [] }
    });
    c.call("routing.upsert", good_split).unwrap();
    c.call("routing.activate", json!({ "id": "r1" })).unwrap();
    let rlist = c.call("routing.list", json!({})).unwrap();
    assert_eq!(rlist["active"], "r1");
    c.call("routing.remove", json!({ "id": "r1" })).unwrap();
    assert!(c.call("routing.list", json!({})).unwrap()["active"].is_null());

    // Expanded settings + DNS + proxy_port validation.
    assert!(c.call("settings.set", json!({ "kill_switch": false, "remote_dns": "ftp://bad" })).is_err());
    assert!(c.call("settings.set", json!({ "kill_switch": false, "proxy_port": 0 })).is_err());
    assert!(c.call("settings.set", json!({ "kill_switch": false, "proxy_port": 80 })).is_err());
    let chosen_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    c.call(
        "settings.set",
        json!({
            "kill_switch": false,
            "allow_lan": true,
            "remote_dns": "quic://dns.adguard-dns.com",
            "local_dns": "udp://1.1.1.1",
            "auto_connect": false,
            "proxy_port": chosen_port
        }),
    )
    .unwrap();
    let stg = c.call("settings.get", json!({})).unwrap();
    assert_eq!(stg["allow_lan"], true);
    assert_eq!(stg["remote_dns"], "quic://dns.adguard-dns.com");
    assert_eq!(stg["local_dns"], "udp://1.1.1.1");
    assert_eq!(stg["proxy_port"], chosen_port);

    // Auto-select urltest connect in system_proxy mode uses the configured proxy_port.
    c.call("connect", json!({ "profile_id": "__auto__", "mode": "system_proxy" })).unwrap();
    let st = c.call("status", json!({})).unwrap();
    assert_eq!(st["state"], "running");
    assert_eq!(st["mode"], "system_proxy");
    assert_eq!(st["proxy_port"], chosen_port, "{st}");
    assert_eq!(st["active_profile_id"], "__auto__");

    assert!(c.call("connections.list", json!({})).unwrap().is_array());
    let logs = c.call("logs.tail", json!({ "limit": 50 })).unwrap();
    assert!(logs.is_array());

    c.call("disconnect", json!({})).unwrap();

    // Occupied proxy port produces a clear error instead of silent fallback, and clearing reverts to auto.
    let busy_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy_listener.local_addr().unwrap().port();
    c.call("settings.set", json!({ "kill_switch": false, "proxy_port": busy_port })).unwrap();
    let busy_err = c.call("connect", json!({ "profile_id": "__auto__", "mode": "system_proxy" })).unwrap_err();
    assert!(busy_err.contains(&busy_port.to_string()), "{busy_err}");
    drop(busy_listener);
    c.call("settings.set", json!({ "kill_switch": false, "proxy_port": null })).unwrap();
    assert!(c.call("settings.get", json!({})).unwrap()["proxy_port"].is_null());

    handle.stop();
    t.join().unwrap();
}

#[test]
fn ipc_fuzz_malformed_requests() {
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start(&pipe).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    // Malformed pre-hello line closes connection cleanly without crashing server.
    let mut bad = Conn::open(&pipe);
    bad.io.get_mut().write_all(b"{not valid json\n").unwrap();
    let line = bad.next_line().unwrap();
    assert!(line.contains("malformed request"));
    assert!(bad.next_line().is_none());

    // Post-hello fuzz across methods.
    let mut c = Conn::open(&pipe);
    c.hello();
    for (method, params) in [
        ("profiles.remove", json!({ "id": "../etc" })),
        ("profiles.export", json!({ "id": "missing" })),
        ("routing.upsert", json!({ "id": "bad id", "name": "x", "split": {} })),
        ("routing.activate", json!({ "id": "unknown" })),
        ("settings.set", json!({ "kill_switch": false, "geoip_url": "http://insecure.example/geoip.srs" })),
        ("subscriptions.add", json!({ "name": "ok", "url": "https://127.0.0.1/x", "user_agent": "bad\nua" })),
        ("connect", json!({ "profile_id": "", "mode": "tun" })),
        ("unknown.method", json!(null)),
    ] {
        assert!(c.call(method, params).is_err(), "{method} unexpectedly succeeded");
    }
    // Server remains healthy after fuzzing.
    assert_eq!(c.call("status", json!({})).unwrap()["state"], "stopped");

    handle.stop();
    t.join().unwrap();
}

#[test]
fn profiles_urltest_e2e() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("state");
    let server = start_in(&pipe, state.clone(), engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();

    let id = c.call("profiles.import", json!({ "text": "trojan://pw@127.0.0.1:9?sni=example.com#t" })).unwrap()["added"][0]
        .as_str()
        .unwrap()
        .to_string();

    assert!(c.call("profiles.urltest", json!({ "ids": ["a/b"] })).is_err());
    assert!(c.call("profiles.urltest", json!({ "ids": vec!["a"; 201] })).is_err());
    assert_eq!(c.call("profiles.urltest", json!({ "ids": [] })).unwrap().as_array().unwrap().len(), 0);

    let res = c.call("profiles.urltest", json!({ "ids": ["unknownid", id] })).unwrap();
    assert_eq!(res[0]["id"], "unknownid");
    assert!(res[0]["ms"].is_null());
    assert_eq!(res[0]["error"], "unknown profile");

    assert_eq!(res[1]["id"], id);
    assert!(res[1]["ms"].is_null(), "expected unreachable profile to fail: {res}");
    assert!(res[1]["error"].as_str().is_some_and(|e| !e.is_empty()), "{res}");

    assert_eq!(c.call("status", json!({})).unwrap()["state"], "stopped");

    let run_dir = state.join("run");
    if run_dir.exists() {
        for entry in std::fs::read_dir(&run_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with("urltest-"), "leftover urltest dir: {name}");
        }
    }

    handle.stop();
    t.join().unwrap();
}

#[test]
fn quality_check_e2e() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(400);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("state");
    let server = start_in(&pipe, state.clone(), engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();

    // Set XSECURE_QUALITY_LINK to a share link of a working server to see real reports.
    let real = std::env::var("XSECURE_QUALITY_LINK").ok();
    let link = real.clone().unwrap_or_else(|| "trojan://pw@127.0.0.1:9?sni=example.com#t".into());
    let id = c.call("profiles.import", json!({ "text": link })).unwrap()["added"][0].as_str().unwrap().to_string();

    assert!(c.call("quality.start", json!({ "ids": ["a/b"] })).is_err());
    c.call("quality.start", json!({ "ids": ["unknownid", id] })).unwrap();
    assert!(c.call("quality.start", json!({ "ids": [id] })).is_err(), "one check at a time");
    let res = loop {
        let s = c.call("quality.status", json!({})).unwrap();
        if s["running"] == false {
            break s;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    assert_eq!((&res["done"], &res["total"]), (&json!(2), &json!(2)), "{res}");
    assert_eq!(res["results"][0]["error"], "unknown profile");
    let entry = &res["results"][1];
    assert_eq!(entry["id"], id);
    if real.is_some() {
        assert!(entry["error"].is_null(), "{entry}");
        for (name, r) in entry["reports"].as_object().unwrap() {
            let raw = &r["raw_metrics"];
            eprintln!(
                "{name}: {} {} median={} games={} warnings={}",
                r["tier"], r["final_score"], raw["network"]["median_ms"],
                raw["network"]["games"].as_array().map_or(0, Vec::len), r["warnings"]
            );
        }
    } else {
        assert_eq!(entry["error"], "server did not respond", "{entry}");
    }

    // A stopped check leaves nothing running.
    c.call("quality.start", json!({ "ids": [id] })).unwrap();
    c.call("quality.cancel", json!({})).unwrap();
    while c.call("quality.status", json!({})).unwrap()["running"] == true {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let leftovers: Vec<_> = std::fs::read_dir(state.join("run"))
        .into_iter()
        .flatten()
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.starts_with("quality-"))
        .collect();
    assert!(leftovers.is_empty(), "leftover quality dirs: {leftovers:?}");

    handle.stop();
    t.join().unwrap();
}

/// A local VLESS/XHTTP Xray server. With `redirect`, every proxied stream goes to that local
/// port instead of its target; without, it is a normal server.
struct XrayServer {
    child: std::process::Child,
    port: u16,
}

impl XrayServer {
    fn start(redirect: Option<u16>) -> Self {
        let port = free_port();
        let dir = tmp("xray-server");
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("server.json");
        // Xray blocks private targets for proxied streams unless a rule allows them.
        let freedom = redirect.map_or_else(
            || json!({}),
            |to| json!({"redirect": format!("127.0.0.1:{to}"), "finalRules": [{"action": "allow"}]}),
        );
        let server_config = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": {"clients": [{"id": XRAY_UUID}], "decryption": "none"},
                "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/q"}},
            }],
            "outbounds": [{"protocol": "freedom", "settings": freedom}],
        });
        std::fs::write(&config, serde_json::to_vec(&server_config).unwrap()).unwrap();
        let child = std::process::Command::new(engine_dir().join("xray.exe"))
            .args(["run", "-c"])
            .arg(&config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Self { child, port }
    }

    fn link(&self) -> String {
        format!("vless://{XRAY_UUID}@127.0.0.1:{}?type=xhttp&path=%2Fq#local-xray", self.port)
    }
}

impl Drop for XrayServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const XRAY_UUID: &str = "11111111-2222-3333-4444-555555555555";

/// Xray refuses VLESS without encryption to a public name, which must not take the others down.
const XRAY_REFUSED: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp#refused";

/// Kills the `xray.exe` the service runs for `state`.
fn kill_client_xray(state: &std::path::Path) {
    let dir = state.file_name().unwrap().to_string_lossy();
    let script = format!(
        "Get-CimInstance Win32_Process -Filter \"Name='xray.exe'\" | Where-Object {{ $_.CommandLine -like '*{dir}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
    );
    assert!(std::process::Command::new("powershell").args(["-NoProfile", "-Command", &script]).status().unwrap().success());
}

/// The engine's own answer for one member's delay probe.
fn member_delay(state: &std::path::Path, id: &str, url: &str) -> String {
    let cfg: Value = serde_json::from_slice(&std::fs::read(state.join("run").join("config.json")).unwrap()).unwrap();
    let api = &cfg["experimental"]["clash_api"];
    let mut s = std::net::TcpStream::connect(api["external_controller"].as_str().unwrap()).unwrap();
    let req = format!(
        "GET /proxies/p-{id}/delay?url={url}&timeout=5000 HTTP/1.0\r\nAuthorization: Bearer {}\r\n\r\n",
        api["secret"].as_str().unwrap()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    std::io::Read::read_to_string(&mut s, &mut resp).unwrap();
    resp
}

#[test]
fn auto_uses_xray_servers_and_restarts_the_shared_xray() {
    if !e2e_or_skip() {
        return;
    }
    if !engine_dir().join("xray.exe").is_file() {
        skip_or_fail("xray.exe missing", false);
        return;
    }
    watchdog(150);
    // Xray refuses private targets, so the server hands every stream to the check target.
    let url = http_204();
    let target: u16 = url.rsplit_once(':').unwrap().1.split('/').next().unwrap().parse().unwrap();
    let server = XrayServer::start(Some(target));
    let mut rig = AutoRig::with_probe_url(&url);
    let import = |c: &mut Conn, link: &str| {
        c.call("profiles.import", json!({ "text": link })).unwrap()["added"][0].as_str().unwrap().to_string()
    };
    add_server(&mut rig.c, free_port());
    import(&mut rig.c, XRAY_REFUSED);
    let id = import(&mut rig.c, &server.link());

    let mut st = rig.connect("__auto__");
    assert_eq!(st["state"], "running", "{st}");
    // A slow machine can miss Auto's first window; it checks again a few seconds later.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    while st.get("quality").is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
        st = rig.c.call("status", json!({})).unwrap();
    }
    if st.get("quality").is_none() {
        println!("engine's own probe of the xray member: {}", member_delay(&rig.state, &id, &url));
    }
    assert_eq!(st["resolved_profile_id"], id.as_str(), "{st}");
    assert_eq!(st["engine"], "xray", "{st}");
    // A missed first window stays in the history as one lost probe.
    assert!(st["quality"]["loss_pct"].as_u64().is_some_and(|l| l <= 50), "{st}");
    assert_eq!(engine_now(&rig.state), id);

    kill_client_xray(&rig.state);
    let delay = |state: &std::path::Path| member_delay(state, &id, &url).contains("\"delay\"");
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert!((0..20).any(|_| delay(&rig.state) || { std::thread::sleep(std::time::Duration::from_millis(500)); false }));
    assert_eq!(rig.c.call("status", json!({})).unwrap()["state"], "running");
    rig.finish();
}

#[test]
fn urltest_pings_xray_servers() {
    if !e2e_or_skip() {
        return;
    }
    if !engine_dir().join("xray.exe").is_file() {
        skip_or_fail("xray.exe missing", false);
        return;
    }
    watchdog(90);
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sink_port = sink.local_addr().unwrap().port();
    let seen = hits.clone();
    std::thread::spawn(move || {
        for stream in sink.incoming().flatten() {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    let xray_server = XrayServer::start(Some(sink_port));
    let mut rig = AutoRig::new();
    let added = rig.c.call("profiles.import", json!({ "text": format!("{}\n{XRAY_REFUSED}", xray_server.link()) })).unwrap();
    let ids = added["added"].as_array().unwrap().clone();
    let res = rig.c.call("profiles.urltest", json!({ "ids": ids })).unwrap();
    // The sink is not the real check URL, so the ping fails, but only after going through both Xrays.
    assert_ne!(res[0]["error"], "unsupported protocol for URL test", "{res}");
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) > 0, "no ping reached the Xray server: {res}");
    assert_eq!(res[1]["error"], "xray could not start this server", "{res}");
    rig.finish();
}

/// A local Xray server that hands every proxied stream to a local listener, which proves the
/// probes went through the client sidecar without needing the internet.
#[test]
fn quality_check_probes_through_the_xray_sidecar() {
    if !e2e_or_skip() {
        return;
    }
    if !engine_dir().join("xray.exe").is_file() {
        skip_or_fail("xray.exe missing", false);
        return;
    }
    watchdog(200);
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sink_port = sink.local_addr().unwrap().port();
    let seen = hits.clone();
    std::thread::spawn(move || {
        for stream in sink.incoming().flatten() {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });

    let xray_server = XrayServer::start(Some(sink_port));

    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("state");
    let server = start_in(&pipe, state.clone(), engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();
    let link = xray_server.link();
    let id = c.call("profiles.import", json!({ "text": link })).unwrap()["added"][0].as_str().unwrap().to_string();

    c.call("quality.start", json!({ "ids": [id] })).unwrap();
    let res = loop {
        let s = c.call("quality.status", json!({})).unwrap();
        if s["running"] == false {
            break s;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    // The sink is not a real website, so no probe succeeds.
    assert_eq!(res["results"][0]["error"], "server did not respond", "{res}");
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) > 0, "no probe reached the Xray server");
    let leftovers: Vec<_> = std::fs::read_dir(state.join("run"))
        .into_iter()
        .flatten()
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.starts_with("quality-"))
        .collect();
    assert!(leftovers.is_empty(), "leftover quality dirs: {leftovers:?}");

    handle.stop();
    t.join().unwrap();
}

#[test]
fn live_apply_domain_edits_and_route_match() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("state");
    let server = start_in(&pipe, state.clone(), engine_dir()).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();

    let id = c
        .call("profiles.import", json!({ "text": "trojan://pw@127.0.0.1:9?sni=example.com#t" }))
        .unwrap()["added"][0]
        .as_str()
        .unwrap()
        .to_string();

    // Disconnected: no active routing profile.
    let m0 = c.call("routing.match", json!({ "host": "example.com" })).unwrap();
    assert_eq!(m0["outbound"], "proxy");
    assert!(m0.get("rule").is_none());
    assert!(c.call("routing.add_domains", json!({ "domains": [{"Exact": "a.test"}] })).is_err());

    // Create & activate Exclude profile while disconnected -> next_connect.
    let up = c
        .call(
            "routing.upsert",
            json!({
                "id": "r1",
                "name": "Exclude",
                "split": { "mode": "Exclude", "apps": [], "ips": [], "domains": [], "geoip": [], "geosite": [] }
            }),
        )
        .unwrap();
    assert_eq!(up["applied"], "next_connect");
    let act = c.call("routing.activate", json!({ "id": "r1" })).unwrap();
    assert_eq!(act["applied"], "next_connect");

    // Atomic domain add (with dedup) & remove while disconnected.
    let add1 = c
        .call(
            "routing.add_domains",
            json!({ "domains": [{"Exact": "local.test"}, {"Suffix": "ir"}, {"Exact": "local.test"}] }),
        )
        .unwrap();
    assert_eq!(add1["applied"], "next_connect");
    let list = c.call("routing.list", json!({})).unwrap();
    assert_eq!(list["routing"][0]["split"]["domains"].as_array().unwrap().len(), 2);

    let m1 = c.call("routing.match", json!({ "host": "sub.ir:443" })).unwrap();
    assert_eq!(m1["outbound"], "direct");
    assert_eq!(m1["rule"], "suffix:ir");

    let rem1 = c.call("routing.remove_domains", json!({ "domains": [{"Exact": "local.test"}] })).unwrap();
    assert_eq!(rem1["applied"], "next_connect");

    // Connect in system_proxy mode.
    c.call("connect", json!({ "profile_id": id, "mode": "system_proxy" })).unwrap();
    c.wait_state_event("running");
    c.events.clear();

    // Live domain add & remove while connected.
    let add_live = c
        .call("routing.add_domains", json!({ "domains": [{"Suffix": "example.org"}] }))
        .unwrap();
    assert_eq!(add_live["applied"], "live");
    let user_direct = std::fs::read_to_string(state.join("run").join("user-direct.json")).unwrap();
    assert!(user_direct.contains("example.org"), "{user_direct}");

    let m2 = c.call("routing.match", json!({ "host": "a.example.org" })).unwrap();
    assert_eq!(m2["outbound"], "direct");
    assert_eq!(m2["rule"], "suffix:example.org");

    let rem_live = c
        .call("routing.remove_domains", json!({ "domains": [{"Suffix": "example.org"}] }))
        .unwrap();
    assert_eq!(rem_live["applied"], "live");
    let user_direct2 = std::fs::read_to_string(state.join("run").join("user-direct.json")).unwrap();
    assert!(!user_direct2.contains("example.org"), "{user_direct2}");

    // Non-engine settings change -> live.
    let stg_live = c
        .call("settings.set", json!({ "kill_switch": false, "allow_lan": true }))
        .unwrap();
    assert_eq!(stg_live["applied"], "live");

    // Mode change (Exclude -> Include) -> restarting -> running.
    let mode_chg = c
        .call(
            "routing.upsert",
            json!({
                "id": "r1",
                "name": "Include",
                "split": { "mode": "Include", "apps": [], "ips": [], "domains": [{"Suffix": "ir"}], "geoip": [], "geosite": [] }
            }),
        )
        .unwrap();
    assert_eq!(mode_chg["applied"], "restarting");
    c.wait_state_event("running");
    c.events.clear();
    let user_proxy = std::fs::read_to_string(state.join("run").join("user-proxy.json")).unwrap();
    assert!(user_proxy.contains("\"ir\""), "{user_proxy}");

    // Adding, retargeting and disabling a named group apply live.
    let grouped = |enabled: bool, target: &str| {
        json!({
            "id": "r1",
            "name": "Include",
            "split": {
                "mode": "Include", "apps": [], "ips": [], "domains": [{"Suffix": "ir"}], "geoip": [], "geosite": [],
                "groups": [{
                    "id": "g1", "name": "Work", "enabled": enabled, "target": target,
                    "domains": [{"Suffix": "work.ir"}]
                }]
            }
        })
    };
    let run_file = |name: &str| std::fs::read_to_string(state.join("run").join(name)).unwrap();
    assert_eq!(c.call("routing.upsert", grouped(true, "Direct")).unwrap()["applied"], "live");
    assert!(run_file("user-direct.json").contains("work.ir"));
    let m3 = c.call("routing.match", json!({ "host": "a.work.ir" })).unwrap();
    assert_eq!((m3["outbound"].as_str(), m3["group"].as_str()), (Some("direct"), Some("Work")), "{m3}");
    assert_eq!(c.call("routing.upsert", grouped(true, "Proxy")).unwrap()["applied"], "live");
    assert!(run_file("user-proxy.json").contains("work.ir"));
    assert!(!run_file("user-direct.json").contains("work.ir"));
    assert_eq!(c.call("routing.upsert", grouped(false, "Proxy")).unwrap()["applied"], "live");
    assert!(!run_file("user-proxy.json").contains("work.ir"));
    let m4 = c.call("routing.match", json!({ "host": "a.work.ir" })).unwrap();
    assert!(m4.get("group").is_none(), "{m4}");
    // Editing base domains keeps the groups.
    c.call("routing.add_domains", json!({ "domains": [{"Suffix": "example.net"}] })).unwrap();
    assert_eq!(c.call("routing.list", json!({})).unwrap()["routing"][0]["split"]["groups"][0]["name"], "Work");
    let mut bad = grouped(true, "Proxy");
    bad["split"]["groups"][0]["name"] = json!("   ");
    assert!(c.call("routing.upsert", bad).is_err());

    // Engine settings change (remote_dns) -> restarting -> running.
    let dns_chg = c
        .call(
            "settings.set",
            json!({ "kill_switch": false, "allow_lan": true, "remote_dns": "tls://8.8.8.8" }),
        )
        .unwrap();
    assert_eq!(dns_chg["applied"], "restarting");
    c.wait_state_event("running");

    c.call("disconnect", json!({})).unwrap();
    assert_eq!(c.call("status", json!({})).unwrap()["state"], "stopped");

    handle.stop();
    t.join().unwrap();
}

#[test]
fn sidecar_profiles_metadata_and_missing_binary() {
    watchdog(30);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let server = start_in(&pipe, tmp("state"), tmp("empty-engines")).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();

    let links = concat!(
        "tor://bridges?transport=obfs4&bridge=obfs4%201.2.3.4%3A443%20FINGERPRINT#MyTor\n",
        "psiphon://DE?sponsor=1234567890abcdef#MyPsiphon\n",
        "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=xhttp&security=tls#MyXhttp\n",
    );
    let imp = c.call("profiles.import", json!({ "text": links })).unwrap();
    assert_eq!(imp["added"].as_array().unwrap().len(), 3, "{imp}");
    assert_eq!(imp["errors"].as_array().unwrap().len(), 0, "{imp}");

    let list = c.call("profiles.list", json!({})).unwrap();
    let arr = list.as_array().unwrap();
    let find = |proto: &str| arr.iter().find(|p| p["protocol"] == proto).unwrap().clone();

    let tor = find("tor");
    assert_eq!(tor["tcp_only"], true);
    assert_eq!(tor["engine"], "tor");

    let psiphon = find("psiphon");
    assert_eq!(psiphon["tcp_only"], true);
    assert_eq!(psiphon["engine"], "psiphon");

    let xhttp = find("vless");
    assert_eq!(xhttp["tcp_only"], false);
    assert_eq!(xhttp["engine"], "xray");

    // Export round-trip works for sidecar profiles too.
    let tor_link = c.call("profiles.export", json!({ "id": tor["id"] })).unwrap()["link"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(tor_link.starts_with("tor://"), "{tor_link}");

    let ps_link = c.call("profiles.export", json!({ "id": psiphon["id"] })).unwrap()["link"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(ps_link.starts_with("psiphon://"), "{ps_link}");

    // A quality check tries to run Xray servers instead of rejecting them as unsupported.
    c.call("quality.start", json!({ "ids": [xhttp["id"]] })).unwrap();
    let res = loop {
        let s = c.call("quality.status", json!({})).unwrap();
        if s["running"] == false {
            break s;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let error = res["results"][0]["error"].as_str().unwrap();
    assert!(error.contains("xray.exe"), "{res}");

    // Connect against missing/unpinned sidecar binary fails fast and cleanly without hanging.
    let err = c
        .call("connect", json!({ "profile_id": psiphon["id"], "mode": "system_proxy" }))
        .unwrap_err();
    assert!(!err.is_empty(), "expected error on missing binary");
    assert_eq!(c.call("status", json!({})).unwrap()["state"], "failed");

    handle.stop();
    t.join().unwrap();
}

#[test]
fn m3a_amneziawg_and_openconnect_profiles() {
    watchdog(30);
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let has_singbox = engine_dir().join("sing-box.exe").is_file();
    let test_engines = tmp("m3a-engines");
    if has_singbox {
        std::fs::copy(engine_dir().join("sing-box.exe"), test_engines.join("sing-box.exe")).unwrap();
        let sb_sha = engine_dir().join("sing-box.sha256");
        if sb_sha.is_file() {
            std::fs::copy(&sb_sha, test_engines.join("sing-box.sha256")).unwrap();
        }
    }
    let server = start_in(&pipe, tmp("state"), test_engines).unwrap();
    let handle = server.handle();
    let t = std::thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    c.hello();

    let awg_conf = concat!(
        "[Interface]\n",
        "PrivateKey = cHJpdmF0ZWtleTFjb25mMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=\n",
        "Address = 10.8.0.2/32\n",
        "Jc = 4\n",
        "Jmin = 40\n",
        "Jmax = 70\n",
        "S1 = 15\n",
        "S2 = 25\n",
        "H1 = 100\n",
        "H2 = 200\n",
        "H3 = 300\n",
        "H4 = 400\n",
        "[Peer]\n",
        "PublicKey = cHVibGlja2V5MWNvbmYxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ=\n",
        "Endpoint = 198.51.100.10:51820\n",
    );
    let imp_conf = c.call("profiles.import", json!({ "text": awg_conf })).unwrap();
    assert_eq!(imp_conf["added"].as_array().unwrap().len(), 1, "{imp_conf}");

    let links = concat!(
        "awg://bmV3c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY=@203.0.113.20:51821?pk=cGVlcnB1YmxpY2tleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2&addr=10.9.0.2/32&jc=5#MyAwgLink\n",
        "openconnect://user:SECRET@vpn.example.com:443?protocol=gp&authgroup=staff#Corp\n",
    );
    let imp_links = c.call("profiles.import", json!({ "text": links })).unwrap();
    assert_eq!(imp_links["added"].as_array().unwrap().len(), 2, "{imp_links}");
    assert_eq!(imp_links["errors"].as_array().unwrap().len(), 0, "{imp_links}");

    let list = c.call("profiles.list", json!({})).unwrap();
    let list_json = serde_json::to_string(&list).unwrap();
    assert!(!list_json.contains("SECRET"), "password leaked in profiles.list: {list_json}");
    assert!(
        !list_json.contains("cHJpdmF0ZWtleTFjb25mMTIzNDU2Nzg5MDEyMzQ1Njc4OTA="),
        "private key leaked in profiles.list: {list_json}"
    );
    assert!(
        !list_json.contains("bmV3c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY="),
        "private key leaked in profiles.list: {list_json}"
    );

    let arr = list.as_array().unwrap();
    assert_eq!(arr.len(), 3, "{list}");

    let awg_profiles: Vec<_> = arr.iter().filter(|p| p["engine"] == "xsecure-awg").collect();
    assert_eq!(awg_profiles.len(), 2, "{list}");
    for p in &awg_profiles {
        assert_eq!(p["tcp_only"], false, "{p}");
        let exported = c.call("profiles.export", json!({ "id": p["id"] })).unwrap()["link"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(exported.starts_with("awg://"), "{exported}");
    }

    let oc = arr.iter().find(|p| p["protocol"] == "openconnect").unwrap();
    assert_eq!(oc["engine"], "sing-box", "{oc}");
    assert_eq!(oc["tcp_only"], false, "{oc}");
    let oc_exported = c.call("profiles.export", json!({ "id": oc["id"] })).unwrap()["link"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(oc_exported.starts_with("openconnect://"), "{oc_exported}");

    // View and edit: one server's settings come back whole, and a saved change sticks.
    let detail = c.call("profiles.get", json!({ "id": oc["id"] })).unwrap();
    assert_eq!(detail["managed"], false, "{detail}");
    let mut edited = detail["profile"].clone();
    edited["name"] = json!("Corp edited");
    c.call("profiles.update", json!({ "id": oc["id"], "profile": edited })).unwrap();
    let renamed = c.call("profiles.list", json!({})).unwrap();
    assert!(renamed.as_array().unwrap().iter().any(|p| p["name"] == "Corp edited"), "{renamed}");
    edited["server"] = json!("bad host");
    let err = c.call("profiles.update", json!({ "id": oc["id"], "profile": edited.clone() })).unwrap_err();
    assert!(!err.contains("SECRET"), "{err}");
    edited["server"] = json!("vpn2.example.com");
    c.call("profiles.update", json!({ "id": oc["id"], "profile": edited, "as_copy": true })).unwrap();
    assert_eq!(c.call("profiles.list", json!({})).unwrap().as_array().unwrap().len(), 4);

    let err_awg = c
        .call("connect", json!({ "profile_id": awg_profiles[0]["id"], "mode": "system_proxy" }))
        .unwrap_err();
    if has_singbox {
        assert!(err_awg.contains("xsecure-awg.exe"), "{err_awg}");
    } else {
        assert!(!err_awg.is_empty());
    }
    assert_eq!(c.call("status", json!({})).unwrap()["state"], "failed");

    handle.stop();
    t.join().unwrap();
}

// ---- automatic server selection ---------------------------------------------------------------

/// A second sing-box acting as a local shadowsocks server; only this child is ever killed.
struct LocalServer {
    child: std::process::Child,
    /// Kill-on-close, so the server dies with the test process even without `Drop`.
    _job: std::os::windows::io::OwnedHandle,
    port: u16,
    dir: PathBuf,
}

impl LocalServer {
    fn start() -> Self {
        let port = free_port();
        let dir = tmp("server");
        let cfg = json!({
            "log": { "disabled": true },
            "inbounds": [{ "type": "shadowsocks", "listen": "127.0.0.1", "listen_port": port,
                "method": "aes-128-gcm", "password": "xsecure-test" }],
            "outbounds": [{ "type": "direct" }]
        });
        std::fs::write(dir.join("config.json"), serde_json::to_vec(&cfg).unwrap()).unwrap();
        let child = std::process::Command::new(engine_dir().join("sing-box.exe"))
            .args(["run", "-c"])
            .arg(dir.join("config.json"))
            .arg("-D")
            .arg(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let job = kill_on_close_job(&child);
        for _ in 0..100 {
            if reach(&format!("127.0.0.1:{port}")) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Self { child, _job: job, port, dir }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn kill_on_close_job(child: &std::process::Child) -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    // SAFETY: plain Win32 calls; the returned job handle is owned exactly once.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        assert!(!job.is_null());
        let job = OwnedHandle::from_raw_handle(job);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = size_of_val(&info) as u32;
        let class = JobObjectExtendedLimitInformation;
        assert_ne!(SetInformationJobObject(job.as_raw_handle(), class, &info as *const _ as *const _, size), 0);
        assert_ne!(AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()), 0);
        job
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Latency check target on this machine, so the tests need no internet.
fn http_204() -> String {
    counting_204().0
}

/// [`http_204`] and the number of checks that reached it.
///
/// The scheme is upper case on purpose: sing-box's API drops a `url` that starts with `http://` and
/// asks www.gstatic.com instead. Each reply waits a little, because sing-box reports a check that
/// took 0 ms as failed.
fn counting_204() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = hits.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let _ = std::io::Read::read(&mut s, &mut buf);
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(20));
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            });
        }
    });
    (format!("HTTP://127.0.0.1:{port}/generate_204"), hits)
}

/// A server that accepts connections and never answers, so its probe runs into the timeout.
fn silent_server() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let _held: Vec<_> = listener.incoming().flatten().collect();
    });
    port
}

fn add_server(c: &mut Conn, port: u16) -> String {
    // userinfo = base64("aes-128-gcm:xsecure-test")
    let link = format!("ss://YWVzLTEyOC1nY206eHNlY3VyZS10ZXN0@127.0.0.1:{port}#local-{port}");
    c.call("profiles.import", json!({ "text": link })).unwrap()["added"][0].as_str().unwrap().to_string()
}

/// The member the engine itself says the selector is on.
fn engine_now(state: &std::path::Path) -> String {
    let cfg: Value = serde_json::from_slice(&std::fs::read(state.join("run").join("config.json")).unwrap()).unwrap();
    let api = &cfg["experimental"]["clash_api"];
    let mut s = std::net::TcpStream::connect(api["external_controller"].as_str().unwrap()).unwrap();
    let req = format!("GET /proxies/proxy HTTP/1.0\r\nAuthorization: Bearer {}\r\n\r\n", api["secret"].as_str().unwrap());
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    std::io::Read::read_to_string(&mut s, &mut resp).unwrap();
    let body: Value = serde_json::from_str(resp.split_once("\r\n\r\n").unwrap().1).unwrap();
    body["now"].as_str().unwrap().trim_start_matches("p-").to_string()
}

struct AutoRig {
    c: Conn,
    pipe: String,
    state: PathBuf,
    handle: xsecure_service::ipc_server::ServerHandle,
    thread: std::thread::JoinHandle<()>,
}

impl AutoRig {
    fn new() -> Self {
        Self::with_probe_url(&http_204())
    }

    fn with_probe_url(probe_url: &str) -> Self {
        Self::with_state(probe_url, tmp("state"))
    }

    fn with_state(probe_url: &str, state: PathBuf) -> Self {
        Self::with_config(state, |c| c.with_probe_url(probe_url))
    }

    fn with_config(state: PathBuf, customize: impl FnOnce(Config) -> Config) -> Self {
        let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
        let config = customize(Config::privileged(pipe.clone(), true, engine_dir()));
        let server = Server::new(Store::open(state.clone()).unwrap(), config).unwrap();
        let handle = server.handle();
        let thread = std::thread::spawn(move || server.run().unwrap());
        let mut c = Conn::open(&pipe);
        c.hello();
        Self { c, pipe, state, handle, thread }
    }

    fn connect(&mut self, id: &str) -> Value {
        self.c.call("connect", json!({ "profile_id": id, "mode": "system_proxy" })).unwrap();
        self.c.call("status", json!({})).unwrap()
    }

    fn switch(&mut self, id: &str) -> Value {
        self.c.call("server.switch", json!({ "profile_id": id, "flush_connections": true })).unwrap()
    }

    fn finish(mut self) {
        self.c.call("disconnect", json!({})).unwrap();
        self.handle.stop();
        self.thread.join().unwrap();
    }
}

#[test]
fn unreadable_entry_survives_startup_and_blocks_connect() {
    use xsecure_service::store::{protect, unprotect};

    if !e2e_or_skip() {
        return;
    }
    watchdog(20);
    let state = tmp("unknown-entry");
    let mut store = Store::open(state.clone()).unwrap();
    let (ids, _) = store.add_from_links("socks5://entry.invalid:1080\nsocks5://exit.invalid:1080").unwrap();
    store.set_entry(Some(ids[0].clone())).unwrap();
    let path = state.join("state.bin");
    let mut data: Value = serde_json::from_slice(&unprotect(&std::fs::read(&path).unwrap()).unwrap()).unwrap();
    data["profiles"][0]["profile"]["protocol"] = json!({"Future": {}});
    std::fs::write(path, protect(&serde_json::to_vec(&data).unwrap()).unwrap()).unwrap();

    let mut rig = AutoRig::with_state(&http_204(), state);
    let status = rig.c.call("status", json!({})).unwrap();
    assert_eq!(status["state"], "failed");
    assert!(status["detail"].as_str().unwrap().contains("entry server is unavailable"));
    let chain = rig.c.call("chain.get", json!({"exit": null})).unwrap();
    assert_eq!(chain["entry"], ids[0]);
    assert_eq!(chain["items"].as_array().unwrap().len(), 1);
    assert_eq!(chain["items"][0]["id"], ids[1]);
    assert_eq!(chain["items"][0]["as_exit"], false);
    let err = rig.c.call("connect", json!({"profile_id": ids[1], "mode": "system_proxy"})).unwrap_err();
    assert!(err.contains("entry server is unavailable"));
    rig.finish();
}

#[test]
fn removing_entry_subscription_blocks_connections_and_probes() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(30);
    let state = tmp("subscription-entry");
    let mut store = Store::open(state.clone()).unwrap();
    let sub = store.add_subscription("test".into(), "https://sub.invalid/".into()).unwrap();
    let first = xsecure_core::parse_link("socks5://127.0.0.1:10001").unwrap();
    store.apply_refresh(&sub, Ok(vec![first]), 1).unwrap();
    let entry = store.list()[0].id.clone();
    store.set_entry(Some(entry.clone())).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let (ids, _) = store.add_from_links(&format!("socks5://{}", listener.local_addr().unwrap())).unwrap();
    let exit = &ids[0];

    let mut rig = AutoRig::with_state(&http_204(), state);
    assert_eq!(rig.connect(exit)["state"], "running");
    rig.c.call("subscriptions.remove", json!({"id": sub})).unwrap();
    let status = rig.c.call("status", json!({})).unwrap();
    assert_eq!(status["state"], "failed");
    assert!(status["detail"].as_str().unwrap().contains("entry server is unavailable"));
    assert_eq!(rig.c.call("chain.get", json!({"exit": exit})).unwrap()["entry"], entry);
    let err = rig.c.call("connect", json!({"profile_id": exit, "mode": "system_proxy"})).unwrap_err();
    assert!(err.contains("entry server is unavailable"));
    let err = rig.c.call("profiles.urltest", json!({"ids": [exit]})).unwrap_err();
    assert!(err.contains("entry server is unavailable"));
    let ping = rig.c.call("profiles.ping", json!({"ids": [exit]})).unwrap();
    assert_eq!(ping[0]["error"], "use the URL test for chained servers");
    assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    rig.c.call("chain.set_entry", json!({"id": null})).unwrap();
    assert_eq!(rig.c.call("status", json!({})).unwrap()["state"], "stopped");
    rig.finish();
}

#[test]
fn connect_through_uses_both_hops_for_traffic_and_url_probes() {
    use std::io::{self, Read};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    if !e2e_or_skip() {
        return;
    }
    watchdog(45);

    fn read_request(stream: &mut BufReader<TcpStream>) -> io::Result<String> {
        let mut first = String::new();
        stream.read_line(&mut first)?;
        let mut header = String::new();
        loop {
            if stream.read_line(&mut header)? == 0 || header == "\r\n" {
                return Ok(first);
            }
            header.clear();
        }
    }

    // The test names cannot resolve locally. Each proxy recognizes only the next
    // destination in the chain, so a response requires both proxy handshakes.
    let exit = TcpListener::bind("127.0.0.1:0").unwrap();
    let exit_address = exit.local_addr().unwrap();
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_address = first.local_addr().unwrap();
    let (observed, hops) = std::sync::mpsc::channel();
    for (listener, next) in [(first, Some(exit_address)), (exit, None)] {
        let observed = observed.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let observed = observed.clone();
                std::thread::spawn(move || -> io::Result<()> {
                    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
                    let mut stream = BufReader::new(stream);
                    let request = read_request(&mut stream)?;
                    let exit_target = format!("CONNECT exit.invalid:{} ", exit_address.port());
                    let probe = request.starts_with("CONNECT destination.invalid:443 ");
                    let accepted = if next.is_some() {
                        request.starts_with(&exit_target)
                    } else {
                        probe || request.starts_with("CONNECT destination.invalid:80 ")
                    };
                    if !accepted {
                        stream.get_mut().write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")?;
                        return Ok(());
                    }
                    let _ = observed.send(request);
                    stream.get_mut().write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                    if let Some(address) = next {
                        let mut upstream = TcpStream::connect(address)?;
                        upstream.set_read_timeout(Some(Duration::from_secs(8)))?;
                        let mut upstream_write = upstream.try_clone()?;
                        let mut downstream = stream.get_ref().try_clone()?;
                        std::thread::scope(|scope| {
                            scope.spawn(move || {
                                let _ = io::copy(&mut stream, &mut upstream_write);
                                let _ = upstream_write.shutdown(Shutdown::Write);
                            });
                            let _ = io::copy(&mut upstream, &mut downstream);
                            let _ = downstream.shutdown(Shutdown::Write);
                        });
                    } else if !probe {
                        read_request(&mut stream)?;
                        stream.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nboth hops OK")?;
                    }
                    Ok(())
                });
            }
        });
    }

    // Clash URL tests require HTTPS. The exit records the CONNECT for that
    // probe and closes it without TLS so the test needs no trusted test CA.
    let mut rig = AutoRig::with_probe_url("https://destination.invalid/probe");
    let text = format!("http://{first_address}#first\nhttp://exit.invalid:{}#exit", exit_address.port());
    let imported = rig.c.call("profiles.import", json!({ "text": text })).unwrap();
    let ids = imported["added"].as_array().unwrap();
    let (first, exit) = (ids[0].as_str().unwrap(), ids[1].as_str().unwrap());
    let st = rig.connect(exit);
    assert_manual(&st, exit);
    assert_eq!(st["state"], "running");
    let old_instance = clash_secret(&rig.state);
    assert_eq!(rig.c.call("chain.set_entry", json!({"id": first})).unwrap(), json!({"entry": first}));
    let deadline = Instant::now() + Duration::from_secs(12);
    let port = loop {
        // Status can still describe the old engine while its config is being removed.
        // chain.path requires a live supervisor. Read the port only after checking it.
        let path = rig.c.call("chain.path", json!({})).unwrap();
        let st = rig.c.call("status", json!({})).unwrap();
        if path["entry"]["id"] == first && path["exit"]["id"] == exit
            && st["state"] == "running"
            && let Some(port) = st["proxy_port"].as_u64()
        {
            assert!(clash_secret(&rig.state) != old_instance, "engine was not replaced");
            break port as u16;
        }
        assert!(Instant::now() < deadline, "connection was not reloaded: {st}");
        std::thread::sleep(Duration::from_millis(50));
    };

    let chain = rig.c.call("chain.get", json!({"exit": exit})).unwrap();
    assert_eq!(chain["entry"], first);
    assert_eq!(chain["items"][0]["as_entry"], true);
    assert_eq!(chain["items"][0]["as_exit"], false);
    assert_eq!(chain["items"][1]["as_exit"], true);
    let path = rig.c.call("chain.path", json!({})).unwrap();
    assert_eq!(path["entry"]["id"], first);
    assert_eq!(path["exit"]["id"], exit);
    assert_eq!(path["in_ip"], "127.0.0.1");
    let ping = rig.c.call("profiles.ping", json!({"ids": [exit]})).unwrap();
    assert!(ping[0]["ms"].is_null());
    assert_eq!(ping[0]["error"], "use the URL test for chained servers");
    rig.c.call("quality.start", json!({"ids": [exit]})).unwrap();
    let quality = rig.c.call("quality.status", json!({})).unwrap();
    assert_eq!(quality["results"][0]["reports"], json!({}));
    assert_eq!(quality["results"][0]["error"], "quality check is unavailable for chained servers");

    let active_instance = clash_secret(&rig.state);
    for method in ["connect", "server.switch"] {
        let error = rig.c.call(method, json!({"profile_id": first, "mode": "system_proxy"})).unwrap_err();
        assert!(error.contains("different servers"), "{error}");
    }
    assert_eq!(clash_secret(&rig.state), active_instance);
    // A status request performs a delay check of its own.
    while hops.try_recv().is_ok() {}

    let mut request = TcpStream::connect(("127.0.0.1", port)).unwrap();
    request.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    request.write_all(b"GET http://destination.invalid/traffic HTTP/1.1\r\nHost: destination.invalid\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    request.read_to_string(&mut response).unwrap();
    assert!(response.ends_with("both hops OK"), "{response}");
    assert!(hops.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("CONNECT exit.invalid:"));
    assert!(hops.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("CONNECT destination.invalid:"));

    let tested = rig.c.call("profiles.urltest", json!({"ids": [exit]})).unwrap();
    assert!(tested[0]["ms"].is_null(), "{tested}");
    assert!(hops.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("CONNECT exit.invalid:"));
    assert!(hops.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("CONNECT destination.invalid:443 "));

    rig.c.call("connect", json!({"profile_id": "__auto__", "mode": "system_proxy"})).unwrap();
    assert!(hops.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("CONNECT exit.invalid:"));
    assert!(hops.recv_timeout(Duration::from_secs(2)).unwrap().starts_with("CONNECT destination.invalid:443 "));
    assert_eq!(rig.c.call("status", json!({})).unwrap()["active_profile_id"], "__auto__");
    rig.c.call("profiles.remove", json!({"id": first})).unwrap();
    let failed = rig.c.call("status", json!({})).unwrap();
    assert_eq!(failed["state"], "failed");
    assert!(failed["detail"].as_str().unwrap().contains("entry server is unavailable"));
    assert!(failed["proxy_port"].is_null());
    assert_eq!(rig.c.call("chain.get", json!({"exit": exit})).unwrap()["entry"], first);
    for id in [exit, "__auto__"] {
        let err = rig.c.call("connect", json!({"profile_id": id, "mode": "system_proxy"})).unwrap_err();
        assert!(err.contains("entry server is unavailable"), "{err}");
    }
    assert_eq!(rig.c.call("chain.set_entry", json!({"id": null})).unwrap(), json!({"entry": null}));
    rig.finish();
}

/// A CONNECT server that can reach exactly one upstream, including through a fictitious address.
fn chain_http_hop(upstream: std::net::SocketAddr, expected: String) -> (std::net::SocketAddr, std::sync::mpsc::Receiver<()>) {
    use std::io;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (observed, hits) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let expected = expected.clone();
            let observed = observed.clone();
            std::thread::spawn(move || -> io::Result<()> {
                stream.set_read_timeout(Some(Duration::from_secs(8)))?;
                let mut stream = BufReader::new(stream);
                let mut first = String::new();
                stream.read_line(&mut first)?;
                if !first.starts_with(&format!("CONNECT {expected} ")) {
                    stream.get_mut().write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")?;
                    return Ok(());
                }
                let mut line = String::new();
                while stream.read_line(&mut line)? > 0 && line != "\r\n" {
                    line.clear();
                }
                let mut upstream = TcpStream::connect(upstream)?;
                observed.send(()).ok();
                stream.get_mut().write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                let mut tx = upstream.try_clone()?;
                let mut rx = stream.get_ref().try_clone()?;
                std::thread::scope(|scope| {
                    scope.spawn(move || {
                        let _ = io::copy(&mut stream, &mut tx);
                        let _ = tx.shutdown(Shutdown::Write);
                    });
                    let _ = io::copy(&mut upstream, &mut rx);
                    let _ = rx.shutdown(Shutdown::Write);
                });
                Ok(())
            });
        }
    });
    (addr, hits)
}

fn chain_http_sink() -> (std::net::SocketAddr, std::sync::mpsc::Receiver<()>) {
    let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = sink.local_addr().unwrap();
    let (observed, hits) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in sink.incoming().flatten() {
            let _ = observed.send(());
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            if stream.read_line(&mut request).is_ok() && request.starts_with("GET ") {
                let _ = stream.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nboth hops OK");
            }
        }
    });
    (addr, hits)
}

#[test]
fn global_chain_routes_through_xray_in_either_position_and_switches_live() {
    use std::io::Read;
    use std::net::TcpStream;
    use std::time::Duration;
    if !e2e_or_skip() {
        return;
    }
    if !engine_dir().join("xray.exe").is_file() {
        skip_or_fail("xray.exe missing", false);
        return;
    }
    watchdog(60);

    for xray_entry in [false, true] {
        let (sink, sink_hits) = chain_http_sink();
        let (entry_link, exit_link, alternate_link, _xrays, http_hops) = if xray_entry {
            let (exit, hits) = chain_http_hop(sink, "destination.invalid:80".into());
            let xray = XrayServer::start(Some(exit.port()));
            // The Xray entry sends the exit handshake to the loopback test proxy.
            let exit_link = format!("http://exit.invalid:{}#exit", exit.port());
            let alternate_link = format!("http://alternate.invalid:{}#alternate", exit.port());
            (xray.link(), exit_link, alternate_link, vec![xray], vec![hits])
        } else {
            let exit = XrayServer::start(Some(sink.port()));
            let target = format!("127.0.0.2:{}", exit.port);
            let (entry, hits) = chain_http_hop(format!("127.0.0.1:{}", exit.port).parse().unwrap(), target);
            // The engine listens on 127.0.0.1. A direct dial to 127.0.0.2 cannot reach it.
            let exit_link = exit.link().replace("127.0.0.1", "127.0.0.2");
            let alternate_link = exit_link.replace("%2Fq#", "%2Fq&mode=stream-up&fragment=1-2,80-100,0-1#");
            (format!("http://{entry}#entry"), exit_link, alternate_link, vec![exit], vec![hits])
        };
        let mut rig = AutoRig::with_probe_url("https://destination.invalid/probe");
        let imported = rig.c.call("profiles.import", json!({"text": format!("{entry_link}\n{exit_link}\n{alternate_link}")})).unwrap();
        let ids = imported["added"].as_array().unwrap();
        let (entry, exit, alternate) = (ids[0].as_str().unwrap(), ids[1].as_str().unwrap(), ids[2].as_str().unwrap());
        rig.c.call("chain.set_entry", json!({"id": entry})).unwrap();
        // Inspect the status/config without invoking status's HTTPS delay probe.
        rig.c.call("connect", json!({"profile_id": exit, "mode": "system_proxy"})).unwrap();
        let cfg: Value = serde_json::from_slice(&std::fs::read(rig.state.join("run/config.json")).unwrap()).unwrap();
        let port = cfg["inbounds"][0]["listen_port"].as_u64().unwrap() as u16;
        let instance = clash_secret(&rig.state);
        for id in [exit, alternate] {
            rig.switch(id);
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
            client.write_all(b"GET http://destination.invalid/check HTTP/1.1\r\nHost: destination.invalid\r\nConnection: close\r\n\r\n").unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(response.ends_with("both hops OK"), "xray_entry={xray_entry}: {response}");
            assert_eq!(clash_secret(&rig.state), instance);
            sink_hits.recv_timeout(Duration::from_secs(2)).unwrap();
            for hits in &http_hops {
                hits.recv_timeout(Duration::from_secs(2)).unwrap();
            }
        }
        rig.finish();
    }
}

#[test]
fn global_chain_relays_udp_through_two_xray_hops() {
    use std::io::Read;
    use std::net::{TcpStream, UdpSocket};
    use std::time::Duration;

    if !e2e_or_skip() {
        return;
    }
    if !engine_dir().join("xray.exe").is_file() {
        skip_or_fail("xray.exe missing", false);
        return;
    }
    watchdog(35);

    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    echo.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let echoed = std::thread::spawn(move || {
        let mut buf = [0; 128];
        let (n, from) = echo.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"both xray hops");
        echo.send_to(&buf[..n], from).unwrap();
    });
    let xray_exit = XrayServer::start(Some(echo_port));
    let xray_entry = XrayServer::start(Some(xray_exit.port));
    let exit_link = xray_exit.link().replace("127.0.0.1", "127.0.0.2");
    let mut rig = AutoRig::new();
    let added = rig.c.call("profiles.import", json!({"text": format!("{}\n{exit_link}", xray_entry.link())})).unwrap();
    let ids = added["added"].as_array().unwrap();
    rig.c.call("chain.set_entry", json!({"id": ids[0]})).unwrap();
    rig.c.call("connect", json!({"profile_id": ids[1], "mode": "system_proxy"})).unwrap();
    let cfg: Value = serde_json::from_slice(&std::fs::read(rig.state.join("run/config.json")).unwrap()).unwrap();
    let port = cfg["inbounds"][0]["listen_port"].as_u64().unwrap() as u16;
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(9))).unwrap();
    let mut ctrl = TcpStream::connect(("127.0.0.1", port)).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    ctrl.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    ctrl.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut reply = [0; 10];
    ctrl.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let relay = u16::from_be_bytes([reply[8], reply[9]]);
    let mut packet = vec![0, 0, 0, 1, 192, 0, 2, 1];
    packet.extend(12345u16.to_be_bytes());
    packet.extend(b"both xray hops");
    udp.send_to(&packet, ("127.0.0.1", relay)).unwrap();
    let mut answer = [0; 128];
    let (n, _) = udp.recv_from(&mut answer).unwrap();
    assert!(answer[..n].ends_with(b"both xray hops"), "{:?}", &answer[..n]);
    echoed.join().unwrap();
    rig.finish();
}

fn assert_manual(st: &Value, id: &str) {
    assert_eq!(st["active_profile_id"], id, "{st}");
    for k in ["resolved_profile_id", "quality", "auto_candidates", "auto_group"] {
        assert!(st.get(k).is_none(), "{k} in manual mode: {st}");
    }
}

#[test]
fn latency_checks_stay_on_this_machine() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let server = LocalServer::start();
    let (url, hits) = counting_204();
    let mut rig = AutoRig::with_probe_url(&url);
    let id = add_server(&mut rig.c, server.port);
    let res = rig.c.call("profiles.urltest", json!({ "ids": [id] })).unwrap();
    assert!(res[0]["ms"].is_u64(), "{res}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    rig.finish();
}

#[test]
fn auto_picks_a_working_server_and_fails_over() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(150);
    let mut a = LocalServer::start();
    let mut b = LocalServer::start();
    let mut rig = AutoRig::new();
    add_server(&mut rig.c, free_port());

    // Nothing answers: still running, on the starting server, with a warning.
    let st = rig.connect("__auto__");
    assert_eq!(st["state"], "running", "{st}");
    assert!(st["warning"].as_str().is_some_and(|w| w.contains("no server answered")), "{st}");
    assert!(st["resolved_profile_id"].is_string() && st.get("quality").is_none(), "{st}");
    rig.c.call("disconnect", json!({})).unwrap();
    let sessions = rig.c.call("usage.get", json!({})).unwrap()["total_sessions"].as_u64().unwrap();

    add_server(&mut rig.c, free_port());
    let id_a = add_server(&mut rig.c, a.port);
    let from = rig.c.events.len();
    let st = rig.connect("__auto__");
    assert_eq!(st["state"], "running", "{st}");
    assert_eq!(st["active_profile_id"], "__auto__");
    assert_eq!(st["resolved_profile_id"], id_a.as_str(), "{st}");
    assert_eq!(st["auto_candidates"], 3);
    assert_eq!(st["quality"]["loss_pct"], 0, "{st}");
    assert!(st.get("warning").is_none(), "{st}");
    assert_eq!(engine_now(&rig.state), id_a);
    for e in &rig.c.events[from..] {
        if e["event"] == "state" && e["data"]["state"] == "starting" {
            assert!(e["data"].get("resolved_profile_id").is_none(), "{e}");
            assert_eq!(e["data"]["auto_candidates"], 3, "{e}");
        }
    }
    // Probing is part of the one session, and nothing is filed under the Auto placeholder.
    std::thread::sleep(std::time::Duration::from_millis(2500));
    let usage = rig.c.call("usage.get", json!({})).unwrap();
    assert_eq!(usage["total_sessions"], sessions + 1, "{usage}");
    assert!(!usage["by_profile"].to_string().contains("__auto__"), "{usage}");
    rig.c.call("disconnect", json!({})).unwrap();

    let id_b = add_server(&mut rig.c, b.port);
    let st = rig.connect("__auto__");
    let first = st["resolved_profile_id"].as_str().unwrap().to_string();
    let other = if first == id_a {
        a.kill();
        id_b
    } else {
        assert_eq!(first, id_b, "{st}");
        b.kill();
        id_a
    };
    let from = rig.c.events.len();
    let ev = rig.c.wait_event(from, |e| e["event"] == "state" && e["data"]["detail"] == "auto_failover");
    assert_eq!(ev["data"]["resolved_profile_id"], other.as_str(), "{ev}");
    assert_eq!(ev["data"]["state"], "running");
    let st = rig.c.call("status", json!({})).unwrap();
    assert_eq!(st["resolved_profile_id"], other.as_str(), "{st}");
    assert_eq!(st["detail"], "", "the reason must not be stored: {st}");
    assert_eq!(engine_now(&rig.state), other);
    rig.finish();
}

#[test]
fn manual_switch_leaves_auto_and_auto_can_be_entered_again() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    let (a, b, c_srv) = (LocalServer::start(), LocalServer::start(), LocalServer::start());
    let mut rig = AutoRig::new();
    let id_a = add_server(&mut rig.c, a.port);
    let id_b = add_server(&mut rig.c, b.port);
    let st = rig.connect("__auto__");
    let resolved = st["resolved_profile_id"].as_str().unwrap().to_string();
    let manual = if resolved == id_a { id_b.clone() } else { id_a.clone() };

    let st = rig.switch(&manual);
    assert_manual(&st, &manual);
    assert_eq!(engine_now(&rig.state), manual);
    assert_manual(&rig.c.call("status", json!({})).unwrap(), &manual);
    assert!(rig.c.call("settings.get", json!({})).unwrap().get("last_group").is_none());

    // Live: the running selector already holds every server.
    let from = rig.c.events.len();
    let st = rig.switch("__auto__");
    assert_eq!((st["active_profile_id"].as_str(), st["state"].as_str()), (Some("__auto__"), Some("running")), "{st}");
    assert_eq!(st["auto_candidates"], 2, "{st}");
    assert!(rig.c.events[from..].iter().all(|e| e["data"]["state"] != "switching"), "not live");
    assert_eq!(rig.switch("__auto__")["active_profile_id"], "__auto__");
    assert_manual(&rig.switch(&id_a), &id_a);

    // A server the selector does not have: rebuilt through the slow path.
    add_server(&mut rig.c, c_srv.port);
    let from = rig.c.events.len();
    let st = rig.switch("__auto__");
    assert_eq!((st["state"].as_str(), st["auto_candidates"].as_u64()), (Some("running"), Some(3)), "{st}");
    assert!(st["quality"].is_object(), "{st}");
    assert!(rig.c.events[from..].iter().any(|e| e["data"]["state"] == "switching"));
    assert_eq!(Some(engine_now(&rig.state).as_str()), st["resolved_profile_id"].as_str());
    assert_eq!(rig.c.call("usage.get", json!({})).unwrap()["total_sessions"], 1);
    rig.finish();
}

/// sing-box restores the last selector choice from `cache.db` and ignores the configured default.
#[test]
fn reconnecting_uses_the_requested_server_not_the_cached_one() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let mut rig = AutoRig::new();
    let id_a = add_server(&mut rig.c, free_port());
    let id_b = add_server(&mut rig.c, free_port());
    rig.connect(&id_a);
    rig.switch(&id_b);
    assert_eq!(engine_now(&rig.state), id_b);
    rig.c.call("disconnect", json!({})).unwrap();
    rig.connect(&id_a);
    assert_eq!(engine_now(&rig.state), id_a);
    rig.finish();
}

#[test]
fn auto_probing_can_be_cancelled_quickly() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let mut rig = AutoRig::new();
    add_server(&mut rig.c, silent_server());
    add_server(&mut rig.c, silent_server());

    let pipe = rig.pipe.clone();
    let bg = std::thread::spawn(move || {
        let mut c = Conn::open(&pipe);
        c.hello();
        c.call("connect", json!({ "profile_id": "__auto__", "mode": "system_proxy" }))
    });
    // Wait for the engine itself, which can take seconds to spawn on a busy machine; probing the
    // silent servers then goes on for the whole settle budget.
    let engine_up = || {
        let cfg = std::fs::read(rig.state.join("run").join("config.json")).ok()?;
        let cfg: Value = serde_json::from_slice(&cfg).ok()?;
        cfg["experimental"]["clash_api"]["external_controller"].as_str().map(reach)
    };
    while engine_up() != Some(true) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(1000));
    let st = rig.c.call("status", json!({})).unwrap();
    assert_eq!(st["state"], "starting", "still probing: {st}");
    assert!(st.get("resolved_profile_id").is_none(), "{st}");
    let t0 = std::time::Instant::now();
    rig.c.call("disconnect", json!({})).unwrap();
    assert!(t0.elapsed() < std::time::Duration::from_secs(2), "disconnect took {:?}", t0.elapsed());
    assert!(bg.join().unwrap().is_err());
    let st = rig.c.call("status", json!({})).unwrap();
    assert_eq!(st["state"], "stopped", "{st}");
    assert_eq!(rig.c.call("usage.get", json!({})).unwrap()["session_duration_secs"], 0);
    rig.finish();
}

// ---- sidecar and entry server hardening --------------------------------------------------------

/// Counts TCP connections and closes each one, like a VPN server that refuses the login.
fn login_counter() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, count)
}

fn import_all(c: &mut Conn, text: &str) -> Vec<String> {
    let r = c.call("profiles.import", json!({ "text": text })).unwrap();
    assert_eq!(r["errors"], json!([]), "{r}");
    r["added"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
}

/// A CONNECT proxy to any address, so an entry server can carry whatever the exit dials.
fn open_http_proxy() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || -> std::io::Result<()> {
                let mut stream = BufReader::new(stream);
                let mut first = String::new();
                stream.read_line(&mut first)?;
                let mut line = String::new();
                while stream.read_line(&mut line)? > 0 && line != "\r\n" {
                    line.clear();
                }
                let target = first.split_whitespace().nth(1).unwrap_or_default().to_string();
                let mut up = std::net::TcpStream::connect(target)?;
                stream.get_mut().write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
                let (mut up2, mut down) = (up.try_clone()?, stream.get_ref().try_clone()?);
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut stream, &mut up2);
                    let _ = up2.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut up, &mut down);
                let _ = down.shutdown(std::net::Shutdown::Write);
                Ok(())
            });
        }
    });
    port
}

#[test]
fn chained_url_test_and_auto_never_log_in_to_vpn_exits() {
    use std::sync::atomic::Ordering;
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let (vpn, logins) = login_counter();
    let proxy = open_http_proxy();
    let mut rig = AutoRig::new();
    let ids = import_all(
        &mut rig.c,
        &format!("http://127.0.0.1:{proxy}#entry\nopenconnect://u:pw@127.0.0.1:{vpn}#vpn"),
    );
    let plain = add_server(&mut rig.c, free_port());
    rig.c.call("chain.set_entry", json!({ "id": ids[0] })).unwrap();

    let res = rig.c.call("profiles.urltest", json!({ "ids": [ids[1], plain] })).unwrap();
    assert_eq!(logins.load(Ordering::SeqCst), 0, "the URL test logged in to the VPN server: {res}");
    assert!(res[0]["ms"].is_null() && res[0]["error"].is_string(), "{res}");

    rig.c.call("connect", json!({ "profile_id": "__auto__", "mode": "system_proxy" })).unwrap();
    assert_eq!(logins.load(Ordering::SeqCst), 0, "Auto logged in to the VPN server");

    // Chosen by hand it is still dialled, through the entry.
    let _ = rig.c.call("connect", json!({ "profile_id": ids[1], "mode": "system_proxy" }));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while logins.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(logins.load(Ordering::SeqCst) > 0, "a manual connection must dial the VPN server");
    rig.finish();
}

#[test]
fn a_big_url_test_dials_a_vpn_entry_once() {
    use std::sync::atomic::Ordering;
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    // Holds each connection open, so one engine dials only once.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let vpn = listener.local_addr().unwrap().port();
    let logins = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = logins.clone();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });
    let mut rig = AutoRig::new();
    let entry = import_all(&mut rig.c, &format!("openconnect://u:pw@127.0.0.1:{vpn}#vpn")).remove(0);
    let links: Vec<String> = (2..=52).map(|p| format!("http://127.0.0.1:{p}#e{p}")).collect();
    let exits = import_all(&mut rig.c, &links.join("\n"));
    rig.c.call("chain.set_entry", json!({ "id": entry })).unwrap();
    let res = rig.c.call("profiles.urltest", json!({ "ids": exits })).unwrap();
    assert_eq!(res.as_array().unwrap().len(), 51);
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    rig.finish();
}

/// Config folders of temporary and connected engines under the service's run folder.
fn engine_folders(state: &std::path::Path) -> Vec<PathBuf> {
    std::fs::read_dir(state.join("run"))
        .into_iter()
        .flatten()
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.is_dir())
        .collect()
}

/// Every `xray.json` below the run folder.
fn xray_configs(state: &std::path::Path) -> Vec<PathBuf> {
    let (mut found, mut dirs) = (Vec::new(), engine_folders(state));
    while let Some(dir) = dirs.pop() {
        for path in std::fs::read_dir(dir).into_iter().flatten().filter_map(|e| Some(e.ok()?.path())) {
            if path.is_dir() {
                dirs.push(path);
            } else if path.ends_with("xray.json") {
                found.push(path);
            }
        }
    }
    found
}

fn xray_missing() -> bool {
    if engine_dir().join("xray.exe").is_file() {
        return false;
    }
    skip_or_fail("xray.exe missing", false);
    true
}

const XRAY_LOCAL: &str = "vless://11111111-2222-3333-4444-555555555555@127.0.0.1";

#[test]
fn switching_sidecars_leaves_only_the_running_ones_config() {
    if !e2e_or_skip() || xray_missing() {
        return;
    }
    watchdog(60);
    let mut rig = AutoRig::new();
    let ids = import_all(&mut rig.c, &format!("{XRAY_LOCAL}:9?type=xhttp#a\n{XRAY_LOCAL}:10?type=xhttp#b"));
    rig.connect(&ids[0]);
    for id in [&ids[1], &ids[0], &ids[1]] {
        rig.switch(id);
        let configs = xray_configs(&rig.state);
        assert_eq!(configs.len(), 1, "exactly the running sidecar has a config: {configs:?}");
        let port = if *id == ids[0] { "9" } else { "10" };
        let cfg: Value = serde_json::from_slice(&std::fs::read(&configs[0]).unwrap()).unwrap();
        assert_eq!(cfg["outbounds"][0]["settings"]["vnext"][0]["port"].to_string(), port);
    }
    // A switch that fails must not touch the running sidecar's files.
    let live = xray_configs(&rig.state);
    let bad = import_all(&mut rig.c, XRAY_REFUSED).remove(0);
    rig.c.call("server.switch", json!({ "profile_id": bad, "flush_connections": true })).unwrap_err();
    assert_eq!(xray_configs(&rig.state), live);
    rig.c.call("disconnect", json!({})).unwrap();
    assert_eq!(xray_configs(&rig.state), Vec::<PathBuf>::new(), "a plain-text config remains");
    assert_eq!(engine_folders(&rig.state), Vec::<PathBuf>::new(), "nothing may remain after a disconnect");
    rig.finish();
}

#[test]
fn service_start_removes_leftover_engine_folders() {
    let state = tmp("state");
    let run = state.join("run");
    for dir in ["sidecar", "sidecar-switch", "sidecar-check", "sidecar-0123", "urltest-0123", "urltest-xray-0123", "quality-0123"] {
        let dir = run.join(dir).join("sidecar");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("xray.json"), "SECRET").unwrap();
        std::fs::write(dir.parent().unwrap().join("config.json"), "SECRET").unwrap();
    }
    std::fs::write(run.join("cache.db"), "keep").unwrap();
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let _server = start_in(&pipe, state.clone(), engine_dir()).unwrap();
    assert_eq!(engine_folders(&state), Vec::<PathBuf>::new());
    assert!(run.join("cache.db").exists());
}

/// Stands in for WFP: records each policy and fails on request, without touching the machine.
#[derive(Default)]
struct FakeFirewall {
    run: std::sync::Mutex<PathBuf>,
    /// `(allowed exe names, xray configs present at that moment)` per successful update.
    updates: std::sync::Mutex<Vec<(Vec<String>, usize)>>,
    /// Update numbers (1-based, counting failures) that fail.
    fail: std::sync::Mutex<Vec<usize>>,
    calls: std::sync::atomic::AtomicUsize,
}

impl FakeFirewall {
    fn policy(&self) -> Vec<String> {
        self.updates.lock().unwrap().last().unwrap().0.clone()
    }

    /// Makes the `n`th update from now fail.
    fn fail_next(&self, n: usize) {
        self.fail.lock().unwrap().push(self.calls.load(std::sync::atomic::Ordering::SeqCst) + n);
    }
}

impl xsecure_service::platform::killswitch::Firewall for FakeFirewall {
    fn enable(&self, allow: &xsecure_service::killswitch::Allow) -> std::io::Result<()> {
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if self.fail.lock().unwrap().contains(&n) {
            return Err(std::io::Error::other("injected"));
        }
        let mut names: Vec<String> =
            allow.app_paths.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        let configs = xray_configs(&self.run.lock().unwrap());
        self.updates.lock().unwrap().push((names, configs.len()));
        Ok(())
    }

    fn disable(&self) -> std::io::Result<()> {
        Ok(())
    }
}

fn firewall_rig() -> (AutoRig, std::sync::Arc<FakeFirewall>) {
    let fw = std::sync::Arc::new(FakeFirewall::default());
    let mut rig = AutoRig::with_config(tmp("state"), |c| c.with_probe_url(&http_204()).with_firewall(fw.clone()));
    *fw.run.lock().unwrap() = rig.state.clone();
    let mut settings = rig.c.call("settings.get", json!({})).unwrap();
    settings["kill_switch"] = json!(true);
    rig.c.call("settings.set", settings).unwrap();
    (rig, fw)
}

#[test]
fn kill_switch_permits_a_staged_sidecar_before_it_starts() {
    if !e2e_or_skip() || xray_missing() {
        return;
    }
    watchdog(60);
    let (mut rig, fw) = firewall_rig();
    let native = add_server(&mut rig.c, 9);
    let xray = import_all(&mut rig.c, &format!("{XRAY_LOCAL}:9?type=xhttp#x")).remove(0);
    rig.connect(&native);
    assert_eq!(fw.policy(), ["sing-box.exe"]);
    let before = fw.updates.lock().unwrap().len();
    rig.switch(&xray);
    let updates = fw.updates.lock().unwrap()[before..].to_vec();
    assert_eq!(updates[0], (vec!["sing-box.exe".to_string(), "xray.exe".to_string()], 0), "permit comes first");
    assert_eq!(fw.policy(), ["sing-box.exe", "xray.exe"]);
    // Going back must take the permission away again.
    rig.switch(&native);
    assert_eq!(fw.policy(), ["sing-box.exe"]);
    rig.finish();
}

#[test]
fn failed_kill_switch_update_keeps_the_working_connection() {
    if !e2e_or_skip() || xray_missing() {
        return;
    }
    watchdog(60);
    let (mut rig, fw) = firewall_rig();
    let native = add_server(&mut rig.c, 9);
    let xray = import_all(&mut rig.c, &format!("{XRAY_LOCAL}:9?type=xhttp#x")).remove(0);
    let bad = import_all(&mut rig.c, XRAY_REFUSED).remove(0);
    rig.connect(&native);
    let instance = clash_secret(&rig.state);
    let switch = |rig: &mut AutoRig, id: &str| {
        rig.c.call("server.switch", json!({ "profile_id": id, "flush_connections": true }))
    };
    // The permit itself is refused: nothing was started or stopped.
    fw.fail_next(1);
    let err = switch(&mut rig, &xray).unwrap_err();
    assert!(err.contains("kill switch"), "{err}");
    let st = rig.c.call("status", json!({})).unwrap();
    assert_manual(&st, &native);
    assert_eq!(st["state"], "running");
    assert!(st["detail"].as_str().unwrap().contains("kill switch"), "{st}");
    assert_eq!(clash_secret(&rig.state), instance);
    assert_eq!(xray_configs(&rig.state), Vec::<PathBuf>::new());
    assert_eq!(fw.policy(), ["sing-box.exe"]);

    // The sidecar does not start: the extra permission is taken back.
    switch(&mut rig, &bad).unwrap_err();
    assert_eq!(clash_secret(&rig.state), instance);
    assert_eq!(fw.policy(), ["sing-box.exe"]);

    // The final update fails after the swap: the previous server comes back.
    fw.fail_next(2);
    let err = switch(&mut rig, &xray).unwrap_err();
    assert!(err.contains("kill switch"), "{err}");
    let st = rig.c.call("status", json!({})).unwrap();
    assert_manual(&st, &native);
    assert_eq!(st["state"], "running", "{st}");
    assert_eq!(fw.policy(), ["sing-box.exe"]);
    assert_eq!(xray_configs(&rig.state), Vec::<PathBuf>::new());
    rig.finish();
}

#[test]
fn engine_output_and_import_errors_do_not_leak_input() {
    if !e2e_or_skip() || xray_missing() {
        return;
    }
    watchdog(60);
    const UUID: &str = "CANARY-SECRET-UUID-THAT-IS-LONGER-THAN-30-CHARS";
    // Its own process-wide log is shared with other tests under `cargo test`; the canary is unique.
    xsecure_service::log::init(&tmp("logs"), true);
    let mut rig = AutoRig::new();
    let id = import_all(&mut rig.c, &format!("vless://{UUID}@127.0.0.1:9?type=xhttp#x")).remove(0);
    let good = add_server(&mut rig.c, 9);
    let err = rig.c.call("connect", json!({ "profile_id": id, "mode": "system_proxy" })).unwrap_err();
    assert!(!err.contains("CANARY"), "{err}");
    assert!(err.contains("server settings"), "the reason is still useful: {err}");
    rig.connect(&good);
    let err = rig.c.call("server.switch", json!({ "profile_id": id, "flush_connections": true })).unwrap_err();
    assert!(!err.contains("CANARY"), "{err}");

    let vmess = "vmess://IkNBTkFSWS1WTUVTUy1TRUNSRVQi"; // base64 of a JSON string, not an object
    let bad = [
        "CANARYpassword-without-scheme",
        "CANARYscheme://secret",
        vmess,
        "client\ndev tun\nremote vpn.example 1194\nCANARYpassword hunter2\n",
        "{\"outer\": CANARY}",
    ];
    for text in bad {
        let r = rig.c.call("profiles.import", json!({ "text": text })).unwrap();
        assert!(!r["errors"].as_array().unwrap().is_empty(), "{text}: {r}");
        assert!(!r.to_string().to_lowercase().contains("canary"), "{r}");
    }
    let mut settings = rig.c.call("settings.get", json!({})).unwrap();
    settings["remote_dns"] = json!("ftp://user:CANARYpw@dns.example");
    let err = rig.c.call("settings.set", settings).unwrap_err();
    assert!(!err.contains("CANARY"), "{err}");

    let status = rig.c.call("status", json!({})).unwrap().to_string();
    let logs = rig.c.call("logs.tail", json!({ "limit": 500 })).unwrap();
    assert!(logs.as_array().is_some_and(|l| !l.is_empty()));
    let events = serde_json::to_string(&rig.c.events).unwrap();
    for (what, text) in [("status", status), ("logs", logs.to_string()), ("events", events)] {
        assert!(!text.contains("CANARY"), "{what}: {text}");
    }
    rig.finish();
}

#[test]
fn vpngate_import_uses_host_ownership_limits_and_entry_removal() {
    let pipe = format!(r"\\.\pipe\xsecure-test-{}", new_id());
    let state = tmp("vpngate-import");
    let config = include_str!("fixtures/vpngate-test.ovpn");
    let keys = ["45.67.89.123-1194-udp", "45.67.89.124-1194-udp"];
    {
        let mut store = Store::open(state.clone()).unwrap();
        let profile = xsecure_core::parse_openvpn_conf(config, "Previously saved relay").unwrap();
        for n in 1..50 {
            store.put_provider_server("vpngate", &format!("old-{n}"), profile.clone()).unwrap();
        }
        let relays: Vec<_> = keys.iter().zip(["45.67.89.123", "45.67.89.124"]).map(|(key, ip)| json!({
            "relay": {
                "key": key, "country": "JP", "score": 1, "ping": null, "speed": 0, "sessions": 0,
                "uptime": 0, "port": 1194, "tcp": false, "saved": false
            },
            "config": config.replace("45.67.89.123", ip),
        })).collect();
        store.set_provider_data("vpngate", json!({ "consented": true, "relays": relays })).unwrap();
    }
    let server = start_in(&pipe, state.clone(), engine_dir()).unwrap();
    let handle = server.handle();
    let worker = std::thread::spawn(move || server.run().unwrap());
    let mut c = Conn::open(&pipe);
    c.hello();

    let add = |c: &mut Conn, key: &str| {
        c.call("providers.run", json!({ "provider": "vpngate", "action": { "type": "add_relay", "key": key } })).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let result = c.call("providers.get", json!({ "provider": "vpngate" })).unwrap();
            if result["busy"] == false {
                break result;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    let added = add(&mut c, keys[0]);
    assert!(added["error"].is_null());
    assert_eq!(added["state"]["relays"][0]["saved"], true);
    let list = c.call("profiles.list", json!({})).unwrap();
    let profile = list.as_array().unwrap().iter().find(|p| p["name"] == added["state"]["relays"][0]["name"]).unwrap();
    let id = profile["id"].as_str().unwrap();
    assert_eq!(profile["source"], "vpngate");
    assert_eq!(profile["protocol"], "openvpn");
    assert!(c.call("profiles.get", json!({ "id": id })).is_err());
    let over_limit = add(&mut c, keys[1]);
    assert_eq!(over_limit["error"], "this provider has too many servers");
    assert_eq!(over_limit["state"]["relays"][1]["saved"], false);

    c.call("chain.set_entry", json!({ "id": id })).unwrap();
    c.call("profiles.remove", json!({ "id": id })).unwrap();
    let status = c.call("status", json!({})).unwrap();
    assert_eq!(status["state"], "failed");
    assert_eq!(status["detail"], "The configured entry server is unavailable");
    let replacement = add(&mut c, keys[1]);
    assert!(replacement["error"].is_null());
    assert_eq!(replacement["state"]["relays"][1]["saved"], true);

    drop(c);
    handle.stop();
    worker.join().unwrap();
    drop(handle);
    std::fs::remove_dir_all(state).unwrap();
}

/// A sing-box WireGuard server on loopback, standing in for a WARP edge. Whatever arrives through the
/// tunnel is delivered to loopback: to port `to`, else to the port it was addressed to. It also offers a SOCKS port: with `auto_detect_interface`
/// the engine cannot dial a loopback WireGuard peer itself, so the test goes through it as an entry.
struct WireGuardServer {
    child: std::process::Child,
    port: u16,
    socks: u16,
}

// The two key pairs of RFC 7748 section 6.1, and a second client's from `sing-box generate`.
const WG_CLIENT_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
const WG_CLIENT_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
const WG_SERVER_PRIVATE: &str = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=";
const WG_SERVER_PUBLIC: &str = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=";
const WG_OTHER_PRIVATE: &str = "uLdWaQp0KoHBYwPh2LBLO5Z0WwFO0mg3bEeqzqSYQmA=";
const WG_OTHER_PUBLIC: &str = "9O9x/uWTxPHEzlDKDX6BuyGemzSRXpOcvcmlff0wDlc=";

impl WireGuardServer {
    fn start(client_public: &str, to: Option<u16>) -> Self {
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let socks = free_port();
        let config = tmp("wg-server").join("server.json");
        let server_config = json!({
            "log": {"disabled": true},
            "inbounds": [{"type": "socks", "tag": "socks", "listen": "127.0.0.1", "listen_port": socks}],
            "endpoints": [{
                "type": "wireguard", "tag": "wg", "listen_port": port,
                "address": ["172.16.0.1/32"], "private_key": WG_SERVER_PRIVATE,
                "peers": [{"public_key": client_public, "allowed_ips": ["172.16.0.2/32"], "reserved": [1, 2, 3]}],
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"rules": [{"inbound": ["wg"], "action": "route", "outbound": "direct",
                                 "override_address": "127.0.0.1"}]},
        });
        let mut server_config = server_config;
        if let Some(to) = to {
            server_config["route"]["rules"][0]["override_port"] = json!(to);
        }
        std::fs::write(&config, serde_json::to_vec(&server_config).unwrap()).unwrap();
        let child = std::process::Command::new(engine_dir().join("sing-box.exe"))
            .args(["run", "-c"])
            .arg(&config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        Self { child, port, socks }
    }

    fn identity(private_key: &str, endpoint: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {private_key}\nAddress = 172.16.0.2/32\n\
             [Peer]\nPublicKey = {WG_SERVER_PUBLIC}\nEndpoint = {endpoint}\nReserved = 1,2,3\n"
        )
    }
}

impl Drop for WireGuardServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs a WARP action and returns the state once it has finished.
fn warp(c: &mut Conn, action: Value) -> Value {
    c.call("providers.run", json!({ "provider": "warp", "action": action })).unwrap();
    loop {
        let status = c.call("providers.get", json!({ "provider": "warp" })).unwrap();
        if status["busy"] == false {
            return status;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn get_through(port: u16) -> String {
    use std::io::Read;
    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    client
        .write_all(b"GET http://198.51.100.1/check HTTP/1.1\r\nHost: 198.51.100.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    response
}

fn run_config(state: &std::path::Path) -> Value {
    serde_json::from_slice(&std::fs::read(state.join("run/config.json")).unwrap()).unwrap()
}

/// [`counting_204`] by its port, for a tunnel server to deliver to.
fn local_204() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let (url, hits) = counting_204();
    let port = url.rsplit_once(':').unwrap().1.split('/').next().unwrap().parse().unwrap();
    (port, hits)
}

fn import_warp(c: &mut Conn, private_key: &str, endpoint: &str, outer: bool) -> String {
    let text = WireGuardServer::identity(private_key, endpoint);
    let status = warp(c, json!({"type": "import", "outer": outer, "text": text}));
    assert!(status.get("error").is_none(), "{status}");
    let slot = if outer { "outer" } else { "main" };
    status["state"][slot]["server_id"].as_str().unwrap().to_string()
}

/// The engine config, or nothing when no engine has one.
fn run_config_text(state: &std::path::Path) -> String {
    std::fs::read_to_string(state.join("run/config.json")).unwrap_or_default()
}

fn mixed_port(state: &std::path::Path) -> u16 {
    run_config(state)["inbounds"][0]["listen_port"].as_u64().unwrap() as u16
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Imported identities with real traffic (one hop and WARP-in-WARP), secrecy over the pipe and the
/// endpoint scan. Nothing here reaches Cloudflare.
#[test]
fn warp_identities_carry_traffic_and_their_secrets_stay_inside() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(150);
    let (sink, hits) = local_204();
    let count = || hits.load(std::sync::atomic::Ordering::SeqCst);
    let inner_edge = WireGuardServer::start(WG_CLIENT_PUBLIC, Some(sink));
    // The outer edge passes the inner tunnel's packets on to the inner edge.
    let outer_edge = WireGuardServer::start(WG_OTHER_PUBLIC, None);
    // Upper case: sing-box swaps a lower-case `http://` test URL for its own public HTTPS one.
    let mut rig = AutoRig::with_config(tmp("state"), |c| {
        c.with_probe_url("HTTP://198.51.100.1/probe").with_loopback_test_servers()
    });
    let endpoint = format!("127.0.0.1:{}", inner_edge.port);

    let id = import_warp(&mut rig.c, WG_CLIENT_PRIVATE, &endpoint, false);
    let status = rig.c.call("providers.get", json!({"provider": "warp"})).unwrap();
    let list = rig.c.call("profiles.list", json!({})).unwrap();
    assert_eq!((list[0]["source"].as_str(), list[0]["protocol"].as_str()), (Some("warp"), Some("wireguard")));
    for method in ["profiles.get", "profiles.export"] {
        assert!(rig.c.call(method, json!({"id": id})).unwrap_err().contains("managed by its provider"));
    }
    let logs = rig.c.call("logs.tail", json!({"limit": 500})).unwrap();
    for reply in [status, list, logs] {
        assert!(!reply.to_string().contains(WG_CLIENT_PRIVATE), "{reply}");
    }

    // The scan starts an engine for every candidate: the identity's port and Cloudflare's four.
    let status = warp(&mut rig.c, json!({"type": "scan"}));
    assert!(status.get("error").is_none(), "{status}");
    let scan = &status["state"]["scan"];
    assert_eq!((scan["tested"].as_u64(), scan["endpoint"].as_str()), (Some(5), Some(endpoint.as_str())), "{status}");
    assert!(scan["working"].as_u64().unwrap() >= 1 && scan["delay_ms"].is_u64(), "{status}");

    // WARP-in-WARP with two identities. Only the outer hop can reach the inner endpoint.
    let outer = import_warp(&mut rig.c, WG_OTHER_PRIVATE, &format!("127.0.0.1:{}", outer_edge.port), true);
    let nested = format!("198.51.100.2:{}", inner_edge.port);
    warp(&mut rig.c, json!({"type": "set_options", "options": {"endpoint": nested, "keepalive": 25}}));
    rig.c.call("chain.set_entry", json!({"id": outer})).unwrap();
    let before = count();
    let tested = rig.c.call("profiles.urltest", json!({"ids": [id]})).unwrap();
    assert!(tested[0]["ms"].is_u64() && count() > before, "{tested}");
    rig.c.call("connect", json!({"profile_id": id, "mode": "system_proxy"})).unwrap();
    let config = run_config(&rig.state);
    let endpoints = config["endpoints"].as_array().unwrap();
    let inner_hop = endpoints.iter().find(|e| e["detour"].is_string()).unwrap();
    let outer_hop = endpoints.iter().find(|e| e.get("detour").is_none()).unwrap();
    assert_eq!((inner_hop["private_key"].as_str(), inner_hop["mtu"].as_u64()), (Some(WG_CLIENT_PRIVATE), Some(1280)));
    assert_eq!((outer_hop["private_key"].as_str(), outer_hop["mtu"].as_u64()), (Some(WG_OTHER_PRIVATE), Some(1360)));
    assert!(endpoints.iter().all(|e| e["peers"][0]["persistent_keepalive_interval"] == 25), "{config}");
    rig.c.call("disconnect", json!({})).unwrap();

    // One hop through the running engine.
    warp(&mut rig.c, json!({"type": "set_options", "options": {}}));
    rig.c.call("chain.set_entry", json!({"id": null})).unwrap();
    warp(&mut rig.c, json!({"type": "remove", "outer": true}));
    let socks = format!("socks5://127.0.0.1:{}#entry", inner_edge.socks);
    let entry = rig.c.call("profiles.import", json!({"text": socks})).unwrap()["added"][0].clone();
    rig.c.call("chain.set_entry", json!({"id": entry})).unwrap();
    rig.c.call("connect", json!({"profile_id": id, "mode": "system_proxy"})).unwrap();
    let before = count();
    assert!(get_through(mixed_port(&rig.state)).contains("204 No Content"));
    assert!(count() > before);
    // A test in a second tunnel with the same key would upset this one.
    assert_eq!(warp(&mut rig.c, json!({"type": "scan"}))["error"], "disconnect before testing endpoints");
    rig.c.call("disconnect", json!({})).unwrap();
    assert_eq!(
        warp(&mut rig.c, json!({"type": "scan"}))["error"],
        "turn off the entry server before testing endpoints"
    );
    rig.finish();
}

#[test]
fn a_replaced_or_removed_warp_identity_leaves_no_running_tunnel_with_its_key() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    let edge = WireGuardServer::start(WG_CLIENT_PUBLIC, Some(local_204().0));
    let mut rig = AutoRig::with_probe_url("http://198.51.100.1/probe");
    let endpoint = format!("127.0.0.1:{}", edge.port);
    let id = import_warp(&mut rig.c, WG_CLIENT_PRIVATE, &endpoint, false);
    let socks = format!("socks5://127.0.0.1:{}#other", edge.socks);
    let other = rig.c.call("profiles.import", json!({"text": socks})).unwrap()["added"][0].clone();
    let running = |c: &mut Conn| c.call("status", json!({})).unwrap()["state"] == "running";

    // Replaced while connected to it: the engine is rebuilt with the new key.
    rig.c.call("connect", json!({"profile_id": id, "mode": "system_proxy"})).unwrap();
    assert!(run_config_text(&rig.state).contains(WG_CLIENT_PRIVATE));
    import_warp(&mut rig.c, WG_OTHER_PRIVATE, &endpoint, false);
    wait_until("the engine restarts with the new key", || {
        let config = run_config_text(&rig.state);
        config.contains(WG_OTHER_PRIVATE) && !config.contains(WG_CLIENT_PRIVATE) && running(&mut rig.c)
    });

    // Removed while it is mounted but not selected: rebuilt without it.
    rig.c.call("server.switch", json!({"profile_id": other, "flush_connections": true})).unwrap();
    assert!(run_config_text(&rig.state).contains(WG_OTHER_PRIVATE));
    warp(&mut rig.c, json!({"type": "remove"}));
    wait_until("the engine restarts without the key", || {
        let config = run_config_text(&rig.state);
        !config.is_empty() && !config.contains(WG_OTHER_PRIVATE) && running(&mut rig.c)
    });
    rig.c.call("disconnect", json!({})).unwrap();

    // Removed while it is the server in use: nothing is left running when the action ends.
    let id = import_warp(&mut rig.c, WG_CLIENT_PRIVATE, &endpoint, false);
    rig.c.call("connect", json!({"profile_id": id, "mode": "system_proxy"})).unwrap();
    let port = mixed_port(&rig.state);
    warp(&mut rig.c, json!({"type": "remove"}));
    assert!(!running(&mut rig.c));
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err(), "the engine still listens");
    assert!(!run_config_text(&rig.state).contains(WG_CLIENT_PRIVATE));
    rig.finish();
}

#[test]
fn a_url_test_and_an_endpoint_scan_never_share_an_identity() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(150);
    // Never answers, so every test lasts until its timeout.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut rig = AutoRig::with_probe_url("http://198.51.100.1/probe");
    let endpoint = silent.local_addr().unwrap().to_string();
    let id = import_warp(&mut rig.c, WG_CLIENT_PRIVATE, &endpoint, false);
    let run = rig.state.join("run");
    let engines = move || {
        let dirs = std::fs::read_dir(&run).into_iter().flatten().flatten();
        dirs.filter(|d| d.file_name().to_string_lossy().starts_with("urltest-")).count()
    };

    rig.c.call("providers.run", json!({"provider": "warp", "action": {"type": "scan"}})).unwrap();
    wait_until("the scan starts an engine", || engines() == 1);
    let pipe = rig.pipe.clone();
    let test = std::thread::spawn(move || {
        let mut c = Conn::open(&pipe);
        c.hello();
        c.call("profiles.urltest", json!({"ids": [id]})).unwrap()
    });
    let mut most = 0;
    while !test.is_finished() {
        most = most.max(engines());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(most, 1, "two engines held the identity at once");
    test.join().unwrap();
    rig.c.call("providers.cancel", json!({"provider": "warp"})).unwrap();
    wait_until("the scan ends", || {
        rig.c.call("providers.get", json!({"provider": "warp"})).unwrap()["busy"] == false
    });
    rig.finish();
}

/// The engine refuses an address without a prefix. Such an identity used to replace the working one
/// and stop the connection.
#[test]
fn an_identity_with_a_bare_address_keeps_the_connection_running() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(60);
    let mut rig = AutoRig::with_probe_url("http://198.51.100.1/probe");
    let id = import_warp(&mut rig.c, WG_CLIENT_PRIVATE, "127.0.0.1:9", false);
    rig.connect(&id);
    let text = WireGuardServer::identity(WG_OTHER_PRIVATE, "127.0.0.1:9")
        .replace("172.16.0.2/32", "172.16.0.2, 172.16.0.2/032, fd00::2/+128");
    let status = warp(&mut rig.c, json!({"type": "import", "outer": false, "text": text}));
    assert!(status.get("error").is_none(), "{status}");
    wait_until("the engine runs with the new identity", || {
        let state = rig.c.call("status", json!({})).unwrap()["state"].clone();
        assert_ne!(state, "failed");
        state == "running" && run_config_text(&rig.state).contains(WG_OTHER_PRIVATE)
    });
    assert_eq!(run_config(&rig.state)["endpoints"][0]["address"], json!(["172.16.0.2/32", "fd00::2/128"]));
    rig.finish();
}

#[test]
fn removing_an_identity_leaves_no_test_running_with_its_key() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    // Never answers, so the test lasts until its timeout.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut rig = AutoRig::with_probe_url("http://198.51.100.1/probe");
    let run = rig.state.join("run");
    let engines = move || {
        let dirs = std::fs::read_dir(&run).into_iter().flatten().flatten();
        dirs.filter(|d| d.file_name().to_string_lossy().starts_with("urltest-")).count()
    };
    for by_user in [false, true] {
        let id = import_warp(&mut rig.c, WG_CLIENT_PRIVATE, &silent.local_addr().unwrap().to_string(), false);
        let (pipe, tested) = (rig.pipe.clone(), id.clone());
        let test = std::thread::spawn(move || {
            let mut c = Conn::open(&pipe);
            c.hello();
            c.call("profiles.urltest", json!({"ids": [tested]})).unwrap()
        });
        wait_until("the test starts an engine", || engines() == 1);
        if by_user {
            rig.c.call("profiles.remove", json!({"id": id})).unwrap();
        } else {
            warp(&mut rig.c, json!({"type": "remove"}));
        }
        assert_eq!(engines(), 0, "a test still holds the removed key");
        test.join().unwrap();
    }
    rig.finish();
}

/// A download asked for during a rebuild goes through the new engine. 198.51.100.7 is a documentation
/// address: nothing leaves this machine through the tunnel, and nothing answers outside it.
#[test]
fn a_subscription_refresh_during_a_rebuild_stays_in_the_tunnel() {
    if !e2e_or_skip() {
        return;
    }
    watchdog(90);
    let (seen, asked) = std::sync::mpsc::channel();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            let _ = stream.read_line(&mut line);
            let _ = seen.send(line);
            let _ = stream.get_mut().write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        }
    });
    let mut rig = AutoRig::new();
    let id = import_all(&mut rig.c, &format!("http://127.0.0.1:{port}#tunnel")).remove(0);
    let url = "https://198.51.100.7/list";
    let sub = rig.c.call("subscriptions.add", json!({"name": "s", "url": url})).unwrap()["id"].clone();
    rig.connect(&id);
    let inbounds = run_config(&rig.state)["inbounds"].clone();
    let service = inbounds.as_array().unwrap().iter().find(|i| i["tag"] == "service-in").expect("private inbound");
    assert!(service["users"][0]["password"].as_str().is_some_and(|p| p.len() >= 32), "not password protected");
    let mut settings = rig.c.call("settings.get", json!({})).unwrap();
    settings["remote_dns"] = json!("https://9.9.9.9/dns-query");
    assert_eq!(rig.c.call("settings.set", settings).unwrap()["applied"], "restarting");
    let result = rig.c.call("subscriptions.refresh", json!({"id": sub})).unwrap();
    assert!(result[0]["error"].is_string(), "{result}");
    let asked: Vec<String> = asked.try_iter().collect();
    assert!(asked.iter().any(|line| line.starts_with("CONNECT 198.51.100.7:443 ")), "not through the tunnel: {asked:?}");
    rig.finish();
}
