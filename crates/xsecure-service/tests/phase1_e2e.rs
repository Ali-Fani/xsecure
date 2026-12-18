// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use xsecure_service::ipc_server::{Config, Server};
use xsecure_service::platform::{secrets::DataScope, transport};
use xsecure_service::store::{Store, new_id};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xsecure-p1-{name}-{}", new_id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn engine_dir() -> PathBuf {
    std::env::var_os("XSECURE_ENGINE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), r"\..\..\engines\bin")))
}

fn has_singbox() -> bool {
    engine_dir().join("sing-box.exe").is_file()
}

struct Conn {
    io: BufReader<File>,
    id: u64,
    events: Vec<Value>,
}

impl Conn {
    fn open(pipe: &str) -> Self {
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

    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.send(method, params);
        loop {
            let line = self.next_line().expect("connection closed");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("event").is_some() {
                self.events.push(v);
            } else if v["id"] == id {
                return match v["error"].as_str() {
                    Some(e) => Err(e.to_string()),
                    None => Ok(v["result"].clone()),
                };
            }
        }
    }

    fn hello(&mut self) -> Value {
        self.call("hello", json!({ "protocol_version": 1 })).unwrap()
    }
}

#[test]
fn user_mode_pipe_sddl_restricts_to_current_user_and_system() {
    let sid = transport::current_user_sid_string().unwrap();
    assert!(sid.starts_with("S-1-"), "unexpected SID: {sid}");
    let sddl = transport::user_mode_pipe_sddl().unwrap();
    assert!(sddl.starts_with("D:P"), "DACL must be protected: {sddl}");
    assert!(sddl.contains("(A;;GA;;;SY)"), "missing SYSTEM ACE: {sddl}");
    assert!(sddl.contains(&format!("(A;;GA;;;{sid})")), "missing current-user ACE: {sddl}");
    assert!(!sddl.contains(";;;IU)"), "must not grant Interactive Users: {sddl}");
    assert!(!sddl.contains(";;;BA)"), "must not grant Builtin Admins broadly: {sddl}");
    assert!(!sddl.contains(";;;WD)"), "must not grant Everyone: {sddl}");
    assert!(!sddl.contains(";;;AN)"), "must not grant Anonymous: {sddl}");
}

#[test]
fn user_mode_store_uses_user_scope_dpapi() {
    let dir = tmp("user-dpapi");
    let mut store = Store::open_user(dir.clone()).unwrap();
    assert_eq!(store.scope(), DataScope::User);
    let (ids, errs) = store.add_from_links("trojan://SECRET-PW@example.com:443#UserNode").unwrap();
    assert!(errs.is_empty());
    assert_eq!(ids.len(), 1);
    drop(store);

    let raw = std::fs::read(dir.join("state.bin")).unwrap();
    let lossy = String::from_utf8_lossy(&raw);
    assert!(!lossy.contains("SECRET-PW"), "state.bin must be DPAPI-encrypted");

    let reloaded = Store::open_user(dir.clone()).unwrap();
    assert_eq!(reloaded.list().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn user_mode_capability_gating_and_app_routes_validation() {
    let pipe = format!(r"\\.\pipe\xsecure-p1-gate-{}", new_id());
    let dir = tmp("gate");
    let server = Server::new(Store::open_user(dir.clone()).unwrap(), Config::user_mode(pipe.clone(), engine_dir())).unwrap();
    let handle = server.handle();
    let t = thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    let hello = c.hello();
    assert_eq!(hello["runtime_mode"], "user_mode");
    assert_eq!(hello["capabilities"]["system_proxy"], true);
    assert_eq!(hello["capabilities"]["tun"], false);
    assert_eq!(hello["capabilities"]["kill_switch"], false);
    assert_eq!(hello["capabilities"]["kernel_tunnels"], false);
    assert_eq!(hello["capabilities"]["auto_connect"], false);
    assert_eq!(hello["capabilities"]["live_server_switch"], true);

    // Import one normal node and one OpenVPN (kernel tunnel) node.
    let imp = c
        .call(
            "profiles.import",
            json!({
                "text": "trojan://pw@203.0.113.10:443#ProxyNode\nopenvpn://u:p@203.0.113.11:1194#OvpnNode"
            }),
        )
        .unwrap();
    let ids = imp["added"].as_array().unwrap();
    let trojan_id = ids[0].as_str().unwrap();
    let ovpn_id = ids[1].as_str().unwrap();

    // Reject TUN mode in user mode.
    let err = c.call("connect", json!({ "profile_id": trojan_id, "mode": "tun" })).unwrap_err();
    assert!(err.contains("requires_privileged_service"), "unexpected error: {err}");

    // Reject KernelTunnel profile in user mode.
    let err = c.call("connect", json!({ "profile_id": ovpn_id, "mode": "system_proxy" })).unwrap_err();
    assert!(err.contains("requires_privileged_service"), "unexpected error: {err}");

    // Reject kill_switch = true in user mode.
    let mut settings = c.call("settings.get", json!({})).unwrap();
    settings["kill_switch"] = json!(true);
    let err = c.call("settings.set", settings).unwrap_err();
    assert!(err.contains("requires_privileged_service"), "unexpected error: {err}");

    // app_routes validation accepts valid local path & base name, rejects UNC / traversal.
    let ok_r = c.call(
        "routing.upsert",
        json!({
            "id": "visual1",
            "name": "Visual",
            "split": {
                "mode": "Exclude",
                "apps": [],
                "ips": [],
                "domains": [],
                "geoip": [],
                "geosite": [],
                "app_routes": [
                    { "matcher": { "Name": "Discord.exe" }, "target": "Proxy" },
                    { "matcher": { "Path": "C:\\Program Files\\App\\app.exe" }, "target": "Direct" }
                ]
            }
        }),
    );
    assert!(ok_r.is_ok(), "valid app_routes rejected: {ok_r:?}");

    let bad_r = c.call(
        "routing.upsert",
        json!({
            "id": "visual2",
            "name": "Bad",
            "split": {
                "mode": "Exclude",
                "apps": [],
                "ips": [],
                "domains": [],
                "geoip": [],
                "geosite": [],
                "app_routes": [
                    { "matcher": { "Path": "\\\\evil\\share\\a.exe" }, "target": "Direct" }
                ]
            }
        }),
    );
    assert!(bad_r.is_err(), "UNC app_routes path must be rejected");

    // Usage endpoints respond cleanly even before any connection.
    let usage = c.call("usage.get", json!({})).unwrap();
    assert_eq!(usage["all_time_up_bytes"], 0);
    let reset = c.call("usage.reset", json!({ "scope": "all_time" })).unwrap();
    assert_eq!(reset["total_sessions"], 0);

    drop(c);
    handle.stop();
    t.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn user_mode_system_proxy_selector_switch_rollback_and_usage_e2e() {
    if !has_singbox() {
        eprintln!("SKIP: engines/bin/sing-box.exe not found");
        return;
    }

    let pipe = format!(r"\\.\pipe\xsecure-p1-switch-{}", new_id());
    let dir = tmp("switch");
    let server = Server::new(Store::open_user(dir.clone()).unwrap(), Config::user_mode(pipe.clone(), engine_dir())).unwrap();
    let handle = server.handle();
    let t = thread::spawn(move || server.run().unwrap());

    let mut c = Conn::open(&pipe);
    let _ = c.hello();
    let imp = c
        .call(
            "profiles.import",
            json!({
                "text": "trojan://pw1@127.0.0.1:443#NodeA\ntrojan://pw2@127.0.0.2:443#NodeB\ntor://bridges?transport=obfs4&bridge=obfs4%20127.0.0.1%3A9%20INVALID#BadTor"
            }),
        )
        .unwrap();
    let ids = imp["added"].as_array().unwrap();
    let id_a = ids[0].as_str().unwrap().to_string();
    let id_b = ids[1].as_str().unwrap().to_string();
    let id_bad_tor = ids[2].as_str().unwrap().to_string();

    // Connect in SystemProxy mode (mounts A & B in a live selector group).
    c.call("connect", json!({ "profile_id": id_a, "mode": "system_proxy" })).unwrap();
    let st = c.call("status", json!({})).unwrap();
    assert_eq!(st["state"], "running");
    assert_eq!(st["active_profile_id"], id_a);
    assert!(st["proxy_port"].as_u64().is_some());

    // Fast-path selector hot-switch A -> B.
    let t0 = Instant::now();
    let switched = c.call("server.switch", json!({ "profile_id": id_b, "flush_connections": true })).unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(switched["state"], "running");
    assert_eq!(switched["active_profile_id"], id_b);
    eprintln!("fast-path selector switch completed in {elapsed:?}");

    // Sidecar switch to broken/missing Tor must fail and keep NodeB running (rollback / make-before-break).
    let err = c.call("server.switch", json!({ "profile_id": id_bad_tor, "flush_connections": false })).unwrap_err();
    assert!(!err.is_empty());
    let after_fail = c.call("status", json!({})).unwrap();
    assert_eq!(after_fail["state"], "running");
    assert_eq!(after_fail["active_profile_id"], id_b);

    // Disconnect ALL IPC clients and wait > 2s to prove headless traffic_loop stays alive and accumulates session duration.
    drop(c);
    thread::sleep(Duration::from_millis(2400));

    let mut c2 = Conn::open(&pipe);
    let _ = c2.hello();
    let usage = c2.call("usage.get", json!({})).unwrap();
    assert_eq!(usage["total_sessions"], 1, "server.switch must preserve the single session");
    assert!(usage["session_duration_secs"].as_u64().unwrap_or(0) >= 1, "headless duration must accumulate with 0 clients: {usage}");

    // Explicit disconnect resets session while persisting all-time usage.json.
    c2.call("disconnect", json!({})).unwrap();
    let after_dc = c2.call("usage.get", json!({})).unwrap();
    assert_eq!(after_dc["session_up_bytes"], 0);
    assert_eq!(after_dc["session_duration_secs"], 0);
    assert_eq!(after_dc["total_sessions"], 1);
    assert!(dir.join("usage.json").is_file(), "usage.json must be flushed on disconnect");

    drop(c2);
    handle.stop();
    t.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn user_mode_process_exits_when_parent_pid_exits() {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_xsecure-service"));
    // Deterministic parent process that stays alive until explicitly killed after `hello` succeeds.
    let mut dummy_parent = Command::new("ping.exe")
        .args(["-n", "30", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let parent_pid = dummy_parent.id();

    let pipe = format!(r"\\.\pipe\xsecure-p1-wd-{}", new_id());
    let dir = tmp("wd");
    let mut svc = Command::new(&exe)
        .args([
            "--user-mode",
            "--pipe",
            &pipe,
            "--state-dir",
            &dir.to_string_lossy(),
            "--engine-dir",
            &engine_dir().to_string_lossy(),
            "--parent-pid",
            &parent_pid.to_string(),
        ])
        .stdin(Stdio::null()) // NUL is not a pipe, so exit must be driven by --parent-pid watchdog.
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait up to 2s for pipe to become ready.
    let ready_deadline = Instant::now() + Duration::from_secs(2);
    let mut greeted = false;
    while Instant::now() < ready_deadline {
        if let Ok(f) = OpenOptions::new().access_mode(0x1 | 0x2).open(&pipe) {
            let mut c = Conn { io: BufReader::new(f), id: 0, events: vec![] };
            let h = c.hello();
            assert_eq!(h["runtime_mode"], "user_mode");
            greeted = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !greeted {
        let _ = svc.kill();
        let _ = svc.wait();
        let _ = dummy_parent.kill();
        let _ = dummy_parent.wait();
        panic!("user-mode service never opened pipe {pipe}");
    }

    // Explicitly terminate the parent process so the watchdog triggers teardown deterministically.
    let _ = dummy_parent.kill();
    let _ = dummy_parent.wait();

    // Service must stop cleanly within 5s after parent exits.
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let mut exited = false;
    while Instant::now() < exit_deadline {
        if let Some(status) = svc.try_wait().unwrap() {
            assert!(status.success(), "user-mode service exited with {status}");
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !exited {
        let _ = svc.kill();
        let _ = svc.wait();
        panic!("user-mode service did not exit after parent PID {parent_pid} exited");
    }
    let _ = svc.wait();

    let _ = std::fs::remove_dir_all(&dir);
}
