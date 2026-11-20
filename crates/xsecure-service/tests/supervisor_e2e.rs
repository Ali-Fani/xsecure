// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(windows)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, WaitForSingleObject};
use xsecure_core::{ConnectMode, SplitMode, SplitTunnel, parse_link};
use xsecure_service::supervisor::{EngineState, Supervisor};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xsecure-e2e-{name}-{}", xsecure_service::store::new_id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn split_off() -> SplitTunnel {
    SplitTunnel {
        mode: SplitMode::Off,
        apps: vec![],
        ips: vec![],
        domains: vec![],
        geoip: vec![],
        geosite: vec![],
    }
}

fn process_gone(pid: u32) -> bool {
    // SAFETY: plain query of a process handle.
    unsafe {
        let h = OpenProcess(SYNCHRONIZE, 0, pid);
        h.is_null() || WaitForSingleObject(h, 0) == WAIT_OBJECT_0
    }
}

fn engine_dir() -> PathBuf {
    std::env::var_os("XSECURE_ENGINE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), r"\..\..\engines\bin")))
}

fn kill(pid: u32) {
    const PROCESS_TERMINATE: u32 = 1;
    // SAFETY: plain open + terminate of another process by pid.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
        assert!(!h.is_null(), "OpenProcess({pid}) failed");
        TerminateProcess(h, 1);
        WaitForSingleObject(h, 5000);
    }
}

fn wait_until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn restarts_with_backoff_then_gives_up() {
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        return;
    }
    let profile = parse_link("trojan://pw@127.0.0.1:9?sni=example.com#t").unwrap();
    let sup = Supervisor::start(&profile, &split_off(), ConnectMode::SystemProxy, &engine_dir(), &tmp("restart")).unwrap();
    let pid1 = sup.pid();
    kill(pid1);
    wait_until("restart (1s backoff)", 8, || sup.state() == EngineState::Running && sup.pid() != pid1);
    assert!(!process_gone(sup.pid()));

    // Keep killing the fresh engine: 5 restarts are allowed, the next exit stays Failed.
    for _ in 0..4 {
        let pid = sup.pid();
        kill(pid);
        wait_until("restart", 25, || sup.state() == EngineState::Running && sup.pid() != pid);
    }
    kill(sup.pid());
    wait_until("Failed", 5, || matches!(sup.state(), EngineState::Failed(_)));
    sup.stop();
}

#[test]
fn stop_cancels_backoff() {
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        return;
    }
    let profile = parse_link("trojan://pw@127.0.0.1:9?sni=example.com#t").unwrap();
    let sup = Supervisor::start(&profile, &split_off(), ConnectMode::SystemProxy, &engine_dir(), &tmp("cancel")).unwrap();
    kill(sup.pid());
    wait_until("Restarting", 3, || matches!(sup.state(), EngineState::Restarting { .. }));
    let t = Instant::now();
    sup.stop();
    assert!(t.elapsed() < Duration::from_millis(500));
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(sup.state(), EngineState::Stopped);
}

#[test]
fn start_stop_and_tamper() {
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        return;
    }
    let profile = parse_link("trojan://pw@127.0.0.1:9?sni=example.com#t").unwrap();

    let sup = Supervisor::start(&profile, &split_off(), ConnectMode::SystemProxy, &engine_dir(), &tmp("run")).unwrap();
    assert_eq!(sup.state(), EngineState::Running);
    let pid = sup.pid();
    sup.stop();
    assert_eq!(sup.state(), EngineState::Stopped);
    assert!(process_gone(pid));

    let bad = tmp("tamper");
    let mut exe = std::fs::read(engine_dir().join("sing-box.exe")).unwrap();
    exe[1000] ^= 1;
    std::fs::write(bad.join("sing-box.exe"), exe).unwrap();
    let err = Supervisor::start(&profile, &split_off(), ConnectMode::SystemProxy, &bad, &tmp("run2"))
        .err()
        .expect("tampered exe must be refused");
    assert!(err.contains("pinned SHA-256"), "{err}");
}
