// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(windows)]

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};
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

fn engine_dir() -> &'static Path {
    Path::new(r"G:\projects\xsecure\engines\bin")
}

#[test]
fn start_stop_and_tamper() {
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        return;
    }
    let profile = parse_link("trojan://pw@127.0.0.1:9?sni=example.com#t").unwrap();

    let sup = Supervisor::start(&profile, &split_off(), ConnectMode::SystemProxy, engine_dir(), &tmp("run")).unwrap();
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
