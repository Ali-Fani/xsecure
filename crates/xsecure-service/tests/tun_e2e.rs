// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(windows)]
//! TUN end to end. Needs `XSECURE_E2E=1` and an elevated shell; otherwise prints `SKIP:`.
//!   `$env:XSECURE_E2E=1; cargo test -p xsecure-service --test tun_e2e -- --nocapture`

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use xsecure_core::{ConnectMode, SplitMode, SplitTunnel, parse_link};
use xsecure_service::supervisor::{EngineState, Supervisor};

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

fn is_elevated() -> bool {
    let mut t: HANDLE = std::ptr::null_mut();
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut n = 0;
    // SAFETY: valid out-pointers; the pseudo-handle needs no close, the token does.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return false;
        }
        let ok =
            GetTokenInformation(t, TokenElevation, &mut e as *mut _ as _, size_of::<TOKEN_ELEVATION>() as u32, &mut n);
        CloseHandle(t);
        ok != 0 && e.TokenIsElevated != 0
    }
}

fn tun_adapter_exists() -> bool {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "@(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | \
             Where-Object { $_.Name -eq 'xsecure-tun' }).Count",
        ])
        .output()
        .expect("run powershell");
    String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().unwrap_or(0) > 0
}

fn wait_until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    true
}

fn http_get(host: &str, path: &str) -> Result<String, String> {
    let addr = (host, 80).to_socket_addrs().map_err(|e| format!("resolve: {e}"))?.next().ok_or("no address")?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(8)).map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(8))).ok();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut body = String::new();
    s.read_to_string(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}

#[test]
fn tun_traffic_flows_and_adapter_cleans_up() {
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        skip_or_fail("XSECURE_E2E!=1 (tun_e2e)", false);
        return;
    }
    if !is_elevated() {
        eprintln!("SKIP: not elevated (tun_e2e needs an Administrator shell)");
        return;
    }
    let engine = std::env::var_os("XSECURE_ENGINE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), r"\..\..\engines\bin")));
    let run = std::env::temp_dir().join(format!("xsecure-tun-e2e-{}", xsecure_service::store::new_id()));
    // Include with no matchers: everything takes the `direct` outbound, through the TUN.
    let split = SplitTunnel {
        mode: SplitMode::Include,
        apps: vec![],
        ips: vec![],
        domains: vec![],
        geoip: vec![],
        geosite: vec![],
        app_routes: vec![],
        rule_groups: Default::default(),
        groups: vec![],
    };
    let profile = parse_link("trojan://pw@127.0.0.1:9?sni=example.com#t").unwrap();

    let sup = Supervisor::start(&profile, &split, ConnectMode::Tun, &engine, &run).expect("start tun");
    assert_eq!(sup.state(), EngineState::Running);
    assert!(tun_adapter_exists(), "no xsecure-tun adapter while running");
    eprintln!("TUN IPv6 mode used: {}", if sup.tun_ipv6() { "dual-stack" } else { "IPv4-only (IPv6 retry)" });

    let addrs: Vec<_> = ("www.msftconnecttest.com", 80).to_socket_addrs().map(|it| it.collect()).unwrap_or_default();
    eprintln!("www.msftconnecttest.com resolves to: {addrs:?}");
    let resp = http_get("www.msftconnecttest.com", "/connecttest.txt");
    sup.stop();
    let gone = wait_until(5, || !tun_adapter_exists());

    let resp = resp.expect("HTTP GET through TUN");
    assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("Microsoft Connect Test"), "{resp}");
    assert!(gone, "adapter still present 5s after stop()");
    eprintln!("TUN-E2E-OK: running, adapter present, HTTP via direct succeeded, adapter removed after stop");
}
