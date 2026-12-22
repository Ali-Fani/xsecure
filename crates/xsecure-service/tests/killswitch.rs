// SPDX-License-Identifier: GPL-2.0-or-later
//! Needs Administrator and CUTS THE NETWORK while active. Run with XSECURE_E2E=1 from an
//! elevated shell. A guard and a 20s watchdog thread always call `disable()`.
#![cfg(windows)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use xsecure_service::killswitch::{Allow, KillSwitch};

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

fn elevated() -> bool {
    let mut tok: HANDLE = std::ptr::null_mut();
    let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: plain queries on the current process token.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            &mut el as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(tok);
        ok != 0 && el.TokenIsElevated != 0
    }
}

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = KillSwitch::disable();
    }
}

fn reach(addr: &str) -> bool {
    let a: SocketAddr = addr.parse().unwrap();
    TcpStream::connect_timeout(&a, Duration::from_secs(3)).is_ok()
}

fn dump(tag: &str) {
    println!("--- kill switch filters: {tag}");
    match KillSwitch::describe() {
        Ok(l) => l.iter().for_each(|x| println!("{x}")),
        Err(e) => println!("describe failed: {e}"),
    }
}

#[test]
fn killswitch_blocks_and_restores() {
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        skip_or_fail("XSECURE_E2E!=1 (killswitch_blocks_and_restores)", false);
        return;
    }
    if !elevated() {
        eprintln!("SKIP: not elevated (killswitch needs an Administrator shell)");
        return;
    }
    let _g = Guard;
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(20));
        let _ = KillSwitch::disable();
    });

    KillSwitch::cleanup_stale().unwrap();
    dump("baseline");
    assert!(reach("1.1.1.1:443"), "baseline: internet must work");

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let lo = l.local_addr().unwrap().to_string();

    KillSwitch::enable(&Allow::default()).unwrap();
    dump("block-all only");
    assert!(KillSwitch::is_enabled());
    assert!(!reach("1.1.1.1:443"), "blocked");
    assert!(reach(&lo), "loopback allowed");

    let permit = KillSwitch::permit_probes().unwrap();
    assert!(reach("1.1.1.1:443"), "server tests are permitted while the permit is held");
    drop(permit);
    assert!(!reach("1.1.1.1:443"), "blocked again once the permit is dropped");

    let app = Allow { app_paths: vec![std::env::current_exe().unwrap()], ..Allow::default() };
    KillSwitch::enable(&app).unwrap();
    dump("with app permit");
    assert!(reach("1.1.1.1:443"), "app allowed");

    KillSwitch::disable().unwrap();
    dump("after disable");
    assert!(reach("1.1.1.1:443"));
    assert!(!KillSwitch::is_enabled());
    assert_eq!(KillSwitch::filter_count().unwrap(), 0);
}
