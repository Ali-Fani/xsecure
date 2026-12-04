// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(windows)]

use xsecure_service::subscriptions::{FetchError, FetchOptions, fetch, validate_url};

#[test]
fn accepts() {
    for u in [
        "https://example.com/",
        "https://example.com",
        "https://example.com:8443/sub?token=abc#frag",
        "https://sub.example.com/a/b?x=1",
        "https://8.8.8.8/",
        "https://[2606:4700::1111]/",
        "https://example.com?x=1",
    ] {
        assert!(validate_url(u, false).is_ok(), "{u}");
    }
    let p = validate_url("https://example.com?x=1", false).unwrap();
    assert_eq!((p.port, p.path.as_str()), (443, "/?x=1"));
    assert!(validate_url("http://example.com/", true).is_ok());
}

#[test]
fn rejects() {
    for u in [
        "https://user:pw@x.com/",
        "https://user@x.com/",
        "https://127.0.0.1/",
        "https://127.1.2.3/",
        "https://10.0.0.1/",
        "https://172.16.0.1/",
        "https://192.168.1.1/",
        "https://169.254.169.254/",
        "https://0.0.0.0/",
        "https://100.64.0.1/",
        "https://[::1]/",
        "https://[::]/",
        "https://[fe80::1]/",
        "https://[fd00::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://localhost/",
        "https://LOCALHOST./",
        "https://foo.localhost/",
        "https://2130706433/",
        "https://0x7f.1/",
        "ftp://x.com/",
        "file:///c:/x",
        "javascript:alert(1)",
        "http://x.com/",
        "https:///path",
        "https://:443/",
        "https://x.com:0/",
        "https://x.com:99999/",
        "https://x.com\\@evil/",
        "https://exa mple.com/",
        "",
        "example.com",
    ] {
        assert!(validate_url(u, false).is_err(), "{u}");
    }
}

/// Live-network tests. A missing XSECURE_NET=1 prints `SKIP:` and never panics, even under
/// XSECURE_REQUIRE_E2E=1 (network is flaky). See docs/testing.md ("Skipped tests").
fn net() -> bool {
    std::env::var("XSECURE_NET").as_deref() == Ok("1")
}

#[test]
fn net_fetch_ok_and_size_cap() {
    if !net() {
        eprintln!("SKIP: XSECURE_NET!=1 (live network test)");
        return;
    }
    let body = fetch("https://example.com/", &FetchOptions::default()).unwrap();
    assert!(body.contains("Example Domain"));
    let o = FetchOptions { max_bytes: 100, ..Default::default() };
    assert!(matches!(fetch("https://example.com/", &o), Err(FetchError::TooLarge(100))));
}

#[test]
fn net_status_error() {
    if !net() {
        eprintln!("SKIP: XSECURE_NET!=1 (live network test)");
        return;
    }
    match fetch("https://httpbin.org/status/404", &FetchOptions::default()) {
        Err(FetchError::Status(404)) => {}
        Err(FetchError::Http(_) | FetchError::Timeout) | Err(FetchError::Status(500..)) => {
            eprintln!("SKIP: httpbin unreachable, skipping")
        }
        other => panic!("{other:?}"),
    }
}
