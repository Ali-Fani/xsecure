// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::json;
use std::io::Cursor;
use std::time::{Duration, Instant};
use xsecure_native_host::{
    FIREFOX_EXT_ID, MAX_INBOUND_BYTES, MAX_OUTBOUND_BYTES, forward_event_filter,
    is_allowed_caller, is_allowed_method, read_frame, scrub_connections_result, write_frame,
};

#[test]
fn frame_round_trip_and_limits() {
    let payload = br#"{"id":1,"method":"status","params":{}}"#;
    let mut buf = Vec::new();
    write_frame(&mut buf, payload).expect("write_frame");

    let mut cur = Cursor::new(buf);
    let decoded = read_frame(&mut cur).expect("read_frame").expect("frame");
    assert_eq!(decoded, payload);
    assert_eq!(read_frame(&mut cur).expect("eof"), None);

    // Zero-length inbound frame rejected.
    let mut zero = Cursor::new(0u32.to_le_bytes());
    assert!(read_frame(&mut zero).is_err());

    // > 64 KiB inbound frame rejected.
    let too_big_len = (MAX_INBOUND_BYTES as u32) + 1;
    let mut too_big = Cursor::new(too_big_len.to_le_bytes());
    assert!(read_frame(&mut too_big).is_err());

    // > 1 MiB outbound frame rejected.
    let oversized = vec![b'a'; MAX_OUTBOUND_BYTES + 1];
    let mut out = Vec::new();
    assert!(write_frame(&mut out, &oversized).is_err());
}

#[test]
fn method_allowlist_permits_only_safe_methods() {
    let allowed = [
        "status",
        "profiles.list",
        "chain.get",
        "chain.path",
        "profiles.ping",
        "profiles.urltest",
        "connect",
        "disconnect",
        "routing.list",
        "routing.activate",
        "routing.add_domains",
        "routing.remove_domains",
        "routing.match",
        "connections.list",
        "profiles.import",
        "subscriptions.add",
    ];
    for m in allowed {
        assert!(is_allowed_method(m), "expected allowed: {m}");
    }

    let denied = [
        "profiles.export",
        "profiles.remove",
        "profiles.update",
        "chain.set_entry",
        "providers.list",
        "providers.get",
        "providers.run",
        "providers.cancel",
        "settings.get",
        "settings.set",
        "routing.set",
        "routing.upsert",
        "routing.remove",
        "subscriptions.list",
        "subscriptions.remove",
        "subscriptions.refresh",
        "logs.tail",
        "hello",
        "unknown",
        "",
    ];
    for m in denied {
        assert!(!is_allowed_method(m), "expected denied: {m}");
    }
}

#[test]
fn connections_scrubbing_keeps_only_host_rule_chains() {
    let raw = json!([
        {
            "id": "c1",
            "host": "example.com",
            "dst_ip": "93.184.216.34",
            "dst_port": "443",
            "network": "tcp",
            "process": "chrome.exe",
            "rule": "suffix:example.com",
            "chains": ["proxy"],
            "upload": 123,
            "download": 456
        }
    ]);

    let scrubbed = scrub_connections_result(raw);
    assert_eq!(
        scrubbed,
        json!([
            {
                "host": "example.com",
                "rule": "suffix:example.com",
                "chains": ["proxy"]
            }
        ])
    );
}

#[test]
fn event_filter_drops_logs_and_throttles_traffic() {
    let mut last_traffic: Option<Instant> = None;
    let interval = Duration::from_secs(60);

    let log_ev = json!({
        "event": "log",
        "data": { "ts": "t", "level": "info", "source": "svc", "message": "secret" }
    });
    assert_eq!(
        forward_event_filter(&log_ev, &mut last_traffic, interval),
        None
    );

    let unknown_ev = json!({ "event": "debug", "data": {} });
    assert_eq!(
        forward_event_filter(&unknown_ev, &mut last_traffic, interval),
        None
    );

    let state_ev = json!({
        "event": "state",
        "data": { "state": "running", "detail": "ok", "kill_switch_blocking": false, "secret_extra": "drop_me" }
    });
    assert_eq!(
        forward_event_filter(&state_ev, &mut last_traffic, interval),
        Some(json!({
            "event": "state",
            "data": { "state": "running", "detail": "ok", "kill_switch_blocking": false }
        }))
    );

    let routing_ev = json!({ "event": "routing", "data": {} });
    assert_eq!(
        forward_event_filter(&routing_ev, &mut last_traffic, interval),
        Some(routing_ev)
    );

    let traffic_ev = json!({
        "event": "traffic",
        "data": { "up_bps": 10, "down_bps": 20, "up_total": 100, "down_total": 200 }
    });
    assert_eq!(
        forward_event_filter(&traffic_ev, &mut last_traffic, interval),
        Some(traffic_ev.clone())
    );
    // Second immediate traffic event is throttled.
    assert_eq!(
        forward_event_filter(&traffic_ev, &mut last_traffic, interval),
        None
    );
}

#[test]
fn caller_validation_checks_firefox_and_rejects_random_callers() {
    let exe = "xsecure-native-host.exe".to_string();

    // Real Firefox argv: [exe, <manifest path>, <add-on id>].
    let manifest = "C:\\Users\\x\\AppData\\Roaming\\Mozilla\\NativeMessagingHosts\\xsecure.json";
    assert!(is_allowed_caller(
        &[exe.clone(), manifest.to_string(), FIREFOX_EXT_ID.to_string()],
        false
    ));
    assert!(!is_allowed_caller(
        &[exe.clone(), manifest.to_string(), "wrong@xsecure.local".to_string()],
        false
    ));
    // Pinned Firefox ID alone in argv[1] (no manifest path) is not a Firefox launch.
    assert!(!is_allowed_caller(
        &[exe.clone(), FIREFOX_EXT_ID.to_string()],
        false
    ));
    assert!(!is_allowed_caller(std::slice::from_ref(&exe), false));
    // The dev bypass for a missing caller argument is debug-only.
    assert_eq!(is_allowed_caller(std::slice::from_ref(&exe), true), cfg!(debug_assertions));
    assert!(!is_allowed_caller(
        &[exe.clone(), "https://evil.example/".to_string()],
        false
    ));
    assert!(!is_allowed_caller(
        &[exe.clone(), "chrome-extension://notvalid/".to_string()],
        false
    ));

    assert!(is_allowed_caller(
        &[
            exe.clone(),
            "chrome-extension://oinemcpmkkflojighiaoanmgghbfnkma/".to_string(),
        ],
        false
    ));
    let valid_dev_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_string();
    assert!(is_allowed_caller(&[exe, valid_dev_origin], true));
}
