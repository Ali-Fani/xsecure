// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::{Value, json};
use std::io::Cursor;
use xsecure_native_host::{MAX_OUTBOUND_BYTES, PARSE_ERROR_ID, read_frame, write_outbound_frame};

#[test]
fn parse_error_id_is_javascript_safe() {
    assert_eq!(PARSE_ERROR_ID, 9_007_199_254_740_991);
    assert_ne!(PARSE_ERROR_ID, 0);
}

#[test]
fn oversized_frame_replies_with_request_id_and_writer_continues() {
    let oversized = format!(
        r#"{{"id":42,"result":"{}"}}"#,
        "a".repeat(MAX_OUTBOUND_BYTES)
    );
    assert!(oversized.len() > MAX_OUTBOUND_BYTES);

    let next = br#"{"id":43,"result":null}"#;
    let mut out = Vec::new();
    write_outbound_frame(&mut out, oversized.as_bytes()).expect("oversized handled");
    write_outbound_frame(&mut out, next).expect("next frame written");

    let mut cur = Cursor::new(out);
    let error = read_frame(&mut cur).expect("read error frame").expect("error frame");
    let error: Value = serde_json::from_slice(&error).expect("error json");
    assert_eq!(error["id"], json!(42));
    assert_eq!(error["result"], Value::Null);
    assert!(error["error"].as_str().is_some());

    let follow_up = read_frame(&mut cur)
        .expect("read follow-up frame")
        .expect("follow-up frame");
    assert_eq!(follow_up, next);
    assert_eq!(read_frame(&mut cur).expect("eof"), None);
}
