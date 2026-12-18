// SPDX-License-Identifier: MIT OR GPL-2.0-or-later
//! Fails when `docs/ipc-schema.json` is out of date. Rewrite it with `UPDATE_SCHEMA=1 cargo test -p xsecure-ipc`.
#![cfg(feature = "schema")]

#[test]
fn committed_schema_is_current() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ipc-schema.json");
    let want = serde_json::to_string_pretty(&xsecure_ipc::schema()).unwrap() + "\n";
    if std::env::var("UPDATE_SCHEMA").as_deref() == Ok("1") {
        std::fs::write(&path, want).unwrap();
        return;
    }
    let have = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    assert!(have == want, "docs/ipc-schema.json is out of date; run: UPDATE_SCHEMA=1 cargo test -p xsecure-ipc");
}
