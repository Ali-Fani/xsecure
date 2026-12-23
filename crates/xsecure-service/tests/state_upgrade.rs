// SPDX-License-Identifier: GPL-2.0-or-later

//! State saved by service 0.2.8 (commit b6f7986) must open unchanged. The fixture is the decrypted
//! `state.bin` that version wrote; its data is synthetic.

use std::collections::BTreeSet;

use serde_json::Value;
use xsecure_service::store::{Store, new_id, protect};

const STATE: &str = include_str!("fixtures/state-0.2.8.json");

fn assert_matches(store: &Store, saved: &Value) {
    let profiles = serde_json::to_value(store.list()).unwrap();
    assert!(profiles == saved["profiles"], "profiles and ids");
    let settings = store.settings();
    let now = serde_json::to_value(settings).unwrap();
    for (key, value) in saved["settings"].as_object().unwrap() {
        assert!(now[key.as_str()] == *value, "setting {key}");
    }
    let subscriptions = serde_json::to_value(store.subscriptions()).unwrap();
    assert!(subscriptions == saved["subscriptions"], "subscriptions");
    let (routing, active) = store.routing();
    assert!(
        serde_json::to_value(routing).unwrap() == saved["routing"],
        "routing"
    );
    assert!(
        serde_json::to_value(active).unwrap() == saved["active_routing"],
        "active routing"
    );
    let entry = store.entry().expect("entry server");
    assert!(saved["settings"]["entry"] == entry.id.as_str(), "entry id");
    assert!(!store.entry_unavailable());
}

#[test]
fn opens_state_saved_by_0_2_8() {
    let saved: Value = serde_json::from_str(STATE).unwrap();
    let names: BTreeSet<&str> = saved["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| p["profile"]["protocol"].as_object().unwrap().keys())
        .map(String::as_str)
        .collect();
    assert_eq!(names.len(), 20, "one profile per protocol");

    let dir = std::env::temp_dir().join(format!("xsecure-test-upgrade-{}", new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("state.bin"),
        protect(STATE.trim().as_bytes()).unwrap(),
    )
    .unwrap();

    let mut store = Store::open(dir.clone()).unwrap();
    assert_matches(&store, &saved);

    store
        .set_kill_switch(!store.settings().kill_switch)
        .unwrap();
    let list = store.list().to_vec();
    drop(store);
    let reopened = Store::open(dir.clone()).unwrap();
    assert!(reopened.list() == list, "list after a change");
    assert!(!reopened.entry_unavailable());
    let _ = std::fs::remove_dir_all(dir);
}
