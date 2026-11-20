// SPDX-License-Identifier: GPL-2.0-or-later

//! IPC message types, shared by the service and any Rust client.
//!
//! Transport is a local pipe carrying newline-delimited JSON, per ADR 0003
//! (`docs/adr/0003-rust-core-privileged-service.md`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Protocol major version exchanged on connect.
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub result: Option<Value>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub event: String,
    pub data: Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_is_a_single_line_and_round_trips() {
        let request = Request {
            id: 42,
            method: "connect".to_string(),
            params: json!({ "profile_id": "p1", "mode": "tun" }),
        };

        let line = serde_json::to_string(&request).expect("serialize");

        assert!(!line.contains('\n'));
        assert_eq!(line.lines().count(), 1);

        let parsed: Request = serde_json::from_str(&line).expect("deserialize");
        assert_eq!(request, parsed);
    }
}
