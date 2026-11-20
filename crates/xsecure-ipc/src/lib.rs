// SPDX-License-Identifier: GPL-2.0-or-later

//! IPC message types, shared by the service and any Rust client.
//!
//! Transport is a local pipe carrying newline-delimited JSON, per ADR 0003
//! (`docs/adr/0003-rust-core-privileged-service.md`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xsecure_core::{Profile, Protocol, SplitTunnel};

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

/// Max bytes in one NDJSON line, either direction.
pub const MAX_LINE: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloParams {
    pub protocol_version: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloResult {
    pub protocol_version: u32,
    pub service_version: String,
}

/// What any interactive user may see about a profile. Never credentials, keys or uuids.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: String,
}

impl ProfileSummary {
    pub fn new(id: &str, p: &Profile) -> Self {
        let protocol = match p.protocol {
            Protocol::Vless { .. } => "vless",
            Protocol::Vmess { .. } => "vmess",
            Protocol::Trojan { .. } => "trojan",
            Protocol::Shadowsocks { .. } => "shadowsocks",
            Protocol::Hysteria2 { .. } => "hysteria2",
            Protocol::Tuic { .. } => "tuic",
            Protocol::WireGuard { .. } => "wireguard",
            Protocol::Ssh { .. } => "ssh",
        };
        Self { id: id.into(), name: p.name.clone(), server: p.server.clone(), port: p.port, protocol: protocol.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportParams {
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportResult {
    pub added: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdParams {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingProfile {
    pub id: String,
    pub name: String,
    pub split: SplitTunnel,
}

/// Result of `routing.list` and params of `routing.set`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingSet {
    pub routing: Vec<RoutingProfile>,
    pub active: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Tun,
    SystemProxy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectParams {
    pub profile_id: String,
    pub mode: Mode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Stopped,
    Starting,
    Running,
    Failed,
}

/// Result of `status` and data of the `state` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    pub detail: String,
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

    #[test]
    fn summary_has_no_secrets() {
        let p = xsecure_core::parse_link("trojan://hunter2-SECRET@example.com:443#t").unwrap();
        let json = serde_json::to_string(&ProfileSummary::new("id1", &p)).unwrap();
        assert!(!json.contains("hunter2-SECRET"), "{json}");
        assert!(json.contains(r#""protocol":"trojan""#));
    }

    #[test]
    fn enums_use_snake_case() {
        assert_eq!(serde_json::to_string(&Mode::SystemProxy).unwrap(), r#""system_proxy""#);
        assert_eq!(serde_json::to_string(&State::Running).unwrap(), r#""running""#);
    }
}
