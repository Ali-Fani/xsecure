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

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub method: String,
    pub params: Value,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub result: Option<Value>,
    pub error: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub event: String,
    pub data: Value,
}

/// Max bytes in one NDJSON line, either direction.
pub const MAX_LINE: usize = 8 * 1024 * 1024;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloParams {
    pub protocol_version: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloResult {
    pub protocol_version: u32,
    pub service_version: String,
}

/// What any interactive user may see about a profile. Never credentials, keys or uuids.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportParams {
    pub text: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportResult {
    pub added: Vec<String>,
    pub errors: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdParams {
    pub id: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingProfile {
    pub id: String,
    pub name: String,
    #[cfg_attr(feature = "schema", schemars(with = "serde_json::Value"))]
    pub split: SplitTunnel,
}

/// Result of `routing.list` and params of `routing.set`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingSet {
    pub routing: Vec<RoutingProfile>,
    pub active: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Tun,
    SystemProxy,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectParams {
    pub profile_id: String,
    pub mode: Mode,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Stopped,
    Starting,
    Running,
    /// The engine exited unexpectedly and is being restarted (attempt in `detail`).
    Reconnecting,
    Failed,
}

/// Result of `status` and data of the `state` event.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    pub detail: String,
    /// Round-trip through the proxy in ms (clash_api delay test); only in `status` while running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u32>,
}

/// Subscription as shown to clients. The URL is a credential: only its host is ever returned.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionSummary {
    pub id: String,
    pub name: String,
    pub host: String,
    pub last_updated_unix: Option<u64>,
    pub last_error: Option<String>,
    pub profile_count: usize,
}

/// Params of `subscriptions.add`. `url` must be https, at most 2048 chars; `name` at most 64.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionAddParams {
    pub name: String,
    pub url: String,
}

/// Params of `subscriptions.refresh`: one subscription, or all when `id` is absent.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SubscriptionRefreshParams {
    #[serde(default)]
    pub id: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RefreshItem {
    pub id: String,
    /// Profiles now held for this subscription (unchanged on error).
    pub profiles: usize,
    pub error: Option<String>,
}

/// Result of `settings.get`, params of `settings.set`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub kill_switch: bool,
}

/// Params of `profiles.ping`: at most 200 ids.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingParams {
    pub ids: Vec<String>,
}

/// TCP connect time to the profile's server:port, or an error.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingEntry {
    pub id: String,
    pub ms: Option<u32>,
    pub error: Option<String>,
}

/// Data of the `traffic` event, pushed about once a second while running.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Traffic {
    pub up_bps: u64,
    pub down_bps: u64,
    pub up_total: u64,
    pub down_total: u64,
}

/// Empty object, for methods without params.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Empty {}

/// JSON schema of every method's params and result and every event's data
/// (committed as `docs/ipc-schema.json`, checked by `tests/schema.rs`).
#[cfg(feature = "schema")]
pub fn schema() -> Value {
    use schemars::{JsonSchema, schema_for};
    fn s<T: JsonSchema>() -> Value {
        serde_json::to_value(schema_for!(T)).unwrap()
    }
    let m = |p: Value, r: Value| serde_json::json!({ "params": p, "result": r });
    serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "envelope": { "request": s::<Request>(), "response": s::<Response>(), "event": s::<Event>() },
        "methods": {
            "hello": m(s::<HelloParams>(), s::<HelloResult>()),
            "status": m(s::<Empty>(), s::<Status>()),
            "profiles.list": m(s::<Empty>(), s::<Vec<ProfileSummary>>()),
            "profiles.import": m(s::<ImportParams>(), s::<ImportResult>()),
            "profiles.remove": m(s::<IdParams>(), s::<()>()),
            "profiles.ping": m(s::<PingParams>(), s::<Vec<PingEntry>>()),
            "routing.list": m(s::<Empty>(), s::<RoutingSet>()),
            "routing.set": m(s::<RoutingSet>(), s::<()>()),
            "connect": m(s::<ConnectParams>(), s::<()>()),
            "disconnect": m(s::<Empty>(), s::<()>()),
            "subscriptions.add": m(s::<SubscriptionAddParams>(), s::<IdParams>()),
            "subscriptions.list": m(s::<Empty>(), s::<Vec<SubscriptionSummary>>()),
            "subscriptions.remove": m(s::<IdParams>(), s::<()>()),
            "subscriptions.refresh": m(s::<SubscriptionRefreshParams>(), s::<Vec<RefreshItem>>()),
            "settings.get": m(s::<Empty>(), s::<Settings>()),
            "settings.set": m(s::<Settings>(), s::<()>()),
        },
        "events": { "state": s::<Status>(), "traffic": s::<Traffic>() },
    })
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
