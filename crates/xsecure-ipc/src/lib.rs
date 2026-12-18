// SPDX-License-Identifier: GPL-2.0-or-later

//! IPC message types, shared by the service and any Rust client.
//!
//! Transport is a local pipe carrying newline-delimited JSON, per ADR 0003
//! (`docs/adr/0003-rust-core-privileged-service.md`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xsecure_core::{Profile, SplitTunnel};

/// Protocol major version exchanged on connect.
pub const PROTOCOL_VERSION: u32 = 1;

pub fn default_remote_dns() -> String {
    "https://1.1.1.1/dns-query".to_string()
}

pub fn default_tun_stack() -> String {
    "mixed".to_string()
}

pub fn validate_tun_stack(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "mixed" | "system" | "gvisor")
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default)]
    pub tcp_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
}

impl ProfileSummary {
    pub fn new(id: &str, p: &Profile) -> Self {
        Self::with_group(id, p, None)
    }

    pub fn with_group(id: &str, p: &Profile, group: Option<String>) -> Self {
        Self {
            id: id.into(),
            name: p.name.clone(),
            server: p.server.clone(),
            port: p.port,
            protocol: p.protocol_name().into(),
            group,
            tcp_only: !p.supports_udp(),
            engine: Some(p.engine_name().to_string()),
        }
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
    #[serde(default)]
    pub duplicates: usize,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdParams {
    pub id: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportResult {
    pub link: String,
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
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ActivateRoutingParams {
    #[serde(default)]
    pub id: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppliedKind {
    Live,
    Restarting,
    NextConnect,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    pub applied: AppliedKind,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainEditParams {
    #[serde(default)]
    pub id: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "serde_json::Value"))]
    pub domains: Vec<xsecure_core::DomainMatch>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteMatchParams {
    pub host: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteMatchResult {
    pub outbound: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default)]
    pub tcp_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// True when the service failed while the WFP kill switch remains active and blocking traffic.
    #[serde(default)]
    pub kill_switch_blocking: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

/// Params of `subscriptions.add`. `url` must be https, at most 2048 chars; `name` at most 64.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionAddParams {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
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
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_remote_dns")]
    pub remote_dns: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_dns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite_url: Option<String>,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_mode: Option<Mode>,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default)]
    pub tun_ipv6: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            kill_switch: false,
            allow_lan: false,
            remote_dns: default_remote_dns(),
            local_dns: None,
            geoip_url: None,
            geosite_url: None,
            auto_connect: false,
            proxy_port: None,
            last_profile_id: None,
            last_mode: None,
            tun_stack: default_tun_stack(),
            tun_ipv6: false,
        }
    }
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

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub id: String,
    pub host: String,
    pub dst_ip: String,
    pub dst_port: String,
    pub network: String,
    pub process: String,
    pub rule: String,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct LogsTailParams {
    #[serde(default)]
    pub limit: Option<usize>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: String,
    pub level: String,
    pub source: String,
    pub message: String,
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
            "profiles.urltest": m(s::<PingParams>(), s::<Vec<PingEntry>>()),
            "profiles.export": m(s::<IdParams>(), s::<ExportResult>()),
            "routing.list": m(s::<Empty>(), s::<RoutingSet>()),
            "routing.set": m(s::<RoutingSet>(), s::<ApplyResult>()),
            "routing.upsert": m(s::<RoutingProfile>(), s::<ApplyResult>()),
            "routing.remove": m(s::<IdParams>(), s::<ApplyResult>()),
            "routing.activate": m(s::<ActivateRoutingParams>(), s::<ApplyResult>()),
            "routing.add_domains": m(s::<DomainEditParams>(), s::<ApplyResult>()),
            "routing.remove_domains": m(s::<DomainEditParams>(), s::<ApplyResult>()),
            "routing.match": m(s::<RouteMatchParams>(), s::<RouteMatchResult>()),
            "connect": m(s::<ConnectParams>(), s::<()>()),
            "disconnect": m(s::<Empty>(), s::<()>()),
            "subscriptions.add": m(s::<SubscriptionAddParams>(), s::<IdParams>()),
            "subscriptions.list": m(s::<Empty>(), s::<Vec<SubscriptionSummary>>()),
            "subscriptions.remove": m(s::<IdParams>(), s::<()>()),
            "subscriptions.refresh": m(s::<SubscriptionRefreshParams>(), s::<Vec<RefreshItem>>()),
            "settings.get": m(s::<Empty>(), s::<Settings>()),
            "settings.set": m(s::<Settings>(), s::<ApplyResult>()),
            "connections.list": m(s::<Empty>(), s::<Vec<ConnectionInfo>>()),
            "logs.tail": m(s::<LogsTailParams>(), s::<Vec<LogEntry>>()),
        },
        "events": {
            "state": s::<Status>(),
            "traffic": s::<Traffic>(),
            "log": s::<LogEntry>(),
        },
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
        assert!(json.contains(r#""tcp_only":false"#));
        assert!(json.contains(r#""engine":"sing-box""#));

        let tor = xsecure_core::parse_link("tor://bridges?transport=obfs4&bridge=obfs4%201.2.3.4%3A443%20SECRET-BRIDGE#tor").unwrap();
        let tor_summary = ProfileSummary::new("id2", &tor);
        assert!(tor_summary.tcp_only);
        assert_eq!(tor_summary.engine.as_deref(), Some("tor"));
        let tor_json = serde_json::to_string(&tor_summary).unwrap();
        assert!(!tor_json.contains("SECRET-BRIDGE"), "{tor_json}");

        let ps = xsecure_core::parse_link("psiphon://US?sponsor=SPONSOR-SECRET#psi").unwrap();
        let ps_summary = ProfileSummary::new("id3", &ps);
        assert!(ps_summary.tcp_only);
        assert_eq!(ps_summary.engine.as_deref(), Some("psiphon"));
        let ps_json = serde_json::to_string(&ps_summary).unwrap();
        assert!(!ps_json.contains("SPONSOR-SECRET"), "{ps_json}");

        let ovpn = xsecure_core::parse_link("openvpn://secretuser:secretpass@vpn.example.com:1194?proto=udp#ovpn").unwrap();
        let ovpn_summary = ProfileSummary::new("id4", &ovpn);
        assert!(!ovpn_summary.tcp_only);
        assert_eq!(ovpn_summary.engine.as_deref(), Some("kernel-tunnel"));
        let ovpn_json = serde_json::to_string(&ovpn_summary).unwrap();
        assert!(!ovpn_json.contains("secretpass"), "{ovpn_json}");

        let ike = xsecure_core::parse_link("ikev2://ikeuser:ikepass@ike.example.com:500#ike").unwrap();
        let ike_summary = ProfileSummary::new("id5", &ike);
        assert!(!ike_summary.tcp_only);
        assert_eq!(ike_summary.engine.as_deref(), Some("kernel-tunnel"));
        let ike_json = serde_json::to_string(&ike_summary).unwrap();
        assert!(!ike_json.contains("ikepass"), "{ike_json}");
    }

    #[test]
    fn enums_use_snake_case() {
        assert_eq!(serde_json::to_string(&Mode::SystemProxy).unwrap(), r#""system_proxy""#);
        assert_eq!(serde_json::to_string(&State::Running).unwrap(), r#""running""#);
    }

    #[test]
    fn minimal_settings_deserializes_with_defaults() {
        let s: Settings = serde_json::from_value(json!({ "kill_switch": true })).unwrap();
        assert!(s.kill_switch);
        assert!(!s.allow_lan);
        assert_eq!(s.proxy_port, None);
        assert_eq!(s.remote_dns, "https://1.1.1.1/dns-query");
        assert_eq!(s.tun_stack, "mixed");
        assert!(validate_tun_stack("mixed"));
        assert!(validate_tun_stack("system"));
        assert!(validate_tun_stack("gvisor"));
        assert!(!validate_tun_stack("other"));
    }
}
