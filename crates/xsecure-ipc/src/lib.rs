// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Pure IPC message types, shared by the service and any Rust client.
//!
//! Transport is a local pipe (or Unix domain socket on macOS/Linux) carrying
//! newline-delimited JSON, per ADR 0003 and ADR 0011.

// `schema()` is one `json!` call with an entry per method.
#![cfg_attr(feature = "schema", recursion_limit = "256")]

pub mod providers;
pub mod split;

pub use split::{AppMatch, AppRoute, DomainMatch, NamedGroup, RouteTarget, RuleGroup, RuleGroups, SplitMode, SplitTunnel};

use serde::{Deserialize, Serialize};
use serde_json::Value;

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

/// Runtime privilege mode reported by `hello`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    #[default]
    PrivilegedDaemon,
    UserMode,
}

/// Capabilities available on the connected service instance.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default)]
    pub system_proxy: bool,
    #[serde(default)]
    pub tun: bool,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub kernel_tunnels: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub live_server_switch: bool,
}

impl Capabilities {
    /// Full capability set exposed by the privileged system daemon.
    pub fn privileged_default() -> Self {
        Self {
            system_proxy: true,
            tun: true,
            kill_switch: true,
            kernel_tunnels: true,
            auto_connect: true,
            live_server_switch: true,
        }
    }

    /// Restricted capability set exposed by `--user-mode`.
    pub fn user_mode() -> Self {
        Self {
            system_proxy: true,
            tun: false,
            kill_switch: false,
            kernel_tunnels: false,
            auto_connect: false,
            live_server_switch: true,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    pub protocol_version: u32,
    pub service_version: String,
    #[serde(default)]
    pub runtime_mode: RuntimeMode,
    #[serde(default)]
    pub capabilities: Capabilities,
    #[serde(default)]
    pub platform: String,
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
    /// The provider that manages the server, e.g. `warp`. A string, so an older client can still
    /// read a list that names a newer provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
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

/// One server's full settings, secrets included (the same data `profiles.export` returns).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileDetail {
    pub profile: serde_json::Value,
    /// Owned by a subscription: a refresh would overwrite edits, so only a copy can be changed.
    pub managed: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateProfileParams {
    pub id: String,
    pub profile: serde_json::Value,
    /// Save as a new server and leave the original as it is.
    #[serde(default)]
    pub as_copy: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainGetParams {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub exit: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainSetEntryParams {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub id: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainEntry {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub entry: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainGetResult {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub entry: Option<String>,
    pub items: Vec<ChainItem>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainItem {
    pub id: String,
    pub as_entry: bool,
    pub as_exit: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub entry_reason: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub exit_reason: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainPath {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_hop_schema"))]
    pub entry: Option<Hop>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_hop_schema"))]
    pub exit: Option<Hop>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub in_ip: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub out_ip: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[cfg_attr(feature = "schema", schemars(required, schema_with = "nullable_string_schema"))]
    pub out_country: Option<String>,
}

#[cfg(feature = "schema")]
fn nullable_string_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": ["string", "null"]})
}

#[cfg(feature = "schema")]
fn nullable_hop_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    <Option<Hop> as schemars::JsonSchema>::json_schema(generator)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingProfile {
    pub id: String,
    pub name: String,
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
    pub domains: Vec<DomainMatch>,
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
    /// Name of the named group whose entry decided the route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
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

/// Params of `server.switch`: live-switch the active server while connected.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchParams {
    pub profile_id: String,
    #[serde(default)]
    pub flush_connections: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Stopped,
    Starting,
    Running,
    /// Transitioning traffic to another profile during `server.switch` (kill switch held closed).
    Switching,
    /// The engine exited unexpectedly and is being restarted (attempt in `detail`).
    Reconnecting,
    Failed,
}

/// Reserved profile id for automatic best-server selection.
pub const AUTO_PROFILE_ID: &str = "__auto__";

/// Measured quality of the server currently chosen by automatic selection.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerQuality {
    /// Median delay over recent successful probes.
    pub delay_ms: u32,
    /// Mean absolute difference between consecutive successful probes.
    pub jitter_ms: u32,
    /// Share of recent probes that failed, 0..=100.
    pub loss_pct: u8,
}

/// Result of `status`, `server.switch`, and data of the `state` event.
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
    /// Real server in use while `active_profile_id` is `__auto__`; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_profile_id: Option<String>,
    /// Quality of `resolved_profile_id`; only present in automatic mode once measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<ServerQuality>,
    /// Number of servers automatic selection is choosing from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_candidates: Option<u32>,
    /// Group (subscription) automatic selection is limited to; absent means all servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_group: Option<String>,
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
    /// Group used by the last automatic connection (`last_profile_id` = `__auto__`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_group: Option<String>,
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
            last_group: None,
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

/// One server's result of a quality check.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QualityEntry {
    pub id: String,
    /// Scoring report per use-case profile name; empty when `error` is set.
    pub reports: std::collections::BTreeMap<String, serde_json::Value>,
    pub error: Option<String>,
}

/// Progress and results of the latest quality check.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct QualityState {
    pub running: bool,
    pub done: u32,
    pub total: u32,
    pub results: Vec<QualityEntry>,
}

/// Data of the `traffic` event, pushed about once a second while running.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Traffic {
    pub up_bps: u64,
    pub down_bps: u64,
    pub up_total: u64,
    pub down_total: u64,
    #[serde(default)]
    pub session_up: u64,
    #[serde(default)]
    pub session_down: u64,
    #[serde(default)]
    pub all_time_up: u64,
    #[serde(default)]
    pub all_time_down: u64,
}

/// Scope for `usage.reset`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageResetScope {
    Session,
    AllTime,
}

/// Params of `usage.reset`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageResetParams {
    pub scope: UsageResetScope,
}

/// Bytes split by the path they took. Bytes whose path could not be observed are in neither.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PathBytes {
    #[serde(default)]
    pub tunnel_up: u64,
    #[serde(default)]
    pub tunnel_down: u64,
    #[serde(default)]
    pub direct_up: u64,
    #[serde(default)]
    pub direct_down: u64,
}

/// Traffic of one application. Only the executable file name is ever stored.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AppUsage {
    /// Lowercase executable file name; `""` = unknown process, `"*other*"` = apps over the cap.
    pub app: String,
    #[serde(default)]
    pub session: PathBytes,
    #[serde(default)]
    pub last_7d: PathBytes,
    #[serde(default)]
    pub last_30d: PathBytes,
    #[serde(default)]
    pub all_time: PathBytes,
}

/// One UTC calendar day of aggregated traffic and connected duration.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DailyUsage {
    /// UTC date formatted as `YYYY-MM-DD`.
    pub date: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub duration_secs: u64,
    /// Known tunnel/direct split; the rest of `up_bytes`/`down_bytes` is unidentified.
    #[serde(default)]
    pub paths: PathBytes,
}

/// Aggregated traffic and connected duration for a single profile.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProfileUsage {
    pub profile_id: String,
    pub name: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub duration_secs: u64,
}

/// Secret-free session and all-time usage totals returned by `usage.get`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsageStats {
    pub session_up_bytes: u64,
    pub session_down_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_started_unix: Option<u64>,
    pub session_duration_secs: u64,
    pub all_time_up_bytes: u64,
    pub all_time_down_bytes: u64,
    pub all_time_duration_secs: u64,
    pub total_sessions: u64,
    #[serde(default)]
    pub daily: Vec<DailyUsage>,
    #[serde(default)]
    pub by_profile: Vec<ProfileUsage>,
    #[serde(default)]
    pub session_paths: PathBytes,
    #[serde(default)]
    pub all_time_paths: PathBytes,
    /// Per-application traffic, largest all-time total first.
    #[serde(default)]
    pub by_app: Vec<AppUsage>,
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
            "quality.start": m(s::<PingParams>(), s::<()>()),
            "quality.status": m(s::<Empty>(), s::<QualityState>()),
            "quality.cancel": m(s::<Empty>(), s::<()>()),
            "profiles.export": m(s::<IdParams>(), s::<ExportResult>()),
            "profiles.get": m(s::<IdParams>(), s::<ProfileDetail>()),
            "profiles.update": m(s::<UpdateProfileParams>(), s::<IdParams>()),
            "chain.get": m(s::<ChainGetParams>(), s::<ChainGetResult>()),
            "chain.set_entry": m(s::<ChainSetEntryParams>(), s::<ChainEntry>()),
            "chain.path": m(s::<Empty>(), s::<ChainPath>()),
            "providers.list": m(s::<Empty>(), s::<Vec<providers::ProviderSummary>>()),
            "providers.get": m(s::<providers::ProviderParams>(), s::<providers::ProviderStatus>()),
            "providers.run": m(s::<providers::ProviderAction>(), s::<()>()),
            "providers.cancel": m(s::<providers::ProviderParams>(), s::<()>()),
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
            "server.switch": m(s::<SwitchParams>(), s::<Status>()),
            "subscriptions.add": m(s::<SubscriptionAddParams>(), s::<IdParams>()),
            "subscriptions.list": m(s::<Empty>(), s::<Vec<SubscriptionSummary>>()),
            "subscriptions.remove": m(s::<IdParams>(), s::<()>()),
            "subscriptions.refresh": m(s::<SubscriptionRefreshParams>(), s::<Vec<RefreshItem>>()),
            "settings.get": m(s::<Empty>(), s::<Settings>()),
            "settings.set": m(s::<Settings>(), s::<ApplyResult>()),
            "connections.list": m(s::<Empty>(), s::<Vec<ConnectionInfo>>()),
            "usage.get": m(s::<Empty>(), s::<UsageStats>()),
            "usage.reset": m(s::<UsageResetParams>(), s::<UsageStats>()),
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
    fn hello_result_defaults_new_fields_for_legacy_services() {
        let legacy: HelloResult = serde_json::from_value(json!({
            "protocol_version": 1,
            "service_version": "0.1.9"
        }))
        .expect("deserialize legacy HelloResult");
        assert_eq!(legacy.runtime_mode, RuntimeMode::PrivilegedDaemon);
        assert_eq!(legacy.capabilities, Capabilities::default());
        assert!(legacy.platform.is_empty());

        let modern = HelloResult {
            protocol_version: PROTOCOL_VERSION,
            service_version: "0.2.0".into(),
            runtime_mode: RuntimeMode::UserMode,
            capabilities: Capabilities::user_mode(),
            platform: "windows".into(),
        };
        let encoded = serde_json::to_value(&modern).unwrap();
        assert_eq!(encoded["runtime_mode"], "user_mode");
        assert_eq!(encoded["capabilities"]["system_proxy"], true);
        assert_eq!(encoded["capabilities"]["tun"], false);
        assert_eq!(encoded["platform"], "windows");
    }

    #[test]
    fn traffic_defaults_usage_counters_and_round_trips() {
        let legacy: Traffic = serde_json::from_value(json!({
            "up_bps": 100,
            "down_bps": 200,
            "up_total": 300,
            "down_total": 400
        }))
        .expect("deserialize legacy Traffic");
        assert_eq!(legacy.session_up, 0);
        assert_eq!(legacy.session_down, 0);
        assert_eq!(legacy.all_time_up, 0);
        assert_eq!(legacy.all_time_down, 0);
    }

    #[test]
    fn usage_stats_round_trips() {
        let stats = UsageStats {
            session_up_bytes: 12,
            session_down_bytes: 34,
            session_started_unix: Some(1_700_000_000),
            session_duration_secs: 60,
            all_time_up_bytes: 1200,
            all_time_down_bytes: 3400,
            all_time_duration_secs: 6000,
            total_sessions: 5,
            daily: vec![DailyUsage {
                date: "2026-12-18".into(),
                up_bytes: 100,
                down_bytes: 200,
                duration_secs: 120,
                paths: PathBytes { tunnel_up: 80, tunnel_down: 150, direct_up: 20, direct_down: 50 },
            }],
            by_profile: vec![ProfileUsage {
                profile_id: "p1".into(),
                name: "Fast Node".into(),
                up_bytes: 100,
                down_bytes: 200,
                duration_secs: 120,
            }],
            session_paths: PathBytes::default(),
            all_time_paths: PathBytes { tunnel_up: 1000, ..Default::default() },
            by_app: vec![AppUsage { app: "chrome.exe".into(), ..Default::default() }],
        };
        let encoded = serde_json::to_string(&stats).unwrap();
        let decoded: UsageStats = serde_json::from_str(&encoded).unwrap();
        assert_eq!(stats, decoded);
    }

    #[test]
    fn enums_use_snake_case() {
        assert_eq!(serde_json::to_string(&Mode::SystemProxy).unwrap(), r#""system_proxy""#);
        assert_eq!(serde_json::to_string(&State::Running).unwrap(), r#""running""#);
        assert_eq!(serde_json::to_string(&State::Switching).unwrap(), r#""switching""#);
        assert_eq!(serde_json::to_string(&RuntimeMode::UserMode).unwrap(), r#""user_mode""#);
        assert_eq!(serde_json::to_string(&UsageResetScope::AllTime).unwrap(), r#""all_time""#);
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
