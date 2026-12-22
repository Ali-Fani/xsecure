// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Pure split-tunneling wire DTOs, per ADR 0005 and ADR 0011.

use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SplitMode {
    #[default]
    Off,
    Include,
    Exclude,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppMatch {
    Path(String),
    Name(String),
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainMatch {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(String),
}

/// Explicit per-app routing target for the visual split-tunneling canvas.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTarget {
    Proxy,
    Direct,
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

/// Per-app routing override applied independently of the default `SplitMode`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRoute {
    pub matcher: AppMatch,
    pub target: RouteTarget,
    /// `false` keeps the entry in the profile but emits no rule for it.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl AppRoute {
    pub fn new(matcher: AppMatch, target: RouteTarget) -> Self {
        Self { matcher, target, enabled: true }
    }
}

/// Per-group switch and optional explicit target for one family of split matchers.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleGroup {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `None` follows the mode (matches go opposite of the system default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<RouteTarget>,
}

impl Default for RuleGroup {
    fn default() -> Self {
        Self { enabled: true, target: None }
    }
}

impl RuleGroup {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Independent controls for the domain, IP/CIDR, and GeoIP/GeoSite matcher families.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuleGroups {
    #[serde(default, skip_serializing_if = "RuleGroup::is_default")]
    pub domains: RuleGroup,
    #[serde(default, skip_serializing_if = "RuleGroup::is_default")]
    pub ips: RuleGroup,
    #[serde(default, skip_serializing_if = "RuleGroup::is_default")]
    pub geo: RuleGroup,
}

impl RuleGroups {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// A named set of websites and IPs with its own target, on top of the base `domains` / `ips`.
/// Where entries with different targets overlap, the most specific one wins; ties go `Direct`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedGroup {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub target: RouteTarget,
    #[serde(default)]
    pub domains: Vec<DomainMatch>,
    #[serde(default)]
    pub ips: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SplitTunnel {
    pub mode: SplitMode,
    pub apps: Vec<AppMatch>,
    // shortcut: becomes a parsed IP network type (e.g. `IpNet`) when the parser lands.
    pub ips: Vec<String>,
    pub domains: Vec<DomainMatch>,
    pub geoip: Vec<String>,
    pub geosite: Vec<String>,
    /// Per-app explicit overrides (`Proxy` or `Direct`) emitted before the default outbound.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_routes: Vec<AppRoute>,
    /// Per-family enable switch and optional explicit target (defaults: enabled, follow mode).
    #[serde(default, skip_serializing_if = "RuleGroups::is_default")]
    pub rule_groups: RuleGroups,
    /// Named groups; they apply only in `Include` and `Exclude` mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<NamedGroup>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tunnel_round_trips_and_defaults_app_routes() {
        let legacy_json = r#"{
            "mode": "Exclude",
            "apps": [{ "Name": "Discord.exe" }],
            "ips": ["10.0.0.0/8"],
            "domains": [{ "Suffix": "ir" }],
            "geoip": ["ir"],
            "geosite": []
        }"#;
        let parsed: SplitTunnel = serde_json::from_str(legacy_json).expect("legacy deserialize");
        assert!(parsed.app_routes.is_empty());
        assert!(parsed.rule_groups.is_default());
        // Defaults never appear on the wire, keeping legacy profiles byte-stable.
        assert!(!serde_json::to_string(&parsed).unwrap().contains("rule_groups"));
        assert!(!serde_json::to_string(&parsed).unwrap().contains("\"groups\""));

        // Omitted group fields default; the target is required.
        let group: NamedGroup = serde_json::from_str(r#"{"id":"g1","name":"Work","target":"Proxy"}"#).unwrap();
        assert!(group.enabled && group.domains.is_empty() && group.ips.is_empty());
        assert!(serde_json::from_str::<NamedGroup>(r#"{"id":"g1","name":"Work"}"#).is_err());

        let with_routes = SplitTunnel {
            mode: SplitMode::Include,
            apps: vec![AppMatch::Path(r"C:\Program Files\App\app.exe".to_string())],
            ips: vec!["1.2.3.4/32".to_string()],
            domains: vec![DomainMatch::Exact("example.com".to_string())],
            geoip: vec![],
            geosite: vec![],
            app_routes: vec![
                AppRoute::new(AppMatch::Name("Discord.exe".to_string()), RouteTarget::Proxy),
                AppRoute {
                    enabled: false,
                    ..AppRoute::new(AppMatch::Name("steam.exe".to_string()), RouteTarget::Direct)
                },
            ],
            rule_groups: RuleGroups {
                geo: RuleGroup { enabled: false, target: Some(RouteTarget::Proxy) },
                ..RuleGroups::default()
            },
            groups: vec![NamedGroup {
                id: "g1".into(),
                name: "Streaming".into(),
                enabled: false,
                target: RouteTarget::Direct,
                domains: vec![DomainMatch::Suffix("example.org".into())],
                ips: vec!["203.0.113.0/24".into()],
            }],
        };
        let encoded = serde_json::to_string(&with_routes).expect("serialize");
        let round_trip: SplitTunnel = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(with_routes, round_trip);
    }
}
