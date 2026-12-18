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

/// Per-app routing override applied independently of the default `SplitMode`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRoute {
    pub matcher: AppMatch,
    pub target: RouteTarget,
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

        let with_routes = SplitTunnel {
            mode: SplitMode::Include,
            apps: vec![AppMatch::Path(r"C:\Program Files\App\app.exe".to_string())],
            ips: vec!["1.2.3.4/32".to_string()],
            domains: vec![DomainMatch::Exact("example.com".to_string())],
            geoip: vec![],
            geosite: vec![],
            app_routes: vec![
                AppRoute {
                    matcher: AppMatch::Name("Discord.exe".to_string()),
                    target: RouteTarget::Proxy,
                },
                AppRoute {
                    matcher: AppMatch::Name("steam.exe".to_string()),
                    target: RouteTarget::Direct,
                },
            ],
        };
        let encoded = serde_json::to_string(&with_routes).expect("serialize");
        let round_trip: SplitTunnel = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(with_routes, round_trip);
    }
}
