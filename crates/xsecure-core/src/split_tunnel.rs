// SPDX-License-Identifier: GPL-2.0-or-later

//! Split-tunneling model, per ADR 0005 (`docs/adr/0005-split-tunneling-model.md`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitMode {
    Off,
    Include,
    Exclude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppMatch {
    Path(String),
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainMatch {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitTunnel {
    pub mode: SplitMode,
    pub apps: Vec<AppMatch>,
    // shortcut: becomes a parsed IP network type (e.g. `IpNet`) when the parser lands.
    pub ips: Vec<String>,
    pub domains: Vec<DomainMatch>,
    pub geoip: Vec<String>,
    pub geosite: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tunnel_round_trips_through_json() {
        let tunnel = SplitTunnel {
            mode: SplitMode::Include,
            apps: vec![
                AppMatch::Path(r"C:\Program Files\App\app.exe".to_string()),
                AppMatch::Name("app.exe".to_string()),
            ],
            ips: vec!["1.2.3.4/32".to_string(), "2001:db8::/32".to_string()],
            domains: vec![
                DomainMatch::Exact("example.com".to_string()),
                DomainMatch::Suffix("example.net".to_string()),
                DomainMatch::Keyword("tracker".to_string()),
                DomainMatch::Regex(r"^ads\..*\.com$".to_string()),
            ],
            geoip: vec!["ir".to_string(), "private".to_string()],
            geosite: vec!["category-ads-all".to_string()],
        };

        let json = serde_json::to_string(&tunnel).expect("serialize");
        let parsed: SplitTunnel = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(tunnel, parsed);
    }
}
