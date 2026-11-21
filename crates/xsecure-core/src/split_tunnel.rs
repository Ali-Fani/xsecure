// SPDX-License-Identifier: GPL-2.0-or-later

//! Split-tunneling model, per ADR 0005 (`docs/adr/0005-split-tunneling-model.md`).

use std::net::{IpAddr, SocketAddr};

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch {
    pub outbound: String,
    pub rule: Option<String>,
}

fn normalize_host(host: &str) -> (Option<IpAddr>, String) {
    let t = host.trim();
    if let Ok(sa) = t.parse::<SocketAddr>() {
        let ip = sa.ip();
        return (Some(ip), ip.to_string());
    }
    if let Ok(ip) = t.trim_matches(['[', ']']).parse::<IpAddr>() {
        return (Some(ip), ip.to_string());
    }
    let without_port = match t.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => t,
    };
    let h = without_port.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = h.parse::<IpAddr>() {
        return (Some(ip), ip.to_string());
    }
    (None, h)
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let (net_s, prefix_s) = match cidr.split_once('/') {
        Some((n, p)) => (n.trim(), Some(p.trim())),
        None => (cidr.trim(), None),
    };
    let Ok(net) = net_s.parse::<IpAddr>() else { return false };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let prefix: u32 = match prefix_s {
                Some(p) => match p.parse::<u32>() {
                    Ok(n) if n <= 32 => n,
                    _ => return false,
                },
                None => 32,
            };
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let prefix: u32 = match prefix_s {
                Some(p) => match p.parse::<u32>() {
                    Ok(n) if n <= 128 => n,
                    _ => return false,
                },
                None => 128,
            };
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Evaluates how `host` (domain or IP literal, optionally with port/trailing dot) would be
/// routed under `split`. Returns `"unknown"` when a complex regex or GeoIP/GeoSite list may apply.
pub fn match_host(split: &SplitTunnel, host: &str) -> RouteMatch {
    let (matched_out, default_out) = match split.mode {
        SplitMode::Off => return RouteMatch { outbound: "proxy".into(), rule: None },
        SplitMode::Exclude => ("direct", "proxy"),
        SplitMode::Include => ("proxy", "direct"),
    };

    let (ip, norm) = normalize_host(host);
    if let Some(ip_addr) = ip {
        for cidr in &split.ips {
            if ip_in_cidr(ip_addr, cidr) {
                return RouteMatch { outbound: matched_out.into(), rule: Some(format!("ip:{cidr}")) };
            }
        }
    }

    let mut first_regex: Option<&str> = None;
    if !norm.is_empty() {
        for d in &split.domains {
            match d {
                DomainMatch::Exact(v) => {
                    let v_norm = v.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !v_norm.is_empty() && norm == v_norm {
                        return RouteMatch { outbound: matched_out.into(), rule: Some(format!("exact:{v}")) };
                    }
                }
                DomainMatch::Suffix(v) => {
                    let v_norm = v.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
                    if !v_norm.is_empty() && (norm == v_norm || norm.ends_with(&format!(".{v_norm}"))) {
                        return RouteMatch { outbound: matched_out.into(), rule: Some(format!("suffix:{v}")) };
                    }
                }
                DomainMatch::Keyword(v) => {
                    let v_norm = v.trim().to_ascii_lowercase();
                    if !v_norm.is_empty() && norm.contains(&v_norm) {
                        return RouteMatch { outbound: matched_out.into(), rule: Some(format!("keyword:{v}")) };
                    }
                }
                DomainMatch::Regex(pat) => {
                    if first_regex.is_none() {
                        first_regex = Some(pat.as_str());
                    }
                }
            }
        }
    }

    if let Some(pat) = first_regex {
        return RouteMatch { outbound: "unknown".into(), rule: Some(format!("regex:{pat}")) };
    }

    if !split.geoip.is_empty() || !split.geosite.is_empty() {
        let mut parts = Vec::with_capacity(split.geoip.len() + split.geosite.len());
        for g in &split.geoip {
            parts.push(format!("geoip:{g}"));
        }
        for g in &split.geosite {
            parts.push(format!("geosite:{g}"));
        }
        return RouteMatch { outbound: "unknown".into(), rule: Some(parts.join(",")) };
    }

    RouteMatch { outbound: default_out.into(), rule: None }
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
