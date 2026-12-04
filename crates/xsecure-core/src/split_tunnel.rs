// SPDX-License-Identifier: GPL-2.0-or-later

//! Split-tunneling model, per ADR 0005 (`docs/adr/0005-split-tunneling-model.md`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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

/// Strict prefix length: ASCII digits only, so `+8` and empty strings are rejected (as in validation).
fn parse_prefix(p: &str, max: u32) -> Option<u32> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse::<u32>().ok().filter(|&n| n <= max)
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let (net_s, prefix_s) = match cidr.split_once('/') {
        Some((n, p)) => (n.trim(), Some(p.trim())),
        None => (cidr.trim(), None),
    };
    // Parse the network only as the host's family: a cross-family CIDR can never match.
    match ip {
        IpAddr::V4(a) => {
            let Ok(b) = net_s.parse::<Ipv4Addr>() else { return false };
            let Some(prefix) = prefix_s.map_or(Some(32), |p| parse_prefix(p, 32)) else { return false };
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        IpAddr::V6(a) => {
            let Ok(b) = net_s.parse::<Ipv6Addr>() else { return false };
            let Some(prefix) = prefix_s.map_or(Some(128), |p| parse_prefix(p, 128)) else { return false };
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
    }
}

fn first_cidr_rule(split: &SplitTunnel, ip: IpAddr) -> Option<String> {
    split.ips.iter().find(|c| ip_in_cidr(ip, c)).map(|c| format!("ip:{c}"))
}

/// `norm` (already lowercase) equals `v` or ends with `.v`. `v` must be non-empty.
fn suffix_matches(norm: &str, v: &str) -> bool {
    let (nb, vb) = (norm.as_bytes(), v.as_bytes());
    nb.len() >= vb.len()
        && nb[nb.len() - vb.len()..].eq_ignore_ascii_case(vb)
        && (nb.len() == vb.len() || nb[nb.len() - vb.len() - 1] == b'.')
}

/// ASCII case-insensitive substring. `needle` must be non-empty.
fn contains_ascii_ci(hay: &str, needle: &str) -> bool {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    n.len() <= h.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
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
    if let Some(rule) = ip.and_then(|a| first_cidr_rule(split, a)) {
        return RouteMatch { outbound: matched_out.into(), rule: Some(rule) };
    }

    let mut first_regex: Option<&str> = None;
    if !norm.is_empty() {
        for d in &split.domains {
            match d {
                DomainMatch::Exact(v) => {
                    let v_t = v.trim().trim_end_matches('.');
                    if !v_t.is_empty() && norm.eq_ignore_ascii_case(v_t) {
                        return RouteMatch { outbound: matched_out.into(), rule: Some(format!("exact:{v}")) };
                    }
                }
                DomainMatch::Suffix(v) => {
                    let v_t = v.trim().trim_start_matches('.').trim_end_matches('.');
                    if !v_t.is_empty() && suffix_matches(&norm, v_t) {
                        return RouteMatch { outbound: matched_out.into(), rule: Some(format!("suffix:{v}")) };
                    }
                }
                DomainMatch::Keyword(v) => {
                    let v_t = v.trim();
                    if !v_t.is_empty() && contains_ascii_ci(&norm, v_t) {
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

    // `private` is dropped at validation/build (the fixed ip_is_private rule covers it), so it is not a geo list.
    let parts: Vec<String> = split
        .geoip
        .iter()
        .filter(|g| g.as_str() != "private")
        .map(|g| format!("geoip:{g}"))
        .chain(split.geosite.iter().map(|g| format!("geosite:{g}")))
        .collect();
    if !parts.is_empty() {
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
