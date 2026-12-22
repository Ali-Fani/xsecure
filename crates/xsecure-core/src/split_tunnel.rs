// SPDX-License-Identifier: GPL-2.0-or-later

//! Split-tunneling model, per ADR 0005 (`docs/adr/0005-split-tunneling-model.md`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub use xsecure_ipc::{AppMatch, AppRoute, DomainMatch, NamedGroup, RouteTarget, RuleGroup, RuleGroups, SplitMode, SplitTunnel};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch {
    pub outbound: String,
    pub rule: Option<String>,
    /// Name of the named group whose entry decided the route.
    pub group: Option<String>,
}

/// Enabled named groups that have entries and apply in this mode.
pub(crate) fn active_groups(split: &SplitTunnel) -> impl Iterator<Item = &NamedGroup> {
    let on = split.mode != SplitMode::Off;
    split.groups.iter().filter(move |g| on && g.enabled && (!g.domains.is_empty() || !g.ips.is_empty()))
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
    if !split.rule_groups.ips.enabled {
        return None;
    }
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

/// Longest accepted `DomainMatch::Regex` pattern, in chars.
pub(crate) const MAX_REGEX_CHARS: usize = 1024;

/// Compiles a domain regex with Rust's RE2-style engine. `None` if too long or not compilable.
/// shortcut: compiled per call in `match_host` (rare regex entries only), precompile if lists grow.
pub(crate) fn compile_domain_regex(pat: &str) -> Option<regex::Regex> {
    if pat.chars().count() > MAX_REGEX_CHARS {
        return None;
    }
    regex::Regex::new(pat).ok()
}

/// Destination IPs that sing-box's `ip_is_private` rule matches. Mirrors sing-box (believed to be Go
/// netip `IsPrivate` + `IsLoopback` + `IsLinkLocalUnicast`, with IPv4-mapped unmapped): IPv4
/// 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16; IPv6 ::1, fc00::/7, fe80::/10. Not included:
/// 100.64/10 (CGNAT) and 0.0.0.0/8. Verify on sing-box upgrade.
fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let first = a.segments()[0];
            a == Ipv6Addr::LOCALHOST || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn private_route() -> RouteMatch {
    RouteMatch { outbound: "direct".into(), rule: Some("private".into()), group: None }
}

/// The base lists alone: the first IP entry, else the first domain entry.
fn match_base(split: &SplitTunnel, ip: Option<IpAddr>, norm: &str, matched_out: &'static str) -> Option<RouteMatch> {
    let out_for = |g: &RuleGroup| match g.target {
        Some(RouteTarget::Proxy) => "proxy",
        Some(RouteTarget::Direct) => "direct",
        None => matched_out,
    };

    if let Some(rule) = ip.and_then(|a| first_cidr_rule(split, a)) {
        return Some(RouteMatch { outbound: out_for(&split.rule_groups.ips).into(), rule: Some(rule), group: None });
    }

    if split.rule_groups.domains.enabled {
        let outbound = out_for(&split.rule_groups.domains);
        for d in &split.domains {
            if let Some((_, rule)) = domain_hit(d, norm) {
                return Some(RouteMatch { outbound: outbound.into(), rule: Some(rule), group: None });
            }
        }
    }
    None
}

/// How specific `d` is for `norm` (exact > longer suffix > keyword/regex) and its rule label.
fn domain_hit(d: &DomainMatch, norm: &str) -> Option<((u8, usize), String)> {
    if norm.is_empty() {
        return None;
    }
    match d {
        DomainMatch::Exact(v) => {
            let v_t = v.trim().trim_end_matches('.');
            (!v_t.is_empty() && norm.eq_ignore_ascii_case(v_t)).then(|| ((3, v_t.len()), format!("exact:{v}")))
        }
        DomainMatch::Suffix(v) => {
            let v_t = v.trim().trim_start_matches('.').trim_end_matches('.');
            (!v_t.is_empty() && suffix_matches(norm, v_t)).then(|| ((2, v_t.len()), format!("suffix:{v}")))
        }
        DomainMatch::Keyword(v) => {
            let v_t = v.trim();
            (!v_t.is_empty() && contains_ascii_ci(norm, v_t)).then(|| ((1, 0), format!("keyword:{v}")))
        }
        // An invalid pattern cannot match (validation rejects it before any config is built).
        DomainMatch::Regex(pat) => compile_domain_regex(pat)
            .is_some_and(|re| re.is_match(norm))
            .then(|| ((1, 0), format!("regex:{pat}"))),
    }
}

/// Rank (class, length, is direct), rule label, target and group name of a matching entry.
type Candidate<'a> = ((u8, usize, bool), String, RouteTarget, Option<&'a String>);

/// Base lists and named groups together: the most specific entry wins, ties go direct.
/// Mirrors `carve`. An IP destination is matched by IP entries only, a name by domain entries only.
fn match_grouped(split: &SplitTunnel, ip: Option<IpAddr>, norm: &str, matched_out: &'static str) -> Option<RouteMatch> {
    let target_of = |g: &RuleGroup| {
        g.target.unwrap_or(if matched_out == "proxy" { RouteTarget::Proxy } else { RouteTarget::Direct })
    };
    let base_domains = split.domains.iter().filter(|_| split.rule_groups.domains.enabled);
    let base_ips = split.ips.iter().filter(|_| split.rule_groups.ips.enabled);
    let domains = base_domains
        .map(|d| (d, target_of(&split.rule_groups.domains), None))
        .chain(active_groups(split).flat_map(|g| g.domains.iter().map(move |d| (d, g.target, Some(&g.name)))));
    let ips = base_ips
        .map(|c| (c, target_of(&split.rule_groups.ips), None))
        .chain(active_groups(split).flat_map(|g| g.ips.iter().map(move |c| (c, g.target, Some(&g.name)))));

    let mut best: Option<Candidate> = None;
    let mut offer = |rank: (u8, usize), label: String, target: RouteTarget, group| {
        let rank = (rank.0, rank.1, target == RouteTarget::Direct);
        if best.as_ref().is_none_or(|b| rank > b.0) {
            best = Some((rank, label, target, group));
        }
    };
    match ip {
        Some(a) => {
            for (c, target, group) in ips {
                if ip_in_cidr(a, c)
                    && let Some((_, _, len)) = crate::carve::parse_cidr(c)
                {
                    offer((0, usize::from(len)), format!("ip:{c}"), target, group);
                }
            }
        }
        None => {
            for (d, target, group) in domains {
                if let Some((rank, label)) = domain_hit(d, norm) {
                    offer(rank, label, target, group);
                }
            }
        }
    }
    best.map(|(_, rule, target, group)| RouteMatch {
        outbound: if target == RouteTarget::Proxy { "proxy" } else { "direct" }.into(),
        rule: Some(rule),
        group: group.cloned(),
    })
}

/// Evaluates how `host` (domain or IP literal, optionally with port/trailing dot) would be
/// routed under `split`. Returns `"unknown"` only when a GeoIP/GeoSite list may apply.
/// Mirrors the built config order: user IP/domain rules, geo rule-sets, then the fixed private rule.
pub fn match_host(split: &SplitTunnel, host: &str) -> RouteMatch {
    let (ip, norm) = normalize_host(host);
    if split.mode == SplitMode::Off {
        // Off has no user rules; the fixed private rule still applies.
        return match ip {
            Some(a) if is_private_ip(a) => private_route(),
            _ => RouteMatch { outbound: "proxy".into(), rule: None, group: None },
        };
    }
    let (matched_out, default_out) = if split.mode == SplitMode::Exclude {
        ("direct", "proxy")
    } else {
        ("proxy", "direct")
    };

    let grouped = active_groups(split).next().is_some();
    let user = if grouped { match_grouped(split, ip, &norm, matched_out) } else { match_base(split, ip, &norm, matched_out) };
    if let Some(found) = user {
        return found;
    }

    // `private` is dropped at validation/build (the fixed ip_is_private rule covers it), so it is not a geo list.
    let parts: Vec<String> = split
        .geoip
        .iter()
        .filter(|_| split.rule_groups.geo.enabled)
        .filter(|g| g.as_str() != "private")
        .map(|g| format!("geoip:{g}"))
        .chain(split.geosite.iter().filter(|_| split.rule_groups.geo.enabled).map(|g| format!("geosite:{g}")))
        .collect();
    if !parts.is_empty() {
        return RouteMatch { outbound: "unknown".into(), rule: Some(parts.join(",")), group: None };
    }

    if ip.is_some_and(is_private_ip) {
        return private_route();
    }
    RouteMatch { outbound: default_out.into(), rule: None, group: None }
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
            app_routes: vec![],
            rule_groups: Default::default(),
            groups: vec![],
        };

        let json = serde_json::to_string(&tunnel).expect("serialize");
        let parsed: SplitTunnel = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(tunnel, parsed);
    }
}
