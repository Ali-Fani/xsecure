// SPDX-License-Identifier: GPL-2.0-or-later

//! sing-box 1.14 config generation (ADR 0001, 0003, 0005, 0006).
//!
//! Nothing in the output may come from the profile or the user except proxy
//! parameters and split-tunnel matchers: no paths, no file-writing fields.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use serde_json::{Map, Value, json};
use url::{Host, Url};

use crate::carve::{Carved, carve};
use crate::profile::{Profile, Protocol, Transport};
use crate::protocol::{EngineKind, ProtocolKind, SidecarKind};
use crate::split_tunnel::{AppMatch, DomainMatch, RouteTarget, RuleGroup, SplitMode, SplitTunnel, active_groups};

pub(crate) mod outbound;
use outbound::Proxy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectMode {
    Tun,
    SystemProxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunStack {
    /// System TCP stack + gVisor UDP stack (recommended default).
    #[default]
    Mixed,
    /// System TCP/IP network stack.
    System,
    /// Userspace gVisor network stack.
    Gvisor,
}

impl TunStack {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::System => "system",
            Self::Gvisor => "gvisor",
        }
    }
}

impl fmt::Display for TunStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TunStack {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mixed" => Ok(Self::Mixed),
            "system" => Ok(Self::System),
            "gvisor" => Ok(Self::Gvisor),
            _ => Err("invalid tun stack (expected 'mixed', 'system', or 'gvisor')"),
        }
    }
}

pub fn validate_tun_stack(s: &str) -> Result<TunStack, &'static str> {
    s.parse()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarEndpoint {
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub udp: bool,
}

#[derive(Debug, Clone)]
pub struct FirstHop {
    pub id: String,
    pub profile: Profile,
}

/// URL templates; `{name}` is replaced by the country code / geosite name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetUrls {
    pub geoip: String,
    pub geosite: String,
}

impl Default for RuleSetUrls {
    fn default() -> Self {
        Self {
            geoip: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{name}.srs".into(),
            geosite: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{name}.srs".into(),
        }
    }
}

/// Fixed name of the TUN adapter; the service finds its LUID by this alias.
pub const TUN_NAME: &str = "xsecure-tun";

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub mode: ConnectMode,
    pub clash_api_port: u16,
    pub clash_api_secret: String,
    pub mixed_port: u16,
    /// Set by the service; never from the user or the profile.
    pub log_path: String,
    pub sidecar: Option<SidecarEndpoint>,
    /// Absolute paths of sidecar executables; always direct (loop prevention).
    pub sidecar_binaries: Vec<String>,
    pub remote_dns: String,
    /// `None` uses sing-box's system resolver (`local` DNS server type).
    pub local_dns: Option<String>,
    pub rule_set_base_url: RuleSetUrls,
    /// Give the TUN an IPv6 address too. Turn off when the adapter refuses one (other VPN clients).
    pub tun_ipv6: bool,
    /// TUN interface name; `None` uses [`TUN_NAME`].
    pub tun_name: Option<String>,
    /// Network stack for TUN inbound: Mixed (default), System, or Gvisor.
    pub tun_stack: TunStack,
    /// Optional cache_file DB path (`experimental.cache_file`); set by the service, never by clients.
    pub cache_path: Option<String>,
    /// Optional `(user_direct_path, user_proxy_path)` local source rule-sets for live split updates.
    pub user_rule_set_paths: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    NotSingBox,
    MissingSidecar,
    Unsupported(&'static str),
    Empty(&'static str),
    BadIp(String),
    BadGeoName(String),
    BadDnsUrl(String),
    BadRuleSetUrl(String),
    /// OpenVPN directive not on the allowlist; holds the name only, never its value.
    DisallowedDirective(String),
    /// `Exact` domain starting with `.` (it could never match; use a `Suffix` instead).
    LeadingDotExact(String),
    /// Domain regex that is over the length limit or not RE2-compatible; holds at most 64 chars.
    BadRegex(String),
    /// Overlapping IP entries with different targets need too many ranges; holds the limit.
    TooManyRanges(usize),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSingBox => write!(f, "profile is not run by sing-box"),
            Self::MissingSidecar => write!(f, "sidecar profile needs a sidecar endpoint"),
            Self::Unsupported(w) => write!(f, "unsupported: {w}"),
            Self::Empty(w) => write!(f, "empty {w}"),
            // The rejected value may hold credentials (a DNS URL) or be private, so it is not repeated.
            Self::BadIp(_) => write!(f, "invalid IP or CIDR"),
            Self::BadGeoName(_) => write!(f, "invalid geo name"),
            Self::DisallowedDirective(s) => crate::links::fmt_disallowed_directive(s, f),
            Self::LeadingDotExact(_) => write!(f, "exact domain must not start with '.' (use a suffix rule)"),
            Self::BadRegex(_) => write!(f, "invalid domain regex (max 1024 chars, no look-around or backreferences)"),
            Self::TooManyRanges(n) => write!(
                f,
                "overlapping split-tunnel IP ranges expand to more than {n} extra routes; use fewer exceptions or narrower ranges"
            ),
            Self::BadDnsUrl(_) => write!(f, "invalid DNS server"),
            Self::BadRuleSetUrl(_) => {
                write!(f, "invalid rule-set URL template (must be https:// and contain {{name}})")
            }
        }
    }
}

impl std::error::Error for BuildError {}

fn valid_ip_or_cidr(s: &str) -> bool {
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (s, None),
    };
    let Ok(ip) = ip.parse::<IpAddr>() else { return false };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    // Digits only: `parse` would also accept a leading '+'.
    prefix.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u8>().is_ok_and(|n| n <= max))
}

fn valid_geo(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'!' | b'@'))
}

fn non_empty<'a>(s: &'a str, what: &'static str) -> Result<&'a str, BuildError> {
    if s.trim().is_empty() || s.chars().any(char::is_control) { Err(BuildError::Empty(what)) } else { Ok(s) }
}

/// Parses `https://host[:port]/path`, `tls://host[:port]`, `quic://host[:port]`, `udp://host[:port]` or a bare host.
fn dns_server_with_resolver(spec: &str, tag: &str, detour: Option<&str>, domain_resolver: Option<&str>) -> Result<Value, BuildError> {
    let bad = || BuildError::BadDnsUrl(spec.to_string());
    let full = if spec.contains("://") { spec.to_string() } else { format!("udp://{spec}") };
    let url = Url::parse(&full).map_err(|_| bad())?;
    let ty = match url.scheme() {
        "https" => "https",
        "tls" => "tls",
        "quic" => "quic",
        "udp" => "udp",
        _ => return Err(bad()),
    };
    // Non-special schemes (tls, quic, udp) parse every host as a domain, IP literals included.
    let (server, is_domain) = match url.host().ok_or_else(bad)? {
        Host::Domain(d) => {
            let d = d.trim_start_matches('[').trim_end_matches(']');
            (d.to_string(), d.parse::<IpAddr>().is_err())
        }
        Host::Ipv4(a) => (a.to_string(), false),
        Host::Ipv6(a) => (a.to_string(), false),
    };
    let mut s = json!({"type": ty, "tag": tag, "server": server});
    if let Some(p) = url.port() {
        s["server_port"] = json!(p);
    }
    if ty == "https" && url.path() != "/" {
        s["path"] = json!(url.path());
    }
    if is_domain && let Some(resolver) = domain_resolver {
        s["domain_resolver"] = json!(resolver);
    }
    if let Some(d) = detour {
        s["detour"] = json!(d);
    }
    Ok(s)
}

fn dns_server(spec: &str, tag: &str, detour: Option<&str>) -> Result<Value, BuildError> {
    dns_server_with_resolver(spec, tag, detour, detour.map(|_| "local"))
}

fn chained_dns_server(spec: &str, tag: &str, detour: &str, udp: bool) -> Result<Value, BuildError> {
    let mut server = dns_server(spec, tag, Some(detour))?;
    if !udp {
        match server["type"].as_str() {
            Some("udp") => server["type"] = json!("tcp"),
            Some("quic") => server["type"] = json!("tls"),
            _ => {}
        }
    }
    Ok(server)
}

/// Validate a DNS server URL/host without building a full sing-box config.
pub fn validate_dns_url(spec: &str) -> Result<(), BuildError> {
    dns_server(spec, "test", None).map(|_| ())
}

/// Validate all split-tunnel matchers (IPs/CIDRs, empty fields, geo names) before saving.
pub fn validate_split(split: &SplitTunnel) -> Result<(), BuildError> {
    collect(split).map(|_| ())
}

/// Validate a rule-set URL template (`https://` with `{name}` placeholder).
pub fn validate_rule_set_template(url: &str) -> Result<(), BuildError> {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_control() || c.is_whitespace()) || !url.contains("{name}") {
        return Err(BuildError::BadRuleSetUrl(url.to_string()));
    }
    let sample = url.replace("{name}", "ir");
    let parsed = Url::parse(&sample).map_err(|_| BuildError::BadRuleSetUrl(url.to_string()))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(BuildError::BadRuleSetUrl(url.to_string()));
    }
    Ok(())
}

/// Build `(user_direct_json, user_proxy_json)` as sing-box source rule-set v3 for live reloads.
pub fn build_user_rule_sets(split: &SplitTunnel) -> Result<(Value, Value), BuildError> {
    let m = collect(split)?;
    let mut direct_rules = Vec::new();
    let mut proxy_rules = Vec::new();
    if !m.route_direct_paths.is_empty() {
        direct_rules.push(json!({"process_path": m.route_direct_paths}));
    }
    if !m.route_direct_names.is_empty() {
        direct_rules.push(json!({"process_name": m.route_direct_names}));
    }
    if !m.route_proxy_paths.is_empty() {
        proxy_rules.push(json!({"process_path": m.route_proxy_paths}));
    }
    if !m.route_proxy_names.is_empty() {
        proxy_rules.push(json!({"process_name": m.route_proxy_names}));
    }

    let mut rules = Vec::new();
    if !m.paths.is_empty() {
        rules.push(json!({"process_path": m.paths}));
    }
    if !m.names.is_empty() {
        rules.push(json!({"process_name": m.names}));
    }
    let matched = match split.mode {
        SplitMode::Off => None,
        SplitMode::Exclude => Some("direct"),
        SplitMode::Include => Some("proxy"),
    };
    if let Some(carved) = &m.carved {
        let apps = if split.mode == SplitMode::Include { &mut proxy_rules } else { &mut direct_rules };
        apps.append(&mut rules);
        direct_rules.extend(carved.direct_rules());
        proxy_rules.extend(carved.proxy_rule());
    } else if let Some(matched) = matched {
        let (dout, iout) = (group_out(&split.rule_groups.domains, matched), group_out(&split.rule_groups.ips, matched));
        let mut push = |out: &str, v: Value| {
            if out == "proxy" { proxy_rules.push(v) } else { direct_rules.push(v) }
        };
        for r in rules {
            push(matched, r);
        }
        let mut domain = m.domain;
        if dout == iout {
            if !m.ips.is_empty() {
                domain.insert("ip_cidr".into(), json!(m.ips));
            }
            if !domain.is_empty() {
                push(dout, Value::Object(domain));
            }
        } else {
            if !domain.is_empty() {
                push(dout, Value::Object(domain));
            }
            if !m.ips.is_empty() {
                push(iout, json!({"ip_cidr": m.ips}));
            }
        }
    }
    Ok((
        json!({ "version": 3, "rules": direct_rules }),
        json!({ "version": 3, "rules": proxy_rules }),
    ))
}

/// Outbound for one matcher family: its explicit target, else the mode's matched outbound.
fn group_out(g: &RuleGroup, matched: &'static str) -> &'static str {
    match g.target {
        Some(RouteTarget::Proxy) => "proxy",
        Some(RouteTarget::Direct) => "direct",
        None => matched,
    }
}

/// DNS server tag that mirrors an outbound (`proxy` resolves remotely, `direct` locally).
fn dns_for(out: &str) -> &'static str {
    if out == "proxy" { "remote" } else { "local" }
}

fn rule(fields: Value, outbound: &str) -> Value {
    let mut r = fields;
    r["outbound"] = json!(outbound);
    r
}

/// Matchers of one split tunnel, validated.
struct Matchers<'a> {
    paths: Vec<&'a str>,
    names: Vec<&'a str>,
    route_proxy_paths: Vec<&'a str>,
    route_proxy_names: Vec<&'a str>,
    route_direct_paths: Vec<&'a str>,
    route_direct_names: Vec<&'a str>,
    ips: Vec<&'a str>,
    domain: Map<String, Value>,
    geoip: Vec<String>,
    geosite: Vec<String>,
    /// `Some` when named groups apply; it then replaces `ips` and `domain`.
    carved: Option<Carved>,
}

/// The sing-box key of one domain matcher, and its value, checked.
fn domain_entry(d: &DomainMatch) -> Result<(&'static str, &str), BuildError> {
    let (key, v) = match d {
        DomainMatch::Exact(v) if v.trim().starts_with('.') => return Err(BuildError::LeadingDotExact(v.clone())),
        DomainMatch::Exact(v) => ("domain", v),
        DomainMatch::Suffix(v) => ("domain_suffix", v),
        DomainMatch::Keyword(v) => ("domain_keyword", v),
        DomainMatch::Regex(v) if crate::split_tunnel::compile_domain_regex(v).is_none() => {
            // Never echo more than 64 chars of a pattern in errors.
            let mut preview: String = v.chars().take(64).collect();
            if v.chars().count() > 64 {
                preview.push_str("...");
            }
            return Err(BuildError::BadRegex(preview));
        }
        DomainMatch::Regex(v) => ("domain_regex", v),
    };
    Ok((key, non_empty(v, "domain matcher")?))
}

fn carve_groups(split: &SplitTunnel) -> Result<Option<Carved>, BuildError> {
    // Entries of enabled groups are checked in every mode, as the base lists are.
    for g in split.groups.iter().filter(|g| g.enabled) {
        if let Some(ip) = g.ips.iter().find(|ip| !valid_ip_or_cidr(ip)) {
            return Err(BuildError::BadIp(ip.clone()));
        }
        for d in &g.domains {
            domain_entry(d)?;
        }
    }
    if active_groups(split).next().is_none() {
        return Ok(None);
    }
    let matched = if split.mode == SplitMode::Include { RouteTarget::Proxy } else { RouteTarget::Direct };
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    if split.rule_groups.domains.enabled {
        let target = split.rule_groups.domains.target.unwrap_or(matched);
        domains.extend(split.domains.iter().map(|d| (d, target)));
    }
    if split.rule_groups.ips.enabled {
        let target = split.rule_groups.ips.target.unwrap_or(matched);
        ips.extend(split.ips.iter().map(|ip| (ip.as_str(), target)));
    }
    for g in active_groups(split) {
        domains.extend(g.domains.iter().map(|d| (d, g.target)));
        ips.extend(g.ips.iter().map(|ip| (ip.as_str(), g.target)));
    }
    carve(&domains, &ips).map(Some)
}

fn collect(split: &SplitTunnel) -> Result<Matchers<'_>, BuildError> {
    let mut m = Matchers {
        paths: vec![],
        names: vec![],
        route_proxy_paths: vec![],
        route_proxy_names: vec![],
        route_direct_paths: vec![],
        route_direct_names: vec![],
        ips: vec![],
        domain: Map::new(),
        geoip: vec![],
        geosite: vec![],
        carved: None,
    };
    for a in &split.apps {
        match a {
            AppMatch::Path(p) => m.paths.push(non_empty(p, "app path")?),
            AppMatch::Name(n) => m.names.push(non_empty(n, "app name")?),
        }
    }
    for ar in split.app_routes.iter().filter(|ar| ar.enabled) {
        match (&ar.matcher, ar.target) {
            (AppMatch::Path(p), RouteTarget::Proxy) => m.route_proxy_paths.push(non_empty(p, "app path")?),
            (AppMatch::Name(n), RouteTarget::Proxy) => m.route_proxy_names.push(non_empty(n, "app name")?),
            (AppMatch::Path(p), RouteTarget::Direct) => m.route_direct_paths.push(non_empty(p, "app path")?),
            (AppMatch::Name(n), RouteTarget::Direct) => m.route_direct_names.push(non_empty(n, "app name")?),
        }
    }
    for ip in split.ips.iter().filter(|_| split.rule_groups.ips.enabled) {
        if !valid_ip_or_cidr(ip) {
            return Err(BuildError::BadIp(ip.clone()));
        }
        m.ips.push(ip);
    }
    for d in split.domains.iter().filter(|_| split.rule_groups.domains.enabled) {
        let (key, v) = domain_entry(d)?;
        m.domain.entry(key).or_insert_with(|| json!([])).as_array_mut().expect("array").push(json!(v));
    }
    for g in split.geoip.iter().filter(|_| split.rule_groups.geo.enabled) {
        if !valid_geo(g) {
            return Err(BuildError::BadGeoName(g.clone()));
        }
        // "private" is already direct via the fixed ip_is_private rule and has no .srs.
        if g != "private" {
            m.geoip.push(g.clone());
        }
    }
    for g in split.geosite.iter().filter(|_| split.rule_groups.geo.enabled) {
        if !valid_geo(g) {
            return Err(BuildError::BadGeoName(g.clone()));
        }
        m.geosite.push(g.clone());
    }
    m.carved = carve_groups(split)?;
    Ok(m)
}

fn rule_reject_udp(mut fields: Value) -> Value {
    fields["network"] = json!("udp");
    fields["action"] = json!("reject");
    fields
}

fn build_with_proxies(
    server_hosts: &[&str],
    proxies: Vec<Proxy>,
    split: &SplitTunnel,
    opts: &BuildOptions,
    udp_proxy: bool,
) -> Result<Value, BuildError> {
    build_with_chain_dns(server_hosts, proxies, split, opts, udp_proxy, Vec::new(), true)
}

fn build_with_chain_dns(
    server_hosts: &[&str],
    proxies: Vec<Proxy>,
    split: &SplitTunnel,
    opts: &BuildOptions,
    udp_proxy: bool,
    chain_dns: Vec<Value>,
    udp_dns: bool,
) -> Result<Value, BuildError> {
    let m = collect(split)?;

    // Inbound.
    let inbound = match opts.mode {
        ConnectMode::Tun => {
            let mut address = vec!["172.19.0.1/30"];
            if opts.tun_ipv6 {
                address.push("fdfe:dcba:9876::1/126");
            }
            json!({
                "type": "tun", "tag": "tun-in", "interface_name": opts.tun_name.as_deref().unwrap_or(TUN_NAME),
                "address": address,
                "auto_route": true, "strict_route": true, "stack": opts.tun_stack.as_str(),
            })
        }
        ConnectMode::SystemProxy => {
            json!({"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": opts.mixed_port})
        }
    };

    // Where matched traffic goes. None = Off.
    let (matched, final_out, dns_matched, dns_final) = match split.mode {
        SplitMode::Off => (None, "proxy", "", "remote"),
        SplitMode::Include => (Some("proxy"), "direct", "remote", "local"),
        SplitMode::Exclude => (Some("direct"), "proxy", "local", "remote"),
    };

    // Route rules, in ADR 0005 order.
    let mut rules = vec![json!({"action": "sniff"}), json!({"protocol": "dns", "action": "hijack-dns"})];
    if !opts.sidecar_binaries.is_empty() {
        for b in &opts.sidecar_binaries {
            non_empty(b, "sidecar binary path")?;
        }
        // Before UDP/443 reject and user split rules so sidecars never loop or lose QUIC/HTTP3/UDP.
        rules.push(rule(json!({"process_path": opts.sidecar_binaries}), "direct"));
    }
    if split.mode != SplitMode::Off || !split.app_routes.is_empty() {
        // Reject QUIC (UDP/443) so browsers fall back to TCP/443 (HTTP/2), where SNI sniffing
        // reliably sees the domain instead of falling through on multi-packet post-quantum Initials.
        rules.push(json!({"network": "udp", "port": 443, "action": "reject"}));
    }

    // The proxy server(s) themselves must never be routed through the proxy.
    let mut direct_ips = BTreeSet::new();
    let mut direct_domains = BTreeSet::new();
    for host in server_hosts {
        if host.parse::<IpAddr>().is_ok() {
            let bits = if host.contains(':') { 128 } else { 32 };
            direct_ips.insert(format!("{host}/{bits}"));
        } else if !host.is_empty() {
            direct_domains.insert((*host).to_string());
        }
    }
    if !direct_ips.is_empty() {
        let ips: Vec<&String> = direct_ips.iter().collect();
        rules.push(rule(json!({"ip_cidr": ips}), "direct"));
    }
    if !direct_domains.is_empty() {
        let domains: Vec<&String> = direct_domains.iter().collect();
        rules.push(rule(json!({"domain": domains}), "direct"));
    }

    let mut rule_sets = vec![];
    let mut geo_tags: Vec<String> = vec![];
    let mut geosite_tags: Vec<String> = vec![];
    if let Some((direct_path, proxy_path)) = &opts.user_rule_set_paths {
        non_empty(direct_path, "user-direct rule-set path")?;
        non_empty(proxy_path, "user-proxy rule-set path")?;
        rule_sets.push(json!({
            "type": "local", "tag": "user-direct", "format": "source", "path": direct_path,
        }));
        rule_sets.push(json!({
            "type": "local", "tag": "user-proxy", "format": "source", "path": proxy_path,
        }));
        rules.push(rule(json!({"rule_set": ["user-direct"]}), "direct"));
        if !udp_proxy {
            rules.push(rule_reject_udp(json!({"rule_set": ["user-proxy"]})));
        }
        rules.push(rule(json!({"rule_set": ["user-proxy"]}), "proxy"));
    }
    if opts.user_rule_set_paths.is_none() {
        // Explicit per-app overrides (from visual split-tunneling canvas) take precedence over mode rules and default outbound.
        if !m.route_direct_paths.is_empty() {
            rules.push(rule(json!({"process_path": m.route_direct_paths}), "direct"));
        }
        if !m.route_direct_names.is_empty() {
            rules.push(rule(json!({"process_name": m.route_direct_names}), "direct"));
        }
        if !m.route_proxy_paths.is_empty() {
            if !udp_proxy {
                rules.push(rule_reject_udp(json!({"process_path": m.route_proxy_paths})));
            }
            rules.push(rule(json!({"process_path": m.route_proxy_paths}), "proxy"));
        }
        if !m.route_proxy_names.is_empty() {
            if !udp_proxy {
                rules.push(rule_reject_udp(json!({"process_name": m.route_proxy_names})));
            }
            rules.push(rule(json!({"process_name": m.route_proxy_names}), "proxy"));
        }
    }
    if let Some(out) = matched {
        let (dout, iout, gout) = (
            group_out(&split.rule_groups.domains, out),
            group_out(&split.rule_groups.ips, out),
            group_out(&split.rule_groups.geo, out),
        );
        let mut push_to = |fields: Value, to: &str| {
            if !udp_proxy && to == "proxy" {
                rules.push(rule_reject_udp(fields.clone()));
            }
            rules.push(rule(fields, to));
        };
        if opts.user_rule_set_paths.is_none() {
            if !m.paths.is_empty() {
                push_to(json!({"process_path": m.paths}), out);
            }
            if !m.names.is_empty() {
                push_to(json!({"process_name": m.names}), out);
            }
            if let Some(carved) = &m.carved {
                for r in carved.direct_rules() {
                    push_to(r, "direct");
                }
                if let Some(r) = carved.proxy_rule() {
                    push_to(r, "proxy");
                }
            } else if dout == iout {
                let mut addr = m.domain.clone();
                if !m.ips.is_empty() {
                    addr.insert("ip_cidr".into(), json!(m.ips));
                }
                if !addr.is_empty() {
                    push_to(Value::Object(addr), dout);
                }
            } else {
                if !m.domain.is_empty() {
                    push_to(Value::Object(m.domain.clone()), dout);
                }
                if !m.ips.is_empty() {
                    push_to(json!({"ip_cidr": m.ips}), iout);
                }
            }
        }
        let mut seen = BTreeSet::new();
        for (kind, names, template, tags) in [
            ("geoip", &m.geoip, &opts.rule_set_base_url.geoip, &mut geo_tags),
            ("geosite", &m.geosite, &opts.rule_set_base_url.geosite, &mut geosite_tags),
        ] {
            for n in names {
                let tag = format!("{kind}-{n}");
                if !seen.insert(tag.clone()) {
                    continue;
                }
                rule_sets.push(json!({
                    "type": "remote", "tag": tag, "format": "binary",
                    "url": template.replace("{name}", n), "download_detour": "proxy",
                }));
                tags.push(tag);
            }
        }
        let all: Vec<&String> = geo_tags.iter().chain(&geosite_tags).collect();
        if !all.is_empty() {
            push_to(json!({"rule_set": all}), gout);
        }
    }
    // After the user rules, so a listed private CIDR wins; unlisted LAN traffic still goes direct.
    // Before the UDP reject, so unlisted LAN UDP (mDNS, SSDP, LAN DNS) is not rejected.
    rules.push(rule(json!({"ip_is_private": true}), "direct"));
    if !udp_proxy && matches!(split.mode, SplitMode::Off | SplitMode::Exclude) {
        rules.push(json!({"network": "udp", "action": "reject"}));
    }

    let mut route = json!({
        "rules": rules,
        "final": final_out,
        "auto_detect_interface": true,
        "default_domain_resolver": "local",
        // Per-app usage statistics need the process even when no process rule exists.
        "find_process": true,
    });
    if !rule_sets.is_empty() {
        route["rule_set"] = json!(rule_sets);
    }

    // DNS: mirrors the split for domain-based matchers.
    let local = match &opts.local_dns {
        Some(spec) => dns_server_with_resolver(spec, "local", None, Some("local-bootstrap"))?,
        None => json!({"type": "local", "tag": "local"}),
    };
    let mut servers = vec![chained_dns_server(&opts.remote_dns, "remote", "proxy", udp_dns)?, local];
    if servers[1].get("domain_resolver").is_some() {
        servers.push(json!({"type": "local", "tag": "local-bootstrap"}));
    }
    servers.extend(chain_dns);
    let mut dns_rules = vec![];
    let mut dns_act = |fields: Value, server: &str| {
        let mut r = fields;
        r["action"] = json!("route");
        r["server"] = json!(server);
        dns_rules.push(r);
    };
    if !opts.sidecar_binaries.is_empty() {
        dns_act(json!({"process_path": opts.sidecar_binaries}), "local");
    }
    if !direct_domains.is_empty() {
        let domains: Vec<&String> = direct_domains.iter().collect();
        dns_act(json!({"domain": domains}), "local");
    }
    if opts.user_rule_set_paths.is_some() {
        dns_act(json!({"rule_set": ["user-direct"]}), "local");
        dns_act(json!({"rule_set": ["user-proxy"]}), "remote");
    }
    if opts.user_rule_set_paths.is_none() {
        if !m.route_direct_paths.is_empty() {
            dns_act(json!({"process_path": m.route_direct_paths}), "local");
        }
        if !m.route_direct_names.is_empty() {
            dns_act(json!({"process_name": m.route_direct_names}), "local");
        }
        if !m.route_proxy_paths.is_empty() {
            dns_act(json!({"process_path": m.route_proxy_paths}), "remote");
        }
        if !m.route_proxy_names.is_empty() {
            dns_act(json!({"process_name": m.route_proxy_names}), "remote");
        }
    }
    if let Some(out) = matched {
        let dns_domains = dns_for(group_out(&split.rule_groups.domains, out));
        let dns_geo = dns_for(group_out(&split.rule_groups.geo, out));
        if opts.user_rule_set_paths.is_none() {
            // ADR 0005 item 4: an app routed through the proxy must also resolve through it, or its DNS leaks.
            // Path and name are separate rules because process_* fields AND.
            if !m.paths.is_empty() {
                dns_act(json!({"process_path": m.paths}), dns_matched);
            }
            if !m.names.is_empty() {
                dns_act(json!({"process_name": m.names}), dns_matched);
            }
            if let Some(carved) = &m.carved {
                for r in carved.direct_domain_rules() {
                    dns_act(r, "local");
                }
                if !carved.proxy_domains.is_empty() {
                    dns_act(Value::Object(carved.proxy_domains.clone()), "remote");
                }
            } else if !m.domain.is_empty() {
                dns_act(Value::Object(m.domain.clone()), dns_domains);
            }
        }
        if !geosite_tags.is_empty() {
            dns_act(json!({"rule_set": geosite_tags}), dns_geo);
        }
    }
    let mut dns = json!({
        "servers": servers,
        "final": dns_final,
        "independent_cache": true,
    });
    if !dns_rules.is_empty() {
        dns["rules"] = json!(dns_rules);
    }
    // Without a v6 TUN address, AAAA answers lead apps to unreachable v6 routes and they hang.
    if matches!(opts.mode, ConnectMode::Tun) && !opts.tun_ipv6 {
        dns["strategy"] = json!("ipv4_only");
    }

    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    for proxy in proxies {
        match proxy {
            Proxy::Outbound(o) => outbounds.push(o),
            Proxy::Endpoint(e) => endpoints.push(e),
        }
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));

    let mut experimental = json!({
        "clash_api": {
            "external_controller": format!("127.0.0.1:{}", opts.clash_api_port),
            "secret": opts.clash_api_secret,
        }
    });
    if let Some(cache) = &opts.cache_path {
        non_empty(cache, "cache path")?;
        experimental["cache_file"] = json!({"enabled": true, "path": cache});
    }

    let mut cfg = json!({
        "log": {"level": "info", "timestamp": true, "output": opts.log_path},
        "dns": dns,
        "inbounds": [inbound],
        "outbounds": outbounds,
        "route": route,
        "experimental": experimental,
    });
    if !endpoints.is_empty() {
        cfg["endpoints"] = json!(endpoints);
    }
    Ok(cfg)
}

/// The sing-box side of a sidecar: a SOCKS outbound to its loopback port.
fn sidecar_outbound(s: &SidecarEndpoint, tag: &str, udp: bool) -> Value {
    let mut out = json!({
        "type": "socks",
        "tag": tag,
        "server": "127.0.0.1",
        "server_port": s.port,
    });
    if let Some(u) = s.username.as_deref().filter(|u| !u.is_empty()) {
        out["username"] = json!(u);
    }
    if let Some(p) = s.password.as_deref().filter(|p| !p.is_empty()) {
        out["password"] = json!(p);
    }
    if !udp {
        out["network"] = json!("tcp");
    }
    out
}

/// A group member tagged `tag`: sing-box's own outbound, or the SOCKS port of its sidecar.
fn group_member(
    id: &str,
    profile: &Profile,
    tag: &str,
    sidecars: &BTreeMap<String, SidecarEndpoint>,
) -> Result<Proxy, BuildError> {
    match profile.kind() {
        ProtocolKind::SingBox => outbound::build_tagged(profile, tag),
        ProtocolKind::Sidecar => {
            let s = sidecars.get(id).ok_or(BuildError::NotSingBox)?;
            Ok(Proxy::Outbound(sidecar_outbound(s, tag, s.udp && profile.supports_udp())))
        }
        ProtocolKind::KernelTunnel => Err(BuildError::NotSingBox),
    }
}

/// Whether clients can send UDP through this pair. SOCKS5 and non-multiplexed
/// Shadowsocks need UDP on their outer dialer to relay UDP traffic.
pub fn chain_supports_udp(exit: &Profile, first: &Profile) -> bool {
    exit.supports_udp()
        && (first.supports_udp()
            || !matches!(exit.protocol, Protocol::Socks { .. } | Protocol::Shadowsocks { mux: false, .. }))
}

/// Check one hop independently, without including profile data in errors.
pub fn validate_chain_hop(profile: &Profile, entry: bool) -> Result<(), BuildError> {
    let unsupported = |reason| Err(BuildError::Unsupported(reason));
    match profile.engine() {
        EngineKind::KernelTunnel => unsupported(if entry {
            "Chaining through a Windows IKEv2 connection is unavailable"
        } else {
            "Windows dials IKEv2 itself; it cannot be a chained exit"
        }),
        EngineKind::Sidecar(SidecarKind::Tor) => unsupported("Tor cannot be used in a two-hop connection"),
        EngineKind::Sidecar(SidecarKind::Psiphon) => unsupported("Psiphon cannot be used in a two-hop connection"),
        EngineKind::Sidecar(SidecarKind::AmneziaWg) => unsupported("AmneziaWG cannot be used in a two-hop connection"),
        EngineKind::Sidecar(SidecarKind::Xray) => {
            crate::sidecar::build_xray_config(profile, 1, "user", "password")
                .map(|_| ())
                .map_err(|_| BuildError::Unsupported("This Xray server has unsupported settings"))
        }
        EngineKind::SingBox if matches!(profile.protocol, Protocol::ShadowTls { .. }) => {
            unsupported("ShadowTLS cannot be used in a two-hop connection")
        }
        EngineKind::SingBox => outbound::build_tagged(profile, "hop")
            .map(|_| ())
            .map_err(|_| BuildError::Unsupported("This server has unsupported protocol settings")),
    }
}

/// Validate the capabilities of a two-hop connection without exposing profile data in errors.
pub fn validate_chain(exit: &Profile, first: &Profile) -> Result<(), BuildError> {
    validate_chain_hop(first, true)?;
    validate_chain_hop(exit, false)?;
    let needs_udp = matches!(
        exit.protocol,
        Protocol::Hysteria { .. } | Protocol::Hysteria2 { .. } | Protocol::Tuic { .. } | Protocol::WireGuard { .. }
    ) || match exit.engine() {
        EngineKind::Sidecar(SidecarKind::Xray) => xray_transport_needs_udp(exit),
        _ => {
            let proxy = outbound::build_tagged(exit, "exit")?;
            proxy.value()["transport"]["type"] == "quic" || proxy.value()["servers"]
                .as_array().is_some_and(|servers| servers.iter().any(|s| s["network"] == "udp"))
        }
    };
    if needs_udp && !first.supports_udp() {
        return Err(BuildError::Unsupported("This server needs an entry that carries UDP"));
    }
    Ok(())
}

pub(crate) fn xray_transport_needs_udp(profile: &Profile) -> bool {
    let (transport, security) = match &profile.protocol {
        Protocol::Vless { transport, security, .. }
        | Protocol::Vmess { transport, security, .. }
        | Protocol::Trojan { transport, security, .. } => (transport, security),
        _ => return false,
    };
    match transport {
        Transport::Quic => true,
        Transport::Xhttp { extra, .. } => {
            matches!(security, crate::profile::Security::Tls { alpn, .. } if alpn.as_slice() == ["h3"])
                || extra.as_ref().is_some_and(|v| v["downloadSettings"]["tlsSettings"]["alpn"] == json!(["h3"]))
        }
        _ => false,
    }
}

fn native_hosts<'a>(profile: &'a Profile, proxy: &'a Proxy) -> Vec<&'a str> {
    if matches!(profile.protocol, Protocol::OpenVpn { .. }) {
        return proxy.value()["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s["server"].as_str())
            .collect();
    }
    vec![profile.server.as_str()]
}

fn configure_chain_exit(
    exit: &Profile,
    first: &Profile,
    exit_proxy: &mut Proxy,
    first_proxy: &Proxy,
    first_tag: &str,
    remote_dns: &str,
    dns: &mut Vec<Value>,
) -> Result<(), BuildError> {
    validate_chain(exit, first)?;
    // The Xray member's loopback SOCKS port already dials through the entry bridge.
    if exit.kind() == ProtocolKind::SingBox {
        let config = exit_proxy.value_mut();
        config["detour"] = json!(first_tag);
        if matches!(exit.protocol, Protocol::OpenConnect { .. }) {
            config["no_udp"] = json!(true);
        }
        if !chain_supports_udp(exit, first)
            && matches!(exit.protocol, Protocol::Socks { .. } | Protocol::Shadowsocks { .. })
        {
            config["network"] = json!("tcp");
        }
    }
    // IP tunnel endpoints resolve hostnames themselves. Use an explicit resolver
    // reached through the first hop so they never need to resolve the exit locally.
    if exit.kind() == ProtocolKind::SingBox
        && (matches!(exit_proxy, Proxy::Endpoint(_)) || matches!(first_proxy, Proxy::Endpoint(_)))
        && native_hosts(exit, exit_proxy).iter().any(|h| h.parse::<IpAddr>().is_err())
    {
        let dns_tag = format!("dns-{first_tag}");
        if !dns.iter().any(|s| s["tag"] == dns_tag) {
            dns.push(chained_dns_server(remote_dns, &dns_tag, first_tag, first.supports_udp())?);
        }
        exit_proxy.value_mut()["domain_resolver"] = json!(dns_tag);
    }
    Ok(())
}

fn direct_hosts(profile: &Profile, proxy: &Proxy) -> Vec<String> {
    let hosts = if profile.kind() == ProtocolKind::Sidecar {
        sidecar_direct_hosts(profile)
    } else {
        native_hosts(profile, proxy)
    };
    hosts.into_iter().map(str::to_string).collect()
}

struct GroupProxies {
    proxies: Vec<Proxy>,
    member_tags: Vec<String>,
    direct_hosts: Vec<String>,
    dns: Vec<Value>,
    udp_proxy: bool,
    udp_dns: bool,
}

fn build_group_members(
    profiles: &[(&str, &Profile)],
    sidecars: &BTreeMap<String, SidecarEndpoint>,
    entry: Option<&FirstHop>,
    remote_dns: &str,
) -> Result<GroupProxies, BuildError> {
    let mut group = GroupProxies {
        proxies: Vec::with_capacity(profiles.len() + 1),
        member_tags: Vec::with_capacity(profiles.len()),
        direct_hosts: Vec::new(),
        dns: Vec::new(),
        udp_proxy: false,
        udp_dns: true,
    };
    let entry_proxy = entry.map(|hop| {
        let tag = format!("via-{}", hop.id);
        group_member(&hop.id, &hop.profile, &tag, sidecars).map(|p| (tag, p))
    }).transpose()?;
    for (id, p) in profiles {
        non_empty(id, "profile id")?;
        let tag = format!("p-{id}");
        let mut proxy = group_member(id, p, &tag, sidecars)?;
        let udp = if let Some((hop, (first_tag, first_proxy))) = entry.zip(entry_proxy.as_ref()) {
            if *id == hop.id {
                return Err(BuildError::Unsupported("The entry and exit must be different servers"));
            }
            configure_chain_exit(p, &hop.profile, &mut proxy, first_proxy, first_tag, remote_dns, &mut group.dns)?;
            chain_supports_udp(p, &hop.profile)
        } else {
            if p.kind() == ProtocolKind::Sidecar {
                group.direct_hosts.extend(sidecar_direct_hosts(p).into_iter().map(str::to_string));
            } else {
                group.direct_hosts.push(p.server.clone());
            }
            p.supports_udp()
        };
        group.proxies.push(proxy);
        group.udp_proxy |= udp;
        group.udp_dns &= udp;
        group.member_tags.push(tag);
    }
    if let Some((hop, (_, proxy))) = entry.zip(entry_proxy) {
        group.direct_hosts.extend(direct_hosts(&hop.profile, &proxy));
        group.proxies.push(proxy);
    }
    Ok(group)
}

/// Direct hosts that a sidecar connects to upstream (keeps Windows DNS Client lookups & sockets loop-free).
pub(crate) fn sidecar_direct_hosts(profile: &Profile) -> Vec<&str> {
    if matches!(&profile.protocol, Protocol::Tor { .. } | Protocol::Psiphon { .. }) {
        return Vec::new();
    }
    let mut hosts = Vec::new();
    if !profile.server.is_empty() {
        hosts.push(profile.server.as_str());
    }
    let tr = match &profile.protocol {
        Protocol::Vless { transport, .. } | Protocol::Vmess { transport, .. } | Protocol::Trojan { transport, .. } => {
            Some(transport)
        }
        _ => None,
    };
    if let Some(Transport::Xhttp { extra: Some(extra), .. }) = tr
        && let Some(addr) = extra
            .get("downloadSettings")
            .and_then(|d| d.get("address"))
            .and_then(|a| a.as_str())
        && !addr.is_empty()
    {
        hosts.push(addr);
    }
    hosts
}

pub fn build_config(profile: &Profile, split: &SplitTunnel, opts: &BuildOptions) -> Result<Value, BuildError> {
    let sidecar = profile.kind() == ProtocolKind::Sidecar;
    let mut udp_proxy = profile.supports_udp();
    let proxy = match profile.kind() {
        ProtocolKind::KernelTunnel => return Err(BuildError::NotSingBox),
        ProtocolKind::Sidecar => {
            let s = opts.sidecar.as_ref().ok_or(BuildError::MissingSidecar)?;
            udp_proxy = udp_proxy && s.udp;
            Proxy::Outbound(sidecar_outbound(s, "proxy", udp_proxy))
        }
        ProtocolKind::SingBox => outbound::build(profile)?,
    };
    let servers = if sidecar { sidecar_direct_hosts(profile) } else { vec![profile.server.as_str()] };
    build_with_proxies(&servers, vec![proxy], split, opts, udp_proxy)
}

/// A single exit whose transport uses the first hop instead of a direct dialer.
pub fn build_config_via(
    exit: &Profile,
    first: &Profile,
    split: &SplitTunnel,
    opts: &BuildOptions,
) -> Result<Value, BuildError> {
    let mut dns = Vec::new();
    let mut exit_proxy = outbound::build_tagged(exit, "proxy")?;
    let first_proxy = outbound::build_tagged(first, "via")?;
    configure_chain_exit(exit, first, &mut exit_proxy, &first_proxy, "via", &opts.remote_dns, &mut dns)?;
    let direct = direct_hosts(first, &first_proxy);
    let hosts: Vec<&str> = direct.iter().map(String::as_str).collect();
    let udp = chain_supports_udp(exit, first);
    build_with_chain_dns(&hosts, vec![exit_proxy, first_proxy], split, opts, udp, dns, udp)
}

/// Config for a server reached over a VPN link Windows already holds (IKEv2): `proxy` is a direct
/// outbound bound to that adapter, so every split rule works as with any other server.
/// `server_ips` stay out of the TUN: the link's own packets go to them.
pub fn build_link_config(
    server: &str,
    server_ips: &[String],
    interface: &str,
    link_ipv6: bool,
    split: &SplitTunnel,
    opts: &BuildOptions,
) -> Result<Value, BuildError> {
    non_empty(interface, "link interface")?;
    let proxy = Proxy::Outbound(json!({"type": "direct", "tag": "proxy", "bind_interface": interface}));
    let mut cfg = build_with_proxies(&[server], vec![proxy], split, opts, true)?;
    let excluded: Vec<String> = server_ips
        .iter()
        .filter_map(|ip| ip.parse::<IpAddr>().ok())
        .map(|ip| format!("{ip}/{}", if ip.is_ipv6() { 128 } else { 32 }))
        .collect();
    if opts.mode == ConnectMode::Tun && !excluded.is_empty() {
        cfg["inbounds"][0]["route_exclude_address"] = json!(excluded);
    }
    // An IPv4-only link cannot carry AAAA answers; the TUN still captures IPv6, so nothing leaks.
    if !link_ipv6 {
        cfg["dns"]["strategy"] = json!("ipv4_only");
    }
    Ok(cfg)
}

/// Build a sing-box config with a `urltest` outbound group tagged `"proxy"` that automatically picks
/// and fails over to the lowest-latency node among `profiles`.
pub fn build_group_config(profiles: &[&Profile], split: &SplitTunnel, opts: &BuildOptions) -> Result<Value, BuildError> {
    if profiles.is_empty() {
        return Err(BuildError::Empty("profiles"));
    }
    if profiles.len() == 1 {
        return build_config(profiles[0], split, opts);
    }
    let mut member_tags = Vec::with_capacity(profiles.len());
    let mut proxies = Vec::with_capacity(profiles.len() + 1);
    let mut servers = Vec::with_capacity(profiles.len());
    for (i, p) in profiles.iter().enumerate() {
        if p.kind() != ProtocolKind::SingBox {
            return Err(BuildError::NotSingBox);
        }
        let tag = format!("node-{i}");
        proxies.push(outbound::build_tagged(p, &tag)?);
        member_tags.push(tag);
        servers.push(p.server.as_str());
    }
    proxies.insert(
        0,
        Proxy::Outbound(json!({
            "type": "urltest",
            "tag": "proxy",
            "outbounds": member_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "3m",
            "tolerance": 50,
        })),
    );
    build_with_proxies(&servers, proxies, split, opts, true)
}

/// Build a sing-box config with a `selector` outbound group tagged `"proxy"` containing
/// all `profiles` tagged as `"p-{id}"`, defaulting to `default_id`. Enables live hot-switching
/// via Clash API `PUT /proxies/proxy`.
pub fn build_selector_config(
    profiles: &[(&str, &Profile)],
    default_id: &str,
    split: &SplitTunnel,
    opts: &BuildOptions,
) -> Result<Value, BuildError> {
    build_selector_config_with(profiles, default_id, split, opts, &BTreeMap::new(), None)
}

/// [`build_selector_config`] with sidecar endpoints and an optional shared entry.
/// The entry has its own outbound tag and is omitted from the selector.
pub fn build_selector_config_with(
    profiles: &[(&str, &Profile)],
    default_id: &str,
    split: &SplitTunnel,
    opts: &BuildOptions,
    sidecars: &BTreeMap<String, SidecarEndpoint>,
    entry: Option<&FirstHop>,
) -> Result<Value, BuildError> {
    if profiles.is_empty() {
        return Err(BuildError::Empty("profiles"));
    }
    non_empty(default_id, "default profile id")?;
    if !profiles.iter().any(|(id, _)| *id == default_id) {
        return Err(BuildError::Empty("default profile id"));
    }
    let mut group = build_group_members(profiles, sidecars, entry, &opts.remote_dns)?;
    group.proxies.insert(
        0,
        Proxy::Outbound(json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": group.member_tags,
            "default": format!("p-{default_id}"),
        })),
    );
    let servers: Vec<&str> = group.direct_hosts.iter().map(String::as_str).collect();
    build_with_chain_dns(&servers, group.proxies, split, opts, group.udp_proxy, group.dns, group.udp_dns)
}

/// Build a minimal sing-box config with no inbounds and Clash API enabled for probing
/// `/proxies/p-{id}/delay` across multiple `SingBox` profiles in one engine instance.
pub fn build_urltest_config(
    profiles: &[(&str, &Profile)],
    clash_api_port: u16,
    clash_api_secret: &str,
    log_path: &str,
) -> Result<Value, BuildError> {
    build_urltest_config_with(profiles, clash_api_port, clash_api_secret, log_path, &BTreeMap::new())
}

/// [`build_urltest_config`] that also takes sidecar profiles, as [`build_selector_config_with`] does.
pub fn build_urltest_config_with(
    profiles: &[(&str, &Profile)],
    clash_api_port: u16,
    clash_api_secret: &str,
    log_path: &str,
    sidecars: &BTreeMap<String, SidecarEndpoint>,
) -> Result<Value, BuildError> {
    build_urltest_config_with_via(profiles, clash_api_port, clash_api_secret, log_path, sidecars, None, "")
}

/// Build URL tests with the same detours as the live selector.
pub fn build_urltest_config_with_via(
    profiles: &[(&str, &Profile)],
    clash_api_port: u16,
    clash_api_secret: &str,
    log_path: &str,
    sidecars: &BTreeMap<String, SidecarEndpoint>,
    entry: Option<&FirstHop>,
    remote_dns: &str,
) -> Result<Value, BuildError> {
    if profiles.is_empty() {
        return Err(BuildError::Empty("profiles"));
    }
    non_empty(clash_api_secret, "clash api secret")?;
    non_empty(log_path, "log path")?;

    let group = build_group_members(profiles, sidecars, entry, remote_dns)?;
    let mut outbounds = Vec::with_capacity(group.proxies.len() + 1);
    let mut endpoints = Vec::new();
    let mut dns = vec![json!({"type": "local", "tag": "local"})];
    dns.extend(group.dns);
    for proxy in group.proxies {
        match proxy {
            Proxy::Outbound(o) => outbounds.push(o),
            Proxy::Endpoint(e) => endpoints.push(e),
        }
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));

    let mut cfg = json!({
        "log": {"level": "info", "timestamp": true, "output": log_path},
        "dns": {"servers": dns},
        "inbounds": [],
        "outbounds": outbounds,
        "route": {"final": "direct", "default_domain_resolver": "local"},
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_api_port}"),
                "secret": clash_api_secret,
            }
        },
    });
    if !endpoints.is_empty() {
        cfg["endpoints"] = json!(endpoints);
    }
    Ok(cfg)
}

/// Add an authenticated loopback inbound whose traffic always uses one particular outbound.
pub fn add_proxy_inbound(
    config: &mut Value,
    tag: &str,
    outbound: &str,
    endpoint: &SidecarEndpoint,
    resolver: Option<(&str, bool)>,
) -> Result<(), BuildError> {
    let (Some(user), Some(password)) = (&endpoint.username, &endpoint.password) else {
        return Err(BuildError::Empty("loopback proxy credentials"));
    };
    config["inbounds"].as_array_mut().expect("sing-box inbounds").push(json!({
        "type": "socks", "tag": tag, "listen": "127.0.0.1", "listen_port": endpoint.port,
        "users": [{"username": user, "password": password}],
    }));
    let mut rules = vec![json!({"inbound": [tag], "action": "route", "outbound": outbound})];
    if let Some((remote_dns, udp)) = resolver {
        let dns_tag = format!("dns-{tag}");
        config["dns"]["servers"].as_array_mut().expect("sing-box DNS servers")
            .push(chained_dns_server(remote_dns, &dns_tag, outbound, udp)?);
        rules.insert(0, json!({"inbound": [tag], "action": "resolve", "server": dns_tag}));
    }
    let existing = &mut config["route"]["rules"];
    if let Some(existing) = existing.as_array_mut() {
        rules.append(existing);
    }
    *existing = json!(rules);
    Ok(())
}

/// One profile to probe and the loopback port that reaches it.
pub struct ProbeInbound<'a> {
    pub id: &'a str,
    pub profile: &'a Profile,
    pub port: u16,
}

/// Temporary instance for quality checks: one authenticated loopback `mixed` inbound per profile,
/// each routed only to that profile. Split-tunnel rules do not apply, and probe targets are
/// resolved through the profile's own outbound.
pub fn build_probe_config(
    targets: &[ProbeInbound<'_>],
    user: &str,
    password: &str,
    remote_dns: &str,
    clash_api_port: u16,
    clash_api_secret: &str,
    log_path: &str,
) -> Result<Value, BuildError> {
    non_empty(user, "probe user")?;
    non_empty(password, "probe password")?;
    let refs: Vec<(&str, &Profile)> = targets.iter().map(|t| (t.id, t.profile)).collect();
    let mut cfg = build_urltest_config(&refs, clash_api_port, clash_api_secret, log_path)?;

    let mut inbounds = Vec::with_capacity(targets.len());
    let mut rules = Vec::with_capacity(targets.len());
    let mut servers = vec![json!({"type": "local", "tag": "local"})];
    let mut dns_rules = Vec::new();
    for t in targets {
        let (inbound, out, dns) = (format!("in-{}", t.id), format!("p-{}", t.id), format!("dns-{}", t.id));
        inbounds.push(json!({
            "type": "mixed", "tag": inbound, "listen": "127.0.0.1", "listen_port": t.port,
            "users": [{"username": user, "password": password}],
        }));
        servers.push(dns_server(remote_dns, &dns, Some(&out))?);
        dns_rules.push(json!({"inbound": [inbound], "action": "route", "server": dns}));
        // A WireGuard endpoint carries IP packets, so names are resolved here, through its own tunnel.
        if matches!(outbound::build_tagged(t.profile, &out)?, Proxy::Endpoint(_)) {
            rules.push(json!({"inbound": [inbound], "action": "resolve", "server": dns}));
        }
        rules.push(json!({"inbound": [inbound], "action": "route", "outbound": out}));
    }
    cfg["inbounds"] = json!(inbounds);
    cfg["route"]["rules"] = json!(rules);
    cfg["dns"] = json!({"servers": servers, "rules": dns_rules, "final": "local"});
    Ok(cfg)
}
