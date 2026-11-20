// SPDX-License-Identifier: GPL-2.0-or-later

//! sing-box 1.14 config generation (ADR 0001, 0003, 0005, 0006).
//!
//! Nothing in the output may come from the profile or the user except proxy
//! parameters and split-tunnel matchers: no paths, no file-writing fields.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use serde_json::{Map, Value, json};
use url::{Host, Url};

use crate::profile::Profile;
use crate::protocol::ProtocolKind;
use crate::split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel};

mod outbound;
use outbound::Proxy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectMode {
    Tun,
    SystemProxy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarEndpoint {
    pub port: u16,
    pub username: String,
    pub password: String,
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
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSingBox => write!(f, "profile is not run by sing-box"),
            Self::MissingSidecar => write!(f, "sidecar profile needs a sidecar endpoint"),
            Self::Unsupported(w) => write!(f, "unsupported: {w}"),
            Self::Empty(w) => write!(f, "empty {w}"),
            Self::BadIp(s) => write!(f, "invalid IP or CIDR: {s:?}"),
            Self::BadGeoName(s) => write!(f, "invalid geo name: {s:?}"),
            Self::BadDnsUrl(s) => write!(f, "invalid DNS server: {s:?}"),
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
    if s.trim().is_empty() || s.contains('\0') { Err(BuildError::Empty(what)) } else { Ok(s) }
}

/// Parses `https://host[:port]/path`, `tls://host[:port]`, `udp://host[:port]` or a bare host.
fn dns_server(spec: &str, tag: &str, detour: Option<&str>) -> Result<Value, BuildError> {
    let bad = || BuildError::BadDnsUrl(spec.to_string());
    let full = if spec.contains("://") { spec.to_string() } else { format!("udp://{spec}") };
    let url = Url::parse(&full).map_err(|_| bad())?;
    let ty = match url.scheme() {
        "https" => "https",
        "tls" => "tls",
        "udp" => "udp",
        _ => return Err(bad()),
    };
    // Non-special schemes (tls, udp) parse every host as a domain, IP literals included.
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
    // Only the remote server (it has a detour) needs `local`; the local server resolves itself.
    if is_domain && detour.is_some() {
        s["domain_resolver"] = json!("local");
    }
    if let Some(d) = detour {
        s["detour"] = json!(d);
    }
    Ok(s)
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
    ips: Vec<&'a str>,
    domain: Map<String, Value>,
    geoip: Vec<String>,
    geosite: Vec<String>,
}

fn collect(split: &SplitTunnel) -> Result<Matchers<'_>, BuildError> {
    let mut m = Matchers {
        paths: vec![],
        names: vec![],
        ips: vec![],
        domain: Map::new(),
        geoip: vec![],
        geosite: vec![],
    };
    for a in &split.apps {
        match a {
            AppMatch::Path(p) => m.paths.push(non_empty(p, "app path")?),
            AppMatch::Name(n) => m.names.push(non_empty(n, "app name")?),
        }
    }
    for ip in &split.ips {
        if !valid_ip_or_cidr(ip) {
            return Err(BuildError::BadIp(ip.clone()));
        }
        m.ips.push(ip);
    }
    for d in &split.domains {
        let (key, v) = match d {
            DomainMatch::Exact(v) => ("domain", v),
            DomainMatch::Suffix(v) => ("domain_suffix", v),
            DomainMatch::Keyword(v) => ("domain_keyword", v),
            DomainMatch::Regex(v) => ("domain_regex", v),
        };
        let v = non_empty(v, "domain matcher")?;
        m.domain.entry(key).or_insert_with(|| json!([])).as_array_mut().expect("array").push(json!(v));
    }
    for g in &split.geoip {
        if !valid_geo(g) {
            return Err(BuildError::BadGeoName(g.clone()));
        }
        // "private" is already direct via the fixed ip_is_private rule and has no .srs.
        if g != "private" {
            m.geoip.push(g.clone());
        }
    }
    for g in &split.geosite {
        if !valid_geo(g) {
            return Err(BuildError::BadGeoName(g.clone()));
        }
        m.geosite.push(g.clone());
    }
    Ok(m)
}

pub fn build_config(profile: &Profile, split: &SplitTunnel, opts: &BuildOptions) -> Result<Value, BuildError> {
    let sidecar = profile.kind() == ProtocolKind::Sidecar;
    let proxy = match profile.kind() {
        ProtocolKind::KernelTunnel => return Err(BuildError::NotSingBox),
        ProtocolKind::Sidecar => {
            let s = opts.sidecar.as_ref().ok_or(BuildError::MissingSidecar)?;
            Proxy::Outbound(json!({
                "type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": s.port,
                "username": s.username, "password": s.password,
            }))
        }
        ProtocolKind::SingBox => outbound::build(profile)?,
    };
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
                "auto_route": true, "strict_route": true, "stack": "mixed",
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
        rules.push(rule(json!({"process_path": opts.sidecar_binaries}), "direct"));
    }
    rules.push(rule(json!({"ip_is_private": true}), "direct"));
    // The proxy server itself must never be routed through the proxy. A sidecar
    // owns that connection (its exe is direct above), and WireGuard's peer is a
    // plain endpoint dial, so both follow the same rule.
    let mut server_domain: Option<&str> = None;
    if !sidecar {
        let host = profile.server.as_str();
        if host.parse::<IpAddr>().is_ok() {
            let bits = if host.contains(':') { 128 } else { 32 };
            rules.push(rule(json!({"ip_cidr": [format!("{host}/{bits}")]}), "direct"));
        } else {
            rules.push(rule(json!({"domain": [host]}), "direct"));
            server_domain = Some(host);
        }
    }

    let mut rule_sets = vec![];
    let mut geo_tags: Vec<String> = vec![];
    let mut geosite_tags: Vec<String> = vec![];
    if let Some(out) = matched {
        if !m.paths.is_empty() {
            rules.push(rule(json!({"process_path": m.paths}), out));
        }
        if !m.names.is_empty() {
            rules.push(rule(json!({"process_name": m.names}), out));
        }
        let mut addr = m.domain.clone();
        if !m.ips.is_empty() {
            addr.insert("ip_cidr".into(), json!(m.ips));
        }
        if !addr.is_empty() {
            rules.push(rule(Value::Object(addr), out));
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
            rules.push(rule(json!({"rule_set": all}), out));
        }
    }

    let mut route = json!({
        "rules": rules,
        "final": final_out,
        "auto_detect_interface": true,
        "default_domain_resolver": "local",
    });
    if !rule_sets.is_empty() {
        route["rule_set"] = json!(rule_sets);
    }

    // DNS: mirrors the split for domain-based matchers.
    let local = match &opts.local_dns {
        Some(spec) => dns_server(spec, "local", None)?,
        None => json!({"type": "local", "tag": "local"}),
    };
    let mut dns_rules = vec![];
    let mut dns_act = |fields: Value, server: &str| {
        let mut r = fields;
        r["action"] = json!("route");
        r["server"] = json!(server);
        dns_rules.push(r);
    };
    if let Some(h) = server_domain {
        dns_act(json!({"domain": [h]}), "local");
    }
    if matched.is_some() {
        // ADR 0005 item 4: an app routed through the proxy must also resolve through it, or its DNS leaks.
        // Path and name are separate rules because process_* fields AND.
        if !m.paths.is_empty() {
            dns_act(json!({"process_path": m.paths}), dns_matched);
        }
        if !m.names.is_empty() {
            dns_act(json!({"process_name": m.names}), dns_matched);
        }
        if !m.domain.is_empty() {
            dns_act(Value::Object(m.domain.clone()), dns_matched);
        }
        if !geosite_tags.is_empty() {
            dns_act(json!({"rule_set": geosite_tags}), dns_matched);
        }
    }
    let mut dns = json!({
        "servers": [dns_server(&opts.remote_dns, "remote", Some("proxy"))?, local],
        "final": dns_final,
    });
    if !dns_rules.is_empty() {
        dns["rules"] = json!(dns_rules);
    }
    // Without a v6 TUN address, AAAA answers lead apps to unreachable v6 routes and they hang.
    if matches!(opts.mode, ConnectMode::Tun) && !opts.tun_ipv6 {
        dns["strategy"] = json!("ipv4_only");
    }

    let mut cfg = json!({
        "log": {"level": "info", "timestamp": true, "output": opts.log_path},
        "dns": dns,
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": route,
        "experimental": {"clash_api": {
            "external_controller": format!("127.0.0.1:{}", opts.clash_api_port),
            "secret": opts.clash_api_secret,
        }},
    });
    match proxy {
        Proxy::Outbound(o) => cfg["outbounds"].as_array_mut().expect("array").insert(0, o),
        Proxy::Endpoint(e) => cfg["endpoints"] = json!([e]),
    }
    Ok(cfg)
}
