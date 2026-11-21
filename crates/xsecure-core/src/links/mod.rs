// SPDX-License-Identifier: GPL-2.0-or-later

//! Share-link parsers (v2rayN / Xray / sing-box conventions).
//!
//! Input is untrusted subscription content: nothing here may panic.

use std::collections::HashMap;
use std::fmt;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use percent_encoding::percent_decode_str;
use url::Url;

use crate::profile::{Profile, Protocol, Security, Transport};

mod export;
mod vmess;
mod wireguard;

pub use export::to_link;
pub use wireguard::parse_wireguard_conf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    Empty,
    UnknownScheme(String),
    BadUrl(String),
    BadPort,
    Missing(&'static str),
    BadBase64,
    BadJson(String),
    BadValue(&'static str),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty link"),
            Self::UnknownScheme(s) => write!(f, "unknown link scheme: {s:?}"),
            Self::BadUrl(e) => write!(f, "malformed link: {e}"),
            Self::BadPort => write!(f, "port must be 1-65535"),
            Self::Missing(what) => write!(f, "missing {what}"),
            Self::BadBase64 => write!(f, "invalid base64"),
            Self::BadJson(e) => write!(f, "invalid JSON: {e}"),
            Self::BadValue(what) => write!(f, "invalid {what}"),
        }
    }
}

impl std::error::Error for LinkError {}

type Res<T> = Result<T, LinkError>;

// Standard and URL-safe alphabets, padded or not.
const STD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

fn b64_decode(s: &str) -> Res<String> {
    let s = s.trim();
    let bytes = STD.decode(s).or_else(|_| URL_SAFE.decode(s)).map_err(|_| LinkError::BadBase64)?;
    String::from_utf8(bytes).map_err(|_| LinkError::BadBase64)
}

fn pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.is_empty())
}

fn truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "true"))
}

fn list(v: Option<&str>) -> Vec<String> {
    v.map(|v| v.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect())
        .unwrap_or_default()
}

fn parse_port(s: &str) -> Res<u16> {
    match s.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(LinkError::BadPort),
    }
}

fn default_name(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

fn require(v: String, what: &'static str) -> Res<String> {
    if v.is_empty() { Err(LinkError::Missing(what)) } else { Ok(v) }
}

/// Parse one share link.
pub fn parse_link(s: &str) -> Result<Profile, LinkError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(LinkError::Empty);
    }
    let (scheme, rest) = s.split_once("://").ok_or_else(|| LinkError::UnknownScheme(s.chars().take(16).collect()))?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => vless(s),
        "vmess" => vmess::parse(rest),
        "trojan" => trojan(s),
        "ss" => shadowsocks(rest),
        "hysteria2" | "hy2" => hysteria2(s),
        "hysteria" => hysteria(s),
        "tuic" => tuic(s),
        "wireguard" | "wg" => wireguard_link(s),
        "ssh" => ssh(s),
        "anytls" => anytls(s),
        "shadowtls" => shadowtls(s),
        "naive+https" => naive(s, false),
        "naive+quic" => naive(s, true),
        "socks" | "socks5" => socks(s),
        "http" => http_proxy(s, false),
        "https" => http_proxy(s, true),
        other => Err(LinkError::UnknownScheme(other.chars().take(16).collect())),
    }
}

/// Parse newline-separated links, a base64 subscription body of them, or a WireGuard `.conf`.
pub fn parse_many(text: &str) -> (Vec<Profile>, Vec<LinkError>) {
    let trimmed = text.trim();
    if !trimmed.contains("://") {
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("[interface]") && lower.contains("[peer]") {
            return match parse_wireguard_conf(trimmed, "WireGuard") {
                Ok(p) => (vec![p], vec![]),
                Err(e) => (vec![], vec![e]),
            };
        }
    }
    let mut body = text.to_string();
    if !text.contains("://") {
        let squashed: String = text.split_whitespace().collect();
        if let Ok(decoded) = b64_decode(&squashed) {
            body = decoded;
        }
    }
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match parse_link(line) {
            Ok(p) => ok.push(p),
            Err(e) => bad.push(e),
        }
    }
    (ok, bad)
}

/// Generic `scheme://[user[:pass]@]host[:port]?query#name` pieces.
struct Parts {
    user: String,
    pass: Option<String>,
    host: String,
    port: u16,
    q: HashMap<String, String>,
    name: String,
}

impl Parts {
    fn parse(s: &str, default_port: Option<u16>) -> Res<Parts> {
        let url = Url::parse(s).map_err(|e| match e {
            url::ParseError::InvalidPort => LinkError::BadPort,
            e => LinkError::BadUrl(e.to_string()),
        })?;
        let host = url.host_str().unwrap_or("").trim_matches(['[', ']']).to_string();
        if host.is_empty() {
            return Err(LinkError::Missing("host"));
        }
        let port = match url.port().or(default_port) {
            Some(0) => return Err(LinkError::BadPort),
            Some(p) => p,
            None => return Err(LinkError::Missing("port")),
        };
        let name = non_empty(url.fragment().map(pct)).unwrap_or_else(|| default_name(&host, port));
        Ok(Parts {
            user: pct(url.username()),
            pass: url.password().map(pct),
            host,
            port,
            q: url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect(),
            name,
        })
    }

    fn q(&self, k: &str) -> Option<&str> {
        self.q.get(k).map(String::as_str).filter(|v| !v.is_empty())
    }

    fn qs(&self, k: &str) -> Option<String> {
        self.q(k).map(String::from)
    }

    fn profile(self, protocol: Protocol) -> Profile {
        Profile { name: self.name, server: self.host, port: self.port, protocol }
    }
}

fn transport(
    net: &str,
    path: Option<String>,
    host: Option<String>,
    service: Option<String>,
    mode: Option<String>,
) -> Res<Transport> {
    let path = || path.clone().unwrap_or_else(|| "/".into());
    Ok(match net {
        "" | "tcp" | "raw" => Transport::Tcp,
        "ws" => Transport::Ws { path: path(), host },
        "grpc" => Transport::Grpc { service_name: service.unwrap_or_default() },
        "h2" | "http" => Transport::H2 { path: path(), host },
        "httpupgrade" => Transport::HttpUpgrade { path: path(), host },
        "quic" => Transport::Quic,
        "xhttp" | "splithttp" => Transport::Xhttp { path: path(), host, mode },
        _ => return Err(LinkError::BadValue("transport type")),
    })
}

fn query_transport(p: &Parts) -> Res<Transport> {
    transport(p.q("type").unwrap_or("tcp"), p.qs("path"), p.qs("host"), p.qs("serviceName"), p.qs("mode"))
}

fn query_security(p: &Parts, default: &str) -> Res<Security> {
    match p.q("security").unwrap_or(default) {
        "none" => Ok(Security::None),
        "tls" => Ok(Security::Tls {
            sni: p.qs("sni"),
            alpn: list(p.q("alpn")),
            fingerprint: p.qs("fp"),
            insecure: truthy(p.q("allowInsecure").or(p.q("insecure"))),
        }),
        "reality" => Ok(Security::Reality {
            sni: p.qs("sni"),
            public_key: p.qs("pbk").ok_or(LinkError::Missing("reality public key"))?,
            short_id: p.qs("sid"),
            fingerprint: p.qs("fp"),
        }),
        _ => Err(LinkError::BadValue("security")),
    }
}

fn vless(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let uuid = require(p.user.clone(), "uuid")?;
    let (flow, security, transport, mux) =
        (p.qs("flow"), query_security(&p, "none")?, query_transport(&p)?, truthy(p.q("mux")));
    Ok(p.profile(Protocol::Vless { uuid, flow, security, transport, mux }))
}

fn trojan(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let password = require(p.user.clone(), "password")?;
    let (security, transport, mux) = (query_security(&p, "tls")?, query_transport(&p)?, truthy(p.q("mux")));
    Ok(p.profile(Protocol::Trojan { password, security, transport, mux }))
}

fn hysteria2(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    // hy2://user:pass@ is also seen; the server expects "user:pass" as the password.
    let password = match &p.pass {
        Some(pw) => format!("{}:{pw}", p.user),
        None => p.user.clone(),
    };
    let password = require(password, "password")?;
    let obfs_password = match p.q("obfs") {
        None => None,
        Some("salamander") => Some(p.qs("obfs-password").ok_or(LinkError::Missing("obfs-password"))?),
        Some(_) => return Err(LinkError::BadValue("obfs type")),
    };
    let (sni, insecure) = (p.qs("sni"), truthy(p.q("insecure")));
    Ok(p.profile(Protocol::Hysteria2 { password, sni, insecure, obfs_password }))
}

fn hysteria(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let parse_mbps = |k: &str, default: u32| -> Res<u32> {
        match p.q(k) {
            None => Ok(default),
            Some(v) => v
                .parse::<u32>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or(LinkError::BadValue("bandwidth")),
        }
    };
    let auth = p.qs("auth").or_else(|| non_empty(Some(p.user.clone())));
    let up_mbps = parse_mbps("upmbps", 50)?;
    let down_mbps = parse_mbps("downmbps", 100)?;
    let obfs = p.qs("obfsParam").or_else(|| p.qs("obfs"));
    let sni = p.qs("sni").or_else(|| p.qs("peer"));
    let alpn = list(p.q("alpn"));
    let insecure = truthy(p.q("insecure").or(p.q("allowInsecure")));
    Ok(p.profile(Protocol::Hysteria { auth, up_mbps, down_mbps, obfs, sni, alpn, insecure }))
}

fn tuic(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let uuid = require(p.user.clone(), "uuid")?;
    let password = require(p.pass.clone().unwrap_or_default(), "password")?;
    let alpn = list(p.q("alpn"));
    let (congestion_control, sni) = (p.qs("congestion_control"), p.qs("sni"));
    let insecure = truthy(p.q("allow_insecure").or(p.q("insecure")));
    Ok(p.profile(Protocol::Tuic { uuid, password, congestion_control, alpn, sni, insecure }))
}

fn wireguard_link(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let private_key = require(p.user.clone(), "private key")?;
    // '+' in base64 keys arrives as a space after query decoding.
    let key = |k: &str| p.q(k).map(|v| v.replace(' ', "+"));
    let peer_public_key = key("publickey").ok_or(LinkError::Missing("peer public key"))?;
    let reserved = match p.q("reserved") {
        None => None,
        Some(r) => {
            let b: Vec<u8> = r
                .split(',')
                .map(|x| x.trim().parse())
                .collect::<Result<_, _>>()
                .map_err(|_| LinkError::BadValue("reserved"))?;
            Some(<[u8; 3]>::try_from(b).map_err(|_| LinkError::BadValue("reserved"))?)
        }
    };
    let mtu = p.q("mtu").map(|m| m.parse::<u16>().map_err(|_| LinkError::BadValue("mtu"))).transpose()?;
    let (pre_shared_key, local_addresses) = (key("presharedkey"), list(p.q("address")));
    Ok(p.profile(Protocol::WireGuard { private_key, peer_public_key, pre_shared_key, local_addresses, mtu, reserved }))
}

fn ssh(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, Some(22))?;
    let user = require(p.user.clone(), "user")?;
    let (password, private_key) = (non_empty(p.pass.clone()), p.qs("privateKey"));
    Ok(p.profile(Protocol::Ssh { user, password, private_key }))
}

fn anytls(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let password = require(p.user.clone(), "password")?;
    let security = query_security(&p, "tls")?;
    Ok(p.profile(Protocol::AnyTls { password, security }))
}

fn shadowtls(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let version = match p.q("version") {
        None => 3,
        Some(v) => match v.parse::<u8>() {
            Ok(n @ 1..=3) => n,
            _ => return Err(LinkError::BadValue("shadowtls version")),
        },
    };
    let password = non_empty(Some(p.user.clone()));
    if version >= 2 && password.is_none() {
        return Err(LinkError::Missing("password"));
    }
    let security = query_security(&p, "tls")?;
    Ok(p.profile(Protocol::ShadowTls { version, password, security }))
}

fn naive(s: &str, quic: bool) -> Res<Profile> {
    let p = Parts::parse(s, Some(443))?;
    let username = non_empty(Some(p.user.clone()));
    let password = non_empty(p.pass.clone());
    let sni = p.qs("sni");
    let insecure = truthy(p.q("insecure").or(p.q("allowInsecure")));
    Ok(p.profile(Protocol::Naive { username, password, quic, sni, insecure }))
}

fn socks(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let (username, password) = if p.pass.is_none() && !p.user.is_empty() {
        if let Ok(decoded) = b64_decode(&p.user)
            && let Some((u, pw)) = decoded.split_once(':')
        {
            (non_empty(Some(u.to_string())), non_empty(Some(pw.to_string())))
        } else {
            (non_empty(Some(p.user.clone())), None)
        }
    } else {
        (non_empty(Some(p.user.clone())), non_empty(p.pass.clone()))
    };
    Ok(p.profile(Protocol::Socks { username, password }))
}

fn http_proxy(s: &str, https: bool) -> Res<Profile> {
    let p = Parts::parse(s, Some(if https { 443 } else { 80 }))?;
    let username = non_empty(Some(p.user.clone()));
    let password = non_empty(p.pass.clone());
    let tls = query_security(&p, if https { "tls" } else { "none" })?;
    Ok(p.profile(Protocol::Http { username, password, tls }))
}

/// `[v6]:port` or `host:port`.
fn host_port(hp: &str) -> Res<(String, u16)> {
    let (host, port) = if let Some(r) = hp.strip_prefix('[') {
        let (h, rest) = r.split_once(']').ok_or(LinkError::BadValue("host"))?;
        (h, rest.strip_prefix(':').ok_or(LinkError::Missing("port"))?)
    } else {
        hp.rsplit_once(':').ok_or(LinkError::Missing("port"))?
    };
    Ok((require(pct(host), "host")?, parse_port(port)?))
}

/// SIP002 (`base64(method:pass)@host:port` or plain userinfo) and the legacy
/// `base64(method:pass@host:port)` form. `rest` is everything after `ss://`.
fn shadowsocks(rest: &str) -> Res<Profile> {
    let (rest, frag) = rest.split_once('#').map_or((rest, None), |(a, b)| (a, Some(b)));
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let main = main.trim_end_matches('/');
    let (cred, hp) = match main.rsplit_once('@') {
        Some((user, hp)) => {
            let user = pct(user);
            (if user.contains(':') { user } else { b64_decode(&user)? }, hp.to_string())
        }
        None => {
            let d = b64_decode(&pct(main))?;
            let (c, h) = d.rsplit_once('@').ok_or(LinkError::Missing("host"))?;
            (c.to_string(), h.to_string())
        }
    };
    let (method, password) = cred.split_once(':').ok_or(LinkError::Missing("password"))?;
    let (method, password) = (require(method.into(), "method")?, require(password.into(), "password")?);
    let (server, port) = host_port(&hp)?;
    let pairs: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let plugin_val = pairs.get("plugin").map(String::as_str);
    let (plugin, plugin_opts) = match plugin_val.filter(|v| !v.is_empty()) {
        None => (None, None),
        Some(v) => match v.split_once(';') {
            Some((n, o)) => (non_empty(Some(n.into())), non_empty(Some(o.into()))),
            None => (Some(v.to_string()), None),
        },
    };
    let mux = truthy(pairs.get("mux").map(String::as_str));
    let name = non_empty(frag.map(pct)).unwrap_or_else(|| default_name(&server, port));
    Ok(Profile { name, server, port, protocol: Protocol::Shadowsocks { method, password, plugin, plugin_opts, mux } })
}
