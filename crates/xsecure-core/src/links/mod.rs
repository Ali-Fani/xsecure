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

use crate::profile::{IkeV2AuthMethod, OpenVpnProto, Profile, Protocol, Security, TlsFragment, Transport};

pub(crate) mod amnezia;
pub(crate) mod export;
pub(crate) mod openvpn;
pub(crate) mod tor;
pub(crate) mod vmess;
mod wireguard;

pub use export::to_link;
pub use openvpn::{openvpn_endpoint, parse_openvpn_conf};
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
    /// OpenVPN directive (or inline tag) not on the allowlist; holds the name only, never its value.
    DisallowedDirective(String),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty link"),
            // Pasted text and parser messages can contain credentials, so neither is repeated.
            Self::UnknownScheme(_) => write!(f, "unknown link scheme"),
            Self::BadUrl(e) => write!(f, "malformed link: {e}"),
            Self::BadPort => write!(f, "port must be 1-65535"),
            Self::Missing(what) => write!(f, "missing {what}"),
            Self::BadBase64 => write!(f, "invalid base64"),
            Self::BadJson(_) => write!(f, "invalid JSON"),
            Self::BadValue(what) => write!(f, "invalid {what}"),
            Self::DisallowedDirective(name) => fmt_disallowed_directive(name, f),
        }
    }
}

impl std::error::Error for LinkError {}

/// Real OpenVPN options that xsecure refuses. Any other "directive" may be a stray line of the
/// file, such as a password, so its name is not shown.
const REFUSED_DIRECTIVES: &[&str] = &[
    "askpass", "auth-user-pass", "auth-user-pass-verify", "ca", "cd", "cert", "chroot", "client-connect",
    "client-disconnect", "config", "connection", "crl-verify", "daemon", "dev-node", "dh", "down", "down-pre", "engine",
    "extra-certs", "http-proxy", "http-proxy-user-pass", "ipchange", "iproute", "key", "learn-address", "log",
    "log-append", "management", "pkcs12", "plugin", "providers", "route-pre-down", "route-up", "script-security",
    "secret", "server", "setenv", "socks-proxy", "status", "tls-auth", "tls-crypt", "tls-crypt-v2", "tls-verify", "up",
    "up-delay", "up-restart", "writepid",
];

pub(crate) fn fmt_disallowed_directive(name: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if REFUSED_DIRECTIVES.contains(&name) {
        write!(f, "openvpn directive not allowed: {name:?}")
    } else {
        write!(f, "the openvpn file has a line that is not a supported directive")
    }
}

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

pub(crate) fn b64_decode(s: &str) -> Res<String> {
    let s = s.trim();
    let bytes = STD.decode(s).or_else(|_| URL_SAFE.decode(s)).map_err(|_| LinkError::BadBase64)?;
    String::from_utf8(bytes).map_err(|_| LinkError::BadBase64)
}

pub(crate) fn pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

pub(crate) fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.is_empty())
}

pub(crate) fn truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "true"))
}

pub(crate) fn list(v: Option<&str>) -> Vec<String> {
    v.map(|v| v.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect())
        .unwrap_or_default()
}

pub(crate) fn parse_port(s: &str) -> Res<u16> {
    match s.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(LinkError::BadPort),
    }
}

pub(crate) fn default_name(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

pub(crate) fn require(v: String, what: &'static str) -> Res<String> {
    if v.is_empty() { Err(LinkError::Missing(what)) } else { Ok(v) }
}

/// Parse one share link (or a single Tor bridge line).
pub fn parse_link(s: &str) -> Result<Profile, LinkError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(LinkError::Empty);
    }
    if !s.contains("://") && tor::is_raw_bridge_line(s) {
        return tor::parse_raw_bridge_line(s);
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
        "tor" => tor::parse_tor_url(s),
        "psiphon" => psiphon(s),
        "awg" => amnezia::parse_awg_link(s),
        "vpn" => amnezia::parse_vpn_link(rest),
        "openconnect" => amnezia::parse_openconnect_link(s),
        "openvpn" => match rest.strip_prefix('/') {
            Some(payload) => openvpn::parse_exported_profile(payload),
            None => openvpn_link(s),
        },
        "ikev2" => ikev2_link(s),
        other => Err(LinkError::UnknownScheme(other.chars().take(16).collect())),
    }
}

/// Checks a hand-edited profile as strictly as an imported one, so editing cannot smuggle in
/// anything an import would reject.
pub fn validate_edit(profile: &Profile) -> Result<Profile, LinkError> {
    let name = profile.name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(LinkError::BadValue("name"));
    }
    if profile.server.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(LinkError::BadValue("server"));
    }
    if let Protocol::OpenVpn { ovpn_config, username, password, .. } = &profile.protocol {
        // Derive the address and transport from the edited config so they cannot drift apart.
        let mut saved = parse_openvpn_conf(ovpn_config, name)?;
        if let Protocol::OpenVpn { username: u, password: p, .. } = &mut saved.protocol {
            *u = u.take().or_else(|| username.clone());
            *p = p.take().or_else(|| password.clone());
        }
        openvpn_endpoint(&saved, "proxy").map_err(|_| LinkError::BadValue("openvpn config"))?;
        return Ok(saved);
    }
    // Every other protocol survives a trip through its share link; what the parser refuses or
    // changes is not a value an import could have produced.
    if parse_link(&to_link(profile))? != *profile {
        return Err(LinkError::BadValue("server settings"));
    }
    Ok(profile.clone())
}

/// Parse newline-separated links, a base64 subscription body of them, a WireGuard `.conf`,
/// an OpenVPN `.ovpn`, or multi-line Tor bridge lines.
pub fn parse_many(text: &str) -> (Vec<Profile>, Vec<LinkError>) {
    let trimmed = text.trim();
    // A config file may mention URLs in comments; only a line that is itself a link makes this a link list.
    let has_link = trimmed.lines().map(str::trim).any(|l| {
        l.split_once("://").is_some_and(|(scheme, _)| {
            !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        })
    });
    if !has_link {
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("[interface]") && lower.contains("[peer]") {
            return match parse_wireguard_conf(trimmed, "WireGuard") {
                Ok(p) => (vec![p], vec![]),
                Err(e) => (vec![], vec![e]),
            };
        }
        let is_ovpn = lower.contains("dev tun")
            || lower.contains("dev tap")
            || (lower.contains("client") && (lower.contains("remote ") || lower.contains("<ca>")))
            || (lower.contains("<ca>") && lower.contains("</ca>"));
        if is_ovpn {
            return match parse_openvpn_conf(trimmed, "OpenVPN") {
                Ok(p) => (vec![p], vec![]),
                Err(e) => (vec![], vec![e]),
            };
        }
    }
    let mut body = text.to_string();
    if !text.contains("://") && !text.lines().any(tor::is_raw_bridge_line) {
        let squashed: String = text.split_whitespace().collect();
        if let Ok(decoded) = b64_decode(&squashed) {
            body = decoded;
        }
    }
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    let mut raw_bridges: Vec<String> = Vec::new();
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !line.contains("://") && tor::is_raw_bridge_line(line) {
            match tor::normalize_bridge_line(line) {
                Ok(b) => raw_bridges.push(b),
                Err(e) => bad.push(e),
            }
            continue;
        }
        match parse_link(line) {
            Ok(p) => ok.push(p),
            Err(e) => bad.push(e),
        }
    }
    if !raw_bridges.is_empty() {
        ok.push(tor::combine_bridge_lines(&raw_bridges));
    }
    (ok, bad)
}

/// Generic `scheme://[user[:pass]@]host[:port]?query#name` pieces.
pub(crate) struct Parts {
    pub(crate) user: String,
    pub(crate) pass: Option<String>,
    pub(crate) host: String,
    pub(crate) port: u16,
    q: HashMap<String, String>,
    pub(crate) name: String,
}

impl Parts {
    pub(crate) fn parse(s: &str, default_port: Option<u16>) -> Res<Parts> {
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

    pub(crate) fn q(&self, k: &str) -> Option<&str> {
        self.q.get(k).map(String::as_str).filter(|v| !v.is_empty())
    }

    pub(crate) fn qs(&self, k: &str) -> Option<String> {
        self.q(k).map(String::from)
    }

    pub(crate) fn profile(self, protocol: Protocol) -> Profile {
        Profile { name: self.name, server: self.host, port: self.port, protocol }
    }
}

pub(crate) fn transport(
    net: &str,
    path: Option<String>,
    host: Option<String>,
    service: Option<String>,
    mode: Option<String>,
    extra: Option<&str>,
) -> Res<Transport> {
    let path = || path.clone().unwrap_or_else(|| "/".into());
    Ok(match net {
        "" | "tcp" | "raw" => Transport::Tcp,
        "ws" => Transport::Ws { path: path(), host },
        "grpc" => Transport::Grpc { service_name: service.unwrap_or_default() },
        "h2" | "http" => Transport::H2 { path: path(), host },
        "httpupgrade" => Transport::HttpUpgrade { path: path(), host },
        "quic" => Transport::Quic,
        "xhttp" | "splithttp" => {
            let extra = match extra.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => {
                    let val: serde_json::Value =
                        serde_json::from_str(raw).map_err(|_| LinkError::BadValue("xhttp extra"))?;
                    if !val.is_object() {
                        return Err(LinkError::BadValue("xhttp extra"));
                    }
                    Some(val)
                }
                None => None,
            };
            Transport::Xhttp { path: path(), host, mode, extra }
        }
        _ => return Err(LinkError::BadValue("transport type")),
    })
}

pub(crate) fn query_transport(p: &Parts) -> Res<Transport> {
    transport(p.q("type").unwrap_or("tcp"), p.qs("path"), p.qs("host"), p.qs("serviceName"), p.qs("mode"), p.q("extra"))
}

pub(crate) fn query_security(p: &Parts, default: &str) -> Res<Security> {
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

pub(crate) fn parse_fragment(raw: Option<&str>) -> Res<Option<TlsFragment>> {
    let Some(raw_untrimmed) = raw else {
        return Ok(None);
    };
    if raw_untrimmed.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"' | '\'')) {
        return Err(LinkError::BadValue("fragment"));
    }
    let raw = raw_untrimmed.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.trim().is_empty()) {
        return Err(LinkError::BadValue("fragment"));
    }
    Ok(Some(TlsFragment {
        packets: parts[0].trim().to_string(),
        length: parts[1].trim().to_string(),
        interval: parts[2].trim().to_string(),
    }))
}

pub(crate) fn vless(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let uuid = require(p.user.clone(), "uuid")?;
    let encryption = match p.qs("encryption") {
        Some(raw) => {
            if raw.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0')) {
                return Err(LinkError::BadValue("encryption"));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let (flow, security, transport, mux, fragment) = (
        p.qs("flow"),
        query_security(&p, "none")?,
        query_transport(&p)?,
        truthy(p.q("mux")),
        parse_fragment(p.q("fragment"))?,
    );
    Ok(p.profile(Protocol::Vless { uuid, flow, encryption, security, transport, mux, fragment }))
}

pub(crate) fn trojan(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let password = require(p.user.clone(), "password")?;
    let (security, transport, mux, fragment) = (
        query_security(&p, "tls")?,
        query_transport(&p)?,
        truthy(p.q("mux")),
        parse_fragment(p.q("fragment"))?,
    );
    Ok(p.profile(Protocol::Trojan { password, security, transport, mux, fragment }))
}

pub(crate) fn hysteria2(s: &str) -> Res<Profile> {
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

pub(crate) fn hysteria(s: &str) -> Res<Profile> {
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

pub(crate) fn tuic(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let uuid = require(p.user.clone(), "uuid")?;
    let password = require(p.pass.clone().unwrap_or_default(), "password")?;
    let alpn = list(p.q("alpn"));
    let (congestion_control, sni) = (p.qs("congestion_control"), p.qs("sni"));
    let insecure = truthy(p.q("allow_insecure").or(p.q("insecure")));
    Ok(p.profile(Protocol::Tuic { uuid, password, congestion_control, alpn, sni, insecure }))
}

pub(crate) fn wireguard_link(s: &str) -> Res<Profile> {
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

pub(crate) fn ssh(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, Some(22))?;
    let user = require(p.user.clone(), "user")?;
    let (password, private_key) = (non_empty(p.pass.clone()), p.qs("privateKey"));
    Ok(p.profile(Protocol::Ssh { user, password, private_key }))
}

pub(crate) fn anytls(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let password = require(p.user.clone(), "password")?;
    let security = query_security(&p, "tls")?;
    Ok(p.profile(Protocol::AnyTls { password, security }))
}

pub(crate) fn shadowtls(s: &str) -> Res<Profile> {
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

pub(crate) fn naive(s: &str, quic: bool) -> Res<Profile> {
    let p = Parts::parse(s, Some(443))?;
    let username = non_empty(Some(p.user.clone()));
    let password = non_empty(p.pass.clone());
    let sni = p.qs("sni");
    let insecure = truthy(p.q("insecure").or(p.q("allowInsecure")));
    Ok(p.profile(Protocol::Naive { username, password, quic, sni, insecure }))
}

pub(crate) fn socks(s: &str) -> Res<Profile> {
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

pub(crate) fn http_proxy(s: &str, https: bool) -> Res<Profile> {
    let p = Parts::parse(s, Some(if https { 443 } else { 80 }))?;
    let username = non_empty(Some(p.user.clone()));
    let password = non_empty(p.pass.clone());
    let tls = query_security(&p, if https { "tls" } else { "none" })?;
    Ok(p.profile(Protocol::Http { username, password, tls }))
}

pub(crate) fn openvpn_link(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, Some(1194))?;
    let username = non_empty(Some(p.user.clone()));
    let password = non_empty(p.pass.clone());
    let proto = match p.q("proto").unwrap_or("udp").to_ascii_lowercase().as_str() {
        "tcp" | "tcp4" | "tcp6" => OpenVpnProto::Tcp,
        _ => OpenVpnProto::Udp,
    };
    let prefer_dco = !matches!(p.q("dco"), Some("0" | "false"));
    let minimal_config = format!(
        "client\ndev tun\nproto {}\nremote {} {}\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n",
        proto.as_str(),
        p.host,
        p.port,
    );
    Ok(p.profile(Protocol::OpenVpn {
        proto,
        ovpn_config: minimal_config,
        username,
        password,
        prefer_dco,
    }))
}

pub(crate) fn ikev2_link(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, Some(500))?;
    let username = non_empty(Some(p.user.clone()));
    let password = non_empty(p.pass.clone());
    let remote_id = p.qs("remote_id").or_else(|| p.qs("remoteid")).or_else(|| p.qs("id"));
    let ca_cert_pem = p.qs("ca_cert_pem").or_else(|| p.qs("ca_cert")).or_else(|| p.qs("ca"));
    let auth_str = p.q("auth").unwrap_or("eap-mschapv2");
    let auth_method = auth_str.parse::<IkeV2AuthMethod>().map_err(|_| LinkError::BadValue("auth method"))?;
    Ok(p.profile(Protocol::IkeV2 {
        username,
        password,
        remote_id,
        ca_cert_pem,
        auth_method,
    }))
}

pub(crate) fn validate_clean_field(s: &str, what: &'static str) -> Res<String> {
    if s.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"' | '\'')) {
        return Err(LinkError::BadValue(what));
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(LinkError::BadValue(what));
    }
    Ok(trimmed.to_string())
}

fn parse_psiphon_region(raw: &str) -> Res<Option<String>> {
    let r = raw.trim();
    if r.is_empty() || r.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    if r.len() == 2 && r.bytes().all(|b| b.is_ascii_uppercase()) {
        Ok(Some(r.to_string()))
    } else {
        Err(LinkError::BadValue("psiphon region"))
    }
}

pub(crate) fn psiphon(s: &str) -> Res<Profile> {
    let url = Url::parse(s).map_err(|e| LinkError::BadUrl(e.to_string()))?;
    let q: HashMap<String, String> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();

    let host_region = match url.host_str() {
        None | Some("") | Some("auto") | Some("psiphon.local") => None,
        Some(h) => parse_psiphon_region(h)?,
    };
    let region = match q.get("region").map(String::as_str) {
        Some(r) => parse_psiphon_region(r)?,
        None => host_region,
    };

    let sponsor_id = match q.get("sponsor").or_else(|| q.get("sponsor_id")).map(String::as_str).filter(|v| !v.is_empty()) {
        Some(v) => Some(validate_clean_field(v, "psiphon sponsor")?),
        None => None,
    };
    let propagation_channel_id = match q
        .get("propagation")
        .or_else(|| q.get("propagation_channel_id"))
        .map(String::as_str)
        .filter(|v| !v.is_empty())
    {
        Some(v) => Some(validate_clean_field(v, "psiphon propagation")?),
        None => None,
    };

    let name = non_empty(url.fragment().map(pct)).unwrap_or_else(|| match &region {
        Some(r) => format!("Psiphon ({r})"),
        None => "Psiphon".to_string(),
    });

    Ok(Profile {
        name,
        server: "psiphon.local".to_string(),
        port: 1080,
        protocol: Protocol::Psiphon { region, sponsor_id, propagation_channel_id },
    })
}

/// `[v6]:port` or `host:port`.
pub(crate) fn host_port(hp: &str) -> Res<(String, u16)> {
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
pub(crate) fn shadowsocks(rest: &str) -> Res<Profile> {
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

#[cfg(test)]
mod reality_export_tests {
    use super::*;
    use crate::profile::{Profile, Protocol, Security, Transport};

    #[test]
    fn vmess_and_http_reality_survive_export() {
        let reality = Security::Reality {
            sni: Some("example.test".into()),
            public_key: "synthetic-public-key".into(),
            short_id: Some("0a1b".into()),
            fingerprint: Some("chrome".into()),
        };
        let protocols = [
            Protocol::Vmess {
                uuid: "00000000-0000-0000-0000-000000000000".into(),
                alter_id: 0,
                cipher: "auto".into(),
                security: reality.clone(),
                transport: Transport::Tcp,
                mux: false,
                fragment: None,
            },
            Protocol::Http { username: Some("u".into()), password: Some("p".into()), tls: reality },
        ];
        for protocol in protocols {
            let profile = Profile { name: "r".into(), server: "198.51.100.1".into(), port: 443, protocol };
            assert_eq!(parse_link(&to_link(&profile)).unwrap(), profile);
        }
    }
}
