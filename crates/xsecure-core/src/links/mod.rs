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

use crate::profile::{Profile, Protocol, Security, TlsFragment, Transport};
use crate::protocols::{LinkInput, by_scheme, driver};

pub(crate) mod amnezia;
pub(crate) mod export;
pub(crate) mod openvpn;
pub(crate) mod tor;
pub(crate) mod vmess;
mod wireguard;
mod xray;

pub use export::to_link;
pub use openvpn::{openvpn_endpoint, parse_openvpn_conf};
pub use wireguard::{decode_wireguard_bytes, encode_wireguard_bytes, parse_wireguard_conf};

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

/// Decode canonical, padded standard base64 from an external data format.
pub fn decode_standard_base64(s: &str) -> Res<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| LinkError::BadBase64)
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
    let scheme = scheme.to_ascii_lowercase();
    let codec = by_scheme(&scheme).ok_or_else(|| LinkError::UnknownScheme(scheme.chars().take(16).collect()))?;
    codec.parse(LinkInput { scheme: &scheme, full: s, rest })
}

/// Checks a hand-edited profile as strictly as an imported one, so editing cannot smuggle in
/// anything an import would reject.
pub fn validate_edit(profile: &Profile) -> Result<Profile, LinkError> {
    driver(&profile.protocol).check_edit(profile)
}

/// Parse newline-separated links, a base64 subscription body of them, a WireGuard `.conf`,
/// Xray JSON configurations, an OpenVPN `.ovpn`, or multi-line Tor bridge lines.
pub fn parse_many(text: &str) -> (Vec<Profile>, Vec<LinkError>) {
    let trimmed = text.trim().trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') || trimmed.strip_prefix('[').is_some_and(|s| s.trim_start().starts_with('{')) {
        return xray::parse(trimmed);
    }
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
