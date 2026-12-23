// SPDX-License-Identifier: GPL-2.0-or-later

//! Share-link exporter: canonical `scheme://...#name` or v2rayN `vmess://` base64 JSON.

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use crate::profile::{Profile, Security, TlsFragment, Transport};
use crate::protocols::driver;

// Encode everything outside RFC 3986 unreserved characters for userinfo / query / fragments.
const PART: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub(crate) fn enc(s: &str) -> String {
    utf8_percent_encode(s, PART).to_string()
}

pub(crate) fn fmt_host(server: &str) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_string()
    }
}

pub(crate) fn push_opt(q: &mut Vec<(String, String)>, key: &str, val: &Option<String>) {
    if let Some(v) = val.as_deref().filter(|s| !s.is_empty()) {
        q.push((key.into(), v.to_string()));
    }
}

pub(crate) fn push_security(q: &mut Vec<(String, String)>, sec: &Security) {
    match sec {
        Security::None => q.push(("security".into(), "none".into())),
        Security::Tls { sni, alpn, fingerprint, insecure } => {
            q.push(("security".into(), "tls".into()));
            push_opt(q, "sni", sni);
            if !alpn.is_empty() {
                q.push(("alpn".into(), alpn.join(",")));
            }
            push_opt(q, "fp", fingerprint);
            if *insecure {
                q.push(("allowInsecure".into(), "1".into()));
            }
        }
        Security::Reality { sni, public_key, short_id, fingerprint } => {
            q.push(("security".into(), "reality".into()));
            push_opt(q, "sni", sni);
            q.push(("pbk".into(), public_key.clone()));
            push_opt(q, "sid", short_id);
            push_opt(q, "fp", fingerprint);
        }
    }
}

pub(crate) fn push_transport(q: &mut Vec<(String, String)>, tr: &Transport) {
    match tr {
        Transport::Tcp => q.push(("type".into(), "tcp".into())),
        Transport::Ws { path, host } => {
            q.push(("type".into(), "ws".into()));
            q.push(("path".into(), path.clone()));
            push_opt(q, "host", host);
        }
        Transport::Grpc { service_name } => {
            q.push(("type".into(), "grpc".into()));
            q.push(("serviceName".into(), service_name.clone()));
        }
        Transport::H2 { path, host } => {
            q.push(("type".into(), "h2".into()));
            q.push(("path".into(), path.clone()));
            push_opt(q, "host", host);
        }
        Transport::HttpUpgrade { path, host } => {
            q.push(("type".into(), "httpupgrade".into()));
            q.push(("path".into(), path.clone()));
            push_opt(q, "host", host);
        }
        Transport::Quic => q.push(("type".into(), "quic".into())),
        Transport::Xhttp { path, host, mode, extra } => {
            q.push(("type".into(), "xhttp".into()));
            q.push(("path".into(), path.clone()));
            push_opt(q, "host", host);
            push_opt(q, "mode", mode);
            if let Some(ex) = extra {
                q.push(("extra".into(), ex.to_string()));
            }
        }
    }
}

pub(crate) fn build_url(scheme: &str, auth: Option<&str>, profile: &Profile, q: &[(String, String)]) -> String {
    let mut s = format!("{scheme}://");
    if let Some(a) = auth.filter(|a| !a.is_empty()) {
        s.push_str(a);
        s.push('@');
    }
    s.push_str(&fmt_host(&profile.server));
    s.push(':');
    s.push_str(&profile.port.to_string());
    if !q.is_empty() {
        s.push('?');
        for (i, (k, v)) in q.iter().enumerate() {
            if i > 0 {
                s.push('&');
            }
            s.push_str(&enc(k));
            s.push('=');
            s.push_str(&enc(v));
        }
    }
    if !profile.name.is_empty() {
        s.push('#');
        s.push_str(&enc(&profile.name));
    }
    s
}

pub(crate) fn userpass(u: &Option<String>, p: &Option<String>) -> Option<String> {
    match (u.as_deref().filter(|s| !s.is_empty()), p.as_deref().filter(|s| !s.is_empty())) {
        (Some(u), Some(p)) => Some(format!("{}:{}", enc(u), enc(p))),
        (Some(u), None) => Some(enc(u)),
        (None, Some(p)) => Some(format!(":{}", enc(p))),
        (None, None) => None,
    }
}

pub(crate) fn fmt_fragment(frag: &TlsFragment) -> String {
    format!("{},{},{}", frag.packets, frag.length, frag.interval)
}

pub(crate) fn build_hostless_url(scheme: &str, host: &str, profile: &Profile, q: &[(String, String)]) -> String {
    let mut s = format!("{scheme}://{host}");
    if !q.is_empty() {
        s.push('?');
        for (i, (k, v)) in q.iter().enumerate() {
            if i > 0 {
                s.push('&');
            }
            s.push_str(&enc(k));
            s.push('=');
            s.push_str(&enc(v));
        }
    }
    if !profile.name.is_empty() {
        s.push('#');
        s.push_str(&enc(&profile.name));
    }
    s
}

/// Serialize a `Profile` into its canonical share-link representation.
pub fn to_link(profile: &Profile) -> String {
    driver(&profile.protocol).export(profile)
}
