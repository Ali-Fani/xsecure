// SPDX-License-Identifier: GPL-2.0-or-later

//! Share-link exporter: canonical `scheme://...#name` or v2rayN `vmess://` base64 JSON.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Map, Value, json};

use crate::profile::{IkeV2AuthMethod, Profile, Protocol, Security, TlsFragment, Transport};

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
    let mut q: Vec<(String, String)> = Vec::new();
    match &profile.protocol {
        Protocol::Vless { uuid, flow, encryption, security, transport, mux, fragment } => {
            push_opt(&mut q, "flow", flow);
            push_opt(&mut q, "encryption", encryption);
            push_security(&mut q, security);
            push_transport(&mut q, transport);
            if *mux {
                q.push(("mux".into(), "1".into()));
            }
            if let Some(frag) = fragment {
                q.push(("fragment".into(), fmt_fragment(frag)));
            }
            build_url("vless", Some(&enc(uuid)), profile, &q)
        }
        Protocol::Vmess { uuid, alter_id, cipher, security, transport, mux, fragment } => {
            let mut m = Map::new();
            m.insert("v".into(), json!("2"));
            m.insert("ps".into(), json!(profile.name));
            m.insert("add".into(), json!(profile.server));
            m.insert("port".into(), json!(profile.port));
            m.insert("id".into(), json!(uuid));
            m.insert("aid".into(), json!(alter_id));
            m.insert("scy".into(), json!(cipher));
            match transport {
                Transport::Tcp => {
                    m.insert("net".into(), json!("tcp"));
                }
                Transport::Ws { path, host } => {
                    m.insert("net".into(), json!("ws"));
                    m.insert("path".into(), json!(path));
                    if let Some(h) = host {
                        m.insert("host".into(), json!(h));
                    }
                }
                Transport::Grpc { service_name } => {
                    m.insert("net".into(), json!("grpc"));
                    m.insert("path".into(), json!(service_name));
                }
                Transport::H2 { path, host } => {
                    m.insert("net".into(), json!("h2"));
                    m.insert("path".into(), json!(path));
                    if let Some(h) = host {
                        m.insert("host".into(), json!(h));
                    }
                }
                Transport::HttpUpgrade { path, host } => {
                    m.insert("net".into(), json!("httpupgrade"));
                    m.insert("path".into(), json!(path));
                    if let Some(h) = host {
                        m.insert("host".into(), json!(h));
                    }
                }
                Transport::Quic => {
                    m.insert("net".into(), json!("quic"));
                }
                Transport::Xhttp { path, host, mode, extra } => {
                    m.insert("net".into(), json!("xhttp"));
                    m.insert("path".into(), json!(path));
                    if let Some(h) = host {
                        m.insert("host".into(), json!(h));
                    }
                    if let Some(md) = mode {
                        m.insert("mode".into(), json!(md));
                    }
                    if let Some(ex) = extra {
                        m.insert("extra".into(), json!(ex.to_string()));
                    }
                }
            }
            match security {
                Security::None => {
                    m.insert("tls".into(), json!("none"));
                }
                Security::Tls { sni, alpn, fingerprint, insecure } => {
                    m.insert("tls".into(), json!("tls"));
                    if let Some(s) = sni {
                        m.insert("sni".into(), json!(s));
                    }
                    if !alpn.is_empty() {
                        m.insert("alpn".into(), json!(alpn.join(",")));
                    }
                    if let Some(fp) = fingerprint {
                        m.insert("fp".into(), json!(fp));
                    }
                    if *insecure {
                        m.insert("allowInsecure".into(), json!("1"));
                    }
                }
                Security::Reality { sni, public_key, short_id, fingerprint } => {
                    m.insert("tls".into(), json!("reality"));
                    m.insert("pbk".into(), json!(public_key));
                    for (key, value) in [("sni", sni), ("sid", short_id), ("fp", fingerprint)] {
                        if let Some(v) = value {
                            m.insert(key.into(), json!(v));
                        }
                    }
                }
            }
            if *mux {
                m.insert("mux".into(), json!("1"));
            }
            if let Some(frag) = fragment {
                m.insert("fragment".into(), json!(fmt_fragment(frag)));
            }
            let payload = serde_json::to_string(&Value::Object(m)).expect("valid JSON");
            format!("vmess://{}", STANDARD.encode(payload))
        }
        Protocol::Trojan { password, security, transport, mux, fragment } => {
            push_security(&mut q, security);
            push_transport(&mut q, transport);
            if *mux {
                q.push(("mux".into(), "1".into()));
            }
            if let Some(frag) = fragment {
                q.push(("fragment".into(), fmt_fragment(frag)));
            }
            build_url("trojan", Some(&enc(password)), profile, &q)
        }
        Protocol::Shadowsocks { method, password, plugin, plugin_opts, mux } => {
            let cred = STANDARD.encode(format!("{method}:{password}"));
            if let Some(pl) = plugin.as_deref().filter(|s| !s.is_empty()) {
                let full = match plugin_opts.as_deref().filter(|s| !s.is_empty()) {
                    Some(o) => format!("{pl};{o}"),
                    None => pl.to_string(),
                };
                q.push(("plugin".into(), full));
            }
            if *mux {
                q.push(("mux".into(), "1".into()));
            }
            build_url("ss", Some(&cred), profile, &q)
        }
        Protocol::Hysteria2 { password, sni, insecure, obfs_password } => {
            push_opt(&mut q, "sni", sni);
            if *insecure {
                q.push(("insecure".into(), "1".into()));
            }
            if let Some(obfs) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
                q.push(("obfs".into(), "salamander".into()));
                q.push(("obfs-password".into(), obfs.to_string()));
            }
            let auth = match password.split_once(':') {
                Some((u, p)) => format!("{}:{}", enc(u), enc(p)),
                None => enc(password),
            };
            build_url("hysteria2", Some(&auth), profile, &q)
        }
        Protocol::Hysteria { auth, up_mbps, down_mbps, obfs, sni, alpn, insecure } => {
            push_opt(&mut q, "auth", auth);
            q.push(("upmbps".into(), up_mbps.to_string()));
            q.push(("downmbps".into(), down_mbps.to_string()));
            push_opt(&mut q, "obfs", obfs);
            push_opt(&mut q, "sni", sni);
            if !alpn.is_empty() {
                q.push(("alpn".into(), alpn.join(",")));
            }
            if *insecure {
                q.push(("insecure".into(), "1".into()));
            }
            build_url("hysteria", None, profile, &q)
        }
        Protocol::Tuic { uuid, password, congestion_control, alpn, sni, insecure } => {
            push_opt(&mut q, "congestion_control", congestion_control);
            if !alpn.is_empty() {
                q.push(("alpn".into(), alpn.join(",")));
            }
            push_opt(&mut q, "sni", sni);
            if *insecure {
                q.push(("allow_insecure".into(), "1".into()));
            }
            let auth = format!("{}:{}", enc(uuid), enc(password));
            build_url("tuic", Some(&auth), profile, &q)
        }
        Protocol::WireGuard { private_key, peer_public_key, pre_shared_key, local_addresses, mtu, reserved } => {
            q.push(("publickey".into(), peer_public_key.clone()));
            push_opt(&mut q, "presharedkey", pre_shared_key);
            if !local_addresses.is_empty() {
                q.push(("address".into(), local_addresses.join(",")));
            }
            if let Some(m) = mtu {
                q.push(("mtu".into(), m.to_string()));
            }
            if let Some(r) = reserved {
                q.push(("reserved".into(), format!("{},{},{}", r[0], r[1], r[2])));
            }
            build_url("wireguard", Some(&enc(private_key)), profile, &q)
        }
        Protocol::Ssh { user, password, private_key } => {
            push_opt(&mut q, "privateKey", private_key);
            let auth = match password.as_deref().filter(|s| !s.is_empty()) {
                Some(pw) => format!("{}:{}", enc(user), enc(pw)),
                None => enc(user),
            };
            build_url("ssh", Some(&auth), profile, &q)
        }
        Protocol::AnyTls { password, security } => {
            push_security(&mut q, security);
            build_url("anytls", Some(&enc(password)), profile, &q)
        }
        Protocol::ShadowTls { version, password, security } => {
            q.push(("version".into(), version.to_string()));
            push_security(&mut q, security);
            let auth = password.as_deref().filter(|s| !s.is_empty()).map(enc);
            build_url("shadowtls", auth.as_deref(), profile, &q)
        }
        Protocol::Naive { username, password, quic, sni, insecure } => {
            push_opt(&mut q, "sni", sni);
            if *insecure {
                q.push(("insecure".into(), "1".into()));
            }
            let auth = userpass(username, password);
            let scheme = if *quic { "naive+quic" } else { "naive+https" };
            build_url(scheme, auth.as_deref(), profile, &q)
        }
        Protocol::Socks { username, password } => {
            let auth = userpass(username, password);
            build_url("socks5", auth.as_deref(), profile, &q)
        }
        Protocol::Http { username, password, tls } => {
            let auth = userpass(username, password);
            let scheme = match tls {
                Security::None => "http",
                Security::Tls { sni, alpn, fingerprint, insecure } => {
                    push_opt(&mut q, "sni", sni);
                    if !alpn.is_empty() {
                        q.push(("alpn".into(), alpn.join(",")));
                    }
                    push_opt(&mut q, "fp", fingerprint);
                    if *insecure {
                        q.push(("allowInsecure".into(), "1".into()));
                    }
                    "https"
                }
                Security::Reality { .. } => {
                    push_security(&mut q, tls);
                    "https"
                }
            };
            build_url(scheme, auth.as_deref(), profile, &q)
        }
        Protocol::Tor { bridges, transport } => {
            let mode = if bridges.is_empty() { "direct" } else { "bridges" };
            push_opt(&mut q, "transport", transport);
            for b in bridges {
                if !b.is_empty() {
                    q.push(("bridge".into(), b.clone()));
                }
            }
            build_hostless_url("tor", mode, profile, &q)
        }
        Protocol::Psiphon { region, sponsor_id, propagation_channel_id } => {
            let host = region.as_deref().filter(|r| !r.is_empty()).unwrap_or("auto");
            push_opt(&mut q, "sponsor", sponsor_id);
            push_opt(&mut q, "propagation", propagation_channel_id);
            build_hostless_url("psiphon", host, profile, &q)
        }
        Protocol::AmneziaWg { private_key, peer_public_key, pre_shared_key, local_addresses, mtu, awg } => {
            q.push(("publickey".into(), peer_public_key.clone()));
            push_opt(&mut q, "presharedkey", pre_shared_key);
            if !local_addresses.is_empty() {
                q.push(("address".into(), local_addresses.join(",")));
            }
            if let Some(m) = mtu {
                q.push(("mtu".into(), m.to_string()));
            }
            if !awg.dns.is_empty() {
                q.push(("dns".into(), awg.dns.join(",")));
            }
            for (k, v) in [
                ("jc", awg.jc),
                ("jmin", awg.jmin),
                ("jmax", awg.jmax),
                ("s1", awg.s1),
                ("s2", awg.s2),
            ] {
                if let Some(n) = v {
                    q.push((k.into(), n.to_string()));
                }
            }
            for (k, v) in [("h1", awg.h1), ("h2", awg.h2), ("h3", awg.h3), ("h4", awg.h4)] {
                if let Some(n) = v {
                    q.push((k.into(), n.to_string()));
                }
            }
            build_url("awg", Some(&enc(private_key)), profile, &q)
        }
        Protocol::OpenConnect { protocol, username, password, authgroup, servercert } => {
            q.push(("protocol".into(), protocol.as_str().into()));
            push_opt(&mut q, "authgroup", authgroup);
            push_opt(&mut q, "servercert", servercert);
            let auth = userpass(username, password);
            build_url("openconnect", auth.as_deref(), profile, &q)
        }
        Protocol::OpenVpn { .. } => {
            // A hostless link makes older importers reject it instead of dropping the config.
            format!("openvpn:///{}", URL_SAFE_NO_PAD.encode(json!(profile).to_string()))
        }
        Protocol::IkeV2 { username, password, remote_id, ca_cert_pem, auth_method } => {
            push_opt(&mut q, "remote_id", remote_id);
            push_opt(&mut q, "ca_cert", ca_cert_pem);
            if *auth_method != IkeV2AuthMethod::EapMschapv2 {
                q.push(("auth".into(), auth_method.as_str().into()));
            }
            let auth = userpass(username, password);
            build_url("ikev2", auth.as_deref(), profile, &q)
        }
    }
}
