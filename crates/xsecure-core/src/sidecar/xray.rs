// SPDX-License-Identifier: GPL-2.0-or-later

//! Xray-core JSON config builder for XHTTP and TLS fragment profiles.

use serde_json::{Map, Value, json};

use super::{SidecarConfigError, SidecarFiles, require_non_empty};
use crate::profile::{Profile, Protocol, Security, TlsFragment, Transport};
use crate::protocol::{EngineKind, SidecarKind};

fn stream_settings(
    transport: &Transport,
    security: &Security,
    fragment: Option<&TlsFragment>,
) -> Result<Value, SidecarConfigError> {
    let mut ss = Map::new();
    match transport {
        Transport::Tcp => {
            ss.insert("network".into(), json!("raw"));
        }
        Transport::Ws { path, host } => {
            ss.insert("network".into(), json!("ws"));
            let mut ws = json!({"path": path});
            if let Some(h) = host.as_deref().filter(|h| !h.is_empty()) {
                ws["headers"] = json!({"Host": h});
            }
            ss.insert("wsSettings".into(), ws);
        }
        Transport::Grpc { service_name } => {
            ss.insert("network".into(), json!("grpc"));
            ss.insert("grpcSettings".into(), json!({"serviceName": service_name}));
        }
        Transport::H2 { path, host } => {
            ss.insert("network".into(), json!("http"));
            let mut h2 = json!({"path": path});
            if let Some(h) = host.as_deref().filter(|h| !h.is_empty()) {
                h2["host"] = json!([h]);
            }
            ss.insert("httpSettings".into(), h2);
        }
        Transport::HttpUpgrade { path, host } => {
            ss.insert("network".into(), json!("httpupgrade"));
            let mut hu = json!({"path": path});
            if let Some(h) = host.as_deref().filter(|h| !h.is_empty()) {
                hu["host"] = json!(h);
            }
            ss.insert("httpupgradeSettings".into(), hu);
        }
        Transport::Quic => {
            if matches!(security, Security::None) {
                return Err(SidecarConfigError::Unsupported("quic transport requires TLS"));
            }
            ss.insert("network".into(), json!("quic"));
        }
        Transport::Xhttp { path, host, mode, extra } => {
            ss.insert("network".into(), json!("xhttp"));
            let mut xh = json!({"path": path});
            if let Some(h) = host.as_deref().filter(|h| !h.is_empty()) {
                xh["host"] = json!(h);
            }
            if let Some(m) = mode.as_deref().filter(|m| !m.is_empty()) {
                xh["mode"] = json!(m);
            }
            if let Some(ex) = extra {
                xh["extra"] = ex.clone();
            }
            ss.insert("xhttpSettings".into(), xh);
        }
    }

    match security {
        Security::None => {
            ss.insert("security".into(), json!("none"));
        }
        Security::Tls { sni, alpn, fingerprint, insecure } => {
            ss.insert("security".into(), json!("tls"));
            let mut ts = Map::new();
            if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                ts.insert("serverName".into(), json!(s));
            }
            if !alpn.is_empty() {
                ts.insert("alpn".into(), json!(alpn));
            }
            if let Some(fp) = fingerprint.as_deref().filter(|f| !f.is_empty()) {
                ts.insert("fingerprint".into(), json!(fp));
            }
            if *insecure {
                ts.insert("allowInsecure".into(), json!(true));
            }
            ss.insert("tlsSettings".into(), Value::Object(ts));
        }
        Security::Reality { sni, public_key, short_id, fingerprint } => {
            ss.insert("security".into(), json!("reality"));
            let mut rs = Map::new();
            rs.insert("publicKey".into(), json!(public_key));
            if let Some(s) = sni.as_deref().filter(|s| !s.is_empty()) {
                rs.insert("serverName".into(), json!(s));
            }
            if let Some(sid) = short_id.as_deref().filter(|s| !s.is_empty()) {
                rs.insert("shortId".into(), json!(sid));
            }
            let fp = fingerprint.as_deref().filter(|f| !f.is_empty()).unwrap_or("chrome");
            rs.insert("fingerprint".into(), json!(fp));
            ss.insert("realitySettings".into(), Value::Object(rs));
        }
    }

    if fragment.is_some() {
        ss.insert("sockopt".into(), json!({"dialerProxy": "frag"}));
    }

    Ok(Value::Object(ss))
}

/// Build `xray.json` with a loopback password-authenticated SOCKS5 inbound on `127.0.0.1:socks_port`.
pub fn build_xray_config(
    profile: &Profile,
    socks_port: u16,
    username: &str,
    password: &str,
) -> Result<SidecarFiles, SidecarConfigError> {
    if profile.engine() != EngineKind::Sidecar(SidecarKind::Xray) {
        return Err(SidecarConfigError::WrongEngine);
    }
    if socks_port == 0 {
        return Err(SidecarConfigError::InvalidValue("socks_port"));
    }
    require_non_empty(&profile.server, "profile server")?;
    require_non_empty(username, "socks username")?;
    require_non_empty(password, "socks password")?;

    let (outbound, frag_opt) = match &profile.protocol {
        Protocol::Vless { uuid, flow, encryption, security, transport, fragment, .. } => {
            let enc = encryption.as_deref().filter(|s| !s.is_empty()).unwrap_or("none");
            let mut user = json!({"id": uuid, "encryption": enc});
            if let Some(fl) = flow.as_deref().filter(|f| !f.is_empty()) {
                user["flow"] = json!(fl);
            }
            let out = json!({
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": profile.server,
                        "port": profile.port,
                        "users": [user],
                    }]
                },
                "streamSettings": stream_settings(transport, security, fragment.as_ref())?,
            });
            (out, fragment.as_ref())
        }
        Protocol::Vmess { uuid, alter_id, cipher, security, transport, fragment, .. } => {
            let scy = if cipher.is_empty() { "auto" } else { cipher.as_str() };
            let out = json!({
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": profile.server,
                        "port": profile.port,
                        "users": [{
                            "id": uuid,
                            "alterId": alter_id,
                            "security": scy,
                        }]
                    }]
                },
                "streamSettings": stream_settings(transport, security, fragment.as_ref())?,
            });
            (out, fragment.as_ref())
        }
        Protocol::Trojan { password: pw, security, transport, fragment, .. } => {
            let out = json!({
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": profile.server,
                        "port": profile.port,
                        "password": pw,
                    }]
                },
                "streamSettings": stream_settings(transport, security, fragment.as_ref())?,
            });
            (out, fragment.as_ref())
        }
        _ => return Err(SidecarConfigError::WrongEngine),
    };

    let mut outbounds = vec![outbound];
    if let Some(frag) = frag_opt {
        require_non_empty(&frag.packets, "fragment packets")?;
        require_non_empty(&frag.length, "fragment length")?;
        require_non_empty(&frag.interval, "fragment interval")?;
        outbounds.push(json!({
            "tag": "frag",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": frag.packets,
                    "length": frag.length,
                    "interval": frag.interval,
                }
            }
        }));
    }
    outbounds.push(json!({"tag": "direct", "protocol": "freedom"}));

    let cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": [{"user": username, "pass": password}],
                "udp": true,
            }
        }],
        "outbounds": outbounds,
    });

    let bytes = serde_json::to_vec_pretty(&cfg).expect("valid xray json");
    Ok(SidecarFiles { files: vec![("xray.json".to_string(), bytes)] })
}
