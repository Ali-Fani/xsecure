// SPDX-License-Identifier: GPL-2.0-or-later

//! Xray-core JSON config builder for XHTTP and TLS fragment profiles.

use serde_json::{Map, Value, json};

use super::{SidecarConfigError, SidecarFiles, require_non_empty};
use crate::singbox::SidecarEndpoint;
use crate::profile::{Profile, Protocol, Security, TlsFragment, Transport};
use crate::protocol::{EngineKind, SidecarKind};

fn stream_settings(
    transport: &Transport,
    security: &Security,
    fragment_tag: Option<&str>,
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

    if let Some(tag) = fragment_tag {
        // XHTTP may open a separate connection for its download leg.
        ss.insert("sockopt".into(), json!({"dialerProxy": tag, "penetrate": true}));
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
    require_non_empty(username, "socks username")?;
    require_non_empty(password, "socks password")?;
    let inbound = socks_inbound("socks-in", socks_port, username, password)?;
    let mut outbounds = server_outbounds(profile, "proxy", "frag", None)?;
    outbounds.push(json!({"tag": "direct", "protocol": "freedom"}));
    Ok(xray_files(vec![inbound], outbounds, None))
}

/// One Xray process serving several profiles: the SOCKS inbound on each port reaches only that
/// profile's server. Used for the Xray members of a sing-box group.
pub fn build_xray_hub_config(
    members: &[(&Profile, u16)],
    username: &str,
    password: &str,
) -> Result<SidecarFiles, SidecarConfigError> {
    let members: Vec<_> = members.iter().map(|&(p, port)| (p, port, false)).collect();
    build_xray_chain_hub_config(&members, username, password, None)
}

/// Chain only the marked members. An Xray entry in the same hub retains its own dialer.
pub fn build_xray_chain_hub_config(
    members: &[(&Profile, u16, bool)],
    username: &str,
    password: &str,
    bridge: Option<&SidecarEndpoint>,
) -> Result<SidecarFiles, SidecarConfigError> {
    require_non_empty(username, "socks username")?;
    require_non_empty(password, "socks password")?;
    if members.is_empty() {
        return Err(SidecarConfigError::Empty("profiles"));
    }
    let mut inbounds = Vec::with_capacity(members.len());
    // The first outbound is Xray's default: anything no rule matches is dropped, never sent direct.
    let mut outbounds = vec![json!({"tag": "block", "protocol": "blackhole"})];
    let mut rules = Vec::with_capacity(members.len());
    if let Some(bridge) = bridge {
        outbounds.push(json!({
            "tag": "entry-bridge",
            "protocol": "socks",
            "settings": {"servers": [{
                "address": "127.0.0.1", "port": bridge.port,
                "users": [{"user": bridge.username, "pass": bridge.password}]
            }]}
        }));
    }
    for (i, (profile, port, chained)) in members.iter().enumerate() {
        let (inbound, outbound) = (format!("in-{i}"), format!("out-{i}"));
        inbounds.push(socks_inbound(&inbound, *port, username, password)?);
        let dialer = if *chained {
            bridge.ok_or(SidecarConfigError::Empty("entry bridge"))?;
            Some("entry-bridge")
        } else {
            None
        };
        outbounds.extend(server_outbounds(profile, &outbound, &format!("frag-{i}"), dialer)?);
        rules.push(json!({"type": "field", "inboundTag": [inbound], "outboundTag": outbound}));
    }
    Ok(xray_files(inbounds, outbounds, Some(json!({"rules": rules}))))
}

fn socks_inbound(tag: &str, port: u16, username: &str, password: &str) -> Result<Value, SidecarConfigError> {
    if port == 0 {
        return Err(SidecarConfigError::InvalidValue("socks_port"));
    }
    Ok(json!({
        "tag": tag,
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": {
            "auth": "password",
            "accounts": [{"user": username, "pass": password}],
            "udp": true,
        }
    }))
}

fn xray_files(inbounds: Vec<Value>, outbounds: Vec<Value>, routing: Option<Value>) -> SidecarFiles {
    let mut cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
    });
    if let Some(routing) = routing {
        cfg["routing"] = routing;
    }
    let bytes = serde_json::to_vec_pretty(&cfg).expect("valid xray json");
    SidecarFiles { files: vec![("xray.json".to_string(), bytes)] }
}

/// The outbound of one profile under `tag`, plus its TLS-fragment dialer under `frag_tag` if any.
fn server_outbounds(profile: &Profile, tag: &str, frag_tag: &str, upstream: Option<&str>) -> Result<Vec<Value>, SidecarConfigError> {
    if profile.engine() != EngineKind::Sidecar(SidecarKind::Xray) {
        return Err(SidecarConfigError::WrongEngine);
    }
    require_non_empty(&profile.server, "profile server")?;
    let dialer = |fragment: &Option<TlsFragment>| fragment.as_ref().map(|_| frag_tag).or(upstream);

    let (outbound, frag_opt) = match &profile.protocol {
        Protocol::Vless {
            uuid, flow, encryption, security, transport, fragment,
            pinned_peer_cert_sha256, verify_peer_cert_by_name, ..
        } => {
            let mut stream = stream_settings(transport, security, dialer(fragment))?;
            if pinned_peer_cert_sha256.is_some() || verify_peer_cert_by_name.is_some() {
                if !matches!(security, Security::Tls { insecure: false, .. }) {
                    return Err(SidecarConfigError::Unsupported("VLESS requires verified TLS"));
                }
                if let Some(pin) = pinned_peer_cert_sha256 {
                    stream["tlsSettings"]["pinnedPeerCertSha256"] = json!(pin);
                }
                if let Some(name) = verify_peer_cert_by_name {
                    stream["tlsSettings"]["verifyPeerCertByName"] = json!(name);
                }
            }
            let enc = encryption.as_deref().filter(|s| !s.is_empty()).unwrap_or("none");
            let mut user = json!({"id": uuid, "encryption": enc});
            if let Some(fl) = flow.as_deref().filter(|f| !f.is_empty()) {
                user["flow"] = json!(fl);
            }
            let out = json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": profile.server,
                        "port": profile.port,
                        "users": [user],
                    }]
                },
                "streamSettings": stream,
            });
            (out, fragment.as_ref())
        }
        Protocol::Vmess { uuid, alter_id, cipher, security, transport, fragment, .. } => {
            let scy = if cipher.is_empty() { "auto" } else { cipher.as_str() };
            let out = json!({
                "tag": tag,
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
                "streamSettings": stream_settings(transport, security, dialer(fragment))?,
            });
            (out, fragment.as_ref())
        }
        Protocol::Trojan { password: pw, security, transport, fragment, .. } => {
            let out = json!({
                "tag": tag,
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": profile.server,
                        "port": profile.port,
                        "password": pw,
                    }]
                },
                "streamSettings": stream_settings(transport, security, dialer(fragment))?,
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
        let mut fragment = json!({
            "tag": frag_tag,
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": frag.packets,
                    "length": frag.length,
                    "interval": frag.interval,
                }
            }
        });
        if let Some(upstream) = upstream {
            fragment["streamSettings"]["sockopt"]["dialerProxy"] = json!(upstream);
        }
        outbounds.push(fragment);
    }
    Ok(outbounds)
}
