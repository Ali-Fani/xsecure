// SPDX-License-Identifier: GPL-2.0-or-later

//! Profile -> sing-box outbound / endpoint JSON.

use serde_json::{Map, Value, json};

use super::BuildError;
use crate::profile::{OpenConnectProto, Profile, Protocol, Security, Transport};

pub(crate) enum Proxy {
    Outbound(Value),
    /// WireGuard is an endpoint, not an outbound, since sing-box 1.12.
    Endpoint(Value),
}

impl Proxy {
    pub(super) fn value(&self) -> &Value {
        match self {
            Self::Outbound(v) | Self::Endpoint(v) => v,
        }
    }

    pub(super) fn value_mut(&mut self) -> &mut Value {
        match self {
            Self::Outbound(v) | Self::Endpoint(v) => v,
        }
    }
}

pub(crate) fn put(m: &mut Map<String, Value>, k: &str, v: Option<Value>) {
    if let Some(v) = v {
        m.insert(k.into(), v);
    }
}

pub(crate) fn some_str(s: &Option<String>) -> Option<Value> {
    s.as_ref().filter(|s| !s.is_empty()).map(|s| json!(s))
}

pub(crate) fn tls(sec: &Security) -> Option<Value> {
    match sec {
        Security::None => None,
        Security::Tls { sni, alpn, fingerprint, insecure } => {
            let mut t = Map::new();
            t.insert("enabled".into(), json!(true));
            put(&mut t, "server_name", some_str(sni));
            if !alpn.is_empty() {
                t.insert("alpn".into(), json!(alpn));
            }
            if *insecure {
                t.insert("insecure".into(), json!(true));
            }
            put(&mut t, "utls", some_str(fingerprint).map(|f| json!({"enabled": true, "fingerprint": f})));
            Some(Value::Object(t))
        }
        Security::Reality { sni, public_key, short_id, fingerprint } => {
            let mut t = Map::new();
            t.insert("enabled".into(), json!(true));
            put(&mut t, "server_name", some_str(sni));
            // REALITY requires uTLS in sing-box.
            let fp = some_str(fingerprint).unwrap_or_else(|| json!("chrome"));
            t.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
            let mut r = Map::new();
            r.insert("enabled".into(), json!(true));
            r.insert("public_key".into(), json!(public_key));
            put(&mut r, "short_id", some_str(short_id));
            t.insert("reality".into(), Value::Object(r));
            Some(Value::Object(t))
        }
    }
}

pub(crate) fn transport(t: &Transport, security: &Security) -> Result<Option<Value>, BuildError> {
    let host = |h: &Option<String>| h.as_ref().filter(|h| !h.is_empty()).cloned();
    Ok(match t {
        Transport::Tcp => None,
        Transport::Ws { path, host: h } => {
            let mut v = json!({"type": "ws", "path": path});
            if let Some(h) = host(h) {
                v["headers"] = json!({"Host": h});
            }
            Some(v)
        }
        Transport::Grpc { service_name } => Some(json!({"type": "grpc", "service_name": service_name})),
        Transport::H2 { path, host: h } => {
            let mut v = json!({"type": "http", "path": path});
            if let Some(h) = host(h) {
                v["host"] = json!([h]);
            }
            Some(v)
        }
        Transport::HttpUpgrade { path, host: h } => {
            let mut v = json!({"type": "httpupgrade", "path": path});
            if let Some(h) = host(h) {
                v["host"] = json!(h);
            }
            Some(v)
        }
        Transport::Quic => {
            if matches!(security, Security::None) {
                return Err(BuildError::Unsupported("quic transport requires TLS"));
            }
            Some(json!({"type": "quic"}))
        }
        Transport::Xhttp { .. } => return Err(BuildError::Unsupported("xhttp transport (needs the xray sidecar)")),
    })
}

pub(crate) fn put_mux(o: &mut Map<String, Value>, mux: bool) {
    if mux {
        o.insert("multiplex".into(), json!({"enabled": true, "protocol": "h2mux"}));
    }
}

pub(super) fn build(p: &Profile) -> Result<Proxy, BuildError> {
    build_tagged(p, "proxy")
}

pub(crate) fn build_tagged(p: &Profile, tag: &str) -> Result<Proxy, BuildError> {
    if p.server.is_empty() {
        return Err(BuildError::Empty("profile server"));
    }
    let mut o = Map::new();
    o.insert("tag".into(), json!(tag));
    o.insert("server".into(), json!(p.server));
    o.insert("server_port".into(), json!(p.port));
    let ty = |o: &mut Map<String, Value>, t: &str| o.insert("type".into(), json!(t));
    match &p.protocol {
        Protocol::Vless { uuid, flow, encryption, security, transport: tr, mux, fragment } => {
            if fragment.is_some() {
                return Err(BuildError::Unsupported("TLS fragment requires the xray sidecar"));
            }
            if encryption.as_deref().is_some_and(|e| !e.is_empty() && !e.eq_ignore_ascii_case("none")) {
                return Err(BuildError::Unsupported("VLESS encryption requires the xray sidecar"));
            }
            ty(&mut o, "vless");
            o.insert("uuid".into(), json!(uuid));
            put(&mut o, "flow", some_str(flow));
            put(&mut o, "tls", tls(security));
            put(&mut o, "transport", transport(tr, security)?);
            put_mux(&mut o, *mux);
        }
        Protocol::Vmess { uuid, alter_id, cipher, security, transport: tr, mux, fragment } => {
            if fragment.is_some() {
                return Err(BuildError::Unsupported("TLS fragment requires the xray sidecar"));
            }
            ty(&mut o, "vmess");
            o.insert("uuid".into(), json!(uuid));
            o.insert("alter_id".into(), json!(alter_id));
            o.insert("security".into(), json!(if cipher.is_empty() { "auto" } else { cipher }));
            put(&mut o, "tls", tls(security));
            put(&mut o, "transport", transport(tr, security)?);
            put_mux(&mut o, *mux);
        }
        Protocol::Trojan { password, security, transport: tr, mux, fragment } => {
            if fragment.is_some() {
                return Err(BuildError::Unsupported("TLS fragment requires the xray sidecar"));
            }
            ty(&mut o, "trojan");
            o.insert("password".into(), json!(password));
            put(&mut o, "tls", tls(security));
            put(&mut o, "transport", transport(tr, security)?);
            put_mux(&mut o, *mux);
        }
        Protocol::Shadowsocks { method, password, plugin, plugin_opts, mux } => {
            ty(&mut o, "shadowsocks");
            o.insert("method".into(), json!(method));
            o.insert("password".into(), json!(password));
            put(&mut o, "plugin", some_str(plugin));
            put(&mut o, "plugin_opts", some_str(plugin_opts));
            put_mux(&mut o, *mux);
        }
        Protocol::Hysteria2 { password, sni, insecure, obfs_password } => {
            ty(&mut o, "hysteria2");
            o.insert("password".into(), json!(password));
            put(&mut o, "obfs", some_str(obfs_password).map(|pw| json!({"type": "salamander", "password": pw})));
            let mut t = json!({"enabled": true, "alpn": ["h3"]});
            put(t.as_object_mut().expect("object"), "server_name", some_str(sni));
            if *insecure {
                t["insecure"] = json!(true);
            }
            o.insert("tls".into(), t);
        }
        Protocol::Hysteria { auth, up_mbps, down_mbps, obfs, sni, alpn, insecure } => {
            ty(&mut o, "hysteria");
            o.insert("up_mbps".into(), json!(up_mbps));
            o.insert("down_mbps".into(), json!(down_mbps));
            put(&mut o, "auth_str", some_str(auth));
            put(&mut o, "obfs", some_str(obfs));
            let mut t = json!({"enabled": true});
            if !alpn.is_empty() {
                t["alpn"] = json!(alpn);
            }
            put(t.as_object_mut().expect("object"), "server_name", some_str(sni));
            if *insecure {
                t["insecure"] = json!(true);
            }
            o.insert("tls".into(), t);
        }
        Protocol::Tuic { uuid, password, congestion_control, alpn, sni, insecure } => {
            ty(&mut o, "tuic");
            o.insert("uuid".into(), json!(uuid));
            o.insert("password".into(), json!(password));
            put(&mut o, "congestion_control", some_str(congestion_control));
            let t = tls(&Security::Tls { sni: sni.clone(), alpn: alpn.clone(), fingerprint: None, insecure: *insecure });
            put(&mut o, "tls", t);
        }
        Protocol::Ssh { user, password, private_key } => {
            ty(&mut o, "ssh");
            o.insert("user".into(), json!(user));
            put(&mut o, "password", some_str(password));
            // Inline key material, never `private_key_path`: no service-side file reads (ADR 0003).
            put(&mut o, "private_key", some_str(private_key));
        }
        Protocol::AnyTls { password, security } => {
            let t = tls(security).ok_or(BuildError::Unsupported("anytls requires TLS"))?;
            ty(&mut o, "anytls");
            o.insert("password".into(), json!(password));
            o.insert("tls".into(), t);
        }
        Protocol::ShadowTls { version, password, security } => {
            let t = tls(security).ok_or(BuildError::Unsupported("shadowtls requires TLS"))?;
            ty(&mut o, "shadowtls");
            o.insert("version".into(), json!(version));
            put(&mut o, "password", some_str(password));
            o.insert("tls".into(), t);
        }
        Protocol::Naive { .. } => {
            return Err(BuildError::Unsupported(
                "naive outbound requires libcronet.dll, which xsecure does not bundle",
            ));
        }
        Protocol::Socks { username, password } => {
            ty(&mut o, "socks");
            o.insert("version".into(), json!("5"));
            put(&mut o, "username", some_str(username));
            put(&mut o, "password", some_str(password));
        }
        Protocol::Http { username, password, tls: sec } => {
            ty(&mut o, "http");
            put(&mut o, "username", some_str(username));
            put(&mut o, "password", some_str(password));
            put(&mut o, "tls", tls(sec));
        }
        Protocol::WireGuard { private_key, peer_public_key, pre_shared_key, local_addresses, mtu, reserved } => {
            let mut peer = Map::new();
            peer.insert("address".into(), json!(p.server));
            peer.insert("port".into(), json!(p.port));
            peer.insert("public_key".into(), json!(peer_public_key));
            put(&mut peer, "pre_shared_key", some_str(pre_shared_key));
            peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
            put(&mut peer, "reserved", reserved.map(|r| json!(r)));
            let mut e = Map::new();
            e.insert("type".into(), json!("wireguard"));
            e.insert("tag".into(), json!(tag));
            e.insert("address".into(), json!(local_addresses));
            e.insert("private_key".into(), json!(private_key));
            put(&mut e, "mtu", mtu.map(|m| json!(m)));
            e.insert("peers".into(), json!([Value::Object(peer)]));
            return Ok(Proxy::Endpoint(Value::Object(e)));
        }
        Protocol::OpenVpn { .. } => return Ok(Proxy::Endpoint(crate::links::openvpn_endpoint(p, tag)?)),
        Protocol::OpenConnect { protocol, username, password, authgroup, servercert } => {
            if *protocol == OpenConnectProto::Array {
                return Err(BuildError::Unsupported("sing-box has no Array Networks support"));
            }
            let host = p.server.as_str();
            let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
            let mut e = Map::new();
            e.insert("type".into(), json!("openconnect"));
            e.insert("tag".into(), json!(tag));
            e.insert("server".into(), json!(format!("https://{host}:{}", p.port)));
            e.insert("flavor".into(), json!(protocol.as_str()));
            put(&mut e, "username", username.as_ref().map(|v| json!(v)));
            put(&mut e, "password", password.as_ref().map(|v| json!(v)));
            put(&mut e, "auth_group", authgroup.as_ref().map(|v| json!(v)));
            put(&mut e, "tls", servercert.as_ref().map(|v| json!({"peer_fingerprint": [v]})));
            return Ok(Proxy::Endpoint(Value::Object(e)));
        }
        Protocol::Tor { .. }
        | Protocol::Psiphon { .. }
        | Protocol::AmneziaWg { .. }
        | Protocol::IkeV2 { .. } => return Err(BuildError::NotSingBox),
    }
    Ok(Proxy::Outbound(Value::Object(o)))
}
