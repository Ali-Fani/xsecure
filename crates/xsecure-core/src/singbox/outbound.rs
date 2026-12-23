// SPDX-License-Identifier: GPL-2.0-or-later

//! Profile -> sing-box outbound / endpoint JSON.

use serde_json::{Map, Value, json};

use super::BuildError;
use crate::profile::{Security, Transport};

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
