// SPDX-License-Identifier: GPL-2.0-or-later

//! `vmess://<base64 JSON>` in the v2rayN format.

use serde_json::Value;

use super::{
    LinkError, Res, b64_decode, default_name, list, non_empty, parse_fragment, parse_port, require, transport, truthy,
};
use crate::profile::{Profile, Protocol, Security};

/// String or number field; null/missing/other -> None.
fn field(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(s) => non_empty(Some(s.trim().to_string())),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(super) fn parse(rest: &str) -> Res<Profile> {
    let rest = rest.split_once('#').map_or(rest, |(a, _)| a);
    let json = b64_decode(rest)?;
    let v: Value = serde_json::from_str(&json).map_err(|e| LinkError::BadJson(e.to_string()))?;
    if !v.is_object() {
        return Err(LinkError::BadJson("not an object".into()));
    }
    let server = require(field(&v, "add").unwrap_or_default(), "host")?;
    let port = parse_port(&field(&v, "port").ok_or(LinkError::Missing("port"))?)?;
    let uuid = require(field(&v, "id").unwrap_or_default(), "uuid")?;
    let alter_id = match field(&v, "aid") {
        None => 0,
        Some(a) => a.parse().map_err(|_| LinkError::BadValue("aid"))?,
    };
    let net = field(&v, "net").unwrap_or_default();
    let (path, host) = (field(&v, "path"), field(&v, "host"));
    // For grpc the "path" field carries the service name.
    let service = if net == "grpc" { path.clone() } else { None };
    let transport = transport(&net, path, host, service, field(&v, "mode"), field(&v, "extra").as_deref())?;
    let security = match field(&v, "tls").as_deref() {
        None | Some("none") => Security::None,
        Some("tls") => Security::Tls {
            sni: field(&v, "sni"),
            alpn: list(field(&v, "alpn").as_deref()),
            fingerprint: field(&v, "fp"),
            insecure: truthy(field(&v, "allowInsecure").or_else(|| field(&v, "insecure")).as_deref()),
        },
        Some("reality") => Security::Reality {
            sni: field(&v, "sni"),
            public_key: field(&v, "pbk").ok_or(LinkError::Missing("reality public key"))?,
            short_id: field(&v, "sid"),
            fingerprint: field(&v, "fp"),
        },
        Some(_) => return Err(LinkError::BadValue("tls")),
    };
    let mux = truthy(field(&v, "mux").as_deref());
    let fragment = parse_fragment(field(&v, "fragment").as_deref())?;
    let name = field(&v, "ps").unwrap_or_else(|| default_name(&server, port));
    let cipher = field(&v, "scy").unwrap_or_else(|| "auto".into());
    Ok(Profile {
        name,
        server,
        port,
        protocol: Protocol::Vmess { uuid, alter_id, cipher, security, transport, mux, fragment },
    })
}
