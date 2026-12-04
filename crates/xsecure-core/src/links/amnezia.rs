// SPDX-License-Identifier: GPL-2.0-or-later

//! AmneziaWG (`awg://`, `vpn://`) and OpenConnect (`openconnect://`) share-link parsers.

use base64::Engine;
use serde_json::Value;

use super::{
    LinkError, Parts, Res, STD, URL_SAFE, list, non_empty, parse_wireguard_conf, pct, require,
    validate_clean_field,
};
use crate::profile::{AmneziaWgParams, OpenConnectProto, Profile, Protocol};

fn parse_q_u16(p: &Parts, key: &str, what: &'static str) -> Res<Option<u16>> {
    p.q(key)
        .map(|v| v.parse::<u16>().map_err(|_| LinkError::BadValue(what)))
        .transpose()
}

fn parse_q_u32(p: &Parts, key: &str, what: &'static str) -> Res<Option<u32>> {
    p.q(key)
        .map(|v| v.parse::<u32>().map_err(|_| LinkError::BadValue(what)))
        .transpose()
}

/// Parse `awg://privkey@host:port?publickey=...&jc=...#name`.
pub(super) fn parse_awg_link(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, None)?;
    let private_key = require(p.user.clone(), "private key")?;
    let key = |k: &str| p.q(k).map(|v| v.replace(' ', "+"));
    let peer_public_key = key("publickey").or_else(|| key("pk")).ok_or(LinkError::Missing("peer public key"))?;
    let pre_shared_key = key("presharedkey").or_else(|| key("psk"));
    let local_addresses = list(p.q("address").or_else(|| p.q("addr")));
    let mtu = parse_q_u16(&p, "mtu", "mtu")?;
    let awg = AmneziaWgParams {
        jc: parse_q_u16(&p, "jc", "jc")?,
        jmin: parse_q_u16(&p, "jmin", "jmin")?,
        jmax: parse_q_u16(&p, "jmax", "jmax")?,
        s1: parse_q_u16(&p, "s1", "s1")?,
        s2: parse_q_u16(&p, "s2", "s2")?,
        h1: parse_q_u32(&p, "h1", "h1")?,
        h2: parse_q_u32(&p, "h2", "h2")?,
        h3: parse_q_u32(&p, "h3", "h3")?,
        h4: parse_q_u32(&p, "h4", "h4")?,
        dns: list(p.q("dns")),
    };
    if let (Some(jmin), Some(jmax)) = (awg.jmin, awg.jmax)
        && jmin > jmax
    {
        return Err(LinkError::BadValue("jmin > jmax"));
    }
    Ok(p.profile(Protocol::AmneziaWg {
        private_key,
        peer_public_key,
        pre_shared_key,
        local_addresses,
        mtu,
        awg,
    }))
}

fn find_last_config(v: &Value) -> Option<String> {
    if let Some(containers) = v.get("containers").and_then(Value::as_array) {
        for c in containers {
            for key in ["awg", "wireguard"] {
                if let Some(lc) = c.get(key).and_then(|o| o.get("last_config")).and_then(Value::as_str) {
                    return Some(lc.to_string());
                }
            }
            if let Some(obj) = c.as_object() {
                for sub in obj.values() {
                    if let Some(lc) = sub.get("last_config").and_then(Value::as_str) {
                        return Some(lc.to_string());
                    }
                }
            }
        }
    }
    v.get("last_config").and_then(Value::as_str).map(String::from)
}

fn extract_conf_text(raw: &str) -> Res<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let v: Value = serde_json::from_str(trimmed).map_err(|e| LinkError::BadJson(e.to_string()))?;
        if let Some(cfg) = v.get("config").and_then(Value::as_str) {
            return Ok(cfg.to_string());
        }
    }
    Ok(raw.to_string())
}

/// Parse AmneziaVPN `vpn://` URLs (uncompressed UTF-8 JSON with `containers` -> `last_config`).
pub(super) fn parse_vpn_link(rest: &str) -> Res<Profile> {
    let (payload, frag) = rest.split_once('#').map_or((rest, None), |(a, b)| (a, Some(b)));
    let payload = payload.trim();
    if payload.is_empty() {
        return Err(LinkError::Missing("vpn payload"));
    }
    let bytes = URL_SAFE
        .decode(payload)
        .or_else(|_| STD.decode(payload))
        .map_err(|_| LinkError::BadBase64)?;
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Err(LinkError::BadUrl(
            "compressed vpn:// (qCompress) is not supported; import .conf or awg:// instead".into(),
        ));
    };
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return Err(LinkError::BadUrl(
            "compressed vpn:// (qCompress) is not supported; import .conf or awg:// instead".into(),
        ));
    }
    let json: Value = serde_json::from_str(trimmed).map_err(|e| LinkError::BadJson(e.to_string()))?;
    let last_config = find_last_config(&json).ok_or(LinkError::Missing("last_config"))?;
    let conf_text = extract_conf_text(&last_config)?;
    let fallback_name = non_empty(frag.map(pct))
        .or_else(|| json.get("description").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from))
        .unwrap_or_else(|| "AmneziaWG".to_string());
    parse_wireguard_conf(&conf_text, &fallback_name)
}

fn validate_no_flag_field(s: &str, what: &'static str) -> Res<String> {
    let clean = validate_clean_field(s, what)?;
    if clean.starts_with('-') {
        return Err(LinkError::BadValue(what));
    }
    Ok(clean)
}

fn parse_openconnect_proto(raw: Option<&str>) -> Res<OpenConnectProto> {
    let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(OpenConnectProto::AnyConnect);
    };
    match v.to_ascii_lowercase().as_str() {
        "anyconnect" => Ok(OpenConnectProto::AnyConnect),
        "gp" | "globalprotect" => Ok(OpenConnectProto::GlobalProtect),
        "fortinet" => Ok(OpenConnectProto::Fortinet),
        "pulse" => Ok(OpenConnectProto::Pulse),
        "nc" => Ok(OpenConnectProto::Nc),
        "f5" => Ok(OpenConnectProto::F5),
        "array" => Ok(OpenConnectProto::Array),
        _ => Err(LinkError::BadValue("openconnect protocol")),
    }
}

/// Parse `openconnect://[user[:pass]@]host[:port][?protocol=...&authgroup=...&servercert=...]#name`.
pub(super) fn parse_openconnect_link(s: &str) -> Res<Profile> {
    let p = Parts::parse(s, Some(443))?;
    validate_no_flag_field(&p.host, "openconnect server")?;

    let username = match non_empty(Some(p.user.clone())) {
        Some(u) => Some(validate_no_flag_field(&u, "openconnect username")?),
        None => None,
    };
    let password = match non_empty(p.pass.clone()) {
        Some(pw) => {
            if pw.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0')) {
                return Err(LinkError::BadValue("openconnect password"));
            }
            Some(pw)
        }
        None => None,
    };
    let authgroup = match p.q("authgroup") {
        Some(g) => Some(validate_no_flag_field(g, "openconnect authgroup")?),
        None => None,
    };
    let servercert = match p.q("servercert") {
        Some(c) => Some(validate_no_flag_field(c, "openconnect servercert")?),
        None => None,
    };
    let protocol = parse_openconnect_proto(p.q("protocol"))?;

    Ok(p.profile(Protocol::OpenConnect {
        protocol,
        username,
        password,
        authgroup,
        servercert,
    }))
}
