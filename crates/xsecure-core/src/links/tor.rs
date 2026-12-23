// SPDX-License-Identifier: GPL-2.0-or-later

//! Tor URI (`tor://`) and raw Tor bridge line parsers.

use url::Url;

use super::{LinkError, Res, non_empty, pct};
use crate::profile::{Profile, Protocol};

pub(super) const TOR_SERVER: &str = "tor.local";
pub(super) const TOR_PORT: u16 = 9050;

const BRIDGE_PREFIXES: &[&str] = &["Bridge ", "bridge ", "obfs4 ", "snowflake ", "conjure ", "webtunnel ", "meek_lite "];

/// Validate a string that will be emitted into `torrc` (rejects newlines, NUL, quotes, backslashes, control chars).
pub(super) fn validate_torrc_value(s: &str, what: &'static str) -> Res<()> {
    if s.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"' | '\'' | '\\')) {
        return Err(LinkError::BadValue(what));
    }
    if s.trim().is_empty() {
        return Err(LinkError::BadValue(what));
    }
    Ok(())
}

/// Normalize and validate a single Tor bridge line (stripping optional leading `Bridge `).
pub(super) fn normalize_bridge_line(raw: &str) -> Res<String> {
    validate_torrc_value(raw, "tor bridge")?;
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("Bridge ")
        .or_else(|| trimmed.strip_prefix("bridge "))
        .unwrap_or(trimmed)
        .trim();
    if stripped.is_empty() {
        return Err(LinkError::BadValue("tor bridge"));
    }
    Ok(stripped.to_string())
}

pub(super) fn is_raw_bridge_line(s: &str) -> bool {
    let t = s.trim_start();
    BRIDGE_PREFIXES.iter().any(|p| t.starts_with(p))
}

fn infer_transport(bridges: &[String]) -> Option<String> {
    let first = bridges.first()?.split_whitespace().next()?;
    match first {
        "obfs4" | "snowflake" | "conjure" | "webtunnel" | "meek_lite" => Some(first.to_string()),
        _ => None,
    }
}

fn default_tor_name(transport: Option<&str>, has_bridges: bool) -> String {
    match (transport, has_bridges) {
        (Some(t), _) => format!("Tor ({t})"),
        (None, true) => "Tor (Bridges)".to_string(),
        (None, false) => "Tor".to_string(),
    }
}

pub(super) fn parse_tor_url(s: &str) -> Res<Profile> {
    let url = Url::parse(s).map_err(|e| LinkError::BadUrl(e.to_string()))?;
    let host = url.host_str().unwrap_or("");
    if !matches!(host, "" | "direct" | "bridges" | "tor.local") {
        return Err(LinkError::BadValue("tor mode"));
    }

    let mut transport: Option<String> = None;
    let mut bridges: Vec<String> = Vec::new();
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "transport" if !v.is_empty() => {
                validate_torrc_value(&v, "tor transport")?;
                transport = Some(v.into_owned());
            }
            "bridge" if !v.trim().is_empty() => {
                bridges.push(normalize_bridge_line(&v)?);
            }
            _ => {}
        }
    }

    if host == "direct" && !bridges.is_empty() {
        return Err(LinkError::BadValue("tor bridges"));
    }
    if host == "bridges" && bridges.is_empty() {
        return Err(LinkError::Missing("tor bridge"));
    }
    if transport.is_none() {
        transport = infer_transport(&bridges);
    }

    let name = non_empty(url.fragment().map(pct))
        .unwrap_or_else(|| default_tor_name(transport.as_deref(), !bridges.is_empty()));

    Ok(Profile {
        name,
        server: TOR_SERVER.to_string(),
        port: TOR_PORT,
        protocol: Protocol::Tor { bridges, transport },
    })
}

pub(super) fn parse_raw_bridge_line(s: &str) -> Res<Profile> {
    let line = normalize_bridge_line(s)?;
    let bridges = vec![line];
    let transport = infer_transport(&bridges);
    let name = default_tor_name(transport.as_deref(), true);
    Ok(Profile {
        name,
        server: TOR_SERVER.to_string(),
        port: TOR_PORT,
        protocol: Protocol::Tor { bridges, transport },
    })
}

pub(super) fn combine_bridge_lines(lines: &[String]) -> Profile {
    let transport = infer_transport(lines);
    let name = default_tor_name(transport.as_deref(), !lines.is_empty());
    Profile {
        name,
        server: TOR_SERVER.to_string(),
        port: TOR_PORT,
        protocol: Protocol::Tor { bridges: lines.to_vec(), transport },
    }
}
