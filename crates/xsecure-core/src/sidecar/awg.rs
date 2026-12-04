// SPDX-License-Identifier: GPL-2.0-or-later

//! `xsecure-awg` JSON config builder for AmneziaWG sidecar profiles.

use serde::Serialize;

use super::{SidecarConfigError, SidecarFiles, require_non_empty};
use crate::profile::{Profile, Protocol};

#[derive(Serialize)]
struct AwgConfig<'a> {
    listen: String,
    username: &'a str,
    password: &'a str,
    private_key: &'a str,
    peer_public_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pre_shared_key: Option<&'a str>,
    endpoint: String,
    local_addresses: &'a [String],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jc: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jmin: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jmax: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s1: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s2: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    h1: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    h2: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    h3: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    h4: Option<u32>,
}

fn format_endpoint(server: &str, port: u16) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

/// Build `awg.json` for `xsecure-awg` with a loopback SOCKS5 listener and AmneziaWG parameters.
pub fn build_awg_config(
    profile: &Profile,
    socks_port: u16,
    username: &str,
    password: &str,
) -> Result<SidecarFiles, SidecarConfigError> {
    let Protocol::AmneziaWg {
        private_key,
        peer_public_key,
        pre_shared_key,
        local_addresses,
        mtu,
        awg,
    } = &profile.protocol
    else {
        return Err(SidecarConfigError::WrongEngine);
    };

    if socks_port == 0 {
        return Err(SidecarConfigError::InvalidValue("socks_port"));
    }
    if profile.port == 0 {
        return Err(SidecarConfigError::InvalidValue("port"));
    }
    let server = require_non_empty(&profile.server, "server")?.trim();
    let private_key = require_non_empty(private_key, "private_key")?.trim();
    let peer_public_key = require_non_empty(peer_public_key, "peer_public_key")?.trim();
    let username = require_non_empty(username, "username")?;
    let password = require_non_empty(password, "password")?;
    let dns: Vec<String> =
        awg.dns.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();

    if let (Some(jmin), Some(jmax)) = (awg.jmin, awg.jmax)
        && jmin > jmax
    {
        return Err(SidecarConfigError::InvalidValue("jmin > jmax"));
    }

    let cfg = AwgConfig {
        listen: format!("127.0.0.1:{socks_port}"),
        username,
        password,
        private_key,
        peer_public_key,
        pre_shared_key: pre_shared_key.as_deref().filter(|s| !s.trim().is_empty()),
        endpoint: format_endpoint(server, profile.port),
        local_addresses,
        dns,
        mtu: *mtu,
        jc: awg.jc,
        jmin: awg.jmin,
        jmax: awg.jmax,
        s1: awg.s1,
        s2: awg.s2,
        h1: awg.h1,
        h2: awg.h2,
        h3: awg.h3,
        h4: awg.h4,
    };

    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|_| SidecarConfigError::InvalidValue("json"))?;
    Ok(SidecarFiles { files: vec![("awg.json".to_string(), bytes)] })
}
