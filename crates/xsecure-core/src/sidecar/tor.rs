// SPDX-License-Identifier: GPL-2.0-or-later

//! Tor `torrc` config builder.

use super::{SidecarConfigError, SidecarFiles, require_non_empty};
use crate::profile::{Profile, Protocol};

/// Public Conjure registration endpoint, as shipped in Tor Expert Bundle `pt_config.json`.
const CONJURE_REGISTER_URL: &str = "https://registration.refraction.network/api";

fn validate_path_arg(s: &str, what: &'static str) -> Result<(), SidecarConfigError> {
    require_non_empty(s, what)?;
    if s.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"')) {
        return Err(SidecarConfigError::InvalidValue(what));
    }
    Ok(())
}

fn validate_bridge_line(raw: &str) -> Result<String, SidecarConfigError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("Bridge ")
        .or_else(|| trimmed.strip_prefix("bridge "))
        .unwrap_or(trimmed)
        .trim();
    if stripped.is_empty()
        || stripped.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"' | '\'' | '\\'))
    {
        return Err(SidecarConfigError::InvalidValue("tor bridge"));
    }
    Ok(stripped.to_string())
}

/// Build `torrc` with a loopback `SocksPort` and optional validated bridges + lyrebird pluggable transports.
pub fn build_tor_config(
    profile: &Profile,
    socks_port: u16,
    data_dir: &str,
    lyrebird_path: Option<&str>,
    conjure_path: Option<&str>,
) -> Result<SidecarFiles, SidecarConfigError> {
    let Protocol::Tor { bridges, .. } = &profile.protocol else {
        return Err(SidecarConfigError::WrongEngine);
    };
    if socks_port == 0 {
        return Err(SidecarConfigError::InvalidValue("socks_port"));
    }
    validate_path_arg(data_dir, "data_dir")?;

    let mut lines = vec![
        format!("SocksPort 127.0.0.1:{socks_port}"),
        format!("DataDirectory {data_dir}"),
        "AvoidDiskWrites 1".to_string(),
    ];

    if !bridges.is_empty() {
        lines.push("UseBridges 1".to_string());
        if let Some(pt) = lyrebird_path.filter(|p| !p.trim().is_empty()) {
            validate_path_arg(pt, "lyrebird_path")?;
            lines.push(format!("ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel,snowflake exec {pt}"));
        }
        // lyrebird has no Conjure transport; Tor ships a separate client for it.
        if let Some(pt) = conjure_path.filter(|p| !p.trim().is_empty()) {
            validate_path_arg(pt, "conjure_path")?;
            lines.push(format!("ClientTransportPlugin conjure exec {pt} -registerURL {CONJURE_REGISTER_URL}"));
        }
        for b in bridges {
            let clean = validate_bridge_line(b)?;
            lines.push(format!("Bridge {clean}"));
        }
    }

    let mut content = lines.join("\n");
    content.push('\n');
    Ok(SidecarFiles { files: vec![("torrc".to_string(), content.into_bytes())] })
}
