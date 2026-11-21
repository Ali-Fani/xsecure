// SPDX-License-Identifier: GPL-2.0-or-later

//! OpenConnect config file (`openconnect.conf`) and stdin secret helper.

use super::{SidecarConfigError, SidecarFiles, require_non_empty};
use crate::profile::{Profile, Protocol};

fn validate_conf_value<'a>(
    raw: &'a str,
    what: &'static str,
    allow_equals: bool,
) -> Result<&'a str, SidecarConfigError> {
    let trimmed = require_non_empty(raw, what)?.trim();
    if trimmed.starts_with('-')
        || trimmed.starts_with('=')
        || (!allow_equals && trimmed.contains('='))
        || trimmed.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"' | '\''))
    {
        return Err(SidecarConfigError::InvalidValue(what));
    }
    Ok(trimmed)
}

/// Build `openconnect.conf` with validated non-interactive options (never includes the password).
pub fn build_openconnect_config(profile: &Profile) -> Result<SidecarFiles, SidecarConfigError> {
    let Protocol::OpenConnect { protocol, username, password, authgroup, servercert } = &profile.protocol
    else {
        return Err(SidecarConfigError::WrongEngine);
    };

    if profile.port == 0 {
        return Err(SidecarConfigError::InvalidValue("port"));
    }
    validate_conf_value(&profile.server, "openconnect server", false)?;

    if let Some(pw) = password.as_deref()
        && pw.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
    {
        return Err(SidecarConfigError::InvalidValue("openconnect password"));
    }

    let mut lines = vec![
        format!("protocol={}", protocol.as_str()),
        "non-inter".to_string(),
        "passwd-on-stdin".to_string(),
    ];

    if let Some(u) = username.as_deref().filter(|s| !s.trim().is_empty()) {
        let u_clean = validate_conf_value(u, "openconnect username", false)?;
        lines.push(format!("user={u_clean}"));
    }
    if let Some(g) = authgroup.as_deref().filter(|s| !s.trim().is_empty()) {
        let g_clean = validate_conf_value(g, "openconnect authgroup", false)?;
        lines.push(format!("authgroup={g_clean}"));
    }
    if let Some(c) = servercert.as_deref().filter(|s| !s.trim().is_empty()) {
        // Base64 SHA-256 pins (e.g. `pin-sha256:...=`) legitimately end with `=`.
        let c_clean = validate_conf_value(c, "openconnect servercert", true)?;
        lines.push(format!("servercert={c_clean}"));
    }

    let mut content = lines.join("\n");
    content.push('\n');
    Ok(SidecarFiles { files: vec![("openconnect.conf".to_string(), content.into_bytes())] })
}

/// Return the OpenConnect password to be written to stdin (`passwd-on-stdin`), if any.
pub fn openconnect_stdin_secret(profile: &Profile) -> Option<&str> {
    match &profile.protocol {
        Protocol::OpenConnect { password, .. } => password.as_deref().filter(|s| !s.is_empty()),
        _ => None,
    }
}
