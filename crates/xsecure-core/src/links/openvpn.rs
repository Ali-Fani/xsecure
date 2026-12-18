// SPDX-License-Identifier: GPL-2.0-or-later

//! OpenVPN `.ovpn` configuration parser and sanitized config builder.
//!
//! Input is untrusted user or subscription content, and `openvpn.exe` runs as SYSTEM. Only
//! directives on [`ALLOWED_OPENVPN_DIRECTIVES`] are accepted; everything else is rejected
//! (allowlist, not denylist). Inline blocks are limited to [`INLINE_BLOCK_TAGS`].

use crate::links::{LinkError, Res, default_name};
use crate::profile::{OpenVpnProto, Profile, Protocol};
use crate::singbox::BuildError;

/// Directives accepted in a config. Names are lowercase and without the leading `--`.
///
/// `ca`, `cert`, `key`, `tls-auth` and `tls-crypt` are deliberately absent: they take file
/// paths, so they are only accepted as inline blocks (see [`INLINE_BLOCK_TAGS`]).
pub const ALLOWED_OPENVPN_DIRECTIVES: &[&str] = &[
    "client",
    "dev",
    "proto",
    "remote",
    "port",
    "rport",
    "remote-cert-tls",
    "cipher",
    "data-ciphers",
    "auth",
    "auth-nocache",
    "auth-user-pass", // bare form only, see `scan_line`
    "tls-client",
    "key-direction",
    "verb",
    "nobind",
    "persist-key",
    "persist-tun",
    "resolv-retry",
    "compress",
    "comp-lzo",
    "mssfix",
    "tun-mtu",
    "fragment",
    "redirect-gateway",
    "route-nopull",
    "ping",
    "ping-restart",
    "keepalive",
    "connect-retry",
    "connect-timeout",
    "reneg-sec",
    "tls-version-min",
];

/// Inline `<tag>...</tag>` blocks that may appear in a config. Bodies are not parsed as directives.
pub const INLINE_BLOCK_TAGS: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt"];

/// Options for generating a sanitized OpenVPN config for `openvpn.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenVpnBuildOptions {
    /// Port for the OpenVPN management interface on 127.0.0.1.
    pub management_port: Option<u16>,
    /// Optional password file path for the management interface.
    pub management_pass_file: Option<String>,
    /// Optional credentials file path for `auth-user-pass`.
    pub auth_user_pass_file: Option<String>,
    /// Whether to prefer the ovpn-dco kernel driver (`windows-driver ovpn-dco`).
    pub prefer_dco: bool,
    /// Explicit windows driver override ("ovpn-dco", "wintun", "tap-windows6").
    pub windows_driver: Option<String>,
    /// Do not execute routes automatically (handled via route surgery).
    pub route_noexec: bool,
    /// Do not pull routes from server (`route-nopull`).
    pub route_nopull: bool,
}

/// Classification of one config line.
enum Scanned {
    /// Blank line or comment.
    Skip,
    /// Inline block marker or a line inside an inline block; kept verbatim.
    Pass,
    /// An allowlisted directive. Tokens are unquoted, and the name is lowercase.
    Directive(Vec<String>),
}

/// Checks one line against the allowlist. Errors carry the offending directive or tag name only.
fn scan_line(raw: &str, block: &mut Option<String>) -> Result<Scanned, String> {
    let trimmed = raw.trim();
    if let Some(tag) = block.as_deref() {
        if trimmed == format!("</{tag}>") {
            *block = None;
            return Ok(Scanned::Pass);
        }
        // Reject angle brackets (which OpenVPN could treat as an inline tag or prefix-close
        // such as `</ca> #`) and unexpected control characters inside inline blocks.
        if trimmed.contains(['<', '>']) || raw.chars().any(|c| c.is_control() && c != '\t') {
            return Err(tag.to_string());
        }
        return Ok(Scanned::Pass);
    }
    if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        if inner.starts_with('/') || !INLINE_BLOCK_TAGS.contains(&inner) {
            return Err(inner.trim_start_matches('/').to_ascii_lowercase());
        }
        *block = Some(inner.to_string());
        return Ok(Scanned::Pass);
    }

    let clean = trimmed.split(['#', ';']).next().unwrap_or("").trim();
    let clean = clean.strip_prefix("--").unwrap_or(clean);
    let mut tokens: Vec<String> = clean
        .split_whitespace()
        .map(|t| t.trim_matches(['"', '\'']).to_string())
        .collect();
    if tokens.is_empty() {
        return Ok(Scanned::Skip);
    }
    tokens[0].make_ascii_lowercase();
    let name = tokens[0].as_str();
    if !ALLOWED_OPENVPN_DIRECTIVES.contains(&name) {
        return Err(name.to_string());
    }
    if name == "auth-user-pass" && tokens.len() > 1 {
        return Err(name.to_string());
    }
    Ok(Scanned::Directive(tokens))
}

/// Parse an OpenVPN `.ovpn` configuration into a [`Profile`].
///
/// Rejects any directive outside [`ALLOWED_OPENVPN_DIRECTIVES`] with
/// [`LinkError::DisallowedDirective`], naming the directive but not its value.
pub fn parse_openvpn_conf(text: &str, fallback_name: &str) -> Res<Profile> {
    let mut remote_host = None::<String>;
    let mut remote_port = None::<u16>;
    let mut proto = OpenVpnProto::Udp;
    let mut block = None::<String>;
    let mut sanitized_lines = Vec::new();

    for raw_line in text.lines() {
        match scan_line(raw_line, &mut block).map_err(LinkError::DisallowedDirective)? {
            Scanned::Skip => {}
            Scanned::Pass => sanitized_lines.push(raw_line.to_string()),
            Scanned::Directive(tokens) => {
                sanitized_lines.push(raw_line.to_string());
                match tokens[0].as_str() {
                    "remote" => {
                        if tokens.len() > 1 && remote_host.is_none() {
                            let host = tokens[1].trim_matches(['[', ']']);
                            if !host.is_empty() {
                                remote_host = Some(host.to_string());
                            }
                        }
                        if let (Some(raw), None) = (tokens.get(2), remote_port)
                            && let Ok(p @ 1..) = raw.parse::<u16>()
                        {
                            remote_port = Some(p);
                        }
                        if tokens.len() > 3 && tokens[3].to_ascii_lowercase().starts_with("tcp") {
                            proto = OpenVpnProto::Tcp;
                        }
                    }
                    "port" | "rport" => {
                        if let (Some(raw), None) = (tokens.get(1), remote_port)
                            && let Ok(p @ 1..) = raw.parse::<u16>()
                        {
                            remote_port = Some(p);
                        }
                    }
                    "proto" if tokens.len() > 1 => {
                        proto = if tokens[1].to_ascii_lowercase().starts_with("tcp") {
                            OpenVpnProto::Tcp
                        } else {
                            OpenVpnProto::Udp
                        };
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some(unclosed) = block {
        return Err(LinkError::DisallowedDirective(unclosed));
    }

    let server = remote_host.ok_or(LinkError::Missing("remote"))?;
    let port = remote_port.unwrap_or(1194);
    let name = if fallback_name.is_empty() {
        default_name(&server, port)
    } else {
        fallback_name.to_string()
    };

    Ok(Profile {
        name,
        server,
        port,
        protocol: Protocol::OpenVpn {
            proto,
            ovpn_config: sanitized_lines.join("\n"),
            username: None,
            password: None,
            prefer_dco: true,
        },
    })
}

/// Escapes backslashes and quotes for OpenVPN double-quoted option values.
fn escape_ovpn_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Build a complete, sanitized OpenVPN config file for process execution.
pub fn build_openvpn_config(profile: &Profile, opts: &OpenVpnBuildOptions) -> Result<String, BuildError> {
    let (proto, ovpn_config, username, password, prefer_dco) = match &profile.protocol {
        Protocol::OpenVpn { proto, ovpn_config, username, password, prefer_dco } => {
            (*proto, ovpn_config, username, password, *prefer_dco)
        }
        _ => return Err(BuildError::Unsupported("expected openvpn profile")),
    };

    let mut out = Vec::new();
    out.push("# Generated by xsecure".to_string());
    out.push("client".to_string());
    out.push("dev tun".to_string());
    out.push(format!("proto {}", proto.as_str()));
    out.push(format!("remote {} {}", profile.server, profile.port));
    out.push("resolv-retry infinite".to_string());
    out.push("nobind".to_string());
    out.push("persist-key".to_string());
    out.push("persist-tun".to_string());

    // Windows driver selection.
    if let Some(ref drv) = opts.windows_driver {
        out.push(format!("windows-driver {drv}"));
    } else if prefer_dco || opts.prefer_dco {
        out.push("windows-driver ovpn-dco".to_string());
    }

    // Management interface; the password file path is quoted in case it contains spaces.
    if let Some(port) = opts.management_port {
        if let Some(ref pass) = opts.management_pass_file {
            out.push(format!("management 127.0.0.1 {port} \"{}\"", escape_ovpn_quoted(pass)));
        } else {
            out.push(format!("management 127.0.0.1 {port}"));
        }
        out.push("management-query-passwords".to_string());
        out.push("management-hold".to_string());
    }

    // Auth user pass.
    if let Some(ref file) = opts.auth_user_pass_file {
        out.push(format!("auth-user-pass \"{}\"", escape_ovpn_quoted(file)));
    } else if username.is_some() || password.is_some() {
        out.push("auth-user-pass".to_string());
    }

    // Route flags.
    if opts.route_noexec {
        out.push("route-noexec".to_string());
    }
    if opts.route_nopull {
        out.push("route-nopull".to_string());
    }

    // Append preserved config lines. Directives emitted above are dropped here; anything
    // outside the allowlist is an error, never silently skipped.
    let mut block = None::<String>;
    for line in ovpn_config.lines() {
        match scan_line(line, &mut block).map_err(BuildError::DisallowedDirective)? {
            Scanned::Skip => {}
            Scanned::Pass => out.push(line.to_string()),
            Scanned::Directive(tokens) => {
                let emitted = matches!(
                    tokens[0].as_str(),
                    "client"
                        | "dev"
                        | "proto"
                        | "remote"
                        | "resolv-retry"
                        | "nobind"
                        | "persist-key"
                        | "persist-tun"
                        | "auth-user-pass"
                        | "route-nopull"
                );
                if !emitted {
                    out.push(line.to_string());
                }
            }
        }
    }
    if let Some(unclosed) = block {
        return Err(BuildError::DisallowedDirective(unclosed));
    }

    out.push(String::new());
    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "client\ndev tun\nproto udp\nremote 198.51.100.1 1194\nverb 3\n\
        cipher AES-256-GCM\nremote-cert-tls server\nkeepalive 10 60\n\
        <ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";

    fn reject_name(text: &str) -> String {
        match parse_openvpn_conf(text, "T") {
            Err(LinkError::DisallowedDirective(name)) => name,
            other => panic!("expected DisallowedDirective for {text:?}, got {other:?}"),
        }
    }

    #[test]
    fn normal_client_config_accepted() {
        let p = parse_openvpn_conf(CLIENT, "T").unwrap();
        assert_eq!(p.server, "198.51.100.1");
        assert_eq!(p.port, 1194);
        let opts = OpenVpnBuildOptions { management_port: Some(11194), ..Default::default() };
        let cfg = build_openvpn_config(&p, &opts).unwrap();
        assert!(cfg.contains("management 127.0.0.1 11194"));
        assert!(cfg.contains("<ca>"));
    }

    #[test]
    fn dangerous_directives_are_rejected_by_name() {
        let cases = [
            ("--plugin x", "plugin"),
            ("plugin x", "plugin"),
            ("up cmd", "up"),
            ("--up cmd", "up"),
            ("log-append f", "log-append"),
            ("pkcs11-providers x", "pkcs11-providers"),
            ("engine x", "engine"),
            ("writepid f", "writepid"),
            ("script-security 2", "script-security"),
            ("ca /path/ca.pem", "ca"),
            ("auth-user-pass /path/creds.txt", "auth-user-pass"),
            ("management 127.0.0.1 1", "management"),
        ];
        for (line, want) in cases {
            let name = reject_name(&format!("{CLIENT}{line}\n"));
            assert_eq!(name, want, "error must name the directive for {line:?}");
        }
    }

    #[test]
    fn unknown_inline_block_is_rejected() {
        let text = "client\nremote 1.2.3.4 1194\n<connection>\nremote 5.6.7.8\n</connection>\n";
        assert_eq!(reject_name(text), "connection");
    }

    #[test]
    fn comments_and_inline_block_bodies_are_not_directives() {
        let text = format!("{CLIENT}# up /evil\n; plugin x\n<tls-auth>\nup not-a-directive\n</tls-auth>\n");
        assert!(parse_openvpn_conf(&text, "T").is_ok());
    }

    #[test]
    fn build_rejects_disallowed_profile_lines() {
        let mut p = parse_openvpn_conf(CLIENT, "T").unwrap();
        if let Protocol::OpenVpn { ovpn_config, .. } = &mut p.protocol {
            ovpn_config.push_str("\nup /evil\n");
        }
        let err = build_openvpn_config(&p, &OpenVpnBuildOptions::default()).unwrap_err();
        assert!(matches!(err, BuildError::DisallowedDirective(ref n) if n == "up"), "{err:?}");
    }

    #[test]
    fn inline_block_prefix_close_and_unclosed_and_uppercase_are_rejected() {
        let bypass = "client\nremote 1.2.3.4 1194\n<ca>\n</ca> #\nscript-security 2\nup evil\n</ca>\n";
        assert_eq!(reject_name(bypass), "ca");

        let unclosed = "client\nremote 1.2.3.4 1194\n<ca>\nMIIB\n";
        assert_eq!(reject_name(unclosed), "ca");

        let uppercase = "client\nremote 1.2.3.4 1194\n<CA>\nMIIB\n</CA>\n";
        assert_eq!(reject_name(uppercase), "ca");

        let mut p = parse_openvpn_conf(CLIENT, "T").unwrap();
        if let Protocol::OpenVpn { ovpn_config, .. } = &mut p.protocol {
            *ovpn_config = "client\nremote 1.2.3.4 1194\n<ca>\nMIIB\n".to_string();
        }
        assert!(matches!(
            build_openvpn_config(&p, &OpenVpnBuildOptions::default()),
            Err(BuildError::DisallowedDirective(ref n)) if n == "ca"
        ));
    }

    #[test]
    fn windows_paths_in_quoted_options_are_escaped() {
        let p = parse_openvpn_conf(CLIENT, "T").unwrap();
        let opts = OpenVpnBuildOptions {
            management_port: Some(11194),
            management_pass_file: Some(r"C:\ProgramData\xsecure\run\mgmt.pw".to_string()),
            auth_user_pass_file: Some(r"C:\ProgramData\xsecure\run\auth.txt".to_string()),
            ..Default::default()
        };
        let cfg = build_openvpn_config(&p, &opts).unwrap();
        assert!(cfg.contains(r#"management 127.0.0.1 11194 "C:\\ProgramData\\xsecure\\run\\mgmt.pw""#));
        assert!(cfg.contains(r#"auth-user-pass "C:\\ProgramData\\xsecure\\run\\auth.txt""#));
    }
}
