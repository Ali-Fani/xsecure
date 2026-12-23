// SPDX-License-Identifier: GPL-2.0-or-later

//! OpenVPN `.ovpn` parser and its translation to a sing-box `openvpn-client` endpoint.
//!
//! Input is untrusted user or subscription content. Only directives on
//! [`ALLOWED_OPENVPN_DIRECTIVES`] are accepted; everything else is rejected (allowlist, not
//! denylist). Inline blocks are limited to [`INLINE_BLOCK_TAGS`]. Nothing in the file is ever
//! executed or used as a path.

use crate::links::{LinkError, Res, b64_decode, default_name};
use crate::profile::{OpenVpnProto, Profile, Protocol};
use crate::singbox::BuildError;
use serde_json::{Map, Value, json};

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
    "verify-x509-name",
    "ncp-ciphers", // the old name of data-ciphers
    // Common in provider files; sing-box has no use for them.
    "auth-retry",
    "block-outside-dns",
    "explicit-exit-notify",
    "float",
    "mute",
    "mute-replay-warnings",
    "pull",
    "rcvbuf",
    "remote-random",
    "setenv",
    "sndbuf",
];

/// Inline `<tag>...</tag>` blocks that may appear in a config. Bodies are not parsed as directives.
pub const INLINE_BLOCK_TAGS: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "auth-user-pass"];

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
    // Username then password from an inline `<auth-user-pass>` block.
    let mut credentials = Vec::new();

    for raw_line in text.lines() {
        let in_auth = block.as_deref() == Some("auth-user-pass");
        match scan_line(raw_line, &mut block).map_err(LinkError::DisallowedDirective)? {
            Scanned::Skip => {}
            Scanned::Pass if in_auth || block.as_deref() == Some("auth-user-pass") => {
                let line = raw_line.trim();
                if in_auth && block.is_some() {
                    credentials.push(line.to_string());
                } else if !in_auth {
                    // Opening tag: keep a bare directive so the profile still asks for credentials.
                    sanitized_lines.push("auth-user-pass".to_string());
                }
            }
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
            username: credentials.first().cloned(),
            password: credentials.get(1).cloned(),
            prefer_dco: true,
        },
    })
}

/// Read a portable OpenVPN profile, checking its config against the same allowlist as a file.
pub(super) fn parse_exported_profile(payload: &str) -> Res<Profile> {
    let profile: Profile =
        serde_json::from_str(&b64_decode(payload)?).map_err(|_| LinkError::BadValue("openvpn profile"))?;
    let Protocol::OpenVpn { ovpn_config, .. } = &profile.protocol else {
        return Err(LinkError::BadValue("openvpn profile"));
    };
    // Keep the original text, including line endings, and report a safe error for invalid input.
    let parsed = parse_openvpn_conf(ovpn_config, &profile.name).map_err(|_| LinkError::BadValue("openvpn config"))?;
    if profile.server != parsed.server || profile.port != parsed.port {
        return Err(LinkError::BadValue("openvpn profile address"));
    }
    Ok(profile)
}

/// Translate a stored profile into a sing-box `openvpn-client` endpoint. Everything is passed
/// inline, so no key or certificate file is written.
pub fn openvpn_endpoint(profile: &Profile, tag: &str) -> Result<Value, BuildError> {
    let Protocol::OpenVpn { proto, ovpn_config, username, password, .. } = &profile.protocol else {
        return Err(BuildError::Unsupported("expected openvpn profile"));
    };

    let mut block = None::<String>;
    let mut blocks = std::collections::BTreeMap::<String, String>::new();
    let mut directives = Vec::new();
    for line in ovpn_config.lines() {
        let inside = block.clone();
        match scan_line(line, &mut block).map_err(BuildError::DisallowedDirective)? {
            Scanned::Skip => {}
            Scanned::Pass => {
                if let Some(tag) = inside.filter(|_| block.is_some()) {
                    let body = blocks.entry(tag).or_default();
                    body.push_str(line.trim());
                    body.push('\n');
                }
            }
            Scanned::Directive(tokens) => directives.push(tokens),
        }
    }
    if let Some(unclosed) = block {
        return Err(BuildError::DisallowedDirective(unclosed));
    }

    let arg = |name: &str| directives.iter().find(|t| t[0] == name).and_then(|t| t.get(1)).map(String::as_str);
    let has = |name: &str| directives.iter().any(|t| t[0] == name);
    let seconds = |v: &str| v.parse::<u32>().ok().map(|n| json!(format!("{n}s")));
    let number = |name: &str| arg(name).and_then(|v| v.parse::<u32>().ok());
    let network = |v: &str| if v.to_ascii_lowercase().starts_with("tcp") { "tcp" } else { "udp" };

    // Every `remote` line, for failover; the profile's own address if there are none.
    let default_port = number("port").or(number("rport")).unwrap_or(u32::from(profile.port));
    let mut servers: Vec<Value> = directives
        .iter()
        .filter(|t| t[0] == "remote" && t.len() > 1)
        .map(|t| {
            let port = t.get(2).and_then(|p| p.parse::<u16>().ok()).map_or(default_port, u32::from);
            json!({
                "server": t[1].trim_matches(['[', ']']),
                "server_port": port,
                "network": t.get(3).map_or(proto.as_str(), |p| network(p)),
            })
        })
        .collect();
    if servers.is_empty() {
        servers.push(json!({"server": profile.server, "server_port": profile.port, "network": proto.as_str()}));
    }

    let mut tls = Map::new();
    let Some(ca) = blocks.get("ca") else {
        return Err(BuildError::Empty("openvpn CA certificate (<ca> block)"));
    };
    tls.insert("certificate".into(), json!(ca));
    if let Some(c) = blocks.get("cert") {
        tls.insert("client_certificate".into(), json!(c));
    }
    if let Some(k) = blocks.get("key") {
        tls.insert("client_key".into(), json!(k));
    }
    // sing-box requires a server certificate by default; OpenVPN only when the file asks.
    tls.insert("remote_certificate_tls".into(), json!(arg("remote-cert-tls").unwrap_or("none")));
    // `verify-x509-name <name> [type]`: the name may be a quoted subject containing spaces.
    if let Some(t) = directives.iter().find(|t| t[0] == "verify-x509-name" && t.len() > 1) {
        let (name, kind) = match t[t.len() - 1].as_str() {
            kind @ ("subject" | "name" | "name-prefix") if t.len() > 2 => (&t[1..t.len() - 1], kind),
            _ => (&t[1..], "subject"),
        };
        let name = name.join(" ");
        tls.insert("server_name".into(), json!(name.trim_matches(['"', '\''])));
        tls.insert("server_name_type".into(), json!(kind));
    }
    if let Some(v) = arg("tls-version-min") {
        tls.insert("version_min".into(), json!(v));
    }
    let wrap = [("tls-auth", "tls_auth"), ("tls-crypt", "tls_crypt"), ("tls-crypt-v2", "tls_crypt_v2")]
        .into_iter()
        .find_map(|(tag, kind)| blocks.get(tag).map(|key| (kind, key)));
    if let Some((kind, key)) = wrap {
        let mut w = json!({"type": kind, "key": key});
        if kind == "tls_auth" {
            match arg("key-direction") {
                Some("0") => w["direction"] = json!("server"),
                Some("1") => w["direction"] = json!("client"),
                _ => {}
            }
        }
        tls.insert("control_wrap".into(), w);
    }

    let mut e = json!({"type": "openvpn-client", "tag": tag, "servers": servers, "tls": tls});
    if has("route-nopull") {
        e["route_no_pull"] = json!(true);
    }

    let mut ciphers: Vec<String> = arg("data-ciphers")
        .or(arg("ncp-ciphers"))
        .unwrap_or("AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305")
        .split(':')
        .map(str::to_ascii_uppercase)
        .collect();
    if let Some(cipher) = arg("cipher").map(str::to_ascii_uppercase) {
        if !ciphers.contains(&cipher) {
            ciphers.push(cipher.clone());
        }
        e["data_ciphers_fallback"] = json!(cipher);
    }
    e["data_ciphers"] = json!(ciphers);
    if let Some(a) = arg("auth") {
        e["auth"] = json!(a.to_ascii_uppercase());
    }

    if has("auth-user-pass") || username.is_some() || password.is_some() {
        let (Some(user), Some(pass)) = (username.as_deref(), password.as_deref()) else {
            return Err(BuildError::Empty("openvpn username and password"));
        };
        e["username"] = json!(user);
        e["password"] = json!(pass);
    }

    if let Some(mtu) = number("tun-mtu") {
        e["mtu"] = json!(mtu);
    }
    match number("mssfix") {
        Some(0) => e["mss_fix_disabled"] = json!(true),
        Some(n) => e["mss_fix"] = json!(n),
        None => {}
    }
    if let Some(n) = number("fragment") {
        e["fragment"] = json!(n);
    }
    if has("compress") || has("comp-lzo") {
        if has("compress") {
            e["compression"] = json!(arg("compress").unwrap_or("stub"));
        }
        if has("comp-lzo") {
            e["compression_lzo"] = json!(arg("comp-lzo").unwrap_or("adaptive"));
        }
        e["allow_compression"] = json!("asym");
    }

    let keepalive = directives.iter().find(|t| t[0] == "keepalive");
    let ping = arg("ping").or(keepalive.and_then(|t| t.get(1)).map(String::as_str));
    let restart = arg("ping-restart").or(keepalive.and_then(|t| t.get(2)).map(String::as_str));
    if let Some(v) = ping.and_then(seconds) {
        e["ping_interval"] = v;
    }
    if let Some(v) = restart.and_then(seconds) {
        e["ping_restart"] = v;
    }
    match arg("reneg-sec") {
        Some("0") => e["renegotiate_disabled"] = json!(true),
        Some(v) => {
            if let Some(v) = seconds(v) {
                e["renegotiate_interval"] = v;
            }
        }
        None => {}
    }
    Ok(e)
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
    fn client_config_becomes_endpoint() {
        let p = parse_openvpn_conf(CLIENT, "T").unwrap();
        assert_eq!(p.server, "198.51.100.1");
        assert_eq!(p.port, 1194);
        let e = openvpn_endpoint(&p, "proxy").unwrap();
        assert_eq!(e["type"], "openvpn-client");
        assert_eq!(e["servers"][0]["server"], "198.51.100.1");
        assert_eq!(e["servers"][0]["network"], "udp");
        assert!(e["tls"]["certificate"].as_str().unwrap().starts_with("-----BEGIN CERTIFICATE-----"));
        assert_eq!(e["tls"]["remote_certificate_tls"], "server");
        assert_eq!(e["data_ciphers_fallback"], "AES-256-GCM");
        assert_eq!(e["ping_interval"], "10s");
        assert_eq!(e["ping_restart"], "60s");
        assert!(e.get("username").is_none());
    }

    #[test]
    fn credentials_wrap_keys_and_extra_remotes_are_carried() {
        let text = format!(
            "{CLIENT}remote 198.51.100.2 443 tcp\nkey-direction 1\n<tls-auth>\nKEY\n</tls-auth>\n\
             <auth-user-pass>\nalice\ns3cret\n</auth-user-pass>\n"
        );
        let p = parse_openvpn_conf(&text, "T").unwrap();
        let Protocol::OpenVpn { ovpn_config, username, password, .. } = &p.protocol else { panic!() };
        assert_eq!((username.as_deref(), password.as_deref()), (Some("alice"), Some("s3cret")));
        assert!(!ovpn_config.contains("s3cret"), "password must not stay in the stored config");
        let e = openvpn_endpoint(&p, "proxy").unwrap();
        assert_eq!(e["password"], "s3cret");
        assert_eq!(e["servers"][1], json!({"server": "198.51.100.2", "server_port": 443, "network": "tcp"}));
        assert_eq!(e["tls"]["control_wrap"]["type"], "tls_auth");
        assert_eq!(e["tls"]["control_wrap"]["direction"], "client");
    }

    #[test]
    fn missing_ca_or_credentials_is_a_clear_error() {
        let p = parse_openvpn_conf("client\nremote 1.2.3.4 1194\n", "T").unwrap();
        assert!(matches!(openvpn_endpoint(&p, "proxy"), Err(BuildError::Empty(w)) if w.contains("CA")));
        let p = parse_openvpn_conf(&format!("{CLIENT}auth-user-pass\n"), "T").unwrap();
        assert!(matches!(openvpn_endpoint(&p, "proxy"), Err(BuildError::Empty(w)) if w.contains("password")));
    }

    /// Also covers the harmless lines provider files carry (`mute-replay-warnings`, `ncp-ciphers`).
    #[test]
    fn server_name_check_is_carried_over() {
        let endpoint = |line: &str| {
            let p = parse_openvpn_conf(&format!("{CLIENT}mute-replay-warnings\n{line}\n"), "t").unwrap();
            openvpn_endpoint(&p, "proxy").unwrap()["tls"].clone()
        };
        let tls = endpoint("verify-x509-name node.example.com name");
        assert_eq!(tls["server_name"], "node.example.com");
        assert_eq!(tls["server_name_type"], "name");
        let tls = endpoint("verify-x509-name \"C=CA, O=Example VPN\"");
        assert_eq!(tls["server_name"], "C=CA, O=Example VPN");
        assert_eq!(tls["server_name_type"], "subject");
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
        let err = openvpn_endpoint(&p, "proxy").unwrap_err();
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
            openvpn_endpoint(&p, "proxy"),
            Err(BuildError::DisallowedDirective(ref n)) if n == "ca"
        ));
    }
}
