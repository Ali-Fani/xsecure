// SPDX-License-Identifier: GPL-2.0-or-later

//! Makes the output of engine processes safe to show. Engines quote their input when they reject
//! it, so errors carry only a fixed reason, and log lines have everything taken from the server's
//! settings masked.

use std::collections::HashSet;

use serde_json::Value;

/// Shortest piece of a secret that is masked wherever it appears.
const PIECE: usize = 6;
const MASK: &str = "***";

/// `(any of these in the output, what is shown instead)`; the first match wins.
const REASONS: &[(&[&str], &str)] = &[
    // The supervisor retries without IPv6 on these exact words.
    (&["set ipv6 address"], "could not set ipv6 address on the tunnel adapter"),
    (
        &["without tls or other encryption is prohibited"],
        "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain",
    ),
    (&["only one usage of each socket", "address already in use"], "a local port is already in use"),
    (&["configure tun", "create tun", "open tun", "wintun"], "the tunnel adapter could not be created"),
    (
        &[
            "failed to build", "failed to load config", "decode config", "parse config", "read config", "unmarshal",
            "initialize outbound", "initialize endpoint", "create outbound", "create endpoint",
            "invalid character", "invalid uuid", "invalid key", "illegal base64", "unknown field", "panic:",
        ],
        "the engine did not accept the server settings",
    ),
    (
        &["auth_failed", "authentication failed", "login failed", "invalid credentials", "unauthorized"],
        "the server refused the login",
    ),
    (&["no such host", "lookup "], "the server name could not be resolved"),
    (&["refused"], "the connection was refused"),
    (&["i/o timeout", "deadline exceeded", "timed out"], "the server did not answer in time"),
    (&["x509", "certificate", "tls handshake", "tls: "], "the TLS handshake with the server failed"),
    (&["access is denied", "permission denied"], "Windows denied access"),
];

/// Words of a line that quotes rejected input; pieces too short to recognise could be in it.
const QUOTES_INPUT: &[&str] = &[
    "invalid", "illegal", "unknown ", "unsupported", "malformed", "unexpected", "failed to start", "failed to build",
    "failed to parse", "failed to load", "failed to decode", "decode ", "parse ", "unmarshal", "fatal", "panic:", "bad ",
];

/// Settings that name things rather than protect them; masking them would only make logs useless.
const PLAIN_KEYS: &[&str] = &[
    "type", "tag", "protocol", "server", "address", "endpoint", "listen", "server_name", "serverName", "host", "Host",
    "inbound", "outbound", "outbounds", "inboundTag", "outboundTag", "detour", "final", "default", "network", "method",
    "security", "flow", "alpn", "domain_resolver", "default_domain_resolver", "domainStrategy", "dialerProxy", "mode",
    "congestion_control", "packet_encoding", "flavor", "version", "level", "loglevel", "output", "external_controller",
    "interface_name", "default_interface", "stack", "strategy", "allowed_ips", "local_addresses", "dns", "packets",
    "length", "interval", "cipher", "data_ciphers", "certificate", "ca", "DataRootDirectory",
];

/// The fixed reason that best describes `output`, or `None` if it is not a known failure.
fn known_reason(output: &str) -> Option<&'static str> {
    let low = output.to_ascii_lowercase();
    REASONS.iter().find(|(words, _)| words.iter().any(|w| low.contains(w))).map(|(_, reason)| *reason)
}

/// Why an engine failed, never quoting its output.
pub(crate) fn failure_reason(output: &str) -> &'static str {
    known_reason(output).unwrap_or("the engine gave no known reason")
}

/// Masks the secrets of one engine's config in its log lines.
#[derive(Default)]
pub(crate) struct Redactor {
    pieces: HashSet<[u8; PIECE]>,
    short: HashSet<String>,
}

impl Redactor {
    /// `files` are the generated config files: JSON, or Tor's `torrc`.
    pub(crate) fn new<'a>(files: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut r = Self::default();
        for bytes in files {
            if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
                r.collect(&v);
                continue;
            }
            for bridge in String::from_utf8_lossy(bytes).lines().filter_map(|l| l.strip_prefix("Bridge ")) {
                // The transport name and the address are not secret.
                for word in bridge.split_whitespace().skip(1).filter(|w| w.parse::<std::net::SocketAddr>().is_err()) {
                    r.add(word.split_once('=').map_or(word, |(_, value)| value));
                }
            }
        }
        r
    }

    fn collect(&mut self, v: &Value) {
        match v {
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("openvpn-client") {
                    if let Some(servers) = map.get("servers").and_then(Value::as_array) {
                        for address in servers.iter().filter_map(|s| s.get("server")?.as_str()) {
                            self.add(address);
                        }
                    }
                    if let Some(cert) = map.get("tls").and_then(|tls| tls.get("certificate")).and_then(Value::as_str) {
                        self.add(cert);
                    }
                }
                for (key, value) in map {
                    // Routing rules are the user's own list, not server settings.
                    let plain = value.is_string() || value.as_array().is_some_and(|a| a.iter().all(Value::is_string));
                    if !(matches!(key.as_str(), "route" | "routing" | "rules") || plain && PLAIN_KEYS.contains(&key.as_str())) {
                        self.collect(value);
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|i| self.collect(i)),
            Value::String(s) => self.add(s),
            _ => {}
        }
    }

    fn add(&mut self, secret: &str) {
        let secret = secret.split_once("://").map_or(secret, |(_, rest)| rest).trim().to_ascii_lowercase();
        if matches!(secret.as_str(), "none" | "auto") {
            return;
        }
        if secret.len() < PIECE {
            if secret.chars().any(char::is_alphanumeric) {
                self.short.insert(secret);
            }
            return;
        }
        self.pieces.extend(secret.as_bytes().windows(PIECE).map(|w| <[u8; PIECE]>::try_from(w).expect("window size")));
    }

    /// One line of engine output, safe for the log.
    pub(crate) fn line(&self, line: &str) -> String {
        let low = line.to_ascii_lowercase();
        if QUOTES_INPUT.iter().any(|w| low.contains(w)) {
            return format!("[details hidden] {}", known_reason(line).unwrap_or("the engine reported a problem"));
        }
        let bytes = low.as_bytes();
        let mut hidden = vec![false; bytes.len()];
        for (i, w) in bytes.windows(PIECE).enumerate() {
            if self.pieces.contains(w) {
                hidden[i..i + PIECE].fill(true);
            }
        }
        for secret in &self.short {
            for (i, _) in low.match_indices(secret.as_str()) {
                let end = i + secret.len();
                let inside = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
                if !inside(low[..i].chars().next_back()) && !inside(low[end..].chars().next()) {
                    hidden[i..end].fill(true);
                }
            }
        }
        let mut out = String::with_capacity(line.len());
        let mut masking = false;
        for (i, c) in line.char_indices() {
            // A character is hidden with any of its bytes.
            let hide = hidden[i..i + c.len_utf8()].contains(&true);
            if !hide {
                out.push(c);
            } else if !masking {
                out.push_str(MASK);
            }
            masking = hide;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_openvpn_relay_address_and_certificate() {
        let config = br#"{"endpoints":[{"type":"openvpn-client","servers":[{"server":"45.67.89.123"}],"tls":{"certificate":"test-certificate-body"}}]}"#;
        let redact = Redactor::new([config.as_slice()]);
        let message = redact.line("OpenVPN dialing 45.67.89.123 with test-certificate-body");
        assert_eq!(message, "OpenVPN dialing *** with ***");
    }

    #[test]
    fn masks_whole_secrets_and_pieces_but_keeps_the_rest() {
        let cfg = br#"{"outbounds":[{"type":"vless","tag":"p-1","server":"vpn.example.com","uuid":"11111111-AAAA-3333-4444-555555555555",
            "password":"pw1","tls":{"server_name":"sni.example.com","reality":{"public_key":"CanaryPublicKey"}}}],
            "route":{"rules":[{"domain":"visited.example"}]}}"#;
        let r = Redactor::new([&cfg[..]]);
        assert_eq!(r.line("dial vpn.example.com for p-1 (visited.example)"), "dial vpn.example.com for p-1 (visited.example)");
        assert_eq!(r.line("user 11111111-aaaa-3333-4444-555555555555 left"), "user *** left");
        assert_eq!(r.line("key ...naryPubl..."), "key ...***...");
        assert_eq!(r.line("login u:pw1@x, pw123"), "login u:***@x, pw123");
        assert_eq!(r.line("ключ CanaryPublicKey ключ"), "ключ *** ключ");
    }

    #[test]
    fn masks_tor_bridge_secrets() {
        let torrc = b"SocksPort 127.0.0.1:9\nBridge obfs4 1.2.3.4:443 FINGERPRINT0123 cert=CANARYcert iat-mode=0\n";
        let r = Redactor::new([&torrc[..]]);
        assert_eq!(r.line("bridge $FINGERPRINT0123 at 1.2.3.4:443 cert CANARYcert"), "bridge $*** at 1.2.3.4:443 cert ***");
        assert_eq!(r.line("[notice] Bootstrapped 100% (done): Done"), "[notice] Bootstrapped 100% (done): Done");
    }

    #[test]
    fn lines_that_quote_input_are_replaced() {
        let r = Redactor::default();
        for line in ["common/uuid: invalid UUID: CANARY", "FATAL[0000] initialize outbound[0]: unknown uTLS fingerprint: CANARY"] {
            assert_eq!(r.line(line), "[details hidden] the engine did not accept the server settings");
        }
    }

    #[test]
    fn reasons_are_fixed_texts() {
        let raw = "Xray 26.11.9 (Xray, Penetrates Everything.)\n[Info] infra/conf/serial: Reading config: x\n\
            Failed to start: main: failed to load config files: [x] > infra/conf: vless without TLS or other encryption is prohibited unless";
        assert!(failure_reason(raw).starts_with("vless without TLS or other encryption is prohibited"));
        assert!(failure_reason("configure tun interface: set ipv6 address: Element not found.").contains("set ipv6 address"));
        assert_eq!(failure_reason("CANARY"), "the engine gave no known reason");
    }
}
