// SPDX-License-Identifier: GPL-2.0-or-later

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    native_outbound, server_hosts,
};
use crate::links::export::{build_url, enc, fmt_fragment, push_opt, push_security, push_transport};
use crate::links::{
    Parts, parse_fragment, query_security, query_transport, require, truthy, vmess,
};
use crate::profile::TlsFragment;
use crate::singbox::outbound::{put, put_mux, some_str, tls, transport};
use crate::{
    BuildError, EngineKind, LinkError, Profile, Protocol, Security, SidecarKind, Transport,
};

pub(super) struct Vless;
pub(super) static VLESS: Vless = Vless;

impl Driver for Vless {
    fn name(&self) -> &'static str {
        "vless"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["vless"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let uuid = require(p.user.clone(), "uuid")?;
        let encryption = match p.qs("encryption") {
            Some(raw) => {
                if raw
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0'))
                {
                    return Err(LinkError::BadValue("encryption"));
                }
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };
        let (flow, security, transport, mux, fragment) = (
            p.qs("flow"),
            query_security(&p, "none")?,
            query_transport(&p)?,
            truthy(p.q("mux")),
            parse_fragment(p.q("fragment"))?,
        );
        let pinned_peer_cert_sha256 = p.qs("pinnedPeerCertSha256");
        let verify_peer_cert_by_name = p.qs("verifyPeerCertByName");
        if pinned_peer_cert_sha256.as_deref().is_some_and(|pin| {
            pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            return Err(LinkError::BadValue("certificate pin"));
        }
        if (pinned_peer_cert_sha256.is_some() || verify_peer_cert_by_name.is_some())
            && !matches!(security, Security::Tls { insecure: false, .. })
        {
            return Err(LinkError::BadValue("TLS verification"));
        }
        Ok(p.profile(Protocol::Vless {
            uuid,
            flow,
            encryption,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
            security,
            transport,
            mux,
            fragment,
        }))
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::Vless {
            uuid,
            flow,
            encryption,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
            security,
            transport,
            mux,
            fragment,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_opt(&mut q, "flow", flow);
        push_opt(&mut q, "encryption", encryption);
        push_opt(&mut q, "pinnedPeerCertSha256", pinned_peer_cert_sha256);
        push_opt(&mut q, "verifyPeerCertByName", verify_peer_cert_by_name);
        push_security(&mut q, security);
        push_transport(&mut q, transport);
        if *mux {
            q.push(("mux".into(), "1".into()));
        }
        if let Some(frag) = fragment {
            q.push(("fragment".into(), fmt_fragment(frag)));
        }
        build_url("vless", Some(&enc(uuid)), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, profile: &Profile) -> Facts {
        let Protocol::Vless {
            transport,
            security,
            fragment,
            encryption,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
            ..
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        v2ray_facts(
            uses_xray(transport, fragment) || needs_encryption(encryption)
                || pinned_peer_cert_sha256.is_some() || verify_peer_cert_by_name.is_some(),
            transport,
            security,
        )
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Vless {
            uuid,
            flow,
            encryption,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
            security,
            transport: tr,
            mux,
            fragment,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut o = native_outbound(profile, tag, "vless")?;
        if fragment.is_some() {
            return Err(BuildError::Unsupported(
                "TLS fragment requires the xray sidecar",
            ));
        }
        if pinned_peer_cert_sha256.is_some() || verify_peer_cert_by_name.is_some() {
            return Err(BuildError::Unsupported("VLESS certificate verification requires Xray"));
        }
        if needs_encryption(encryption) {
            return Err(BuildError::Unsupported(
                "VLESS encryption requires the xray sidecar",
            ));
        }
        o.insert("uuid".into(), json!(uuid));
        put(&mut o, "flow", some_str(flow));
        put(&mut o, "tls", tls(security));
        put(&mut o, "transport", transport(tr, security)?);
        put_mux(&mut o, *mux);
        Ok(Native::Outbound(Value::Object(o)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        let Protocol::Vless { transport, .. } = &profile.protocol else {
            mismatch(self.name())
        };
        v2ray_hosts(profile, native, transport)
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct Vmess;
pub(super) static VMESS: Vmess = Vmess;

impl Driver for Vmess {
    fn name(&self) -> &'static str {
        "vmess"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["vmess"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        vmess::parse(input.rest)
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
            security,
            transport,
            mux,
            fragment,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };

        let mut m = Map::new();
        m.insert("v".into(), json!("2"));
        m.insert("ps".into(), json!(profile.name));
        m.insert("add".into(), json!(profile.server));
        m.insert("port".into(), json!(profile.port));
        m.insert("id".into(), json!(uuid));
        m.insert("aid".into(), json!(alter_id));
        m.insert("scy".into(), json!(cipher));
        match transport {
            Transport::Tcp => {
                m.insert("net".into(), json!("tcp"));
            }
            Transport::Ws { path, host } => {
                m.insert("net".into(), json!("ws"));
                m.insert("path".into(), json!(path));
                if let Some(h) = host {
                    m.insert("host".into(), json!(h));
                }
            }
            Transport::Grpc { service_name } => {
                m.insert("net".into(), json!("grpc"));
                m.insert("path".into(), json!(service_name));
            }
            Transport::H2 { path, host } => {
                m.insert("net".into(), json!("h2"));
                m.insert("path".into(), json!(path));
                if let Some(h) = host {
                    m.insert("host".into(), json!(h));
                }
            }
            Transport::HttpUpgrade { path, host } => {
                m.insert("net".into(), json!("httpupgrade"));
                m.insert("path".into(), json!(path));
                if let Some(h) = host {
                    m.insert("host".into(), json!(h));
                }
            }
            Transport::Quic => {
                m.insert("net".into(), json!("quic"));
            }
            Transport::Xhttp {
                path,
                host,
                mode,
                extra,
            } => {
                m.insert("net".into(), json!("xhttp"));
                m.insert("path".into(), json!(path));
                if let Some(h) = host {
                    m.insert("host".into(), json!(h));
                }
                if let Some(md) = mode {
                    m.insert("mode".into(), json!(md));
                }
                if let Some(ex) = extra {
                    m.insert("extra".into(), json!(ex.to_string()));
                }
            }
        }
        match security {
            Security::None => {
                m.insert("tls".into(), json!("none"));
            }
            Security::Tls {
                sni,
                alpn,
                fingerprint,
                insecure,
            } => {
                m.insert("tls".into(), json!("tls"));
                if let Some(s) = sni {
                    m.insert("sni".into(), json!(s));
                }
                if !alpn.is_empty() {
                    m.insert("alpn".into(), json!(alpn.join(",")));
                }
                if let Some(fp) = fingerprint {
                    m.insert("fp".into(), json!(fp));
                }
                if *insecure {
                    m.insert("allowInsecure".into(), json!("1"));
                }
            }
            Security::Reality {
                sni,
                public_key,
                short_id,
                fingerprint,
            } => {
                m.insert("tls".into(), json!("reality"));
                m.insert("pbk".into(), json!(public_key));
                for (key, value) in [("sni", sni), ("sid", short_id), ("fp", fingerprint)] {
                    if let Some(v) = value {
                        m.insert(key.into(), json!(v));
                    }
                }
            }
        }
        if *mux {
            m.insert("mux".into(), json!("1"));
        }
        if let Some(frag) = fragment {
            m.insert("fragment".into(), json!(fmt_fragment(frag)));
        }
        let payload = serde_json::to_string(&Value::Object(m)).expect("valid JSON");
        format!("vmess://{}", STANDARD.encode(payload))
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, profile: &Profile) -> Facts {
        let Protocol::Vmess {
            transport,
            security,
            fragment,
            ..
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        v2ray_facts(uses_xray(transport, fragment), transport, security)
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
            security,
            transport: tr,
            mux,
            fragment,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut o = native_outbound(profile, tag, "vmess")?;
        if fragment.is_some() {
            return Err(BuildError::Unsupported(
                "TLS fragment requires the xray sidecar",
            ));
        }
        o.insert("uuid".into(), json!(uuid));
        o.insert("alter_id".into(), json!(alter_id));
        o.insert(
            "security".into(),
            json!(if cipher.is_empty() { "auto" } else { cipher }),
        );
        put(&mut o, "tls", tls(security));
        put(&mut o, "transport", transport(tr, security)?);
        put_mux(&mut o, *mux);
        Ok(Native::Outbound(Value::Object(o)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        let Protocol::Vmess { transport, .. } = &profile.protocol else {
            mismatch(self.name())
        };
        v2ray_hosts(profile, native, transport)
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct Trojan;
pub(super) static TROJAN: Trojan = Trojan;

impl Driver for Trojan {
    fn name(&self) -> &'static str {
        "trojan"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["trojan"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let password = require(p.user.clone(), "password")?;
        let (security, transport, mux, fragment) = (
            query_security(&p, "tls")?,
            query_transport(&p)?,
            truthy(p.q("mux")),
            parse_fragment(p.q("fragment"))?,
        );
        Ok(p.profile(Protocol::Trojan {
            password,
            security,
            transport,
            mux,
            fragment,
        }))
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::Trojan {
            password,
            security,
            transport,
            mux,
            fragment,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_security(&mut q, security);
        push_transport(&mut q, transport);
        if *mux {
            q.push(("mux".into(), "1".into()));
        }
        if let Some(frag) = fragment {
            q.push(("fragment".into(), fmt_fragment(frag)));
        }
        build_url("trojan", Some(&enc(password)), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, profile: &Profile) -> Facts {
        let Protocol::Trojan {
            transport,
            security,
            fragment,
            ..
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        v2ray_facts(uses_xray(transport, fragment), transport, security)
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Trojan {
            password,
            security,
            transport: tr,
            mux,
            fragment,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut o = native_outbound(profile, tag, "trojan")?;
        if fragment.is_some() {
            return Err(BuildError::Unsupported(
                "TLS fragment requires the xray sidecar",
            ));
        }
        o.insert("password".into(), json!(password));
        put(&mut o, "tls", tls(security));
        put(&mut o, "transport", transport(tr, security)?);
        put_mux(&mut o, *mux);
        Ok(Native::Outbound(Value::Object(o)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        let Protocol::Trojan { transport, .. } = &profile.protocol else {
            mismatch(self.name())
        };
        v2ray_hosts(profile, native, transport)
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

fn needs_encryption(encryption: &Option<String>) -> bool {
    encryption
        .as_deref()
        .is_some_and(|e| !e.is_empty() && !e.eq_ignore_ascii_case("none"))
}

fn uses_xray(transport: &Transport, fragment: &Option<TlsFragment>) -> bool {
    matches!(transport, Transport::Xhttp { .. }) || fragment.is_some()
}

fn needs_udp(transport: &Transport, security: &Security) -> bool {
    match transport {
        Transport::Quic => true,
        Transport::Xhttp { extra, .. } => {
            matches!(security, Security::Tls { alpn, .. } if alpn.as_slice() == ["h3"])
                || extra
                    .as_ref()
                    .and_then(|v| v.pointer("/downloadSettings/tlsSettings/alpn"))
                    == Some(&json!(["h3"]))
        }
        _ => false,
    }
}

fn v2ray_facts(xray: bool, transport: &Transport, security: &Security) -> Facts {
    let (engine, dial, hop) = if xray {
        let dial = if needs_udp(transport, security) {
            Dial::NeedsUdp
        } else {
            Dial::Stream
        };
        (
            EngineKind::Sidecar(SidecarKind::Xray),
            dial,
            Hop::XrayBridge,
        )
    } else {
        (EngineKind::SingBox, Dial::InspectNative, Hop::Native)
    };
    Facts {
        engine,
        udp: true,
        udp_needs_udp_path: false,
        dial,
        ip_tunnel: false,
        logs_in_on_start: false,
        entry: hop,
        exit: hop,
    }
}

fn v2ray_hosts<'a>(
    profile: &'a Profile,
    native: Option<&'a Native>,
    transport: &'a Transport,
) -> Vec<&'a str> {
    let mut hosts = server_hosts(profile, native);
    if native.is_none()
        && let Transport::Xhttp {
            extra: Some(extra), ..
        } = transport
        && let Some(addr) = extra
            .pointer("/downloadSettings/address")
            .and_then(Value::as_str)
        && !addr.is_empty()
    {
        hosts.push(addr);
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::driver;
    use crate::protocols::tests::{check_driver, fixtures};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = std::collections::BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["vless", "vmess", "trojan"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 3);
    }

    fn tls_security(alpn: &[&str]) -> Security {
        Security::Tls {
            sni: None,
            alpn: alpn.iter().map(|value| (*value).into()).collect(),
            fingerprint: None,
            insecure: false,
        }
    }

    fn fragment() -> TlsFragment {
        TlsFragment {
            packets: "tlshello".into(),
            length: "100-200".into(),
            interval: "10-20".into(),
        }
    }

    #[test]
    fn vless_ws_tls_link_and_outbound() {
        let profile = VLESS
            .parse(LinkInput {
                scheme: "vless",
                full: "vless://u@h.example:443?security=tls&sni=s&type=ws&path=/p&mux=1#n",
                rest: "u@h.example:443?security=tls&sni=s&type=ws&path=/p&mux=1#n",
            })
            .unwrap();
        assert_eq!(
            profile,
            Profile {
                name: "n".into(),
                server: "h.example".into(),
                port: 443,
                protocol: Protocol::Vless {
                    uuid: "u".into(),
                    flow: None,
                    encryption: None,
                    pinned_peer_cert_sha256: None,
                    verify_peer_cert_by_name: None,
                    security: Security::Tls {
                        sni: Some("s".into()),
                        alpn: vec![],
                        fingerprint: None,
                        insecure: false,
                    },
                    transport: Transport::Ws {
                        path: "/p".into(),
                        host: None
                    },
                    mux: true,
                    fragment: None,
                },
            }
        );
        assert_eq!(
            VLESS.export(&profile),
            "vless://u@h.example:443?security=tls&sni=s&type=ws&path=%2Fp&mux=1#n"
        );
        assert!(
            matches!(VLESS.native(&profile, "proxy"), Ok(Native::Outbound(value))
            if value == json!({
                "type": "vless",
                "tag": "proxy",
                "server": "h.example",
                "server_port": 443,
                "uuid": "u",
                "tls": {"enabled": true, "server_name": "s"},
                "transport": {"type": "ws", "path": "/p"},
                "multiplex": {"enabled": true, "protocol": "h2mux"}
            }))
        );
    }

    #[test]
    fn v2ray_transport_dial_and_upstream_hosts() {
        for (transport, security, fragment, dial, hop) in [
            (
                xhttp_download(),
                tls_security(&["h3"]),
                None,
                Dial::NeedsUdp,
                Hop::XrayBridge,
            ),
            (
                xhttp_download(),
                tls_security(&["h3", "h2"]),
                None,
                Dial::Stream,
                Hop::XrayBridge,
            ),
            (
                Transport::Tcp,
                Security::None,
                Some(fragment()),
                Dial::Stream,
                Hop::XrayBridge,
            ),
            (
                Transport::Quic,
                tls_security(&[]),
                None,
                Dial::InspectNative,
                Hop::Native,
            ),
        ] {
            let cases: [(&dyn Driver, Protocol); 3] = [
                (
                    &VLESS,
                    Protocol::Vless {
                        uuid: "u".into(),
                        flow: None,
                        encryption: None,
                        pinned_peer_cert_sha256: None,
                        verify_peer_cert_by_name: None,
                        security: security.clone(),
                        transport: transport.clone(),
                        mux: false,
                        fragment: fragment.clone(),
                    },
                ),
                (
                    &VMESS,
                    Protocol::Vmess {
                        uuid: "u".into(),
                        alter_id: 0,
                        cipher: "auto".into(),
                        security: security.clone(),
                        transport: transport.clone(),
                        mux: false,
                        fragment: fragment.clone(),
                    },
                ),
                (
                    &TROJAN,
                    Protocol::Trojan {
                        password: "p".into(),
                        security,
                        transport: transport.clone(),
                        mux: false,
                        fragment,
                    },
                ),
            ];
            for (driver, protocol) in cases {
                let mut profile = Profile {
                    name: "n".into(),
                    server: "h.example".into(),
                    port: 443,
                    protocol,
                };
                let facts = driver.facts(&profile);
                assert_eq!((facts.dial, facts.entry, facts.exit), (dial, hop, hop));
                if matches!(transport, Transport::Xhttp { .. }) {
                    assert_eq!(
                        driver.upstream_hosts(&profile, None),
                        ["h.example", "download.example"]
                    );
                    let native = Native::Outbound(json!({"server": "h.example"}));
                    assert_eq!(
                        driver.upstream_hosts(&profile, Some(&native)),
                        ["h.example"]
                    );
                    profile.server.clear();
                    assert_eq!(driver.upstream_hosts(&profile, None), ["download.example"]);
                }
            }
        }
    }

    fn xhttp_download() -> Transport {
        Transport::Xhttp {
            path: "/".into(),
            host: None,
            mode: None,
            extra: Some(json!({"downloadSettings": {"address": "download.example"}})),
        }
    }

    #[test]
    fn vless_native_error_order() {
        let mut profile = Profile {
            name: "n".into(),
            server: "h.example".into(),
            port: 443,
            protocol: Protocol::Vless {
                uuid: "u".into(),
                flow: None,
                encryption: Some("configured".into()),
                pinned_peer_cert_sha256: None,
                verify_peer_cert_by_name: None,
                security: Security::None,
                transport: Transport::Tcp,
                mux: false,
                fragment: Some(fragment()),
            },
        };
        assert!(matches!(
            VLESS.native(&profile, "proxy"),
            Err(BuildError::Unsupported(
                "TLS fragment requires the xray sidecar"
            ))
        ));
        profile.server.clear();
        assert!(matches!(
            VLESS.native(&profile, "proxy"),
            Err(BuildError::Empty("profile server"))
        ));
    }
}

#[cfg(test)]
mod pinned_tests {
    use super::VLESS;
    use crate::protocols::Driver;
    use crate::{Profile, Protocol, Security, Transport};

    #[test]
    fn vless_flow_is_exported_before_encryption() {
        let profile = Profile {
            name: "n".into(),
            server: "h.example".into(),
            port: 443,
            protocol: Protocol::Vless {
                uuid: "u".into(),
                flow: Some("xtls-rprx-vision".into()),
                encryption: Some("mlkem".into()),
                pinned_peer_cert_sha256: None,
                verify_peer_cert_by_name: None,
                security: Security::None,
                transport: Transport::Tcp,
                mux: false,
                fragment: None,
            },
        };
        assert!(
            VLESS.export(&profile)
                == "vless://u@h.example:443?flow=xtls-rprx-vision&encryption=mlkem&security=none&type=tcp#n",
            "export"
        );
    }
}
