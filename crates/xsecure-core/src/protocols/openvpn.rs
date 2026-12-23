// SPDX-License-Identifier: GPL-2.0-or-later

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_edit_fields, mismatch,
    require_server, server_hosts,
};
use crate::links::openvpn::parse_exported_profile;
use crate::links::{Parts, non_empty};
use crate::{
    BuildError, EngineKind, LinkError, OpenVpnProto, Profile, Protocol, openvpn_endpoint,
    parse_openvpn_conf,
};

pub(super) struct OpenVpn;
pub(super) static OPENVPN: OpenVpn = OpenVpn;

impl Driver for OpenVpn {
    fn name(&self) -> &'static str {
        "openvpn"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["openvpn"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        if let Some(payload) = input.rest.strip_prefix('/') {
            return parse_exported_profile(payload);
        }
        let p = Parts::parse(input.full, Some(1194))?;
        let username = non_empty(Some(p.user.clone()));
        let password = non_empty(p.pass.clone());
        let proto = match p.q("proto").unwrap_or("udp").to_ascii_lowercase().as_str() {
            "tcp" | "tcp4" | "tcp6" => OpenVpnProto::Tcp,
            _ => OpenVpnProto::Udp,
        };
        let prefer_dco = !matches!(p.q("dco"), Some("0" | "false"));
        let minimal_config = format!(
            "client\ndev tun\nproto {}\nremote {} {}\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n",
            proto.as_str(),
            p.host,
            p.port,
        );
        Ok(p.profile(Protocol::OpenVpn {
            proto,
            ovpn_config: minimal_config,
            username,
            password,
            prefer_dco,
        }))
    }
    fn export(&self, profile: &Profile) -> String {
        // A hostless link makes older importers reject it instead of dropping the config.
        format!(
            "openvpn:///{}",
            URL_SAFE_NO_PAD.encode(json!(profile).to_string())
        )
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        let name = check_edit_fields(profile)?;
        let Protocol::OpenVpn {
            ovpn_config,
            username,
            password,
            ..
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut saved = parse_openvpn_conf(ovpn_config, name)?;
        if let Protocol::OpenVpn {
            username: u,
            password: p,
            ..
        } = &mut saved.protocol
        {
            *u = u.take().or_else(|| username.clone());
            *p = p.take().or_else(|| password.clone());
        }
        openvpn_endpoint(&saved, "proxy").map_err(|_| LinkError::BadValue("openvpn config"))?;
        Ok(saved)
    }
    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::InspectNative,
            ip_tunnel: true,
            logs_in_on_start: true,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        require_server(profile)?;
        Ok(Native::Endpoint(openvpn_endpoint(profile, tag)?))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        match native {
            Some(Native::Endpoint(v) | Native::Outbound(v)) => v
                .get("servers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|s| s.get("server").and_then(Value::as_str))
                .collect(),
            None => server_hosts(profile, None),
        }
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use crate::protocols::driver;
    use crate::protocols::tests::{check_driver, fixtures};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["openvpn"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn edit_derives_address_and_dco_from_config() {
        let mut profile = fixtures()["ovpn-udp"].clone();
        profile.name = " n ".into();
        profile.server = "edited.example.test".into();
        profile.port = 8443;
        let Protocol::OpenVpn { prefer_dco, .. } = &mut profile.protocol else {
            panic!("expected OpenVPN fixture");
        };
        *prefer_dco = false;
        let saved = OPENVPN.check_edit(&profile).expect("OpenVPN edit");
        assert_eq!(saved.name, "n");
        assert_eq!(saved.server, "ovpn-udp.example.test");
        assert_eq!(saved.port, 1194);
        assert!(matches!(
            saved.protocol,
            Protocol::OpenVpn {
                prefer_dco: true,
                ..
            }
        ));
    }

    #[test]
    fn edit_prefers_credentials_from_config() {
        let mut profile = fixtures()["ovpn-udp"].clone();
        let Protocol::OpenVpn {
            ovpn_config,
            username,
            password,
            ..
        } = &mut profile.protocol
        else {
            panic!("expected OpenVPN fixture");
        };
        ovpn_config.push_str("\n<auth-user-pass>\nfile-user\nfile-pass\n</auth-user-pass>\n");
        *username = Some("profile-user".into());
        *password = Some("profile-pass".into());
        let saved = OPENVPN.check_edit(&profile).expect("OpenVPN edit");
        let Protocol::OpenVpn {
            username, password, ..
        } = saved.protocol
        else {
            panic!("expected OpenVPN profile");
        };
        assert!(
            username.as_deref() == Some("file-user") && password.as_deref() == Some("file-pass")
        );
    }

    #[test]
    fn hostless_export_preserves_options() {
        let cases = fixtures();
        let profile = &cases["ovpn-options"];
        let full = OPENVPN.export(profile);
        assert!(full.starts_with("openvpn:///") && !full.contains('#'));
        let rest = full.strip_prefix("openvpn://").expect("OpenVPN scheme");
        let parsed = OPENVPN
            .parse(LinkInput {
                scheme: "openvpn",
                full: &full,
                rest,
            })
            .expect("OpenVPN export");
        assert!(&parsed == profile, "ovpn-options");
    }

    #[test]
    fn upstream_hosts_include_every_remote_in_order() {
        let cases = fixtures();
        let profile = &cases["ovpn-mixed-remotes"];
        let native = OPENVPN.native(profile, "proxy").expect("OpenVPN remotes");
        assert_eq!(
            OPENVPN.upstream_hosts(profile, Some(&native)),
            [
                "ovpn-mixed-remotes.example.test",
                "198.51.100.51",
                "backup.example.test",
            ]
        );
    }
}

#[cfg(test)]
mod pinned_tests {
    use super::OPENVPN;
    use crate::protocols::tests::parse_with;
    use crate::{OpenVpnProto, Profile, Protocol};

    #[test]
    fn tcp6_link_becomes_plain_tcp() {
        let expected = Profile {
            name: "n".into(),
            server: "h.example".into(),
            port: 443,
            protocol: Protocol::OpenVpn {
                proto: OpenVpnProto::Tcp,
                ovpn_config: "client\ndev tun\nproto tcp\nremote h.example 443\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n".into(),
                username: None,
                password: None,
                prefer_dco: true,
            },
        };
        let link = "openvpn://h.example:443?proto=tcp6#n";
        assert!(parse_with(&OPENVPN, link) == Ok(expected), "tcp6");
    }
}
