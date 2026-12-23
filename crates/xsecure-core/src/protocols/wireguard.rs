// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::{Map, Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    require_server, server_hosts,
};
use crate::links::amnezia::{parse_awg_link, parse_vpn_link};
use crate::links::export::{build_url, enc, push_opt};
use crate::links::{Parts, list, require};
use crate::singbox::outbound::{put, some_str};
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol, SidecarKind};

pub(super) struct WireGuard;
pub(super) static WIREGUARD: WireGuard = WireGuard;

impl Driver for WireGuard {
    fn name(&self) -> &'static str {
        "wireguard"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["wireguard", "wg"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let private_key = require(p.user.clone(), "private key")?;
        // '+' in base64 keys arrives as a space after query decoding.
        let key = |k: &str| p.q(k).map(|v| v.replace(' ', "+"));
        let peer_public_key = key("publickey").ok_or(LinkError::Missing("peer public key"))?;
        let reserved = match p.q("reserved") {
            None => None,
            Some(r) => {
                let b: Vec<u8> = r
                    .split(',')
                    .map(|x| x.trim().parse())
                    .collect::<Result<_, _>>()
                    .map_err(|_| LinkError::BadValue("reserved"))?;
                Some(<[u8; 3]>::try_from(b).map_err(|_| LinkError::BadValue("reserved"))?)
            }
        };
        let mtu = p
            .q("mtu")
            .map(|m| m.parse::<u16>().map_err(|_| LinkError::BadValue("mtu")))
            .transpose()?;
        let keepalive = p
            .q("keepalive")
            .map(|k| k.parse::<u16>().map_err(|_| LinkError::BadValue("keepalive")))
            .transpose()?;
        let (pre_shared_key, local_addresses) = (key("presharedkey"), list(p.q("address")));
        Ok(p.profile(Protocol::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
            keepalive,
        }))
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
            keepalive,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        q.push(("publickey".into(), peer_public_key.clone()));
        push_opt(&mut q, "presharedkey", pre_shared_key);
        if !local_addresses.is_empty() {
            q.push(("address".into(), local_addresses.join(",")));
        }
        if let Some(m) = mtu {
            q.push(("mtu".into(), m.to_string()));
        }
        if let Some(r) = reserved {
            q.push(("reserved".into(), format!("{},{},{}", r[0], r[1], r[2])));
        }
        if let Some(k) = keepalive {
            q.push(("keepalive".into(), k.to_string()));
        }
        build_url("wireguard", Some(&enc(private_key)), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::NeedsUdp,
            ip_tunnel: true,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        require_server(profile)?;
        let Protocol::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
            keepalive,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut peer = Map::new();
        peer.insert("address".into(), json!(profile.server));
        peer.insert("port".into(), json!(profile.port));
        peer.insert("public_key".into(), json!(peer_public_key));
        put(&mut peer, "pre_shared_key", some_str(pre_shared_key));
        peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
        put(&mut peer, "reserved", reserved.map(|r| json!(r)));
        put(&mut peer, "persistent_keepalive_interval", keepalive.map(|k| json!(k)));
        let mut e = Map::new();
        e.insert("type".into(), json!("wireguard"));
        e.insert("tag".into(), json!(tag));
        e.insert("address".into(), json!(local_addresses));
        e.insert("private_key".into(), json!(private_key));
        put(&mut e, "mtu", mtu.map(|m| json!(m)));
        e.insert("peers".into(), json!([Value::Object(peer)]));
        Ok(Native::Endpoint(Value::Object(e)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct AmneziaWg;
pub(super) static AMNEZIAWG: AmneziaWg = AmneziaWg;

impl Driver for AmneziaWg {
    fn name(&self) -> &'static str {
        "amneziawg"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["awg", "vpn"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        if input.scheme == "vpn" {
            parse_vpn_link(input.rest)
        } else {
            parse_awg_link(input.full)
        }
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::AmneziaWg {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            awg,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        q.push(("publickey".into(), peer_public_key.clone()));
        push_opt(&mut q, "presharedkey", pre_shared_key);
        if !local_addresses.is_empty() {
            q.push(("address".into(), local_addresses.join(",")));
        }
        if let Some(m) = mtu {
            q.push(("mtu".into(), m.to_string()));
        }
        if !awg.dns.is_empty() {
            q.push(("dns".into(), awg.dns.join(",")));
        }
        for (k, v) in [
            ("jc", awg.jc),
            ("jmin", awg.jmin),
            ("jmax", awg.jmax),
            ("s1", awg.s1),
            ("s2", awg.s2),
        ] {
            if let Some(n) = v {
                q.push((k.into(), n.to_string()));
            }
        }
        for (k, v) in [
            ("h1", awg.h1),
            ("h2", awg.h2),
            ("h3", awg.h3),
            ("h4", awg.h4),
        ] {
            if let Some(n) = v {
                q.push((k.into(), n.to_string()));
            }
        }
        build_url("awg", Some(&enc(private_key)), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::Sidecar(SidecarKind::AmneziaWg),
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::Stream,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Disabled("AmneziaWG cannot be used in a two-hop connection"),
            exit: Hop::Disabled("AmneziaWG cannot be used in a two-hop connection"),
        }
    }
    fn native(&self, profile: &Profile, _tag: &str) -> Result<Native, BuildError> {
        require_server(profile)?;
        Err(BuildError::NotSingBox)
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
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
            if ["wireguard", "amneziawg"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn wireguard_link_and_endpoint() {
        let rest =
            "a%2Bb%3D@h.example:51820?publickey=c+d=&address=10.0.0.2/32&mtu=1280&reserved=1,2,3#n";
        let full = format!("wg://{rest}");
        let profile = WIREGUARD
            .parse(LinkInput {
                scheme: "wg",
                full: &full,
                rest,
            })
            .expect("WireGuard fixture");
        let expected = Profile {
            name: "n".into(),
            server: "h.example".into(),
            port: 51820,
            protocol: Protocol::WireGuard {
                private_key: "a+b=".into(),
                peer_public_key: "c+d=".into(),
                pre_shared_key: None,
                local_addresses: vec!["10.0.0.2/32".into()],
                mtu: Some(1280),
                reserved: Some([1, 2, 3]),
                keepalive: None,
            },
        };
        assert!(profile == expected, "WireGuard fixture");
        let Ok(Native::Endpoint(endpoint)) = WIREGUARD.native(&profile, "proxy") else {
            panic!("expected WireGuard endpoint");
        };
        assert!(
            endpoint
                == json!({
                    "type": "wireguard",
                    "tag": "proxy",
                    "address": ["10.0.0.2/32"],
                    "private_key": "a+b=",
                    "mtu": 1280,
                    "peers": [{
                        "address": "h.example",
                        "port": 51820,
                        "public_key": "c+d=",
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                        "reserved": [1, 2, 3],
                    }],
                }),
            "WireGuard endpoint"
        );
    }

    #[test]
    fn vpn_link_preserves_config_protocol() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        for (extra, amnezia) in [("", false), ("Jc = 4\n", true)] {
            let config = format!(
                "[Interface]\nPrivateKey=AQEB\n{extra}[Peer]\nPublicKey=AgIC\nEndpoint=192.0.2.9:51820"
            );
            let rest = URL_SAFE_NO_PAD.encode(json!({ "last_config": config }).to_string());
            let full = format!("vpn://{rest}");
            let profile = AMNEZIAWG
                .parse(LinkInput {
                    scheme: "vpn",
                    full: &full,
                    rest: &rest,
                })
                .expect("vpn fixture");
            assert!(match profile.protocol {
                Protocol::WireGuard { .. } => !amnezia,
                Protocol::AmneziaWg { .. } => amnezia,
                _ => false,
            });
        }
    }

    #[test]
    fn amnezia_requires_server_before_refusing_native_build() {
        let mut profile = fixtures()
            .into_values()
            .find(|p| matches!(p.protocol, Protocol::AmneziaWg { .. }))
            .expect("AmneziaWG fixture");
        assert!(matches!(
            AMNEZIAWG.native(&profile, "proxy"),
            Err(BuildError::NotSingBox)
        ));
        profile.server.clear();
        assert!(matches!(
            AMNEZIAWG.native(&profile, "proxy"),
            Err(BuildError::Empty("profile server"))
        ));
    }
}
