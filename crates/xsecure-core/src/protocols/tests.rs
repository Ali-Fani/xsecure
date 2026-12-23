// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use super::*;
use crate::singbox::{chain_supports_udp, validate_chain, validate_chain_hop};

const BASELINE: &str = include_str!("../../tests/golden/baseline_profiles.json");
const OPENVPN: &str = include_str!("../../tests/golden/baseline_openvpn_profiles.json");

fn fixtures() -> BTreeMap<String, Profile> {
    let mut cases: BTreeMap<String, Profile> =
        serde_json::from_str(BASELINE).expect("baseline fixtures");
    let openvpn: BTreeMap<String, Profile> =
        serde_json::from_str(OPENVPN).expect("OpenVPN fixtures");
    for (id, profile) in openvpn {
        assert!(
            cases.insert(id.clone(), profile).is_none(),
            "{id}: duplicate fixture"
        );
    }
    cases
}

fn input(link: &str) -> (String, &str, &str) {
    let full = link.trim();
    let (scheme, rest) = full.split_once("://").expect("fixture share link");
    (scheme.to_ascii_lowercase(), full, rest)
}

fn check_parse(id: &str, link: &str) {
    let (scheme, full, rest) = input(link);
    let codec = by_scheme(&scheme).unwrap_or_else(|| panic!("{id}: missing scheme {scheme}"));
    let got = codec.parse(LinkInput {
        scheme: &scheme,
        full,
        rest,
    });
    assert!(got == parse_link(link), "{id}: parse via {scheme}");
    if let Ok(profile) = got
        && scheme != "vpn"
    {
        assert_eq!(
            driver(&profile.protocol).name(),
            codec.name(),
            "{id}: decoded driver"
        );
    }
}

#[test]
fn registry_names_and_schemes() {
    let expected = [
        ("vless", &["vless"][..]),
        ("vmess", &["vmess"]),
        ("trojan", &["trojan"]),
        ("shadowsocks", &["ss"]),
        ("hysteria2", &["hysteria2", "hy2"]),
        ("hysteria", &["hysteria"]),
        ("tuic", &["tuic"]),
        ("wireguard", &["wireguard", "wg"]),
        ("ssh", &["ssh"]),
        ("anytls", &["anytls"]),
        ("shadowtls", &["shadowtls"]),
        ("naive", &["naive+https", "naive+quic"]),
        ("socks", &["socks", "socks5"]),
        ("http", &["http", "https"]),
        ("tor", &["tor"]),
        ("psiphon", &["psiphon"]),
        ("amneziawg", &["awg", "vpn"]),
        ("openconnect", &["openconnect"]),
        ("openvpn", &["openvpn"]),
        ("ikev2", &["ikev2"]),
    ];
    let mut names = BTreeSet::new();
    let mut schemes = BTreeSet::new();
    for codec in ALL {
        let name = codec.name();
        assert!(names.insert(name), "{name}: duplicate driver");
        let aliases = expected
            .iter()
            .find(|(key, _)| *key == name)
            .expect("known driver")
            .1;
        assert_eq!(codec.schemes(), aliases, "{name}: schemes");
        for &alias in aliases {
            assert_eq!(alias, alias.to_ascii_lowercase(), "{name}: lowercase alias");
            assert!(schemes.insert(alias), "{name}: duplicate alias {alias}");
            assert_eq!(
                by_scheme(alias).map(Driver::name),
                Some(name),
                "{alias}: lookup"
            );
        }
    }
    assert_eq!(names.len(), expected.len());
    for scheme in ["", "unknown", "aether", "dnstt", "warp", "vpngate", "VLESS"] {
        assert!(
            by_scheme(scheme).is_none(),
            "{scheme}: unexpectedly registered"
        );
    }
}

#[test]
fn parses_aliases_with_original_payload() {
    const VPN: &str = "eyJjb250YWluZXJzIjpbeyJhd2ciOnsibGFzdF9jb25maWciOiJbSW50ZXJmYWNlXVxuUHJpdmF0ZUtleT1BUUVCXG5KYz00XG5bUGVlcl1cblB1YmxpY0tleT1BZ0lDXG5FbmRwb2ludD0xOTIuMC4yLjk6NTE4MjAifX1dLCJkZXNjcmlwdGlvbiI6InZwbiBzYW1wbGUifQ";
    for (id, link) in [
        ("hy2", " Hy2://Pw@a.example.test:443#Caps "),
        ("socks", "SoCKs://YWxpY2U6cHc=@a.example.test:1080"),
        ("wg", "WG://AQEB@a.example.test:51820?publickey=AgIC"),
        ("https", "HTTPS://a.example.test"),
        (
            "openvpn-url",
            "OpenVPN://Alice:Pw@a.example.test:443?proto=tcp&dco=0",
        ),
    ] {
        assert!(parse_link(link).is_ok(), "{id}: invalid alias fixture");
        check_parse(id, link);
    }
    let link = format!(" VPN://{VPN} ");
    assert_eq!(
        parse_link(&link).expect("VPN link").protocol_name(),
        "amneziawg"
    );
    check_parse("vpn", &link);
    check_parse("vpn-compressed", "vpn://AAAAAAAA");

    let wireguard = json!({
        "last_config": "[Interface]\nPrivateKey=AQEB\n[Peer]\nPublicKey=AgIC\nEndpoint=192.0.2.9:51820"
    });
    let encoded = URL_SAFE_NO_PAD.encode(wireguard.to_string());
    let link = format!("vpn://{encoded}");
    check_parse("vpn-wireguard", &link);
    let decoded = parse_link(&link).expect("WireGuard carried by vpn link");
    assert_eq!(by_scheme("vpn").map(Driver::name), Some("amneziawg"));
    assert_eq!(driver(&decoded.protocol).name(), "wireguard");
}

fn check_hop(id: &str, profile: &Profile, hop: Hop, entry: bool) {
    let expected = match hop {
        Hop::Disabled(reason) => Err(BuildError::Unsupported(reason)),
        Hop::Native => outbound::build_tagged(profile, "hop")
            .map(|_| ())
            .map_err(|_| BuildError::Unsupported("This server has unsupported protocol settings")),
        Hop::XrayBridge => crate::sidecar::build_xray_config(profile, 1, "user", "password")
            .map(|_| ())
            .map_err(|_| BuildError::Unsupported("This Xray server has unsupported settings")),
    };
    assert_eq!(
        expected,
        validate_chain_hop(profile, entry),
        "{id}: hop (entry={entry})"
    );
    match hop {
        Hop::Native => assert_eq!(profile.engine(), EngineKind::SingBox, "{id}: native engine"),
        Hop::XrayBridge => assert_eq!(
            profile.engine(),
            EngineKind::Sidecar(SidecarKind::Xray),
            "{id}: bridge engine"
        ),
        Hop::Disabled(reason) => assert!(
            !matches!(
                reason,
                "This server has unsupported protocol settings"
                    | "This Xray server has unsupported settings"
            ),
            "{id}: build failure classified as disabled"
        ),
    }
}

fn check_native(id: &str, codec: &dyn Driver, profile: &Profile, tag: &str) {
    let result = codec.native(profile, tag);
    match (&result, outbound::build_tagged(profile, tag)) {
        (Ok(Native::Endpoint(got)), Ok(outbound::Proxy::Endpoint(expected)))
        | (Ok(Native::Outbound(got)), Ok(outbound::Proxy::Outbound(expected))) => {
            assert!(got == &expected, "{id}: native payload for {tag}");
            let hosts = if let Protocol::OpenVpn { .. } = profile.protocol {
                expected["servers"]
                    .as_array()
                    .expect("OpenVPN servers")
                    .iter()
                    .map(|server| server["server"].as_str().expect("OpenVPN hostname"))
                    .collect()
            } else {
                vec![profile.server.as_str()]
            };
            assert!(
                codec.upstream_hosts(profile, result.as_ref().ok()) == hosts,
                "{id}: native hosts for {tag}"
            );
        }
        (Err(got), Err(expected)) => assert!(got == &expected, "{id}: native error for {tag}"),
        _ => panic!("{id}: native result kind for {tag}"),
    }
}

fn check_pair(id: &str, profile: &Profile, first: &Profile, dial: Dial) {
    let expected = validate_chain_hop(first, true)
        .and_then(|()| validate_chain_hop(profile, false))
        .and_then(|()| {
            let needs_udp = match dial {
                Dial::Stream => false,
                Dial::NeedsUdp => true,
                Dial::InspectNative => {
                    let built = driver(&profile.protocol).native(profile, "exit")?;
                    let (Native::Outbound(value) | Native::Endpoint(value)) = built;
                    value["transport"]["type"] == "quic"
                        || value["servers"].as_array().is_some_and(|servers| {
                            servers.iter().any(|server| server["network"] == "udp")
                        })
                }
            };
            if needs_udp && !first.supports_udp() {
                return Err(BuildError::Unsupported(
                    "This server needs an entry that carries UDP",
                ));
            }
            Ok(())
        });
    assert_eq!(
        expected,
        validate_chain(profile, first),
        "{id}: chain through {}",
        first.name
    );
}

#[test]
fn drivers_match_legacy_fixtures() {
    let cases = fixtures();
    let mut seen = BTreeSet::new();
    for (id, profile) in &cases {
        let codec = driver(&profile.protocol);
        let facts = codec.facts(profile);
        assert_eq!(
            codec.name(),
            profile.protocol_name(),
            "{id}: canonical name"
        );
        seen.insert(codec.name());

        let link = codec.export(profile);
        assert!(link == to_link(profile), "{id}: export");
        check_parse(id, &link);
        assert!(
            codec.check_edit(profile) == validate_edit(profile),
            "{id}: edit"
        );
        for (name, server) in [(" ", "valid.example.test"), ("valid", "bad host")] {
            let edited = Profile {
                name: name.into(),
                server: server.into(),
                ..profile.clone()
            };
            assert!(
                codec.check_edit(&edited) == validate_edit(&edited),
                "{id}: edit guards"
            );
        }

        assert_eq!(facts.engine, profile.engine(), "{id}: engine");
        assert_eq!(facts.udp, profile.supports_udp(), "{id}: UDP");
        assert_eq!(
            facts.logs_in_on_start,
            profile.logs_in_on_start(),
            "{id}: eager login"
        );
        assert_eq!(
            facts.ip_tunnel,
            matches!(codec.name(), "wireguard" | "openvpn" | "openconnect"),
            "{id}: IP tunnel"
        );
        let no_udp_entry = &cases["http-plain"];
        assert_eq!(
            facts.udp_needs_udp_path,
            facts.udp && !chain_supports_udp(profile, no_udp_entry),
            "{id}: expects UDP path",
        );
        check_hop(id, profile, facts.entry, true);
        check_hop(id, profile, facts.exit, false);

        let expected_dial = match facts.exit {
            Hop::Disabled(_) => Dial::Stream,
            Hop::XrayBridge if xray_transport_needs_udp(profile) => Dial::NeedsUdp,
            Hop::XrayBridge => Dial::Stream,
            Hop::Native
                if matches!(
                    codec.name(),
                    "hysteria" | "hysteria2" | "tuic" | "wireguard"
                ) =>
            {
                Dial::NeedsUdp
            }
            Hop::Native => Dial::InspectNative,
        };
        assert_eq!(facts.dial, expected_dial, "{id}: dial");
        assert!(
            codec.upstream_hosts(profile, None) == sidecar_direct_hosts(profile),
            "{id}: sidecar hosts"
        );
        for tag in ["proxy", "custom-exit"] {
            check_native(id, codec, profile, tag);
        }
        for first in [no_udp_entry, &cases["vless-tcp"], &cases["ikev2-eap"]] {
            check_pair(id, profile, first, facts.dial);
        }
        for effective_udp in [false, true] {
            let mut config = json!({"detour": "first", "tag": "exit"});
            codec.behind_entry(&mut config, ExitContext { effective_udp });
            let expected = match codec.name() {
                "openconnect" => json!({"detour": "first", "tag": "exit", "no_udp": true}),
                "socks" | "shadowsocks" if !effective_udp => {
                    json!({"detour": "first", "tag": "exit", "network": "tcp"})
                }
                _ => json!({"detour": "first", "tag": "exit"}),
            };
            assert!(
                config == expected,
                "{id}: behind entry (UDP={effective_udp})"
            );
        }
    }
    assert_eq!(seen, ALL.iter().map(|driver| driver.name()).collect());
}

#[test]
fn udp_path_edge_cases() {
    let cases = fixtures();
    for id in ["vless-xhttp-h3", "vless-xhttp-download"] {
        let profile = &cases[id];
        assert_eq!(
            driver(&profile.protocol).facts(profile).dial,
            Dial::NeedsUdp,
            "{id}"
        );
    }
    for (id, expected) in [("ss-plain", true), ("ss-mux", false)] {
        let profile = &cases[id];
        assert_eq!(
            driver(&profile.protocol).facts(profile).udp_needs_udp_path,
            expected,
            "{id}"
        );
    }

    // The first remote uses TCP; the second still requires an entry that carries UDP.
    let mut mixed = cases["ovpn-mixed-remotes"].clone();
    if let Protocol::OpenVpn { ovpn_config, .. } = &mut mixed.protocol {
        *ovpn_config = ovpn_config.replace("1194\n", "1194 tcp\n");
    }
    let codec = driver(&mixed.protocol);
    let built = codec
        .native(&mixed, "exit")
        .unwrap_or_else(|_| panic!("ovpn-mixed-remotes: native build failed"));
    let Native::Endpoint(value) = &built else {
        panic!("expected OpenVPN endpoint")
    };
    assert_eq!(value["servers"][0]["network"], "tcp");
    assert_eq!(value["servers"][2]["network"], "udp");
    assert_eq!(
        codec.upstream_hosts(&mixed, Some(&built)),
        [
            "ovpn-mixed-remotes.example.test",
            "198.51.100.51",
            "backup.example.test",
        ]
    );
    assert_eq!(codec.facts(&mixed).dial, Dial::InspectNative);
    check_pair(
        "ovpn-mixed-remotes (TCP first)",
        &mixed,
        &cases["http-plain"],
        Dial::InspectNative,
    );
}
