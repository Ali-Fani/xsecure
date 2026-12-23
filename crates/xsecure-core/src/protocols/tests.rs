// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{BTreeMap, BTreeSet};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};

use serde_json::{Value, json};

use super::*;
use crate::links::validate_edit;
use crate::parse_link;
use crate::singbox::{chain_supports_udp, validate_chain, validate_chain_hop};

const BASELINE: &str = include_str!("../../tests/golden/baseline_profiles.json");
const OPENVPN: &str = include_str!("../../tests/golden/baseline_openvpn_profiles.json");

pub(super) fn fixtures() -> BTreeMap<String, Profile> {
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

/// Literal results recorded from the code that the drivers replaced. Never rewritten: a
/// difference is a change in behaviour.
const EXPECTED: &str = include_str!("expected.json");

fn recorded(kind: &str, key: &str) -> Value {
    static ALL_RECORDS: std::sync::LazyLock<Value> =
        std::sync::LazyLock::new(|| serde_json::from_str(EXPECTED).expect("expected.json"));
    ALL_RECORDS[kind]
        .get(key)
        .unwrap_or_else(|| panic!("{kind} {key}: not recorded"))
        .clone()
}

/// A changed profile (`<fixture> <change>`) stores only what differs from `<fixture>`.
fn expect(kind: &str, key: &str, got: &Value) {
    let mut expected = recorded(kind, key);
    if kind == "profiles"
        && let Some((fixture, _)) = key.split_once(' ')
    {
        let delta = expected;
        expected = recorded(kind, fixture);
        for (field, value) in delta.as_object().expect("delta") {
            expected[field.as_str()] = value.clone();
        }
    }
    assert!(*got == expected, "{kind} {key}");
}

fn verdict(result: &Result<Profile, LinkError>, original: Option<&Profile>) -> Value {
    match result {
        Ok(profile) if Some(profile) == original => json!("same"),
        Ok(profile) => json!({ "ok": profile }),
        // Debug keeps the variant and its payload.
        Err(error) => json!(format!("{error:?}")),
    }
}

pub(super) fn parse_with(codec: &dyn Driver, link: &str) -> Result<Profile, LinkError> {
    let (scheme, full, rest) = input(link);
    codec.parse(LinkInput {
        scheme: &scheme,
        full,
        rest,
    })
}

fn native_json(result: &Result<Native, BuildError>) -> Value {
    match result {
        Ok(Native::Outbound(value)) => json!({ "outbound": value }),
        Ok(Native::Endpoint(value)) => json!({ "endpoint": value }),
        Err(error) => json!(format!("{error:?}")),
    }
}

pub(super) fn check_parse(id: &str, link: &str) {
    let (scheme, _, _) = input(link);
    let codec = by_scheme(&scheme).unwrap_or_else(|| panic!("{id}: missing scheme {scheme}"));
    let got = parse_with(codec, link);
    expect("links", link, &verdict(&got, None));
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

/// Everything a driver, and the code around it, says about one profile.
fn observe(codec: &dyn Driver, profile: &Profile, cases: &BTreeMap<String, Profile>) -> Value {
    let link = codec.export(profile);
    let mut empty = profile.clone();
    empty.server.clear();
    let native = codec.native(profile, "proxy");
    let no_udp_entry = &cases["http-plain"];
    let pairs = [no_udp_entry, &cases["vless-tcp"], &cases["ikev2-eap"]]
        .map(|first| format!("{:?}", validate_chain(profile, first)));
    json!({
        "link": link,
        "reparse": verdict(&parse_with(codec, &link), Some(profile)),
        "edit": verdict(&codec.check_edit(profile), Some(profile)),
        "empty_edit": verdict(&codec.check_edit(&empty), Some(&empty)),
        "facts": format!("{:?}", codec.facts(profile)),
        "hosts": codec.upstream_hosts(profile, None),
        "native": native_json(&native),
        "native_hosts": native.as_ref().ok().map(|n| codec.upstream_hosts(profile, Some(n))),
        "as_entry": format!("{:?}", validate_chain_hop(profile, true)),
        "as_exit": format!("{:?}", validate_chain_hop(profile, false)),
        "udp_via_http": chain_supports_udp(profile, no_udp_entry),
        "pairs": pairs,
    })
}

/// Checks every method of the registered driver for one profile against the recorded values.
/// `cases` is [`fixtures`]; it supplies the entry servers for the pair checks.
pub(super) fn check_driver(id: &str, profile: &Profile, cases: &BTreeMap<String, Profile>) {
    let codec = driver(&profile.protocol);
    let got = observe(codec, profile, cases);
    expect("profiles", id, &got);
    assert_eq!(
        codec.name(),
        profile.protocol_name(),
        "{id}: canonical name"
    );

    for (name, server, what) in [
        (" ", "valid.example.test", "name"),
        ("valid", "bad host", "server"),
    ] {
        let edited = Profile {
            name: name.into(),
            server: server.into(),
            ..profile.clone()
        };
        assert!(
            codec.check_edit(&edited) == Err(LinkError::BadValue(what)),
            "{id}: edit guards"
        );
        assert_eq!(
            check_edit_fields(&edited).err(),
            Some(LinkError::BadValue(what)),
            "{id}: shared edit guards"
        );
    }

    // Only the tag differs from the recorded `proxy` config.
    let mut tagged = got["native"].clone();
    for placement in ["outbound", "endpoint"] {
        if let Some(config) = tagged.get_mut(placement) {
            config["tag"] = json!("custom-exit");
        }
    }
    let custom = codec.native(profile, "custom-exit");
    assert!(native_json(&custom) == tagged, "{id}: custom tag");
    let custom_hosts = custom
        .as_ref()
        .ok()
        .map(|n| codec.upstream_hosts(profile, Some(n)));
    assert!(
        json!(custom_hosts) == got["native_hosts"],
        "{id}: custom tag hosts"
    );
    let mut empty = profile.clone();
    empty.server.clear();
    for tag in ["proxy", "custom-exit"] {
        assert_eq!(
            codec.native(&empty, tag).err(),
            Some(BuildError::Empty("profile server")),
            "{id}: empty server"
        );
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

#[test]
fn drivers_match_recorded_fixtures() {
    let cases = fixtures();
    let mut seen = BTreeSet::new();
    for (id, profile) in &cases {
        check_driver(id, profile, &cases);
        seen.insert(driver(&profile.protocol).name());
    }
    assert_eq!(seen, ALL.iter().map(|driver| driver.name()).collect());
}

#[test]
fn shared_helpers_match_recorded_values() {
    for (id, original) in fixtures() {
        let mut empty = original.clone();
        empty.server.clear();
        let mut invalid = original.clone();
        invalid.port = 0;
        let codec = driver(&original.protocol);
        if codec.name() != "openvpn" {
            let record = recorded("profiles", &id);
            assert!(
                verdict(&check_round_trip(codec, &original), Some(&original)) == record["edit"],
                "{id}: round trip"
            );
            assert!(
                verdict(&check_round_trip(codec, &empty), Some(&empty)) == record["empty_edit"],
                "{id}: round trip without a server"
            );
        }
        for profile in [&original, &empty, &invalid] {
            let hosts: &[&str] = if profile.server.is_empty() {
                &[]
            } else {
                &[profile.server.as_str()]
            };
            assert!(server_hosts(profile, None) == hosts, "{id}: server hosts");
            match native_outbound(profile, "hop", "kind") {
                Ok(common) => {
                    assert!(!profile.server.is_empty(), "{id}: empty server accepted");
                    assert!(
                        Value::Object(common)
                            == json!({
                                "type": "kind",
                                "tag": "hop",
                                "server": profile.server,
                                "server_port": profile.port,
                            }),
                        "{id}: common fields"
                    );
                }
                Err(error) => {
                    assert!(profile.server.is_empty(), "{id}: server refused");
                    assert_eq!(error, BuildError::Empty("profile server"), "{id}: server");
                }
            }
        }
    }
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
    check_driver("ovpn-mixed-remotes (TCP first)", &mixed, &cases);
}

/// Independent import samples from the link integration suite.
#[test]
fn imports_link_samples_and_rejects_malformed_aliases() {
    for link in [
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=a.com&pbk=abc&sid=01&fp=chrome&flow=xtls-rprx-vision&type=tcp#r",
        "trojan://p%40ss@host.io:443?sni=host.io&type=ws&path=/t#T",
        "ss://aes-128-gcm:pw@h.example:1",
        "hysteria2://pw@h.example:443?sni=x&insecure=1&obfs=salamander&obfs-password=o#H",
        "hysteria://hy.example:443?auth=secret&upmbps=20&downmbps=100&obfs=x&peer=s.example&alpn=h3&insecure=1#Hy1",
        "tuic://11111111-2222-3333-4444-555555555555:pw@h.example:443?congestion_control=bbr&alpn=h3&sni=s&allow_insecure=1",
        "wireguard://PRIV%3D@h.example:51820?publickey=PUB%2BK%3D&presharedkey=PSK&address=10.0.0.2/32&mtu=1280&reserved=1,2,3#WG",
        "ssh://root:p%3Aw@h.example:2222#S",
        "ssh://root@h.example",
        "anytls://p%3Aw@a.example:443?sni=a.example&fp=chrome&alpn=h2,http/1.1&insecure=1#A",
        "shadowtls://pw@st.example:443?version=3&sni=cdn.example#ST3",
        "shadowtls://st.example:443?version=1&sni=cdn.example#ST1",
        "naive+quic://u:p@n.example:443?sni=n.example&insecure=1#NQ",
        "naive+https://n.example#NH",
        "socks5://u:p@m.example:1080#SK",
        "http://u:p@proxy.example#HP",
        "https://proxy.example:8443?sni=proxy.example#HPS",
        "tor://bridges?transport=obfs4&bridge=obfs4%201.2.3.4%3A443%20FINGERPRINT%20cert%3Dabc%20iat-mode%3D0#TorBridge",
        "psiphon://?region=DE&sponsor=abcd",
        "openconnect://alice:s%40cret@vpn.example.com:8443?protocol=gp&authgroup=corp&servercert=pin-sha256%3Aabc%3D#CorpVPN",
        "openvpn://user:secret@ovpn.example.com:443?proto=tcp&dco=0#Corporate",
        "ikev2://alice:p%40ss@ikev2.example.com:500?remote_id=ike.corp.com&ca_cert=CA_PEM&auth=eap-mschapv2#Work",
    ] {
        let (scheme, _, _) = input(link);
        assert!(parse_link(link).is_ok(), "{scheme}: import sample rejected");
        check_parse(&scheme, link);
    }
    for payload in [
        r#"{"v":"2","ps":"vm","add":"1.2.3.4","port":443,"id":"abc","aid":0,"scy":"auto","net":"ws","host":"h","path":"/p","tls":"tls","sni":"s"}"#,
        r#"{"ps":"vm","add":"1.2.3.4","port":"443","id":"abc","aid":"2","net":"grpc","path":"svc"}"#,
    ] {
        check_parse(
            "vmess-import",
            &format!("vmess://{}", STANDARD.encode(payload)),
        );
    }
    for (id, link) in [
        (
            "ss-sip002",
            format!(
                "ss://{}@1.1.1.1:8388#plain",
                STANDARD.encode("aes-256-gcm:pw")
            ),
        ),
        (
            "ss-legacy",
            format!(
                "ss://{}#Legacy",
                STANDARD.encode("aes-128-gcm:pw@legacy.example:999")
            ),
        ),
    ] {
        assert!(parse_link(&link).is_ok(), "{id}: import sample rejected");
        check_parse(id, &link);
    }
    for codec in ALL {
        for scheme in codec.schemes() {
            let payload = if *scheme == "psiphon" {
                "USA"
            } else {
                "[::broken"
            };
            let link = format!("{scheme}://{payload}");
            assert!(
                parse_link(&link).is_err(),
                "{scheme}: malformed sample accepted"
            );
            check_parse(scheme, &link);
        }
    }
}

#[test]
fn edits_pass_common_guards_and_fail_protocol_validation() {
    let mut seen = BTreeSet::new();
    for (id, profile) in fixtures() {
        if validate_edit(&profile).is_err() {
            continue;
        }
        let codec = driver(&profile.protocol);
        let mut edited = profile;
        match &mut edited.protocol {
            Protocol::OpenConnect { username, .. } => *username = Some("alice\nadmin".into()),
            Protocol::Tor { bridges, .. } => bridges.push("obfs4 bad\nControlPort 9051".into()),
            Protocol::Psiphon { region, .. } => *region = Some("USA".into()),
            Protocol::OpenVpn { ovpn_config, .. } => *ovpn_config = "client".into(),
            _ => edited.port = 0,
        }
        assert!(
            check_edit_fields(&edited).is_ok(),
            "{id}: common edit guards"
        );
        let got = codec.check_edit(&edited);
        assert!(got.is_err(), "{id}: invalid protocol edit accepted");
        expect("bad_edits", &id, &verdict(&got, Some(&edited)));
        if codec.name() != "openvpn" {
            assert!(
                check_round_trip(codec, &edited) == got,
                "{id}: invalid edit through the shared check"
            );
        }
        seen.insert(codec.name());
    }
    assert_eq!(seen, ALL.iter().map(|driver| driver.name()).collect());
}

#[test]
fn xray_udp_and_download_hosts_across_v2ray_protocols() {
    let cases = fixtures();
    for source in [
        "vless-xhttp-h3",
        "vless-xhttp-download",
        "vless-fragment-quic",
    ] {
        let Protocol::Vless {
            security,
            transport,
            fragment,
            ..
        } = &cases[source].protocol
        else {
            panic!("{source}: expected VLESS");
        };
        for id in ["vmess-tcp", "trojan-tls"] {
            let mut profile = cases[id].clone();
            let (Protocol::Vmess {
                security: sec,
                transport: tr,
                fragment: frag,
                ..
            }
            | Protocol::Trojan {
                security: sec,
                transport: tr,
                fragment: frag,
                ..
            }) = &mut profile.protocol
            else {
                panic!("{id}: expected VMess or Trojan");
            };
            *sec = security.clone();
            *tr = transport.clone();
            *frag = fragment.clone();
            let codec = driver(&profile.protocol);
            let facts = codec.facts(&profile);
            assert_eq!(facts.exit, Hop::XrayBridge, "{id}: {source} exit");
            assert_eq!(facts.dial, Dial::NeedsUdp, "{id}: {source} dial");
            let mut hosts = vec![profile.server.as_str()];
            if source == "vless-xhttp-download" {
                hosts.push("download.example.test");
            }
            assert!(
                codec.upstream_hosts(&profile, None) == hosts,
                "{id}: {source} hosts"
            );
        }
    }
}

#[test]
fn bad_urls_and_unknown_schemes_do_not_carry_the_link() {
    for codec in ALL {
        for scheme in codec.schemes() {
            if ["vmess", "ss", "vpn"].contains(scheme) {
                continue; // These read base64, not a URL.
            }
            let got = parse_link(&format!("{scheme}://[::secret-value"));
            assert_eq!(
                got.err(),
                Some(LinkError::BadUrl("invalid IPv6 address".into())),
                "{scheme}"
            );
        }
    }
    assert_eq!(
        parse_link("Bogus-Scheme-That-Is-Long://x").err(),
        Some(LinkError::UnknownScheme("bogus-scheme-tha".into()))
    );
}
