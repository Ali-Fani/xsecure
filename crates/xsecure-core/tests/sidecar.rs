// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::Value;
use xsecure_core::{
    AmneziaWgParams, OpenConnectProto, Profile, Protocol, Security, SidecarConfigError, TlsFragment,
    Transport, build_awg_config, build_openconnect_config, build_psiphon_config, build_tor_config,
    build_xray_config, openconnect_stdin_secret,
};

fn tls() -> Security {
    Security::Tls {
        sni: Some("cdn.example.com".into()),
        alpn: vec!["h2".into()],
        fingerprint: Some("chrome".into()),
        insecure: false,
    }
}

#[test]
fn xray_xhttp_and_fragment_configs() {
    let xhttp = Profile {
        name: "xh".into(),
        server: "edge.example.com".into(),
        port: 443,
        protocol: Protocol::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: None,
            encryption: Some("mlkem768x25519plus.native.0rtt.xyz".into()),
            security: Security::Reality {
                sni: Some("www.apple.com".into()),
                public_key: "PUBKEY".into(),
                short_id: Some("ab12".into()),
                fingerprint: Some("chrome".into()),
            },
            transport: Transport::Xhttp {
                path: "/x".into(),
                host: Some("edge.example.com".into()),
                mode: Some("auto".into()),
                extra: Some(serde_json::json!({"xPaddingBytes": "100-1000"})),
            },
            mux: false,
            fragment: None,
        },
    };
    let files = build_xray_config(&xhttp, 10808, "u", "p").unwrap();
    assert_eq!(files.files.len(), 1);
    assert_eq!(files.files[0].0, "xray.json");
    let cfg: Value = serde_json::from_slice(&files.files[0].1).unwrap();
    assert_eq!(cfg["inbounds"][0]["port"], 10808);
    assert_eq!(cfg["inbounds"][0]["settings"]["accounts"][0]["user"], "u");
    assert_eq!(cfg["inbounds"][0]["settings"]["accounts"][0]["pass"], "p");
    assert_eq!(cfg["outbounds"][0]["protocol"], "vless");
    assert_eq!(cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"], "mlkem768x25519plus.native.0rtt.xyz");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["network"], "xhttp");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["security"], "reality");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"], "auto");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"], "100-1000");
    assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 2);

    let frag_trojan = Profile {
        name: "frag".into(),
        server: "t.example.com".into(),
        port: 443,
        protocol: Protocol::Trojan {
            password: "pw".into(),
            security: tls(),
            transport: Transport::Ws { path: "/ws".into(), host: None },
            mux: false,
            fragment: Some(TlsFragment {
                packets: "tlshello".into(),
                length: "100-200".into(),
                interval: "10-20".into(),
            }),
        },
    };
    let files = build_xray_config(&frag_trojan, 10809, "u2", "p2").unwrap();
    let cfg: Value = serde_json::from_slice(&files.files[0].1).unwrap();
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"], "frag");
    assert_eq!(cfg["outbounds"][1]["tag"], "frag");
    assert_eq!(cfg["outbounds"][1]["protocol"], "freedom");
    assert_eq!(cfg["outbounds"][1]["settings"]["fragment"]["packets"], "tlshello");

    let plain_vless = Profile {
        name: "plain".into(),
        server: "p.example.com".into(),
        port: 443,
        protocol: Protocol::Vless {
            uuid: "u".into(),
            flow: None,
            encryption: None,
            security: tls(),
            transport: Transport::Tcp,
            mux: false,
            fragment: None,
        },
    };
    assert_eq!(build_xray_config(&plain_vless, 10808, "u", "p"), Err(SidecarConfigError::WrongEngine));
}

#[test]
fn tor_config_direct_bridges_and_injection_guards() {
    let direct = Profile {
        name: "Tor".into(),
        server: "tor.local".into(),
        port: 9050,
        protocol: Protocol::Tor { bridges: vec![], transport: None },
    };
    let files = build_tor_config(&direct, 19050, r"C:\ProgramData\xsecure\tor-data", None).unwrap();
    assert_eq!(files.files[0].0, "torrc");
    let text = String::from_utf8(files.files[0].1.clone()).unwrap();
    assert!(text.contains("SocksPort 127.0.0.1:19050\n"));
    assert!(text.contains("AvoidDiskWrites 1\n"));
    assert!(!text.contains("UseBridges"));

    let bridged = Profile {
        name: "Tor".into(),
        server: "tor.local".into(),
        port: 9050,
        protocol: Protocol::Tor {
            bridges: vec!["Bridge obfs4 192.0.2.1:443 FINGERPRINT cert=abc iat-mode=0".into()],
            transport: Some("obfs4".into()),
        },
    };
    let files = build_tor_config(
        &bridged,
        19051,
        r"C:\ProgramData\xsecure\tor-data",
        Some(r"C:\Program Files\xsecure\engines\lyrebird.exe"),
    )
    .unwrap();
    let text = String::from_utf8(files.files[0].1.clone()).unwrap();
    assert!(text.contains("UseBridges 1\n"));
    assert!(text.contains(r"ClientTransportPlugin obfs4,snowflake,conjure exec C:\Program Files\xsecure\engines\lyrebird.exe"));
    assert!(text.contains("Bridge obfs4 192.0.2.1:443 FINGERPRINT cert=abc iat-mode=0\n"));

    let injected = Profile {
        name: "Bad".into(),
        server: "tor.local".into(),
        port: 9050,
        protocol: Protocol::Tor {
            bridges: vec!["obfs4 1.2.3.4:443\nControlPort 9051".into()],
            transport: None,
        },
    };
    assert_eq!(
        build_tor_config(&injected, 19050, "data", None),
        Err(SidecarConfigError::InvalidValue("tor bridge"))
    );
}

#[test]
fn psiphon_config_generation_and_guards() {
    let ps = Profile {
        name: "Psiphon".into(),
        server: "psiphon.local".into(),
        port: 1080,
        protocol: Protocol::Psiphon {
            region: Some("DE".into()),
            sponsor_id: None,
            propagation_channel_id: None,
        },
    };
    let files = build_psiphon_config(&ps, 11080, r"C:\ProgramData\xsecure\psiphon-data").unwrap();
    assert_eq!(files.files[0].0, "psiphon.json");
    let cfg: Value = serde_json::from_slice(&files.files[0].1).unwrap();
    assert_eq!(cfg["LocalSocksProxyPort"], 11080);
    assert_eq!(cfg["DisableLocalHTTPProxy"], true);
    assert_eq!(cfg["EgressRegion"], "DE");
    assert_eq!(cfg["SponsorId"], "0000000000000000");

    let bad_region = Profile {
        name: "Bad".into(),
        server: "psiphon.local".into(),
        port: 1080,
        protocol: Protocol::Psiphon {
            region: Some("germany".into()),
            sponsor_id: None,
            propagation_channel_id: None,
        },
    };
    assert_eq!(
        build_psiphon_config(&bad_region, 11080, "data"),
        Err(SidecarConfigError::InvalidValue("psiphon region"))
    );
}

#[test]
fn awg_config_generation_and_validation() {
    let awg = Profile {
        name: "AWG".into(),
        server: "2001:db8::1".into(),
        port: 51820,
        protocol: Protocol::AmneziaWg {
            private_key: "PRIV=".into(),
            peer_public_key: "PUB=".into(),
            pre_shared_key: Some("PSK=".into()),
            local_addresses: vec!["10.8.1.2/32".into(), "fd00::2/128".into()],
            mtu: Some(1420),
            awg: AmneziaWgParams {
                jc: Some(4),
                jmin: Some(40),
                jmax: Some(70),
                s1: Some(15),
                s2: Some(25),
                h1: Some(100),
                h2: Some(200),
                h3: Some(300),
                h4: Some(400),
                dns: vec![],
            },
        },
    };
    let files = build_awg_config(&awg, 11820, "awguser", "awgpass").unwrap();
    assert_eq!(files.files.len(), 1);
    assert_eq!(files.files[0].0, "awg.json");
    let cfg: Value = serde_json::from_slice(&files.files[0].1).unwrap();
    assert_eq!(cfg["listen"], "127.0.0.1:11820");
    assert_eq!(cfg["username"], "awguser");
    assert_eq!(cfg["password"], "awgpass");
    assert_eq!(cfg["private_key"], "PRIV=");
    assert_eq!(cfg["peer_public_key"], "PUB=");
    assert_eq!(cfg["pre_shared_key"], "PSK=");
    assert_eq!(cfg["endpoint"], "[2001:db8::1]:51820");
    assert_eq!(cfg["local_addresses"], serde_json::json!(["10.8.1.2/32", "fd00::2/128"]));
    assert_eq!(cfg["mtu"], 1420);
    assert_eq!(cfg["jc"], 4);
    assert_eq!(cfg["jmin"], 40);
    assert_eq!(cfg["jmax"], 70);
    assert_eq!(cfg["s1"], 15);
    assert_eq!(cfg["s2"], 25);
    assert_eq!(cfg["h1"], 100);
    assert_eq!(cfg["h2"], 200);
    assert_eq!(cfg["h3"], 300);
    assert_eq!(cfg["h4"], 400);
    assert!(cfg.get("dns").is_none(), "dns must be omitted when the profile has none");

    let bad_j = Profile {
        name: "Bad".into(),
        server: "1.2.3.4".into(),
        port: 51820,
        protocol: Protocol::AmneziaWg {
            private_key: "PRIV=".into(),
            peer_public_key: "PUB=".into(),
            pre_shared_key: None,
            local_addresses: vec![],
            mtu: None,
            awg: AmneziaWgParams { jmin: Some(80), jmax: Some(40), ..Default::default() },
        },
    };
    assert_eq!(
        build_awg_config(&bad_j, 11820, "u", "p"),
        Err(SidecarConfigError::InvalidValue("jmin > jmax"))
    );
}

#[test]
fn awg_sidecar_config_emits_profile_dns() {
    let awg = |dns: Vec<String>| Profile {
        name: "AWG".into(),
        server: "1.2.3.4".into(),
        port: 51820,
        protocol: Protocol::AmneziaWg {
            private_key: "PRIV=".into(),
            peer_public_key: "PUB=".into(),
            pre_shared_key: None,
            local_addresses: vec!["10.8.1.2/32".into()],
            mtu: None,
            awg: AmneziaWgParams { dns, ..Default::default() },
        },
    };

    let files = build_awg_config(&awg(vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()]), 11820, "u", "p")
        .unwrap();
    let cfg: Value = serde_json::from_slice(&files.files[0].1).unwrap();
    assert_eq!(cfg["dns"], serde_json::json!(["1.1.1.1", "2606:4700:4700::1111"]));

    let files = build_awg_config(&awg(vec![]), 11820, "u", "p").unwrap();
    let cfg: Value = serde_json::from_slice(&files.files[0].1).unwrap();
    assert!(cfg.get("dns").is_none(), "dns must be omitted when the profile has none");
}

#[test]
fn openconnect_config_stdin_secret_and_guards() {
    let oc = Profile {
        name: "OC".into(),
        server: "vpn.example.com".into(),
        port: 443,
        protocol: Protocol::OpenConnect {
            protocol: OpenConnectProto::GlobalProtect,
            username: Some("alice".into()),
            password: Some("super-secret".into()),
            authgroup: Some("corp".into()),
            servercert: Some("pin-sha256:AbCdEf=".into()),
        },
    };
    let files = build_openconnect_config(&oc).unwrap();
    assert_eq!(files.files.len(), 1);
    assert_eq!(files.files[0].0, "openconnect.conf");
    let text = String::from_utf8(files.files[0].1.clone()).unwrap();
    assert!(text.contains("protocol=gp\n"));
    assert!(text.contains("non-inter\n"));
    assert!(text.contains("passwd-on-stdin\n"));
    assert!(text.contains("user=alice\n"));
    assert!(text.contains("authgroup=corp\n"));
    assert!(text.contains("servercert=pin-sha256:AbCdEf=\n"));
    assert!(!text.contains("super-secret"), "password must never be written to openconnect.conf");
    assert_eq!(openconnect_stdin_secret(&oc), Some("super-secret"));

    for (server, user, group, cert) in [
        ("-evil.com", None, None, None),
        ("vpn.example.com", Some("-flag"), None, None),
        ("vpn.example.com", Some("a=b"), None, None),
        ("vpn.example.com", None, Some("a\nb"), None),
        ("vpn.example.com", None, None, Some("-cert")),
    ] {
        let bad = Profile {
            name: "Bad".into(),
            server: server.into(),
            port: 443,
            protocol: Protocol::OpenConnect {
                protocol: OpenConnectProto::AnyConnect,
                username: user.map(String::from),
                password: None,
                authgroup: group.map(String::from),
                servercert: cert.map(String::from),
            },
        };
        assert!(build_openconnect_config(&bad).is_err(), "expected error for ({server}, {user:?}, {group:?}, {cert:?})");
    }
}
