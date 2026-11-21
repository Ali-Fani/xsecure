// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::Value;
use xsecure_core::{
    Profile, Protocol, Security, SidecarConfigError, TlsFragment, Transport, build_psiphon_config,
    build_tor_config, build_xray_config,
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
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["network"], "xhttp");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["security"], "reality");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"], "auto");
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
