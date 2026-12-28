// SPDX-License-Identifier: GPL-2.0-or-later

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use xsecure_core::{
    EngineKind, LinkError, Profile, Protocol, Security, Transport, openvpn_endpoint,
    parse_link, parse_many, parse_openvpn_conf, parse_wireguard_conf, to_link,
};

const UUID: &str = "11111111-2222-3333-4444-555555555555";

fn ok(s: &str) -> Profile {
    parse_link(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

#[test]
fn vless_reality() {
    let p = ok(&format!(
        "vless://{UUID}@example.com:443?type=tcp&security=reality&sni=www.apple.com&fp=chrome&pbk=PUB&sid=ab12&flow=xtls-rprx-vision#My%20Node"
    ));
    assert_eq!((p.name.as_str(), p.server.as_str(), p.port), ("My Node", "example.com", 443));
    let Protocol::Vless { uuid, flow, security, transport, mux, .. } = p.protocol else { panic!() };
    assert!(!mux);
    assert_eq!(uuid, UUID);
    assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(transport, Transport::Tcp);
    assert_eq!(
        security,
        Security::Reality {
            sni: Some("www.apple.com".into()),
            public_key: "PUB".into(),
            short_id: Some("ab12".into()),
            fingerprint: Some("chrome".into())
        }
    );
}

#[test]
fn vless_xhttp_tls_ipv6() {
    let p = ok(&format!(
        "vless://{UUID}@[2001:db8::1]:8443?type=xhttp&security=tls&sni=a.b&alpn=h2,http/1.1&allowInsecure=1&path=%2Fx&host=h.example&mode=auto"
    ));
    assert_eq!(p.server, "2001:db8::1");
    assert_eq!(p.name, "[2001:db8::1]:8443");
    assert_eq!(p.kind(), xsecure_core::ProtocolKind::Sidecar);
    let Protocol::Vless { security, transport, .. } = p.protocol else { panic!() };
    assert_eq!(
        transport,
        Transport::Xhttp { path: "/x".into(), host: Some("h.example".into()), mode: Some("auto".into()), extra: None }
    );
    assert_eq!(
        security,
        Security::Tls {
            sni: Some("a.b".into()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            fingerprint: None,
            insecure: true
        }
    );
}

fn vmess_link(json: &str) -> String {
    format!("vmess://{}", STANDARD.encode(json))
}

#[test]
fn vmess_numeric_and_string_port() {
    let a = ok(&vmess_link(
        r#"{"v":"2","ps":"vm","add":"1.2.3.4","port":443,"id":"abc","aid":0,"scy":"auto","net":"ws","host":"h","path":"/p","tls":"tls","sni":"s"}"#,
    ));
    let b = ok(&vmess_link(r#"{"ps":"vm","add":"1.2.3.4","port":"443","id":"abc","aid":"2","net":"grpc","path":"svc"}"#));
    assert_eq!((a.port, b.port, a.name.as_str()), (443, 443, "vm"));
    let Protocol::Vmess { alter_id, transport, security, cipher, .. } = a.protocol else { panic!() };
    assert_eq!((alter_id, cipher.as_str()), (0, "auto"));
    assert_eq!(transport, Transport::Ws { path: "/p".into(), host: Some("h".into()) });
    assert!(matches!(security, Security::Tls { sni: Some(_), .. }));
    let Protocol::Vmess { alter_id, transport, .. } = b.protocol else { panic!() };
    assert_eq!(alter_id, 2);
    assert_eq!(transport, Transport::Grpc { service_name: "svc".into() });
}

#[test]
fn trojan_link() {
    let p = ok("trojan://p%40ss@host.io:443?sni=host.io&type=ws&path=/t#T");
    assert_eq!(p.name, "T");
    let Protocol::Trojan { password, security, transport, .. } = p.protocol else { panic!() };
    assert_eq!(password, "p@ss");
    assert!(matches!(security, Security::Tls { .. })); // trojan defaults to tls
    assert!(matches!(transport, Transport::Ws { .. }));
}

#[test]
fn shadowsocks_forms() {
    let cred = STANDARD.encode("aes-256-gcm:pw");
    let p = ok(&format!("ss://{cred}@1.1.1.1:8388#plain"));
    assert_eq!((p.server.as_str(), p.port, p.name.as_str()), ("1.1.1.1", 8388, "plain"));
    assert_eq!(
        p.protocol,
        Protocol::Shadowsocks { method: "aes-256-gcm".into(), password: "pw".into(), plugin: None, plugin_opts: None, mux: false }
    );

    let cred = URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:pw");
    let p = ok(&format!("ss://{cred}@[::1]:1234/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dx.com#P"));
    assert_eq!(p.server, "::1");
    let Protocol::Shadowsocks { plugin, plugin_opts, .. } = p.protocol else { panic!() };
    assert_eq!(plugin.as_deref(), Some("obfs-local"));
    assert_eq!(plugin_opts.as_deref(), Some("obfs=http;obfs-host=x.com"));

    // legacy whole-body form
    let legacy = STANDARD.encode("aes-128-gcm:pw@legacy.example:999");
    let p = ok(&format!("ss://{legacy}#Legacy"));
    assert_eq!((p.server.as_str(), p.port, p.name.as_str()), ("legacy.example", 999, "Legacy"));

    // SIP002 with plain (unencoded) userinfo and no fragment
    assert_eq!(ok("ss://aes-128-gcm:pw@h.example:1").name, "h.example:1");
}

#[test]
fn hysteria2_both_schemes() {
    for s in ["hysteria2", "hy2"] {
        let p = ok(&format!("{s}://pw@h.example:443?sni=x&insecure=1&obfs=salamander&obfs-password=o#H"));
        assert_eq!(
            p.protocol,
            Protocol::Hysteria2 {
                password: "pw".into(),
                sni: Some("x".into()),
                insecure: true,
                obfs_password: Some("o".into())
            }
        );
    }
}

#[test]
fn tuic_link() {
    let p = ok(&format!("tuic://{UUID}:pw@h.example:443?congestion_control=bbr&alpn=h3&sni=s&allow_insecure=1"));
    assert_eq!(
        p.protocol,
        Protocol::Tuic {
            uuid: UUID.into(),
            password: "pw".into(),
            congestion_control: Some("bbr".into()),
            alpn: vec!["h3".into()],
            sni: Some("s".into()),
            insecure: true
        }
    );
}

#[test]
fn wireguard_both_schemes() {
    for s in ["wireguard", "wg"] {
        let p = ok(&format!(
            "{s}://PRIV%3D@h.example:51820?publickey=PUB+K%3D&presharedkey=PSK&address=10.0.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3#W"
        ));
        assert_eq!(
            p.protocol,
            Protocol::WireGuard {
                private_key: "PRIV=".into(),
                peer_public_key: "PUB+K=".into(),
                pre_shared_key: Some("PSK".into()),
                local_addresses: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
                mtu: Some(1280),
                reserved: Some([1, 2, 3]),
                keepalive: None,
            }
        );
    }
}

#[test]
fn ssh_link() {
    let p = ok("ssh://root:p%3Aw@h.example:2222#S");
    assert_eq!(p.port, 2222);
    assert_eq!(p.protocol, Protocol::Ssh { user: "root".into(), password: Some("p:w".into()), private_key: None });
    assert_eq!(ok("ssh://root@h.example").port, 22);
}

#[test]
fn malformed_inputs_err_without_panic() {
    let big = format!("vless://{UUID}@h:{}", "9".repeat(5000));
    let bad = [
        "".to_string(),
        "   ".into(),
        format!("vless://{UUID}@h.example:0"),
        format!("vless://{UUID}@h.example:70000"),
        format!("vless://{UUID}@h.example:abc"),
        big,
        "vless://@h.example:443".into(),
        "vless://".into(),
        "vless://uuid@".into(),
        "vless://uuid@h.example".into(),
        "vmess://!!!not-base64!!!".into(),
        vmess_link("not json"),
        vmess_link(r#"{"add":"h","port":0,"id":"x"}"#),
        vmess_link(r#"{"add":"h","port":1}"#),
        "ss://%%%".into(),
        "ss://".into(),
        "ss://YQ==".into(),
        "foo://bar@baz:1".into(),
        "not a link".into(),
        "\u{202e}\u{0}\u{fffd}://\u{1f600}@\u{1f600}:1".into(),
        "vless://\u{1f600}\u{1f600}".into(),
        "trojan://pw@h:443?security=bogus".into(),
        "wg://k@h:1".into(), // no publickey
        "hy2://pw@h:1?obfs=bogus".into(),
    ];
    for s in &bad {
        assert!(parse_link(s).is_err(), "should fail: {s:?}");
    }
    assert_eq!(parse_link(""), Err(LinkError::Empty));
    assert_eq!(parse_link("foo://x"), Err(LinkError::UnknownScheme("foo".into())));
    assert_eq!(parse_link(&format!("vless://{UUID}@h:70000")), Err(LinkError::BadPort));
    assert!(!LinkError::BadPort.to_string().is_empty());
}

#[test]
fn parse_many_plain_and_base64() {
    let good1 = format!("vless://{UUID}@a.example:443#A");
    let good2 = "trojan://pw@b.example:443#B";
    let text = format!("{good1}\n\n  \r\nnope://x\n{good2}\nvless://u@h:99999\n");

    let (ok_, bad) = parse_many(&text);
    assert_eq!((ok_.len(), bad.len()), (2, 2));
    assert_eq!(ok_[0].name, "A");

    for enc in [STANDARD.encode(&text), URL_SAFE_NO_PAD.encode(&text)] {
        let (ok_, bad) = parse_many(&enc);
        assert_eq!((ok_.len(), bad.len()), (2, 2), "{enc}");
        assert_eq!(ok_[1].name, "B");
    }
    // wrapped base64 body
    let wrapped = STANDARD.encode(&text).as_bytes().chunks(20).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("\n");
    assert_eq!(parse_many(&wrapped).0.len(), 2);

    let (ok_, bad) = parse_many("");
    assert!(ok_.is_empty() && bad.is_empty());
    let (ok_, bad) = parse_many("@@@@ garbage");
    assert!(ok_.is_empty() && !bad.is_empty());
}

#[test]
fn quic_mux_and_new_protocols() {
    let vl = ok(&format!("vless://{UUID}@h.example:443?type=quic&security=tls&sni=h.example&mux=1#Q"));
    assert_eq!(
        vl.protocol,
        Protocol::Vless {
            uuid: UUID.into(),
            flow: None,
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: Security::Tls { sni: Some("h.example".into()), alpn: vec![], fingerprint: None, insecure: false },
            transport: Transport::Quic,
            mux: true,
            fragment: None,
        }
    );

    let any = ok("anytls://p%3Aw@a.example:443?sni=a.example&fp=chrome&alpn=h2,http/1.1&insecure=1#A");
    assert_eq!(
        any.protocol,
        Protocol::AnyTls {
            password: "p:w".into(),
            security: Security::Tls {
                sni: Some("a.example".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
                fingerprint: Some("chrome".into()),
                insecure: true,
            },
        }
    );

    let hy = ok("hysteria://hy.example:443?auth=secret&upmbps=20&downmbps=100&obfs=x&peer=s.example&alpn=h3&insecure=1#Hy1");
    assert_eq!(
        hy.protocol,
        Protocol::Hysteria {
            auth: Some("secret".into()),
            up_mbps: 20,
            down_mbps: 100,
            obfs: Some("x".into()),
            sni: Some("s.example".into()),
            alpn: vec!["h3".into()],
            insecure: true,
        }
    );

    let st3 = ok("shadowtls://pw@st.example:443?version=3&sni=cdn.example#ST3");
    assert!(matches!(st3.protocol, Protocol::ShadowTls { version: 3, password: Some(_), .. }));
    let st1 = ok("shadowtls://st.example:443?version=1&sni=cdn.example#ST1");
    assert!(matches!(st1.protocol, Protocol::ShadowTls { version: 1, password: None, .. }));
    assert!(parse_link("shadowtls://st.example:443?version=4").is_err());

    let nq = ok("naive+quic://u:p@n.example:443?sni=n.example&insecure=1#NQ");
    assert_eq!(
        nq.protocol,
        Protocol::Naive { username: Some("u".into()), password: Some("p".into()), quic: true, sni: Some("n.example".into()), insecure: true }
    );
    let nh = ok("naive+https://n.example#NH");
    assert_eq!(nh.port, 443);
    assert!(matches!(nh.protocol, Protocol::Naive { quic: false, .. }));

    let b64_cred = STANDARD.encode("u:p");
    let sk = ok(&format!("socks5://{b64_cred}@127.0.0.1:1080#S5"));
    assert_eq!(sk.protocol, Protocol::Socks { username: Some("u".into()), password: Some("p".into()) });

    let hp = ok("http://u:p@proxy.example#HP");
    assert_eq!(hp.port, 80);
    assert!(matches!(hp.protocol, Protocol::Http { tls: Security::None, .. }));
    let hps = ok("https://proxy.example:8443?sni=proxy.example#HPS");
    assert!(matches!(hps.protocol, Protocol::Http { tls: Security::Tls { .. }, .. }));
}

#[test]
fn wireguard_conf_import_and_parse_many() {
    let conf = r#"
# home vpn
[Interface]
PrivateKey = PRIVKEY=
Address = 10.0.0.2/32, fd00::2/128
MTU = 1380

[Peer]
PublicKey = PUBKEY=
PresharedKey = PSK=
Endpoint = [2001:db8::1]:51820
Reserved = 1, 2, 3 ; comment
AllowedIPs = 0.0.0.0/0
"#;
    let p = parse_wireguard_conf(conf, "home").unwrap();
    assert_eq!((p.name.as_str(), p.server.as_str(), p.port), ("home", "2001:db8::1", 51820));
    assert_eq!(
        p.protocol,
        Protocol::WireGuard {
            private_key: "PRIVKEY=".into(),
            peer_public_key: "PUBKEY=".into(),
            pre_shared_key: Some("PSK=".into()),
            local_addresses: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
            mtu: Some(1380),
            reserved: Some([1, 2, 3]),
            keepalive: None,
        }
    );
    let (ok_, bad) = parse_many(conf);
    assert_eq!((ok_.len(), bad.len()), (1, 0));
    assert!(parse_wireguard_conf("[Interface]\nPrivateKey=a\n", "x").is_err());
}

#[test]
fn to_link_round_trips_all_protocols() {
    let samples = [
        format!("vless://{UUID}@a.example:443?flow=xtls-rprx-vision&security=reality&sni=www.apple.com&pbk=PUB&sid=ab&fp=chrome&type=tcp&mux=1#VL"),
        vmess_link(r#"{"v":"2","ps":"VM","add":"b.example","port":443,"id":"11111111-2222-3333-4444-555555555555","aid":0,"scy":"auto","net":"ws","host":"cdn.b.example","path":"/ws","tls":"tls","sni":"b.example","mux":"1"}"#),
        "trojan://p%40ss@c.example:443?security=tls&sni=c.example&type=quic&mux=1#TR".into(),
        format!("ss://{}@d.example:8388?plugin=obfs-local%3Bobfs%3Dtls&mux=1#SS", STANDARD.encode("aes-256-gcm:pw")),
        "hysteria2://u%3Ap@e.example:443?sni=e.example&insecure=1&obfs=salamander&obfs-password=ob#HY2".into(),
        "hysteria://f.example:443?auth=secret&upmbps=30&downmbps=90&obfs=ob&sni=f.example&alpn=h3&insecure=1#HY1".into(),
        format!("tuic://{UUID}:pw@g.example:443?congestion_control=bbr&alpn=h3&sni=g.example&allow_insecure=1#TU"),
        "wireguard://PRIV%3D@h.example:51820?publickey=PUB%2BK%3D&presharedkey=PSK&address=10.0.0.2/32&mtu=1280&reserved=1,2,3#WG".into(),
        "ssh://root:p%3Aw@i.example:2222?privateKey=KEY#SSh".into(),
        "anytls://p%20w@j.example:443?security=tls&sni=j.example&alpn=h2&fp=chrome#ANY".into(),
        "shadowtls://pw@k.example:443?version=3&security=tls&sni=cdn.example#ST".into(),
        "naive+quic://u:p@l.example:443?sni=l.example&insecure=1#NQ".into(),
        "socks5://u:p@m.example:1080#SK".into(),
        "https://u:p@n.example:8443?sni=n.example&allowInsecure=1#HP".into(),
        "tor://direct#TorDirect".into(),
        "tor://bridges?transport=obfs4&bridge=obfs4%201.2.3.4%3A443%20FINGERPRINT%20cert%3Dabc%20iat-mode%3D0#TorBridge".into(),
        "psiphon://DE?sponsor=1234567890abcdef&propagation=fedcba0987654321#PsiphonDE".into(),
    ];
    for s in samples {
        let p1 = ok(&s);
        let exported = to_link(&p1);
        let p2 = parse_link(&exported).unwrap_or_else(|e| panic!("round-trip failed for {exported}: {e}"));
        assert_eq!(p1, p2, "exported {exported}");
    }
}

#[test]
fn deterministic_fuzz_never_panics() {
    let seeds = [
        "vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria://", "tuic://",
        "wg://", "ssh://", "anytls://", "shadowtls://", "naive+quic://", "socks5://", "https://",
        "[Interface]\n", "[Peer]\n", "://", "@", ":", "?", "#", "%", "=", "\0", "\r\n", "\u{202e}",
    ];
    let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for i in 0..5500 {
        let mut s = String::new();
        let parts = (next() % 6) + 1;
        for _ in 0..parts {
            if next() % 3 == 0 {
                s.push_str(seeds[(next() as usize) % seeds.len()]);
            } else {
                let len = (next() % 24) + 1;
                for _ in 0..len {
                    let b = (next() % 96 + 32) as u8;
                    s.push(b as char);
                }
            }
        }
        if i % 10 == 0 {
            let enc = STANDARD.encode(&s);
            let _ = parse_many(&enc);
        }
        let _ = parse_link(&s);
        let _ = parse_many(&s);
        let _ = parse_wireguard_conf(&s, "fuzz");
    }
}

#[test]
fn fragment_parse_and_export() {
    use xsecure_core::{EngineKind, SidecarKind, TlsFragment};

    let vl = ok(&format!("vless://{UUID}@a.example:443?security=tls&fragment=tlshello,100-200,10-20#F"));
    assert_eq!(vl.engine(), EngineKind::Sidecar(SidecarKind::Xray));
    let Protocol::Vless { fragment, .. } = &vl.protocol else { panic!() };
    assert_eq!(
        fragment.as_ref(),
        Some(&TlsFragment { packets: "tlshello".into(), length: "100-200".into(), interval: "10-20".into() })
    );
    assert_eq!(ok(&to_link(&vl)), vl);

    let vm = ok(&vmess_link(
        r#"{"v":"2","ps":"VF","add":"1.2.3.4","port":443,"id":"abc","net":"ws","tls":"tls","fragment":"1-3,10-20,5-10"}"#,
    ));
    assert_eq!(vm.engine(), EngineKind::Sidecar(SidecarKind::Xray));
    assert_eq!(ok(&to_link(&vm)), vm);

    let tr = ok("trojan://pw@t.example:443?fragment=tlshello,50-100,10-30#TF");
    assert_eq!(tr.engine(), EngineKind::Sidecar(SidecarKind::Xray));
    assert_eq!(ok(&to_link(&tr)), tr);

    for bad in [
        format!("vless://{UUID}@a.example:443?fragment=onlyone"),
        format!("vless://{UUID}@a.example:443?fragment=a,b"),
        format!("vless://{UUID}@a.example:443?fragment=a,b,c,d"),
        format!("vless://{UUID}@a.example:443?fragment=a,,c"),
    ] {
        assert!(parse_link(&bad).is_err(), "should fail: {bad}");
    }
}

#[test]
fn tor_and_psiphon_links_and_injection_guards() {
    use xsecure_core::{EngineKind, SidecarKind};

    let t_dir = ok("tor://direct#MyTor");
    assert_eq!(t_dir.engine(), EngineKind::Sidecar(SidecarKind::Tor));
    assert!(!t_dir.supports_udp());
    assert_eq!(t_dir.protocol, Protocol::Tor { bridges: vec![], transport: None });

    let raw = ok("Bridge obfs4 192.0.2.1:443 ABCDEF cert=xyz iat-mode=0");
    assert_eq!(
        raw.protocol,
        Protocol::Tor {
            bridges: vec!["obfs4 192.0.2.1:443 ABCDEF cert=xyz iat-mode=0".into()],
            transport: Some("obfs4".into()),
        }
    );

    let multi = "obfs4 192.0.2.1:443 A cert=1\nsnowflake 192.0.2.2:443 B\n";
    let (ok_m, bad_m) = parse_many(multi);
    assert!(bad_m.is_empty());
    assert_eq!(ok_m.len(), 1);
    let Protocol::Tor { bridges, .. } = &ok_m[0].protocol else { panic!() };
    assert_eq!(bridges.len(), 2);

    // Injection guards
    for bad in [
        "tor://bridges?bridge=obfs4%201.2.3.4%3A443%0AControlPort%209051",
        "tor://bridges?bridge=obfs4%201.2.3.4%3A443%22",
        "tor://direct?bridge=obfs4%201.2.3.4%3A443",
        "tor://bridges",
        "tor://bogus",
        "Bridge obfs4 1.2.3.4:443 \"quoted\"",
    ] {
        assert!(parse_link(bad).is_err(), "should fail: {bad:?}");
    }

    let ps = ok("psiphon://auto#Auto");
    assert_eq!(ps.engine(), EngineKind::Sidecar(SidecarKind::Psiphon));
    assert!(!ps.supports_udp());
    assert_eq!(ps.protocol, Protocol::Psiphon { region: None, sponsor_id: None, propagation_channel_id: None });

    let ps_de = ok("psiphon://?region=DE&sponsor=abcd");
    assert_eq!(
        ps_de.protocol,
        Protocol::Psiphon { region: Some("DE".into()), sponsor_id: Some("abcd".into()), propagation_channel_id: None }
    );

    for bad in ["psiphon://de", "psiphon://USA", "psiphon://?region=12", "psiphon://auto?sponsor=bad%0A"] {
        assert!(parse_link(bad).is_err(), "should fail: {bad:?}");
    }
}

#[test]
fn amneziawg_conf_awg_and_vpn_links() {
    use xsecure_core::{AmneziaWgParams, EngineKind, SidecarKind};

    let awg_conf = r#"
[Interface]
PrivateKey = PRIVKEY=
Address = 10.8.1.2/32, fd00::2/128
MTU = 1420
jc = 4
Jmin = 40
jmax = 70
S1 = 15
S2 = 25
H1 = 100
H2 = 200
H3 = 300
H4 = 400

[Peer]
PublicKey = PUBKEY=
PresharedKey = PSK=
Endpoint = [2001:db8::2]:51820
AllowedIPs = 0.0.0.0/0, ::/0
"#;
    let p = parse_wireguard_conf(awg_conf, "Amnezia Home").unwrap();
    assert_eq!(p.engine(), EngineKind::Sidecar(SidecarKind::AmneziaWg));
    assert_eq!(p.engine_name(), "xsecure-awg");
    assert_eq!(p.protocol_name(), "amneziawg");
    assert!(p.supports_udp());
    assert_eq!(
        p.protocol,
        Protocol::AmneziaWg {
            private_key: "PRIVKEY=".into(),
            peer_public_key: "PUBKEY=".into(),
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
        }
    );

    // Round-trip awg:// export -> parse
    let exported = to_link(&p);
    assert!(exported.starts_with("awg://"));
    assert_eq!(ok(&exported), p);

    // jmin > jmax rejected in both .conf and awg://
    assert!(parse_wireguard_conf("[Interface]\nPrivateKey=a\nJmin=80\nJmax=40\n[Peer]\nPublicKey=b\nEndpoint=1.2.3.4:1\n", "x").is_err());
    assert!(parse_link("awg://PRIV@1.2.3.4:51820?publickey=PUB&jmin=80&jmax=40").is_err());

    // vpn:// uncompressed JSON with containers -> awg -> last_config
    let vpn_json = serde_json::json!({
        "description": "Amnezia JSON",
        "containers": [{
            "container": "amnezia-awg",
            "awg": { "last_config": awg_conf }
        }]
    });
    let vpn_url = format!("vpn://{}", URL_SAFE_NO_PAD.encode(vpn_json.to_string()));
    let p_vpn = ok(&vpn_url);
    assert_eq!(p_vpn.name, "Amnezia JSON");
    assert_eq!(p_vpn.protocol, p.protocol);

    // vpn:// Qt qCompress binary framing -> clear error mentioning .conf or awg://
    let qcompress_bytes: Vec<u8> = vec![0x00, 0x00, 0x00, 0x20, 0x78, 0x9c, 0xff, 0x00, 0xfe];
    let qcompress_url = format!("vpn://{}", URL_SAFE_NO_PAD.encode(&qcompress_bytes));
    let err = parse_link(&qcompress_url).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains(".conf") && msg.contains("awg://"), "unexpected error: {msg}");
}

#[test]
fn openconnect_links_round_trip_and_guards() {
    use xsecure_core::{EngineKind, OpenConnectProto};

    let oc = ok("openconnect://alice:s%40cret@vpn.example.com:8443?protocol=gp&authgroup=corp&servercert=pin-sha256%3Aabc%3D#CorpVPN");
    assert_eq!(oc.engine(), EngineKind::SingBox);
    assert!(oc.supports_udp());
    assert_eq!(oc.engine_name(), "sing-box");
    assert_eq!(oc.protocol_name(), "openconnect");
    assert_eq!(oc.port, 8443);
    assert_eq!(
        oc.protocol,
        Protocol::OpenConnect {
            protocol: OpenConnectProto::GlobalProtect,
            username: Some("alice".into()),
            password: Some("s@cret".into()),
            authgroup: Some("corp".into()),
            servercert: Some("pin-sha256:abc=".into()),
        }
    );
    assert_eq!(ok(&to_link(&oc)), oc);

    let default_port = ok("openconnect://vpn.example.com");
    assert_eq!(default_port.port, 443);
    assert_eq!(
        default_port.protocol,
        Protocol::OpenConnect {
            protocol: OpenConnectProto::AnyConnect,
            username: None,
            password: None,
            authgroup: None,
            servercert: None,
        }
    );

    for bad in [
        "openconnect://-admin@vpn.example.com",
        "openconnect://alice@-vpn.example.com",
        "openconnect://alice@vpn.example.com?authgroup=-flag",
        "openconnect://alice@vpn.example.com?servercert=-flag",
        "openconnect://alice@vpn.example.com?authgroup=a%0Ab",
        "openconnect://alice@vpn.example.com?servercert=pin%22quote",
        "openconnect://alice@vpn.example.com?protocol=unknown",
    ] {
        assert!(parse_link(bad).is_err(), "should fail: {bad:?}");
    }
}

#[test]
fn openvpn_conf_parsing_and_unsafe_directive_rejection() {
    let valid_ovpn = r#"
client
dev tun
proto udp
remote 198.51.100.1 1194
resolv-retry infinite
nobind
persist-key
persist-tun
cipher AES-256-GCM
auth SHA256
<ca>
-----BEGIN CERTIFICATE-----
MIIB...
-----END CERTIFICATE-----
</ca>
"#;

    let p = parse_openvpn_conf(valid_ovpn, "My OpenVPN").unwrap();
    assert_eq!(p.name, "My OpenVPN");
    assert_eq!(p.server, "198.51.100.1");
    assert_eq!(p.port, 1194);
    assert_eq!(p.engine(), EngineKind::SingBox);
    assert_eq!(p.protocol_name(), "openvpn");
    assert!(p.supports_udp());

    // Test rejection of all unsafe script directives:
    let unsafe_directives = [
        "up /etc/openvpn/update-resolv-conf",
        "down /bin/sh",
        "script-security 2",
        "plugin /usr/lib/openvpn/openvpn-plugin-auth-pam.so",
        "route-up /usr/bin/route-up.sh",
        "client-connect /path/connect.sh",
        "learn-address /path/learn.sh",
        "tls-verify /path/verify.sh",
        "ipchange /path/ipchange.sh",
        "auth-user-pass-verify /path/auth.sh via-file",
    ];

    for unsafe_line in unsafe_directives {
        let bad_ovpn = format!("{valid_ovpn}\n{unsafe_line}\n");
        assert!(
            parse_openvpn_conf(&bad_ovpn, "Bad").is_err(),
            "should have rejected unsafe directive: {unsafe_line}"
        );
    }

    // Commented unsafe directive should not trigger rejection:
    let commented = format!("{valid_ovpn}\n# up /etc/openvpn/update-resolv-conf\n; down /bin/sh\n");
    assert!(parse_openvpn_conf(&commented, "Commented").is_ok());

    // parse_many recognizes .ovpn and rejects unsafe .ovpn, URLs in comments included
    let with_url = format!("# https://provider.example.com\n; see http://help.example.com\n{valid_ovpn}");
    let (ok, bad) = parse_many(&with_url);
    assert_eq!(ok.len(), 1);
    assert!(bad.is_empty());

    let (ok_bad, bad_errs) = parse_many(&format!("{valid_ovpn}\nup /evil/script\n"));
    assert!(ok_bad.is_empty());
    assert_eq!(bad_errs.len(), 1);
}

#[test]
fn openvpn_builder_and_link_round_trip() {
    let p_link = parse_link("openvpn://user:secret@ovpn.example.com:443?proto=tcp&dco=0#Corporate").unwrap();
    assert_eq!(p_link.name, "Corporate");
    assert_eq!(p_link.server, "ovpn.example.com");
    assert_eq!(p_link.port, 443);
    assert_eq!(p_link.engine(), EngineKind::SingBox);
    // UDP travels inside the tunnel even when the tunnel itself runs over TCP.
    assert!(p_link.supports_udp());

    let exported = to_link(&p_link);
    assert!(exported.starts_with("openvpn://"));
    let re_parsed = parse_link(&exported).unwrap();
    assert_eq!(re_parsed, p_link);

    // A bare link carries no CA, so it cannot be run; an imported `.ovpn` can.
    assert!(openvpn_endpoint(&p_link, "proxy").is_err());
}

#[test]
fn openvpn_export_preserves_imported_configuration() {
    let conf = "client\nremote vpn.example.com 443 tcp\nremote 2001:db8::1 1194 udp\n\
                <ca>\nca-material\n</ca>\n<cert>\ncert-material\n</cert>\n\
                <key>\nkey-material\n</key>\n<tls-auth>\nstatic-key\n</tls-auth>\n\
                key-direction 1\n<auth-user-pass>\nuser@example.com\np&+%# word\n</auth-user-pass>\n";
    let mut profile = parse_openvpn_conf(conf, "Work VPN #1").unwrap();
    let Protocol::OpenVpn { prefer_dco, .. } = &mut profile.protocol else { panic!() };
    *prefer_dco = false;
    let (imported, errors) = parse_many(&to_link(&profile));
    assert!(errors.is_empty());
    assert_eq!(imported, [profile.clone()]);
    assert_eq!(openvpn_endpoint(&imported[0], "proxy").unwrap(), openvpn_endpoint(&profile, "proxy").unwrap());
}

#[test]
fn openvpn_import_rejects_disallowed_config_without_echoing_it() {
    let mut profile = parse_openvpn_conf("client\nremote vpn.example.com", "Work").unwrap();
    let Protocol::OpenVpn { ovpn_config, .. } = &mut profile.protocol else { panic!() };
    ovpn_config.push_str("\nup secret-value");
    assert_eq!(parse_link(&to_link(&profile)), Err(LinkError::BadValue("openvpn config")));
}

#[test]
fn vless_encryption_and_xhttp_extra_round_trip() {
    let link = format!(
        "vless://{UUID}@cdn.example.com:443?encryption=mlkem768x25519plus.native.0rtt.abc&security=none&type=xhttp&path=%2Fassets&mode=stream-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#Node"
    );
    let p = ok(&link);
    assert_eq!(p.engine(), EngineKind::Sidecar(xsecure_core::SidecarKind::Xray));
    let Protocol::Vless { encryption, transport, .. } = &p.protocol else { panic!() };
    assert_eq!(encryption.as_deref(), Some("mlkem768x25519plus.native.0rtt.abc"));
    assert_eq!(
        transport,
        &Transport::Xhttp {
            path: "/assets".into(),
            host: None,
            mode: Some("stream-up".into()),
            extra: Some(serde_json::json!({"xPaddingBytes": "100-1000"})),
        }
    );

    let re = ok(&to_link(&p));
    assert_eq!(re.protocol, p.protocol);
    // "none" normalizes to None, and non-object extra JSON is rejected.
    let p_none = ok(&format!("vless://{UUID}@cdn.example.com:443?encryption=none&security=tls#T"));
    assert!(matches!(p_none.protocol, Protocol::Vless { encryption: None, .. }));
    assert!(parse_link(&format!("vless://{UUID}@cdn.example.com:443?type=xhttp&extra=123")).is_err());
    assert!(parse_link(&format!("vless://{UUID}@cdn.example.com:443?encryption=bad%0Aval")).is_err());
}

#[test]
fn ikev2_links_round_trip() {
    let ike = parse_link("ikev2://alice:p%40ss@ikev2.example.com:500?remote_id=ike.corp.com&ca_cert=CA_PEM&auth=eap-mschapv2#Work").unwrap();
    assert_eq!(ike.name, "Work");
    assert_eq!(ike.server, "ikev2.example.com");
    assert_eq!(ike.port, 500);
    assert_eq!(ike.engine(), EngineKind::KernelTunnel);
    assert_eq!(ike.protocol_name(), "ikev2");
    assert!(ike.supports_udp());

    let exported = to_link(&ike);
    assert!(exported.starts_with("ikev2://"));
    let re_parsed = parse_link(&exported).unwrap();
    assert_eq!(re_parsed.name, ike.name);
    assert_eq!(re_parsed.server, ike.server);
    assert_eq!(re_parsed.port, ike.port);
    assert_eq!(re_parsed.protocol, ike.protocol);

    // Default port 500
    let def = parse_link("ikev2://ikev2.example.com").unwrap();
    assert_eq!(def.port, 500);
}

#[test]
fn every_imported_profile_survives_validate_edit_and_bad_edits_do_not() {
    use xsecure_core::links::validate_edit;

    let links = [
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=a.com&pbk=abc&sid=01&fp=chrome&flow=xtls-rprx-vision&type=tcp#r",
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=ws&path=%2Fp&host=h.com&mux=1#w",
        "trojan://pw@example.com:443?type=grpc&serviceName=s#t",
        "ss://YWVzLTI1Ni1nY206cHc@example.com:8388#s",
        "hysteria2://pw@example.com:443?sni=a.com&insecure=1#h2",
        "hysteria://example.com:443?auth=a&upmbps=10&downmbps=50&peer=a.com#h1",
        "tuic://11111111-2222-3333-4444-555555555555:pw@example.com:443?sni=a.com&alpn=h3#u",
        "wg://cHJpdmF0ZQ@example.com:51820?publickey=cHVibGlj&address=10.0.0.2%2F32&mtu=1280#wg",
        "ssh://user:pw@example.com:22#ssh",
        "anytls://pw@example.com:443?sni=a.com#a",
        "socks5://u:p@example.com:1080#so",
        "http://u:p@example.com:8080#ht",
        "openconnect://u:p@vpn.example.com:443?protocol=gp#oc",
        "ikev2://u:p@vpn.example.com#ike",
        "psiphon://US#psi",
    ];
    let mut profiles: Vec<_> = links.iter().map(|l| ok(l)).collect();
    let (tor, _) = parse_many("obfs4 192.0.2.1:443 0123456789012345678901234567890123456789 cert=abc iat-mode=0");
    let (conf, _) = parse_many(
        "[Interface]\nPrivateKey = cHJpdmF0ZQ==\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\n[Peer]\nPublicKey = cHVibGlj\nEndpoint = 198.51.100.10:51820\n",
    );
    let (ovpn, _) = parse_many(
        "client\nremote vpn.example.com 1194\nauth-user-pass\n<auth-user-pass>\nu\np\n</auth-user-pass>\n<ca>\nMIIB\n</ca>\n",
    );
    for p in tor.into_iter().chain(conf).chain(ovpn) {
        profiles.push(p);
    }
    assert_eq!(profiles.len(), links.len() + 3);
    for p in &profiles {
        assert!(validate_edit(p).is_ok(), "{} {:?}", p.name, validate_edit(p));
    }

    let mut bad = profiles[0].clone();
    bad.name = " ".into();
    assert!(validate_edit(&bad).is_err());
    let mut bad = profiles[0].clone();
    bad.server = "a b".into();
    assert!(validate_edit(&bad).is_err());
    let mut bad = profiles.last().unwrap().clone();
    if let Protocol::OpenVpn { ovpn_config, .. } = &mut bad.protocol {
        ovpn_config.push_str("\nup /evil\n");
    }
    assert!(validate_edit(&bad).is_err());
}

#[test]
fn error_texts_do_not_repeat_the_input() {
    use xsecure_core::BuildError;
    let ovpn = |line: &str| format!("client\ndev tun\nremote vpn.example 1194\n{line}\n");
    let texts = [
        "canary-no-scheme".to_string(),
        "canary://secret".to_string(),
        format!("vmess://{}", URL_SAFE_NO_PAD.encode("{\"v\": canary}")),
        format!("vpn://{}", URL_SAFE_NO_PAD.encode("canary")),
        ovpn("canary hunter2"),
        ovpn("<canary>"),
    ];
    for text in &texts {
        let (_, errors) = parse_many(text);
        assert!(!errors.is_empty(), "{text}");
        for e in errors {
            assert!(!e.to_string().to_lowercase().contains("canary"), "{e}");
        }
    }
    // A real option is still named, so the user knows what to remove.
    assert!(parse_many(&ovpn("plugin canary.dll")).1[0].to_string().ends_with("\"plugin\""));
    let s = || "canary".to_string();
    for e in [
        BuildError::BadIp(s()), BuildError::BadGeoName(s()), BuildError::BadDnsUrl(s()), BuildError::BadRuleSetUrl(s()),
        BuildError::DisallowedDirective(s()), BuildError::LeadingDotExact(s()), BuildError::BadRegex(s()),
    ] {
        assert!(!e.to_string().contains("canary"), "{e}");
    }
}

#[test]
fn wireguard_conf_keeps_persistent_keepalive() {
    for (line, want) in [("PersistentKeepalive = 25", Some(25)), ("PersistentKeepalive = off", None), ("PersistentKeepalive = 0", None)] {
        let conf = format!("[Interface]\nPrivateKey = a\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = b\nEndpoint = h:1\n{line}\n");
        let (profiles, errors) = xsecure_core::parse_many(&conf);
        assert!(errors.is_empty(), "{errors:?}");
        let xsecure_core::Protocol::WireGuard { keepalive, .. } = profiles[0].protocol else { panic!("not WireGuard") };
        assert_eq!(keepalive, want, "{line}");
    }
}
