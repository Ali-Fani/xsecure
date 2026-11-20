// SPDX-License-Identifier: GPL-2.0-or-later

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use xsecure_core::{LinkError, Profile, Protocol, Security, Transport, parse_link, parse_many};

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
    let Protocol::Vless { uuid, flow, security, transport } = p.protocol else { panic!() };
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
        Transport::Xhttp { path: "/x".into(), host: Some("h.example".into()), mode: Some("auto".into()) }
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
    let Protocol::Trojan { password, security, transport } = p.protocol else { panic!() };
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
        Protocol::Shadowsocks { method: "aes-256-gcm".into(), password: "pw".into(), plugin: None, plugin_opts: None }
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
                reserved: Some([1, 2, 3])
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
