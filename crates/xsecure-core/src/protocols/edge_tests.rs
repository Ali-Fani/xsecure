// SPDX-License-Identifier: GPL-2.0-or-later

//! Edge cases the golden fixtures miss. Compares registered drivers with today's code.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;

use super::tests::{check_driver, check_parse, fixtures};
use crate::{Profile, Protocol, Security, Transport, parse_link};

fn b64(s: &str) -> String {
    STANDARD.encode(s)
}

#[test]
fn link_edge_cases() {
    let id = "11111111-2222-3333-4444-555555555555";
    let wg = "[Interface]\nPrivateKey=AQEB\n[Peer]\nPublicKey=AgIC\nEndpoint=192.0.2.9:51820";
    let cases = fixtures();
    let mut wrong_port = cases["ovpn-udp"].clone();
    wrong_port.port = 1;
    let mut disallowed = cases["ovpn-udp"].clone();
    if let Protocol::OpenVpn { ovpn_config, .. } = &mut disallowed.protocol {
        ovpn_config.push_str("\nup /x\n");
    }
    let json_of = |p: &Profile| serde_json::to_string(p).unwrap();
    let links: Vec<(String, bool)> = vec![
        // 2A
        (format!(" VLESS://{id}@[2001:db8::1]:443?security=tls&insecure=1&type=raw&mux=true#Caps "), true),
        (format!("vless://{id}@h.example:443?encryption=%20NONE%20"), true),
        (format!("vless://{id}@h.example:443?encryption=a%0Ab"), false),
        (format!("vless://{id}@h.example:443?security=bogus"), false),
        (format!("vless://{id}@h.example:443?security=reality"), false),
        (format!("vless://{id}@h.example:443?type=splithttp&extra=%7B%7D"), true),
        (format!("vless://{id}@h.example:443?type=xhttp&extra=%5B%5D"), false),
        (format!("vless://{id}@h.example:443?type=bogus"), false),
        (format!("vless://{id}@h.example:443?fragment=1,2"), false),
        (format!("vless://{id}@h.example:443?fragment=tlshello,%20100-200%20,10-20"), true),
        (format!("vless://{id}@h.example"), false),
        (format!("vless://{id}@h.example:0"), false),
        ("vless://h.example:443".into(), false),
        ("trojan://pw@h.example:443".into(), true),
        ("trojan://pw@h.example:443?security=none&type=http&host=x".into(), true),
        ("trojan://h.example:443".into(), false),
        (format!("vmess://{}#ignored", b64(r#"{"add":"h.example","port":"443","id":"u","tls":"tls","alpn":"h2, h3","allowInsecure":1}"#)), true),
        (format!("vmess://{}", b64(r#"{"add":"h.example","port":443,"id":"u","aid":"x"}"#)), false),
        (format!("vmess://{}", b64(r#"{"add":"h.example","port":443,"id":"u","tls":"bogus"}"#)), false),
        (format!("vmess://{}", b64(r#"{"add":"h.example","port":443,"id":"u","tls":"reality"}"#)), false),
        (format!("vmess://{}", b64(r#"{"add":"h.example","port":0,"id":"u"}"#)), false),
        (format!("vmess://{}", b64("[]")), false),
        ("vmess://%%%".into(), false),
        ("ss://aes-128-gcm:p%40w@[2001:db8::1]:8388/?plugin=obfs-local%3Bobfs%3Dhttp&mux=1#n".into(), true),
        (format!("ss://{}@h.example:8388/?plugin=v2ray-plugin", b64("aes-128-gcm:p:w")), true),
        (format!("ss://{}@h.example:8388?plugin=%3Bopts", b64("aes-128-gcm:pw")), true),
        (format!("ss://{}@h.example", b64("aes-128-gcm:pw")), false),
        (format!("ss://{}@h.example:8388", b64("aes-128-gcm")), false),
        (format!("ss://{}@h.example:8388", b64("aes-128-gcm:")), false),
        ("ss://aes-128-gcm:pw@h.example:0".into(), false),
        ("anytls://pw@h.example:443?security=none".into(), true),
        ("anytls://h.example:443".into(), false),
        ("shadowtls://pw@h.example:443".into(), true),
        ("shadowtls://h.example:443?version=2".into(), false),
        ("shadowtls://pw@h.example:443?version=4".into(), false),
        // 2B
        ("wg://a%2Bb%2F%3D@[2001:db8::1]:51820?publickey=a+b=&presharedkey=c+d=&reserved=0,%200,255".into(), true),
        ("wireguard://k@h.example:51820".into(), false),
        ("wireguard://k@h.example:51820?publickey=p&reserved=1,2".into(), false),
        ("wireguard://k@h.example:51820?publickey=p&reserved=1,2,256".into(), false),
        ("wireguard://k@h.example:51820?publickey=p&mtu=70000".into(), false),
        ("awg://k@h.example:51820?pk=a+b=&psk=c+d=&addr=10.0.0.2/32&jmin=5&jmax=5&dns=1.1.1.1,%208.8.8.8".into(), true),
        ("awg://k@h.example:51820?publickey=p".into(), true),
        ("awg://k@h.example:51820?publickey=p&jmin=6&jmax=5".into(), false),
        ("awg://k@h.example:51820?publickey=p&h1=4294967296".into(), false),
        ("awg://k@h.example:51820?publickey=p&jc=x".into(), false),
        ("vpn://".into(), false),
        ("vpn://%%%".into(), false),
        (format!("vpn://{}", b64("{}")), false),
        (format!("vpn://{}#Named", b64(&json!({"last_config": json!({"config": format!("{wg}\n").replace("[Peer]","Jc=4\n[Peer]")}).to_string()}).to_string())), true),
        (format!("vpn://{}", b64(&json!({"containers":[{"other":{"last_config": wg}}],"description":" D "}).to_string())), true),
        ("openvpn://u:p@h.example?proto=TCP4&dco=false".into(), true),
        ("openvpn://h.example?proto=bogus".into(), true),
        ("openvpn:///%%%".into(), false),
        (format!("openvpn:///{}", b64(&json_of(&cases["ovpn-udp"]))), true),
        (format!("openvpn:///{}", b64(&json_of(&cases["wg-full"]))), false),
        (format!("openvpn:///{}", b64(&json_of(&wrong_port))), false),
        (format!("openvpn:///{}", b64(&json_of(&disallowed))), false),
        ("openconnect://vpn.example".into(), true),
        ("openconnect://u@[2001:db8::1]:8443?protocol=GlobalProtect&authgroup=%20g%20".into(), true),
        ("openconnect://u@vpn.example?protocol=bogus".into(), false),
        ("openconnect://-u@vpn.example".into(), false),
        ("openconnect://u:a%0Ab@vpn.example".into(), false),
        ("openconnect://u:-p'q@vpn.example".into(), true),
        ("openconnect://u@vpn.example?authgroup=%22g".into(), false),
        ("openconnect://u@vpn.example?servercert=--x".into(), false),
        ("ikev2://u:p@h.example?remoteid=r&ca=C".into(), true),
        ("ikev2://u:p@h.example?id=r&ca_cert_pem=C&auth=Pre-Shared-Key".into(), true),
        ("ikev2://u:p@h.example?auth=bogus".into(), false),
        // 2C
        ("hy2://u:p%3Aq@h.example:443".into(), true),
        ("hy2://h.example:443".into(), false),
        ("hy2://pw@h.example:443?obfs=salamander".into(), false),
        ("hy2://pw@h.example:443?obfs=bogus&obfs-password=x".into(), false),
        ("hy2://pw@h.example:443?obfs-password=x".into(), true),
        ("hysteria://tok@h.example:443?obfsParam=a&obfs=b&peer=s&insecure=0&allowInsecure=1&alpn=h3,%20hq".into(), true),
        ("hysteria://h.example:443".into(), true),
        ("hysteria://h.example:443?upmbps=0".into(), false),
        ("hysteria://h.example:443?downmbps=x".into(), false),
        ("tuic://u:p@h.example:443?insecure=1".into(), true),
        ("tuic://u@h.example:443".into(), false),
        ("tuic://:p@h.example:443".into(), false),
        ("ssh://u:p@h.example?privateKey=a%0Ab%2Bc".into(), true),
        ("ssh://h.example".into(), false),
        ("Naive+Quic://u@h.example?insecure=0&allowInsecure=1".into(), true),
        ("naive+https://:p@h.example:8443".into(), true),
        ("socks://bm9jb2xvbg@h.example:1080".into(), true),
        ("socks5://u:@h.example:1080".into(), true),
        ("socks5://h.example".into(), false),
        ("http://h.example".into(), true),
        ("http://u:p@h.example:80?security=tls&sni=s".into(), true),
        ("https://h.example?security=none".into(), true),
        ("https://h.example?security=reality".into(), false),
        ("HTTPS://[2001:db8::1]?alpn=h2&allowInsecure=1&fp=chrome".into(), true),
        ("tor://".into(), true),
        ("tor://direct?bridge=x".into(), false),
        ("tor://bridges".into(), false),
        ("tor://bogus".into(), false),
        ("tor://bridges?bridge=Bridge%20obfs4%20b&bridge=obfs4%20a&bridge=obfs4%20b".into(), true),
        ("tor://bridges?bridge=1.2.3.4%3A443".into(), true),
        ("tor://bridges?bridge=a%22b".into(), false),
        ("tor://bridges?transport=a%0Ab&bridge=x".into(), false),
        ("psiphon://DE".into(), true),
        ("psiphon://DE?region=&sponsor_id=%20s%20&propagation_channel_id=p".into(), true),
        ("psiphon://auto?region=FR#N".into(), true),
        ("psiphon://de".into(), false),
        ("psiphon://psiphon.local".into(), true),
        ("psiphon://DE?sponsor=a%22b".into(), false),
    ];
    for (link, accepted) in &links {
        assert_eq!(
            parse_link(link).is_ok(),
            *accepted,
            "{link}: oracle verdict"
        );
        check_parse(link, link);
    }
}

#[test]
fn edited_profile_edge_cases() {
    let cases = fixtures();
    // Empty strings, empty lists and out-of-range values: stored profiles may hold them.
    let blank = || Some(String::new());
    for (id, base) in &cases {
        // Names, IPv6, ports and odd hosts apply to every protocol.
        for (n, s, port) in [
            ("a #%&+ü/?", "2001:db8::1", 443),
            (" padded ", "h.example", 1),
            ("n", "h.example", 0),
            ("n", "H.Example", 443),
            ("n", "a/b", 443),
        ] {
            let p = Profile {
                name: n.into(),
                server: s.into(),
                port,
                protocol: base.protocol.clone(),
            };
            check_driver(&format!("{id} {n} {s} {port}"), &p, &cases);
        }
    }
    for variant in [false, true] {
        for (id, base) in &cases {
            let mut p = base.clone();
            match &mut p.protocol {
                Protocol::Vless {
                    flow,
                    encryption,
                    security,
                    transport,
                    ..
                } => {
                    *flow = blank();
                    *encryption = if variant {
                        Some("None".into())
                    } else {
                        blank()
                    };
                    blank_transport(security, transport, variant)
                }
                Protocol::Vmess {
                    cipher,
                    security,
                    transport,
                    ..
                } => {
                    cipher.clear();
                    blank_transport(security, transport, variant)
                }
                Protocol::Trojan {
                    password,
                    security,
                    transport,
                    ..
                } => {
                    if variant {
                        password.clear();
                    }
                    blank_transport(security, transport, variant)
                }
                Protocol::Shadowsocks {
                    plugin,
                    plugin_opts,
                    mux,
                    password,
                    ..
                } => {
                    if !variant {
                        *plugin = blank();
                    } else {
                        *plugin = Some("a;b".into());
                    }
                    *plugin_opts = Some("x=y".into());
                    *mux = !*mux;
                    password.push_str(":@#")
                }
                Protocol::Hysteria2 {
                    password,
                    sni,
                    obfs_password,
                    ..
                } => {
                    *password = if variant { ":".into() } else { "u:p:q".into() };
                    *sni = blank();
                    *obfs_password = blank()
                }
                Protocol::Hysteria {
                    auth,
                    up_mbps,
                    obfs,
                    sni,
                    alpn,
                    ..
                } => {
                    *auth = blank();
                    *obfs = blank();
                    *sni = blank();
                    alpn.clear();
                    if variant {
                        *up_mbps = 0
                    }
                }
                Protocol::Tuic {
                    congestion_control,
                    alpn,
                    sni,
                    insecure,
                    ..
                } => {
                    *congestion_control = blank();
                    alpn.clear();
                    *sni = blank();
                    *insecure = variant
                }
                Protocol::WireGuard {
                    pre_shared_key,
                    local_addresses,
                    mtu,
                    reserved,
                    private_key,
                    ..
                } => {
                    *pre_shared_key = blank();
                    local_addresses.clear();
                    *mtu = Some(0);
                    *reserved = Some([0; 3]);
                    if variant {
                        private_key.clear()
                    }
                }
                Protocol::AmneziaWg {
                    pre_shared_key,
                    local_addresses,
                    mtu,
                    awg,
                    ..
                } => {
                    *pre_shared_key = blank();
                    local_addresses.clear();
                    *mtu = Some(0);
                    awg.jc = Some(0);
                    awg.dns = vec![if variant { "".into() } else { "1.1.1.1".into() }]
                }
                Protocol::Ssh {
                    password,
                    private_key,
                    user,
                } => {
                    *password = blank();
                    *private_key = blank();
                    if variant {
                        user.clear()
                    }
                }
                Protocol::AnyTls { security, .. } => blank_security(security, variant),
                Protocol::ShadowTls {
                    version,
                    password,
                    security,
                } => {
                    *version = if variant { 9 } else { 1 };
                    *password = blank();
                    blank_security(security, variant)
                }
                Protocol::Naive {
                    username, password, ..
                }
                | Protocol::Socks { username, password }
                | Protocol::Http {
                    username, password, ..
                } => {
                    *username = blank();
                    if variant {
                        *password = Some("p".into())
                    }
                }
                Protocol::Tor { bridges, transport } => {
                    *transport = blank();
                    bridges.push("".into());
                }
                Protocol::Psiphon {
                    region, sponsor_id, ..
                } => {
                    *region = if variant {
                        Some("auto".into())
                    } else {
                        blank()
                    };
                    *sponsor_id = blank()
                }
                Protocol::OpenConnect {
                    username,
                    password,
                    authgroup,
                    servercert,
                    ..
                } => {
                    *username = blank();
                    *password = if variant { None } else { blank() };
                    *authgroup = blank();
                    *servercert = blank()
                }
                Protocol::OpenVpn {
                    username,
                    password,
                    prefer_dco,
                    ovpn_config,
                    ..
                } => {
                    *username = Some("u".into());
                    *password = if variant { None } else { Some("p".into()) };
                    *prefer_dco = false;
                    if !variant {
                        ovpn_config.push_str("\n<auth-user-pass>\nfile-user\n</auth-user-pass>\n")
                    }
                }
                Protocol::IkeV2 {
                    username,
                    password,
                    remote_id,
                    ..
                } => {
                    *username = blank();
                    *password = Some("p".into());
                    *remote_id = blank()
                }
            }
            check_driver(&format!("{id} edited {variant}"), &p, &cases);
        }
    }
}

fn blank_transport(s: &mut Security, t: &mut Transport, variant: bool) {
    blank_security(s, variant);
    match t {
        Transport::Ws { host, path }
        | Transport::H2 { host, path }
        | Transport::HttpUpgrade { host, path } => {
            *host = Some("".into());
            if variant {
                path.clear()
            }
        }
        Transport::Xhttp {
            host, mode, extra, ..
        } => {
            *host = Some("".into());
            *mode = Some("".into());
            *extra = Some(if !variant {
                json!([1])
            } else {
                json!({"downloadSettings":{"address":""}})
            })
        }
        _ => {}
    }
}

fn blank_security(s: &mut Security, variant: bool) {
    match s {
        Security::Tls {
            sni,
            alpn,
            fingerprint,
            ..
        } => {
            *sni = Some("".into());
            *fingerprint = Some("".into());
            *alpn = if !variant {
                vec!["h3".into(), "h2".into()]
            } else {
                vec!["a,b".into()]
            }
        }
        Security::Reality {
            sni,
            short_id,
            fingerprint,
            ..
        } => {
            *sni = Some("".into());
            *fingerprint = Some("".into());
            *short_id = Some("".into())
        }
        Security::None => {}
    }
}
