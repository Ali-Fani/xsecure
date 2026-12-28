// SPDX-License-Identifier: GPL-2.0-or-later

use std::path::PathBuf;

use serde_json::Value;
use xsecure_core::split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel};
use xsecure_core::*;

/// Prints `SKIP: <reason>` and returns. Panics instead (`required prerequisite missing in CI`)
/// when `XSECURE_REQUIRE_E2E=1`, or when `ci_required` and `CI=true` with `XSECURE_E2E=1`.
/// Rules are documented in docs/testing.md ("Skipped tests"). Duplicated per test file on purpose.
fn skip_or_fail(reason: &str, ci_required: bool) {
    let env = |k: &str| std::env::var(k).ok();
    let strict = env("XSECURE_REQUIRE_E2E").as_deref() == Some("1")
        || (ci_required && env("CI").as_deref() == Some("true") && env("XSECURE_E2E").as_deref() == Some("1"));
    if strict {
        panic!("required prerequisite missing in CI: {reason}");
    }
    eprintln!("SKIP: {reason}");
}

/// `sing-box.exe` from `XSECURE_SINGBOX`. Unset: prints the skip (CI rules apply) and returns None.
fn singbox_bin() -> Option<std::ffi::OsString> {
    let bin = std::env::var_os("XSECURE_SINGBOX");
    if bin.is_none() {
        skip_or_fail("XSECURE_SINGBOX not set (sing-box check skipped)", true);
    }
    bin
}

fn opts(mode: ConnectMode) -> BuildOptions {
    BuildOptions {
        mode,
        clash_api_port: 9090,
        clash_api_secret: "secret".into(),
        mixed_port: 7890,
        log_path: r"C:\ProgramData\xsecure\sing-box.log".into(),
        sidecar: None,
        sidecar_binaries: vec![],
        remote_dns: "https://1.1.1.1/dns-query".into(),
        local_dns: None,
        rule_set_base_url: RuleSetUrls::default(),
        tun_ipv6: true,
        tun_name: None,
        tun_stack: TunStack::Mixed,
        cache_path: None,
        user_rule_set_paths: None,
    }
}

fn split(mode: SplitMode) -> SplitTunnel {
    SplitTunnel { mode, apps: vec![], ips: vec![], domains: vec![], geoip: vec![], geosite: vec![], app_routes: vec![], rule_groups: Default::default(), groups: vec![] }
}

fn profile(server: &str, protocol: Protocol) -> Profile {
    Profile { name: "n".into(), server: server.into(), port: 443, protocol }
}

fn tls() -> Security {
    Security::Tls { sni: Some("example.com".into()), alpn: vec!["h2".into()], fingerprint: Some("chrome".into()), insecure: false }
}

/// Compares against `tests/golden/<name>.json` (`UPDATE_GOLDEN=1` rewrites it), then runs
/// `sing-box check` on it when `XSECURE_SINGBOX` points at a binary.
fn golden(name: &str, cfg: &Value) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(format!("{name}.json"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(cfg).unwrap() + "\n").unwrap();
    } else {
        let want: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"))).unwrap();
        assert_eq!(&want, cfg, "{name} differs from golden (UPDATE_GOLDEN=1 to rewrite)");
    }
    check_refs(name, cfg);
    let Some(bin) = singbox_bin() else { return };
    let tmp = std::env::temp_dir().join(format!("xsecure-check-{name}.json"));
    std::fs::write(&tmp, serde_json::to_string_pretty(cfg).unwrap()).unwrap();
    let out = std::process::Command::new(bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(out.status.success(), "{name}: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn vless_reality_tun_off() {
    let p = profile(
        "203.0.113.7",
        Protocol::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: Some("xtls-rprx-vision".into()),
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: Security::Reality {
                sni: Some("www.apple.com".into()),
                public_key: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0".into(),
                short_id: Some("ab12".into()),
                fingerprint: None,
            },
            transport: Transport::Tcp,
            mux: false,
            fragment: None,
        },
    );
    golden("vless_reality_tun_off", &build_config(&p, &split(SplitMode::Off), &opts(ConnectMode::Tun)).unwrap());
}

#[test]
fn vmess_ws_system_proxy() {
    let p = profile(
        "vm.example.org",
        Protocol::Vmess {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            alter_id: 0,
            cipher: "auto".into(),
            security: tls(),
            transport: Transport::Ws { path: "/ws".into(), host: Some("cdn.example.org".into()) },
            mux: false,
            fragment: None,
        },
    );
    golden("vmess_ws_system_proxy", &build_config(&p, &split(SplitMode::Off), &opts(ConnectMode::SystemProxy)).unwrap());
}

fn trojan() -> Profile {
    profile("tj.example.org", Protocol::Trojan { password: "pw".into(), security: tls(), transport: Transport::Grpc { service_name: "svc".into() }, mux: false, fragment: None })
}

#[test]
fn trojan_include_everything() {
    let s = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Include,
        apps: vec![AppMatch::Path(r"C:\Program Files\App\app.exe".into()), AppMatch::Name("other.exe".into())],
        ips: vec!["1.2.3.4/32".into(), "2001:db8::/32".into(), "9.9.9.9".into()],
        domains: vec![
            DomainMatch::Exact("example.com".into()),
            DomainMatch::Suffix("example.net".into()),
            DomainMatch::Keyword("tracker".into()),
            DomainMatch::Regex(r"^ads\..*\.com$".into()),
        ],
        geoip: vec!["ir".into(), "private".into()],
        geosite: vec!["category-ads-all".into(), "ir".into()],
        app_routes: vec![],
        rule_groups: Default::default(),
    };
    let mut o = opts(ConnectMode::Tun);
    o.sidecar_binaries = vec![r"C:\Program Files\xsecure\engines\xray.exe".into()];
    o.local_dns = Some("udp://192.168.1.1".into());
    golden("trojan_include_everything", &build_config(&trojan(), &s, &o).unwrap());
}

#[test]
fn hysteria2_exclude() {
    let p = profile(
        "hy.example.org",
        Protocol::Hysteria2 { password: "pw".into(), sni: Some("hy.example.org".into()), insecure: true, obfs_password: Some("obfs".into()) },
    );
    let s = SplitTunnel {
        domains: vec![DomainMatch::Suffix("ir".into())],
        geosite: vec!["ir".into()],
        ips: vec!["10.0.0.0/8".into()],
        ..split(SplitMode::Exclude)
    };
    let mut o = opts(ConnectMode::Tun);
    o.remote_dns = "tls://8.8.8.8".into();
    golden("hysteria2_exclude", &build_config(&p, &s, &o).unwrap());
}

#[test]
fn wireguard_endpoint() {
    let p = profile(
        "198.51.100.1",
        Protocol::WireGuard {
            private_key: "cHJpdmF0ZQ==".into(),
            peer_public_key: "cHVibGlj".into(),
            pre_shared_key: Some("cHNr".into()),
            local_addresses: vec!["10.8.0.2/32".into(), "fd00::2/128".into()],
            mtu: Some(1280),
            reserved: Some([1, 2, 3]),
            keepalive: None,
        },
    );
    golden("wireguard_endpoint", &build_config(&p, &split(SplitMode::Off), &opts(ConnectMode::Tun)).unwrap());
}

#[test]
fn xhttp_vless_sidecar() {
    let p = profile(
        "x.example.org",
        Protocol::Vless {
            uuid: "u".into(),
            flow: None,
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: tls(),
            transport: Transport::Xhttp { path: "/x".into(), host: None, mode: None, extra: None },
            mux: false,
            fragment: None,
        },
    );
    assert_eq!(build_config(&p, &split(SplitMode::Off), &opts(ConnectMode::Tun)), Err(BuildError::MissingSidecar));
    let mut o = opts(ConnectMode::Tun);
    o.sidecar = Some(SidecarEndpoint {
        port: 10808,
        username: Some("user".into()),
        password: Some("pass".into()),
        udp: true,
    });
    o.sidecar_binaries = vec![r"C:\Program Files\xsecure\engines\xray.exe".into()];
    golden("xhttp_vless_sidecar", &build_config(&p, &split(SplitMode::Off), &o).unwrap());
}

#[test]
fn kernel_tunnel_is_not_singbox() {
    // No Profile maps to KernelTunnel yet, so this checks the guard indirectly: nothing else may succeed.
    let p = trojan();
    assert!(build_config(&p, &split(SplitMode::Off), &opts(ConnectMode::Tun)).is_ok());
    assert_eq!(BuildError::NotSingBox.to_string(), "profile is not run by sing-box");
}

#[test]
fn invalid_split_input_is_rejected() {
    let p = trojan();
    let o = opts(ConnectMode::Tun);
    let try_split = |s: SplitTunnel| build_config(&p, &s, &o);
    for ip in ["not-an-ip", "1.2.3.4/33", "::1/129", "1.2.3.4/", "1.2.3.4/+8", "1.2.3.4/8/8", ""] {
        let s = SplitTunnel { ips: vec![ip.into()], ..split(SplitMode::Include) };
        assert!(matches!(try_split(s), Err(BuildError::BadIp(_))), "{ip}");
    }
    let s = SplitTunnel { domains: vec![DomainMatch::Exact("  ".into())], ..split(SplitMode::Include) };
    assert!(matches!(try_split(s), Err(BuildError::Empty(_))));
    let s = SplitTunnel { apps: vec![AppMatch::Name(String::new())], ..split(SplitMode::Exclude) };
    assert!(matches!(try_split(s), Err(BuildError::Empty(_))));
    for g in ["", "IR", "a/b", "x y", "../x"] {
        let s = SplitTunnel { geosite: vec![g.into()], ..split(SplitMode::Include) };
        assert!(matches!(try_split(s), Err(BuildError::BadGeoName(_))), "{g}");
    }
}

/// `sing-box check` does not verify cross-references, so do it here.
fn check_refs(name: &str, cfg: &Value) {
    use std::collections::BTreeSet;
    let tags = |v: &Value| -> BTreeSet<String> {
        v.as_array().into_iter().flatten().filter_map(|o| o["tag"].as_str().map(String::from)).collect()
    };
    let mut outs = tags(&cfg["outbounds"]);
    outs.extend(tags(&cfg["endpoints"]));
    let dns_servers = tags(&cfg["dns"]["servers"]);
    let sets = tags(&cfg["route"]["rule_set"]);
    let must = |set: &BTreeSet<String>, v: &Value, what: &str| {
        let t = v.as_str().unwrap_or_else(|| panic!("{name}: {what} missing"));
        assert!(set.contains(t), "{name}: {what} {t:?} is not defined");
    };
    let rule_sets = |r: &Value| {
        for t in r["rule_set"].as_array().into_iter().flatten() {
            must(&sets, t, "rule_set");
        }
    };
    for r in cfg["route"]["rules"].as_array().into_iter().flatten() {
        if !r["outbound"].is_null() {
            must(&outs, &r["outbound"], "route outbound");
        }
        rule_sets(r);
    }
    must(&outs, &cfg["route"]["final"], "route.final");
    for r in cfg["dns"]["rules"].as_array().into_iter().flatten() {
        must(&dns_servers, &r["server"], "dns rule server");
        rule_sets(r);
    }
    if let Some(final_server) = cfg["dns"].get("final") {
        must(&dns_servers, final_server, "dns.final");
    }
    if let Some(resolver) = cfg["route"].get("default_domain_resolver") {
        must(&dns_servers, resolver, "route.default_domain_resolver");
    }
    for s in cfg["dns"]["servers"].as_array().unwrap() {
        if !s["detour"].is_null() {
            must(&outs, &s["detour"], "dns detour");
        }
        if let Some(resolver) = s.get("domain_resolver") {
            must(&dns_servers, resolver, "dns domain resolver");
        }
    }
    let tagged = |key| cfg[key].as_array().into_iter().flatten();
    for outbound in tagged("outbounds").chain(tagged("endpoints")) {
        if let Some(detour) = outbound.get("detour") {
            must(&outs, detour, "outbound detour");
        }
        for member in outbound["outbounds"].as_array().into_iter().flatten() {
            must(&outs, member, "group member");
        }
        if let Some(default) = outbound.get("default") {
            must(&outs, default, "group default");
        }
        if let Some(resolver) = outbound.get("domain_resolver") {
            must(&dns_servers, resolver, "outbound domain resolver");
        }
    }
    for s in cfg["route"]["rule_set"].as_array().into_iter().flatten() {
        if s["type"] == "remote" {
            must(&outs, &s["download_detour"], "download_detour");
        }
    }
}

fn check_chain_config(name: &str, cfg: &Value, bin: Option<&std::ffi::OsStr>) {
    check_refs(name, cfg);
    let Some(bin) = bin else { return };
    let path = std::env::temp_dir().join(format!("xsecure-check-chain-{}-{name}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(cfg).unwrap()).unwrap();
    let result = std::process::Command::new(bin).arg("check").arg("-c").arg(&path).output().unwrap();
    let _ = std::fs::remove_file(path);
    assert!(result.status.success(), "{name}: sing-box check failed: {}", String::from_utf8_lossy(&result.stderr));
}

#[test]
fn chains_resolve_references_and_bypass_only_first_hops() {
    use std::collections::BTreeMap;

    let exit = parse_link("socks5://exit.example:1080").unwrap();
    let first = parse_link("http://first.example:3128").unwrap();
    let extra = parse_link("socks5://192.0.2.3:1080").unwrap();
    let hop = FirstHop { id: "first".into(), profile: first.clone() };
    let profiles = [("exit", &exit), ("extra", &extra)];
    let split = split(SplitMode::Off);
    let bin = singbox_bin();
    for (mode, label) in [(ConnectMode::Tun, "tun"), (ConnectMode::SystemProxy, "proxy")] {
        let mut opts = opts(mode);
        opts.remote_dns = "udp://192.0.2.42".into();
        let single = build_config_via(&exit, &first, &split, &opts).unwrap();
        assert_eq!(single["outbounds"][0]["detour"], "via");
        assert_eq!(single["outbounds"][0]["network"], "tcp");
        assert_eq!(single["dns"]["servers"][0]["type"], "tcp");
        let selector =
            build_selector_config_with(&profiles, "exit", &split, &opts, &BTreeMap::new(), Some(&hop)).unwrap();
        assert_eq!(selector["outbounds"][0]["outbounds"], serde_json::json!(["p-exit", "p-extra"]));
        assert_eq!(selector["outbounds"][1]["detour"], "via-first");
        for (kind, cfg) in [("single", single), ("selector", selector)] {
            assert!(cfg["route"]["rules"].to_string().contains("first.example"));
            assert!(cfg["dns"]["rules"].to_string().contains("first.example"));
            assert!(!cfg["route"]["rules"].to_string().contains("exit.example"));
            assert!(!cfg["dns"]["rules"].to_string().contains("exit.example"));
            check_chain_config(&format!("{label}-{kind}"), &cfg, bin.as_deref());
        }
    }
    let cfg = build_urltest_config_with_via(&profiles, 19090, "s", "l.log", &BTreeMap::new(), Some(&hop), "1.1.1.1").unwrap();
    assert_eq!(cfg["outbounds"][0]["detour"], "via-first");
    check_chain_config("urltest", &cfg, bin.as_deref());

    let cfg = build_selector_config_with(
        &profiles, "exit", &split, &opts(ConnectMode::Tun), &BTreeMap::new(), Some(&hop),
    ).unwrap();
    assert_eq!(cfg["outbounds"][0]["outbounds"], serde_json::json!(["p-exit", "p-extra"]));
    assert_eq!(cfg["outbounds"][1]["detour"], "via-first");
    assert_eq!(cfg["outbounds"][2]["detour"], "via-first");
    assert_eq!(cfg["outbounds"][3]["tag"], "via-first");
    assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 5);
    check_chain_config("shared-first-hop", &cfg, bin.as_deref());

    assert!(build_selector_config_with(
        &[("first", &first)], "first", &split, &opts(ConnectMode::Tun), &BTreeMap::new(), Some(&hop),
    ).is_err());
}

#[test]
fn native_chain_protocols_work_in_both_positions() {
    let socks = parse_link("socks5://first.example:1080").unwrap();
    let http = parse_link("http://first.example:3128").unwrap();
    let profiles = parse_many(concat!(
        "vless://11111111-2222-3333-4444-555555555555@exit.example:443\n",
        "vless://11111111-2222-3333-4444-555555555555@exit.example:443?security=tls&type=quic\n",
        "trojan://pw@exit.example:443?sni=exit.example\n",
        "ss://YWVzLTEyOC1nY206cHc@exit.example:443\n",
        "hysteria://exit.example:443?upmbps=20&downmbps=100\n",
        "hysteria2://pw@exit.example:443\n",
        "tuic://11111111-2222-3333-4444-555555555555:pw@exit.example:443\n",
        "ssh://user:pw@exit.example:22\n",
        "anytls://pw@exit.example:443?sni=exit.example\n",
        "http://exit.example:3128\n",
        "socks5://exit.example:1080\n",
    ));
    assert!(profiles.1.is_empty(), "{:?}", profiles.1);
    let mut profiles = profiles.0;
    profiles.push(profile(
        "exit.example",
        Protocol::Vmess {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            alter_id: 0,
            cipher: "auto".into(),
            security: Security::None,
            transport: Transport::Tcp,
            mux: false,
            fragment: None,
        },
    ));
    profiles.push(profile(
        "exit.example",
        Protocol::WireGuard {
            private_key: "cHJpdmF0ZQ==".into(),
            peer_public_key: "cHVibGlj".into(),
            pre_shared_key: None,
            local_addresses: vec!["10.8.0.2/32".into()],
            mtu: Some(1280),
            reserved: None,
            keepalive: None,
        },
    ));
    let tcp_ovpn = parse_openvpn_conf(&format!("client\nremote vpn.example 443 tcp\n<ca>\n{TEST_CA}\n</ca>\n"), "tcp").unwrap();
    let mixed_ovpn = parse_openvpn_conf(
        &format!("client\nproto tcp-client\nremote vpn.example 443 tcp\nremote 198.51.100.55 1194 udp\n<ca>\n{TEST_CA}\n</ca>\n"),
        "mixed",
    ).unwrap();
    profiles.push(tcp_ovpn.clone());
    profiles.push(mixed_ovpn.clone());
    let oc = parse_link("openconnect://user:pw@exit.example:443").unwrap();
    profiles.push(oc.clone());

    let split = split(SplitMode::Off);
    let opts = opts(ConnectMode::Tun);
    let bin = singbox_bin();
    for (i, p) in profiles.iter().enumerate() {
        for (role, exit, first) in [("exit", p, &socks), ("hop", &socks, p)] {
            let cfg = build_config_via(exit, first, &split, &opts).unwrap();
            check_chain_config(&format!("{i}-{}-{role}", p.protocol_name()), &cfg, bin.as_deref());
        }
    }
    for p in &profiles {
        let udp = matches!(
            p.protocol,
            Protocol::Vless { transport: Transport::Quic, .. } | Protocol::Hysteria { .. }
                | Protocol::Hysteria2 { .. } | Protocol::Tuic { .. } | Protocol::WireGuard { .. }
        ) || p == &mixed_ovpn;
        assert_eq!(validate_chain(p, &http).is_err(), udp, "{}", p.protocol_name());
    }
    assert!(validate_chain(&tcp_ovpn, &http).is_ok());
    let cfg = build_config_via(&oc, &http, &split, &opts).unwrap();
    assert_eq!(cfg["endpoints"][0]["no_udp"], true);
    assert_eq!(cfg["endpoints"][0]["domain_resolver"], "dns-via");
    assert_eq!(cfg["dns"]["servers"][2]["detour"], "via");
    check_chain_config("openconnect-via-http", &cfg, bin.as_deref());
    let cfg = build_config_via(&socks, &mixed_ovpn, &split, &opts).unwrap();
    assert!(cfg["route"]["rules"].to_string().contains("198.51.100.55/32"));
    assert!(cfg["dns"]["rules"].to_string().contains("vpn.example"));

    for unsupported in [
        "shadowtls://pw@exit.example:443?version=3&sni=exit.example",
        "naive+quic://u:p@exit.example",
        "ikev2://u:p@exit.example",
    ] {
        let p = parse_link(unsupported).unwrap();
        assert!(validate_chain(&p, &socks).is_err(), "{unsupported}");
        assert!(validate_chain(&socks, &p).is_err(), "{unsupported}");
    }
}

#[test]
fn tun_without_ipv6() {
    let mut o = opts(ConnectMode::Tun);
    o.tun_ipv6 = false;
    let cfg = build_config(&trojan(), &split(SplitMode::Off), &o).unwrap();
    assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
    golden("trojan_tun_v4only", &cfg);
}

#[test]
fn tun_dual_stack_has_no_dns_strategy() {
    let cfg = build_config(&trojan(), &split(SplitMode::Off), &opts(ConnectMode::Tun)).unwrap();
    assert!(cfg["dns"].get("strategy").is_none());
}

#[test]
fn unsupported_outbound_guards() {
    let o = opts(ConnectMode::SystemProxy);
    let s = split(SplitMode::Off);
    let naive = Profile {
        name: "n".into(),
        server: "n.example".into(),
        port: 443,
        protocol: Protocol::Naive { username: None, password: None, quic: false, sni: None, insecure: false },
    };
    assert!(matches!(build_config(&naive, &s, &o), Err(BuildError::Unsupported(_))));

    let quic_no_tls = Profile {
        name: "q".into(),
        server: "q.example".into(),
        port: 443,
        protocol: Protocol::Vless {
            uuid: "u".into(),
            flow: None,
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: Security::None,
            transport: Transport::Quic,
            mux: false,
            fragment: None,
        },
    };
    assert!(matches!(build_config(&quic_no_tls, &s, &o), Err(BuildError::Unsupported(_))));

    let anytls_no_tls = Profile {
        name: "a".into(),
        server: "a.example".into(),
        port: 443,
        protocol: Protocol::AnyTls { password: "pw".into(), security: Security::None },
    };
    assert!(matches!(build_config(&anytls_no_tls, &s, &o), Err(BuildError::Unsupported(_))));

    let st_no_tls = Profile {
        name: "st".into(),
        server: "st.example".into(),
        port: 443,
        protocol: Protocol::ShadowTls { version: 3, password: Some("pw".into()), security: Security::None },
    };
    assert!(matches!(build_config(&st_no_tls, &s, &o), Err(BuildError::Unsupported(_))));
}

#[test]
fn validators_accept_and_reject() {
    assert!(validate_dns_url("https://1.1.1.1/dns-query").is_ok());
    assert!(validate_dns_url("quic://dns.adguard-dns.com").is_ok());
    assert!(validate_dns_url("tls://8.8.8.8:853").is_ok());
    assert!(validate_dns_url("udp://1.1.1.1").is_ok());
    assert!(validate_dns_url("ftp://1.1.1.1").is_err());

    assert!(validate_rule_set_template("https://example.com/geoip-{name}.srs").is_ok());
    assert!(validate_rule_set_template("http://example.com/geoip-{name}.srs").is_err());
    assert!(validate_rule_set_template("https://example.com/geoip.srs").is_err());

    let good_split = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Exclude,
        apps: vec![AppMatch::Name("chrome.exe".into())],
        ips: vec!["10.0.0.0/8".into()],
        domains: vec![DomainMatch::Suffix("ir".into())],
        geoip: vec!["ir".into()],
        geosite: vec!["ir".into()],
        app_routes: vec![],
        rule_groups: Default::default(),
    };
    assert!(validate_split(&good_split).is_ok());
    let bad_split = SplitTunnel { ips: vec!["999.999.0.1/24".into()], ..good_split };
    assert!(matches!(validate_split(&bad_split), Err(BuildError::BadIp(_))));
}

#[test]
fn group_urltest_new_outbounds_doq_and_cache() {
    let tls = Security::Tls {
        sni: Some("s.example".into()),
        alpn: vec!["h2".into()],
        fingerprint: Some("chrome".into()),
        insecure: false,
    };
    let p0 = profile("a.example", Protocol::AnyTls { password: "pw".into(), security: tls.clone() });
    let p1 = profile(
        "b.example",
        Protocol::Hysteria {
            auth: Some("pw".into()),
            up_mbps: 50,
            down_mbps: 100,
            obfs: Some("ob".into()),
            sni: Some("b.example".into()),
            alpn: vec!["h3".into()],
            insecure: false,
        },
    );
    let p2 = profile("c.example", Protocol::ShadowTls { version: 3, password: Some("pw".into()), security: tls.clone() });
    let p3 = profile("d.example", Protocol::Socks { username: Some("u".into()), password: Some("p".into()) });
    let p4 = profile("e.example", Protocol::Http { username: Some("u".into()), password: Some("p".into()), tls: tls.clone() });
    let p5 = profile(
        "f.example",
        Protocol::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: None,
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: tls,
            transport: Transport::Quic,
            mux: true,
            fragment: None,
        },
    );
    let p6 = profile(
        "198.51.100.1",
        Protocol::WireGuard {
            private_key: "cHJpdmF0ZQ==".into(),
            peer_public_key: "cHVibGlj".into(),
            pre_shared_key: None,
            local_addresses: vec!["10.8.0.2/32".into()],
            mtu: Some(1280),
            reserved: None,
            keepalive: None,
        },
    );
    let mut o = opts(ConnectMode::Tun);
    o.remote_dns = "quic://dns.adguard-dns.com".into();
    o.cache_path = Some(r"C:\ProgramData\xsecure\cache.db".into());
    let cfg = build_group_config(&[&p0, &p1, &p2, &p3, &p4, &p5, &p6], &split(SplitMode::Off), &o).unwrap();
    golden("group_urltest_and_new_outbounds", &cfg);

    // Single profile delegates directly to build_config (no urltest wrapper).
    assert_eq!(build_group_config(&[&p0], &split(SplitMode::Off), &o).unwrap()["outbounds"][0]["type"], "anytls");
    assert!(matches!(build_group_config(&[], &split(SplitMode::Off), &o), Err(BuildError::Empty(_))));
}

#[test]
fn urltest_config_shape_and_singbox_check() {
    let p_vless = profile(
        "a.example",
        Protocol::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: None,
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: tls(),
            transport: Transport::Tcp,
            mux: false,
            fragment: None,
        },
    );
    let p_wg = profile(
        "198.51.100.1",
        Protocol::WireGuard {
            private_key: "cHJpdmF0ZQ==".into(),
            peer_public_key: "cHVibGlj".into(),
            pre_shared_key: None,
            local_addresses: vec!["10.8.0.2/32".into()],
            mtu: Some(1280),
            reserved: None,
            keepalive: None,
        },
    );

    let cfg = build_urltest_config(
        &[("id1", &p_vless), ("id2", &p_wg)],
        19090,
        "test-secret",
        r"C:\ProgramData\xsecure\urltest.log",
    )
    .unwrap();

    assert_eq!(cfg["inbounds"], serde_json::json!([]));
    assert_eq!(cfg["dns"], serde_json::json!({"servers": [{"type": "local", "tag": "local"}]}));
    assert_eq!(cfg["route"], serde_json::json!({"final": "direct", "default_domain_resolver": "local"}));
    assert_eq!(cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:19090");
    assert_eq!(cfg["experimental"]["clash_api"]["secret"], "test-secret");
    assert_eq!(cfg["outbounds"][0]["tag"], "p-id1");
    assert_eq!(cfg["outbounds"][1]["tag"], "direct");
    assert_eq!(cfg["endpoints"][0]["tag"], "p-id2");

    // Rejects empty, non-SingBox, Naive, and TLS-less Quic/AnyTls/ShadowTls.
    assert!(matches!(build_urltest_config(&[], 19090, "s", "l.log"), Err(BuildError::Empty(_))));
    let p_sidecar = profile(
        "s.example",
        Protocol::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: None,
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: tls(),
            transport: Transport::Xhttp { path: "/".into(), host: None, mode: None, extra: None },
            mux: false,
            fragment: None,
        },
    );
    assert!(matches!(build_urltest_config(&[("s", &p_sidecar)], 19090, "s", "l.log"), Err(BuildError::NotSingBox)));
    let p_naive = profile("n.example", Protocol::Naive { username: None, password: None, quic: false, sni: None, insecure: false });
    assert!(matches!(build_urltest_config(&[("n", &p_naive)], 19090, "s", "l.log"), Err(BuildError::Unsupported(_))));

    if let Some(bin) = singbox_bin() {
        let tmp = std::env::temp_dir().join("xsecure-check-urltest.json");
        std::fs::write(&tmp, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        let out = std::process::Command::new(bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert!(out.status.success(), "urltest: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn urltest_omits_wireguard_keepalive_while_live_chain_keeps_it() {
    let wg = |server: &str, private_key: &str, peer_public_key: &str, mtu: u16| {
        profile(
            server,
            Protocol::WireGuard {
                private_key: private_key.into(),
                peer_public_key: peer_public_key.into(),
                pre_shared_key: None,
                local_addresses: vec!["172.16.0.2/32".into()],
                mtu: Some(mtu),
                reserved: Some([1, 2, 3]),
                keepalive: Some(25),
            },
        )
    };
    let inner = wg(
        "198.51.100.2",
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=",
        "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=",
        1280,
    );
    let outer = wg(
        "203.0.113.10",
        "uLdWaQp0KoHBYwPh2LBLO5Z0WwFO0mg3bEeqzqSYQmA=",
        "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=",
        1360,
    );
    let entry = FirstHop { id: "outer".into(), profile: outer.clone() };

    let urltest = build_urltest_config_with_via(
        &[("inner", &inner)],
        19091,
        "test-secret",
        r"C:\ProgramData\xsecure\urltest.log",
        &std::collections::BTreeMap::new(),
        Some(&entry),
        "https://1.1.1.1/dns-query",
    )
    .unwrap();
    let ut_eps = urltest["endpoints"].as_array().unwrap();
    assert_eq!(ut_eps.len(), 2);
    for ep in ut_eps {
        assert!(
            ep["peers"][0].get("persistent_keepalive_interval").is_none(),
            "urltest endpoint kept persistent_keepalive_interval: {ep}"
        );
    }
    if let Some(bin) = singbox_bin() {
        let tmp = std::env::temp_dir().join("xsecure-check-urltest-wg-chain.json");
        std::fs::write(&tmp, serde_json::to_string_pretty(&urltest).unwrap()).unwrap();
        let out = std::process::Command::new(bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert!(out.status.success(), "urltest wg chain: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    let live = build_config_via(&inner, &outer, &split(SplitMode::Off), &opts(ConnectMode::SystemProxy)).unwrap();
    let live_eps = live["endpoints"].as_array().unwrap();
    assert_eq!(live_eps.len(), 2);
    for ep in live_eps {
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25, "live chain dropped keepalive: {ep}");
    }
}

#[test]
fn match_host_covers_modes_and_normalizes() {
    let off = split(SplitMode::Off);
    assert_eq!(match_host(&off, "example.com"), RouteMatch { outbound: "proxy".into(), rule: None, group: None });

    let exc = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Exclude,
        apps: vec![],
        ips: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
        domains: vec![
            DomainMatch::Exact("Exact.Example.".into()),
            DomainMatch::Suffix("ir".into()),
            DomainMatch::Keyword("tracker".into()),
        ],
        geoip: vec![],
        geosite: vec![],
        app_routes: vec![],
        rule_groups: Default::default(),
    };
    assert_eq!(match_host(&exc, "10.1.2.3:443"), RouteMatch { outbound: "direct".into(), rule: Some("ip:10.0.0.0/8".into()), group: None });
    assert_eq!(match_host(&exc, "[2001:db8::1]:8443"), RouteMatch { outbound: "direct".into(), rule: Some("ip:2001:db8::/32".into()), group: None });
    assert_eq!(match_host(&exc, "EXACT.EXAMPLE.:443"), RouteMatch { outbound: "direct".into(), rule: Some("exact:Exact.Example.".into()), group: None });
    assert_eq!(match_host(&exc, "sub.shop.ir."), RouteMatch { outbound: "direct".into(), rule: Some("suffix:ir".into()), group: None });
    assert_eq!(match_host(&exc, "ir"), RouteMatch { outbound: "direct".into(), rule: Some("suffix:ir".into()), group: None });
    assert_eq!(match_host(&exc, "my-tracker.example.com"), RouteMatch { outbound: "direct".into(), rule: Some("keyword:tracker".into()), group: None });
    assert_eq!(match_host(&exc, "google.com"), RouteMatch { outbound: "proxy".into(), rule: None, group: None });

    let inc = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Include,
        apps: vec![],
        ips: vec![],
        domains: vec![DomainMatch::Suffix("youtube.com".into()), DomainMatch::Regex(r"^ads\..*".into())],
        geoip: vec!["ir".into()],
        geosite: vec!["category-ads-all".into()],
        app_routes: vec![],
        rule_groups: Default::default(),
    };
    assert_eq!(match_host(&inc, "www.youtube.com"), RouteMatch { outbound: "proxy".into(), rule: Some("suffix:youtube.com".into()), group: None });
    // Regex `^ads\..*` now evaluates and misses; the geo lists then make the host "unknown".
    assert_eq!(match_host(&inc, "example.com"), RouteMatch { outbound: "unknown".into(), rule: Some("geoip:ir,geosite:category-ads-all".into()), group: None });
    assert_eq!(match_host(&inc, "ads.example.com"), RouteMatch { outbound: "proxy".into(), rule: Some(r"regex:^ads\..*".into()), group: None });

    let geo_only = SplitTunnel { geoip: vec!["ir".into()], geosite: vec![], ..split(SplitMode::Exclude) };
    assert_eq!(match_host(&geo_only, "example.com"), RouteMatch { outbound: "unknown".into(), rule: Some("geoip:ir".into()), group: None });
}

#[test]
fn user_rule_sets_build_and_pass_singbox_check() {
    let s = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Exclude,
        apps: vec![AppMatch::Path(r"C:\Windows\notepad.exe".into()), AppMatch::Name("curl.exe".into())],
        ips: vec!["10.0.0.0/8".into()],
        domains: vec![DomainMatch::Exact("local.test".into()), DomainMatch::Suffix("ir".into())],
        geoip: vec!["ir".into()],
        geosite: vec!["ir".into()],
        app_routes: vec![],
        rule_groups: Default::default(),
    };
    let (direct_rs, proxy_rs) = build_user_rule_sets(&s).unwrap();
    assert_eq!(direct_rs["version"], 3);
    assert_eq!(direct_rs["rules"].as_array().unwrap().len(), 3);
    assert_eq!(proxy_rs, serde_json::json!({"version": 3, "rules": []}));

    let tmp_dir = std::env::temp_dir().join(format!("xsecure-rs-unit-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let direct_path = tmp_dir.join("user-direct.json");
    let proxy_path = tmp_dir.join("user-proxy.json");
    std::fs::write(&direct_path, serde_json::to_vec(&direct_rs).unwrap()).unwrap();
    std::fs::write(&proxy_path, serde_json::to_vec(&proxy_rs).unwrap()).unwrap();

    let mut o = opts(ConnectMode::SystemProxy);
    o.user_rule_set_paths = Some((
        direct_path.to_string_lossy().into_owned(),
        proxy_path.to_string_lossy().into_owned(),
    ));
    let cfg = build_config(&trojan(), &s, &o).unwrap();
    check_refs("user_rule_sets", &cfg);

    let rules = cfg["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["rule_set"] == serde_json::json!(["user-direct"]) && r["outbound"] == "direct"));
    assert!(rules.iter().any(|r| r["rule_set"] == serde_json::json!(["user-proxy"]) && r["outbound"] == "proxy"));
    assert!(!rules.iter().any(|r| !r["domain_suffix"].is_null()));

    if let Some(bin) = singbox_bin() {
        let cfg_path = tmp_dir.join("config.json");
        std::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let out = std::process::Command::new(bin).arg("check").arg("-c").arg(&cfg_path).output().unwrap();
        assert!(out.status.success(), "user_rule_sets: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn tcp_only_sidecar_blocks_udp_in_all_modes() {
    let tor = Profile {
        name: "Tor".into(),
        server: "tor.local".into(),
        port: 9050,
        protocol: Protocol::Tor { bridges: vec![], transport: None },
    };
    let mut o = opts(ConnectMode::Tun);
    o.sidecar = Some(SidecarEndpoint { port: 19050, username: None, password: None, udp: false });
    o.sidecar_binaries = vec![r"C:\Program Files\xsecure\engines\tor.exe".into()];

    for mode in [SplitMode::Off, SplitMode::Exclude, SplitMode::Include] {
        let s = SplitTunnel {
            groups: vec![],
            mode,
            apps: vec![AppMatch::Name("curl.exe".into())],
            ips: vec!["1.2.3.4/32".into()],
            domains: vec![DomainMatch::Suffix("example.com".into())],
            geoip: vec![],
            geosite: vec![],
            app_routes: vec![],
            rule_groups: Default::default(),
        };
        let cfg = build_config(&tor, &s, &o).unwrap();
        check_refs("tor_tcp_only", &cfg);

        let proxy = &cfg["outbounds"][0];
        assert_eq!(proxy["type"], "socks");
        assert_eq!(proxy["network"], "tcp");
        assert!(proxy.get("username").is_none());
        assert!(proxy.get("password").is_none());

        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(
            rules.iter().any(|r| r["network"] == "udp" && r["action"] == "reject"),
            "missing UDP reject rule for mode {mode:?}"
        );

        if let Some(bin) = singbox_bin() {
            let tmp = std::env::temp_dir().join(format!("xsecure-check-tor-{mode:?}.json"));
            std::fs::write(&tmp, serde_json::to_vec(&cfg).unwrap()).unwrap();
            let out = std::process::Command::new(bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
            let _ = std::fs::remove_file(&tmp);
            assert!(out.status.success(), "tor {mode:?}: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
}

#[test]
fn amneziawg_and_openconnect_sidecar_singbox_checks() {
    let awg = profile(
        "198.51.100.2",
        Protocol::AmneziaWg {
            private_key: "PRIV=".into(),
            peer_public_key: "PUB=".into(),
            pre_shared_key: None,
            local_addresses: vec!["10.8.1.2/32".into()],
            mtu: Some(1420),
            awg: AmneziaWgParams { jc: Some(4), ..Default::default() },
        },
    );
    assert_eq!(awg.engine(), EngineKind::Sidecar(SidecarKind::AmneziaWg));
    let mut o_awg = opts(ConnectMode::Tun);
    o_awg.sidecar = Some(SidecarEndpoint {
        port: 11820,
        username: Some("u".into()),
        password: Some("p".into()),
        udp: true,
    });
    o_awg.sidecar_binaries = vec![r"C:\Program Files\xsecure\engines\xsecure-awg.exe".into()];
    let cfg_awg = build_config(&awg, &split(SplitMode::Off), &o_awg).unwrap();
    check_refs("awg_sidecar", &cfg_awg);
    let proxy_awg = &cfg_awg["outbounds"][0];
    assert_eq!(proxy_awg["type"], "socks");
    assert!(proxy_awg.get("network").is_none());
    let rules_awg = cfg_awg["route"]["rules"].as_array().unwrap();
    assert!(!rules_awg.iter().any(|r| r["network"] == "udp" && r["action"] == "reject"));

    let oc = profile(
        "vpn.example.com",
        Protocol::OpenConnect {
            protocol: OpenConnectProto::GlobalProtect,
            username: Some("alice".into()),
            password: Some("pw".into()),
            authgroup: None,
            servercert: None,
        },
    );
    // OpenConnect and OpenVPN are native sing-box endpoints: no sidecar, no `.exe` of their own.
    assert_eq!(oc.engine(), EngineKind::SingBox);
    let cfg_oc = build_config(&oc, &split(SplitMode::Off), &opts(ConnectMode::Tun)).unwrap();
    check_refs("openconnect_endpoint", &cfg_oc);
    assert_eq!(cfg_oc["endpoints"][0]["type"], "openconnect");
    assert_eq!(cfg_oc["endpoints"][0]["flavor"], "gp");
    assert_eq!(cfg_oc["endpoints"][0]["server"], "https://vpn.example.com:443");

    let ovpn = xsecure_core::parse_openvpn_conf(
        &format!("client\nremote vpn.example.com 1194\nroute-nopull\nauth SHA256\nverify-x509-name vpn.example.com name\nauth-user-pass\n<auth-user-pass>\nalice\npw\n</auth-user-pass>\n<ca>\n{TEST_CA}\n</ca>\n"),
        "ovpn",
    )
    .unwrap();
    let cfg_ovpn = build_config(&ovpn, &split(SplitMode::Off), &opts(ConnectMode::Tun)).unwrap();
    assert_eq!(cfg_ovpn["endpoints"][0]["route_no_pull"], true);
    check_refs("openvpn_endpoint", &cfg_ovpn);
    assert_eq!(cfg_ovpn["endpoints"][0]["type"], "openvpn-client");

    if let Some(bin) = singbox_bin() {
        for (label, cfg) in [("awg", &cfg_awg), ("openconnect", &cfg_oc), ("openvpn", &cfg_ovpn)] {
            let tmp = std::env::temp_dir().join(format!("xsecure-check-{label}.json"));
            std::fs::write(&tmp, serde_json::to_vec(cfg).unwrap()).unwrap();
            let out = std::process::Command::new(&bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
            let _ = std::fs::remove_file(&tmp);
            assert!(out.status.success(), "{label}: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
}

/// Self-signed throwaway CA, public part only.
const TEST_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBaDCCAQ6gAwIBAgIUBuFDLke+1H8CC0eJJJBNwS64O14wCgYIKoZIzj0EAwIw\nGjEYMBYGA1UEAwwPeHNlY3VyZSB0ZXN0IENBMB4XDTI2MTIyMzA5MTQxN1oXDTM2\nMTIyMDA5MTQxN1owGjEYMBYGA1UEAwwPeHNlY3VyZSB0ZXN0IENBMFkwEwYHKoZI\nzj0CAQYIKoZIzj0DAQcDQgAE1bgp90S2+Z6FO/vCWfYAPectJBFIdD5S/k1wI7FM\ny+N7VlwlJwDib0ejsK8NA29JioGnxgFvF6Xxt198ByA+bqMyMDAwHQYDVR0OBBYE\nFA2DmN6iI/bby90sxyWhgGnZxGBeMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E\nAwIDSAAwRQIhAK8VJTnmGjwCUO4/wu/Fb5QuMlqHjlIZmxBXxql5sM46AiBoqZ8k\nONvgsWk5hgjjU6Knpf0doAEBHBHVpmLwakElVw==\n-----END CERTIFICATE-----";

#[test]
fn tun_stack_options() {
    let p = profile("a.example.org", Protocol::ShadowTls { version: 3, password: Some("pw".into()), security: tls() });

    for (stack, expected_str) in [
        (TunStack::Mixed, "mixed"),
        (TunStack::System, "system"),
        (TunStack::Gvisor, "gvisor"),
    ] {
        let mut o = opts(ConnectMode::Tun);
        o.tun_stack = stack;
        let cfg = build_config(&p, &split(SplitMode::Off), &o).unwrap();
        let tun_inbound = &cfg["inbounds"][0];
        assert_eq!(tun_inbound["type"], "tun");
        assert_eq!(tun_inbound["stack"], expected_str);
    }
}

#[test]
fn split_rejects_control_chars_and_emits_quic_reject() {
    for bad in ["youtube.com\rytimg.com", "youtube.com\nytimg.com", "a\0b"] {
        let mut s = split(SplitMode::Exclude);
        s.domains.push(DomainMatch::Suffix(bad.into()));
        assert!(matches!(validate_split(&s), Err(BuildError::Empty("domain matcher"))));
    }

    let p = profile("203.0.113.7", Protocol::ShadowTls { version: 3, password: Some("pw".into()), security: tls() });
    let o = opts(ConnectMode::Tun);
    let has_quic_reject = |mode: SplitMode| {
        let cfg = build_config(&p, &split(mode), &o).unwrap();
        cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject")
    };

    assert!(!has_quic_reject(SplitMode::Off));
    assert!(has_quic_reject(SplitMode::Exclude));
    assert!(has_quic_reject(SplitMode::Include));
}

#[test]
fn local_dns_domain_uses_bootstrap_resolver() {
    let p = profile("203.0.113.7", Protocol::ShadowTls { version: 3, password: Some("pw".into()), security: tls() });
    let mut o = opts(ConnectMode::Tun);
    o.local_dns = Some("https://dns.google/dns-query".into());
    let cfg = build_config(&p, &split(SplitMode::Off), &o).unwrap();
    let servers = cfg["dns"]["servers"].as_array().unwrap();
    let local = servers.iter().find(|s| s["tag"] == "local").unwrap();
    assert_eq!(local["domain_resolver"], "local-bootstrap");
    assert!(servers.iter().any(|s| s["tag"] == "local-bootstrap" && s["type"] == "local"));

    if let Some(bin) = singbox_bin() {
        let tmp = std::env::temp_dir().join("xsecure-check-local-dns-domain.json");
        std::fs::write(&tmp, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let out = std::process::Command::new(&bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert!(out.status.success(), "local_dns domain: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn sidecar_dns_and_route_rules_prevent_tun_loop_and_quic_drop() {
    let xhttp = profile(
        "x.example.org",
        Protocol::Vless {
            uuid: "u".into(),
            flow: None,
            encryption: None,
            pinned_peer_cert_sha256: None,
            verify_peer_cert_by_name: None,
            security: tls(),
            transport: Transport::Xhttp {
                path: "/x".into(),
                host: None,
                mode: Some("auto".into()),
                extra: Some(serde_json::json!({"downloadSettings": {"address": "dl.example.org"}})),
            },
            mux: false,
            fragment: None,
        },
    );
    let mut o = opts(ConnectMode::Tun);
    o.sidecar = Some(SidecarEndpoint { port: 10808, username: Some("u".into()), password: Some("p".into()), udp: true });
    o.sidecar_binaries = vec![r"C:\Program Files\xsecure\engines\xray.exe".into()];
    let cfg = build_config(&xhttp, &split(SplitMode::Exclude), &o).unwrap();
    check_refs("sidecar_xhttp_exclude", &cfg);

    let rules = cfg["route"]["rules"].as_array().unwrap();
    let sidecar_idx = rules
        .iter()
        .position(|r| r["process_path"] == serde_json::json!(o.sidecar_binaries) && r["outbound"] == "direct")
        .expect("sidecar process_path direct rule missing");
    let quic_idx = rules
        .iter()
        .position(|r| r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject")
        .expect("udp/443 reject rule missing");
    assert!(sidecar_idx < quic_idx, "sidecar direct rule must precede udp/443 reject");

    assert!(
        rules.iter().any(|r| {
            r["outbound"] == "direct"
                && r["domain"]
                    .as_array()
                    .is_some_and(|d| d.contains(&serde_json::json!("x.example.org")) && d.contains(&serde_json::json!("dl.example.org")))
        }),
        "route.rules missing direct domains for xhttp server/downloadSettings: {rules:?}"
    );

    let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
    assert!(
        dns_rules.iter().any(|r| r["process_path"] == serde_json::json!(o.sidecar_binaries) && r["server"] == "local"),
        "dns.rules missing local process_path rule for sidecar: {dns_rules:?}"
    );
    assert!(
        dns_rules.iter().any(|r| {
            r["server"] == "local"
                && r["domain"]
                    .as_array()
                    .is_some_and(|d| d.contains(&serde_json::json!("x.example.org")) && d.contains(&serde_json::json!("dl.example.org")))
        }),
        "dns.rules missing local domain rule for xhttp server/downloadSettings: {dns_rules:?}"
    );

    if let Some(bin) = singbox_bin() {
        let tmp = std::env::temp_dir().join("xsecure-check-sidecar-xhttp-exclude.json");
        std::fs::write(&tmp, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let out = std::process::Command::new(&bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert!(out.status.success(), "sidecar xhttp exclude: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    let tor = Profile {
        name: "Tor".into(),
        server: "tor.local".into(),
        port: 9050,
        protocol: Protocol::Tor { bridges: vec![], transport: None },
    };
    let mut o_tor = opts(ConnectMode::Tun);
    o_tor.sidecar = Some(SidecarEndpoint { port: 19050, username: None, password: None, udp: false });
    o_tor.sidecar_binaries = vec![r"C:\Program Files\xsecure\engines\tor.exe".into()];
    let tor_cfg = build_config(&tor, &split(SplitMode::Off), &o_tor).unwrap();
    check_refs("sidecar_tor_tun", &tor_cfg);

    let tor_rules = tor_cfg["route"]["rules"].as_array().unwrap();
    assert!(tor_rules.iter().any(|r| r["process_path"] == serde_json::json!(o_tor.sidecar_binaries) && r["outbound"] == "direct"));
    assert!(!tor_rules.iter().any(|r| r["domain"] == serde_json::json!(["tor.local"])));

    let tor_dns = tor_cfg["dns"]["rules"].as_array().unwrap();
    assert!(tor_dns.iter().any(|r| r["process_path"] == serde_json::json!(o_tor.sidecar_binaries) && r["server"] == "local"));
    assert!(!tor_dns.iter().any(|r| r["domain"] == serde_json::json!(["tor.local"])));
}

#[test]
fn xray_hub_routes_each_port_to_its_own_server() {
    let link = |host: &str| {
        xsecure_core::parse_link(&format!(
            "vless://11111111-2222-3333-4444-555555555555@{host}:443?type=xhttp&security=tls#{host}"
        ))
        .unwrap()
    };
    let (a, b) = (link("a.example"), link("b.example"));
    let files = xsecure_core::build_xray_hub_config(&[(&a, 1001), (&b, 1002)], "u", "p").unwrap();
    let cfg: serde_json::Value = serde_json::from_slice(&files.files[0].1).unwrap();
    // Unmatched traffic is dropped, not sent to some server or out directly.
    assert_eq!(cfg["outbounds"][0]["protocol"], "blackhole");
    for (i, (port, host)) in [(1001, "a.example"), (1002, "b.example")].into_iter().enumerate() {
        assert_eq!(cfg["inbounds"][i]["port"], port);
        let rule = &cfg["routing"]["rules"][i];
        assert_eq!(rule["inboundTag"][0], cfg["inbounds"][i]["tag"]);
        let outbound = cfg["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == rule["outboundTag"]).unwrap();
        assert_eq!(outbound["settings"]["vnext"][0]["address"], host);
    }
}

#[test]
fn group_members_reach_sidecar_profiles_through_their_port() {
    let xray = xsecure_core::parse_link(
        "vless://11111111-2222-3333-4444-555555555555@x.example:443?type=xhttp&security=tls#x",
    )
    .unwrap();
    let endpoint = xsecure_core::SidecarEndpoint { port: 1001, username: Some("u".into()), password: Some("p".into()), udp: true };
    let sidecars = std::collections::BTreeMap::from([("x".to_string(), endpoint)]);
    let cfg =
        xsecure_core::build_urltest_config_with(&[("x", &xray)], 19090, "s", "l.log", &sidecars).unwrap();
    let out = &cfg["outbounds"][0];
    assert_eq!((out["tag"].as_str(), out["type"].as_str(), out["server_port"].as_u64()), (Some("p-x"), Some("socks"), Some(1001)));
}

#[test]
fn ikev2_link_config_keeps_split_rules_and_passes_singbox_check() {
    let mut s = split(SplitMode::Exclude);
    s.app_routes = vec![xsecure_core::split_tunnel::AppRoute {
        matcher: AppMatch::Name("Telegram.exe".into()),
        target: xsecure_core::split_tunnel::RouteTarget::Direct,
        enabled: true,
    }];
    let ips = ["203.0.113.7".to_string()];
    let cfg = build_link_config("vpn.example.com", &ips, "xsecure-ikev2-test", false, &s, &opts(ConnectMode::Tun)).unwrap();

    let proxy = cfg["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "proxy").unwrap();
    assert_eq!(proxy["type"], "direct");
    assert_eq!(proxy["bind_interface"], "xsecure-ikev2-test");
    assert_eq!(cfg["inbounds"][0]["route_exclude_address"][0], "203.0.113.7/32");
    assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
    assert!(cfg["route"]["rules"].to_string().contains("Telegram.exe"));
    golden("ikev2-link", &cfg);
}
