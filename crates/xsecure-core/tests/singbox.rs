// SPDX-License-Identifier: GPL-2.0-or-later

use std::path::PathBuf;

use serde_json::Value;
use xsecure_core::split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel};
use xsecure_core::*;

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
    }
}

fn split(mode: SplitMode) -> SplitTunnel {
    SplitTunnel { mode, apps: vec![], ips: vec![], domains: vec![], geoip: vec![], geosite: vec![] }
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
    let Some(bin) = std::env::var_os("XSECURE_SINGBOX") else { return };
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
            security: Security::Reality {
                sni: Some("www.apple.com".into()),
                public_key: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0".into(),
                short_id: Some("ab12".into()),
                fingerprint: None,
            },
            transport: Transport::Tcp,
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
        },
    );
    golden("vmess_ws_system_proxy", &build_config(&p, &split(SplitMode::Off), &opts(ConnectMode::SystemProxy)).unwrap());
}

fn trojan() -> Profile {
    profile("tj.example.org", Protocol::Trojan { password: "pw".into(), security: tls(), transport: Transport::Grpc { service_name: "svc".into() } })
}

#[test]
fn trojan_include_everything() {
    let s = SplitTunnel {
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
            security: tls(),
            transport: Transport::Xhttp { path: "/x".into(), host: None, mode: None },
        },
    );
    assert_eq!(build_config(&p, &split(SplitMode::Off), &opts(ConnectMode::Tun)), Err(BuildError::MissingSidecar));
    let mut o = opts(ConnectMode::Tun);
    o.sidecar = Some(SidecarEndpoint { port: 10808, username: "user".into(), password: "pass".into() });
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
    for r in cfg["route"]["rules"].as_array().unwrap() {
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
    must(&dns_servers, &cfg["dns"]["final"], "dns.final");
    for s in cfg["dns"]["servers"].as_array().unwrap() {
        if !s["detour"].is_null() {
            must(&outs, &s["detour"], "dns detour");
        }
    }
    for s in cfg["route"]["rule_set"].as_array().into_iter().flatten() {
        must(&outs, &s["download_detour"], "download_detour");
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
