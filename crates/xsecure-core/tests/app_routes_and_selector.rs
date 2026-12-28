// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::Value;
use xsecure_core::singbox::{
    BuildOptions, ConnectMode, RuleSetUrls, TunStack, build_config, build_selector_config,
    build_user_rule_sets,
};
use xsecure_core::{
    AppMatch, AppRoute, Profile, Protocol, RouteTarget, Security, SplitMode, SplitTunnel, Transport,
};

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

fn vless_profile(server: &str, name: &str) -> Profile {
    Profile {
        name: name.into(),
        server: server.into(),
        port: 443,
        protocol: Protocol::Vless {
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
    }
}

fn check_with_singbox(name: &str, cfg: &Value) {
    let Some(bin) = std::env::var_os("XSECURE_SINGBOX") else {
        eprintln!("SKIP: XSECURE_SINGBOX not set ({name})");
        return;
    };
    let tmp = std::env::temp_dir().join(format!("xsecure-check-{name}-{}.json", std::process::id()));
    std::fs::write(&tmp, serde_json::to_string_pretty(cfg).unwrap()).unwrap();
    let out = std::process::Command::new(bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(out.status.success(), "{name}: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn app_routes_emit_explicit_proxy_and_direct_rules_before_default_and_dns() {
    let split = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Include,
        apps: vec![AppMatch::Name("Legacy.exe".into())],
        ips: vec![],
        domains: vec![],
        geoip: vec![],
        geosite: vec![],
        app_routes: vec![
            AppRoute { matcher: AppMatch::Name("Discord.exe".into()), target: RouteTarget::Proxy, enabled: true },
            AppRoute { matcher: AppMatch::Path(r"C:\Apps\Telegram.exe".into()), target: RouteTarget::Proxy, enabled: true },
            AppRoute { matcher: AppMatch::Name("steam.exe".into()), target: RouteTarget::Direct, enabled: true },
            AppRoute { matcher: AppMatch::Path(r"C:\Games\Launcher.exe".into()), target: RouteTarget::Direct, enabled: true },
        ],
        rule_groups: Default::default(),
    };

    let cfg = build_config(&vless_profile("203.0.113.7", "DE"), &split, &opts(ConnectMode::Tun)).unwrap();
    let rules = cfg["route"]["rules"].as_array().unwrap();
    let pos_direct_path = rules.iter().position(|r| r["process_path"] == serde_json::json!([r"C:\Games\Launcher.exe"]) && r["outbound"] == "direct").expect("direct path rule");
    let pos_direct_name = rules.iter().position(|r| r["process_name"] == serde_json::json!(["steam.exe"]) && r["outbound"] == "direct").expect("direct name rule");
    let pos_proxy_path = rules.iter().position(|r| r["process_path"] == serde_json::json!([r"C:\Apps\Telegram.exe"]) && r["outbound"] == "proxy").expect("proxy path rule");
    let pos_proxy_name = rules.iter().position(|r| r["process_name"] == serde_json::json!(["Discord.exe"]) && r["outbound"] == "proxy").expect("proxy name rule");
    let pos_legacy = rules.iter().position(|r| r["process_name"] == serde_json::json!(["Legacy.exe"]) && r["outbound"] == "proxy").expect("legacy rule");
    let pos_private = rules.iter().position(|r| r["ip_is_private"] == true).expect("private rule");

    // Explicit app_routes must appear before legacy mode rules and before private/final fallback.
    assert!(pos_direct_path < pos_legacy);
    assert!(pos_direct_name < pos_legacy);
    assert!(pos_proxy_path < pos_legacy);
    assert!(pos_proxy_name < pos_legacy);
    assert!(pos_legacy < pos_private);
    assert_eq!(cfg["route"]["final"], "direct");

    // Matching DNS rules must mirror proxy -> remote, direct -> local.
    let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
    assert!(dns_rules.iter().any(|r| r["process_name"] == serde_json::json!(["Discord.exe"]) && r["server"] == "remote"));
    assert!(dns_rules.iter().any(|r| r["process_path"] == serde_json::json!([r"C:\Apps\Telegram.exe"]) && r["server"] == "remote"));
    assert!(dns_rules.iter().any(|r| r["process_name"] == serde_json::json!(["steam.exe"]) && r["server"] == "local"));
    assert!(dns_rules.iter().any(|r| r["process_path"] == serde_json::json!([r"C:\Games\Launcher.exe"]) && r["server"] == "local"));

    check_with_singbox("app_routes_include", &cfg);
}

#[test]
fn app_routes_work_in_off_mode_and_live_user_rule_sets() {
    let split = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Off,
        apps: vec![],
        ips: vec![],
        domains: vec![],
        geoip: vec![],
        geosite: vec![],
        app_routes: vec![
            AppRoute { matcher: AppMatch::Name("Discord.exe".into()), target: RouteTarget::Proxy, enabled: true },
            AppRoute { matcher: AppMatch::Name("steam.exe".into()), target: RouteTarget::Direct, enabled: true },
        ],
        rule_groups: Default::default(),
    };

    let (direct_rs, proxy_rs) = build_user_rule_sets(&split).unwrap();
    assert_eq!(direct_rs["rules"], serde_json::json!([{ "process_name": ["steam.exe"] }]));
    assert_eq!(proxy_rs["rules"], serde_json::json!([{ "process_name": ["Discord.exe"] }]));

    let cfg = build_config(&vless_profile("203.0.113.7", "DE"), &split, &opts(ConnectMode::Tun)).unwrap();
    assert_eq!(cfg["route"]["final"], "proxy");
    check_with_singbox("app_routes_off", &cfg);
}

#[test]
fn app_routes_reject_empty_matcher() {
    let split = SplitTunnel {
        groups: vec![],
        mode: SplitMode::Off,
        apps: vec![],
        ips: vec![],
        domains: vec![],
        geoip: vec![],
        geosite: vec![],
        app_routes: vec![AppRoute { matcher: AppMatch::Name("   ".into()), target: RouteTarget::Direct, enabled: true }],
        rule_groups: Default::default(),
    };
    assert!(build_user_rule_sets(&split).is_err());
}

#[test]
fn selector_config_builds_valid_group_and_validates_inputs() {
    let p1 = vless_profile("203.0.113.7", "DE");
    let p2 = vless_profile("198.51.100.9", "NL");
    let split = SplitTunnel::default();

    let cfg = build_selector_config(&[("id-1", &p1), ("id-2", &p2)], "id-2", &split, &opts(ConnectMode::Tun)).unwrap();
    let outbounds = cfg["outbounds"].as_array().unwrap();
    assert_eq!(outbounds[0]["type"], "selector");
    assert_eq!(outbounds[0]["tag"], "proxy");
    assert_eq!(outbounds[0]["default"], "p-id-2");
    assert_eq!(outbounds[0]["outbounds"], serde_json::json!(["p-id-1", "p-id-2"]));
    assert_eq!(outbounds[1]["tag"], "p-id-1");
    assert_eq!(outbounds[2]["tag"], "p-id-2");

    // Both proxy server IPs must be bypassed direct.
    let direct_ips = cfg["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|r| (r["outbound"] == "direct" && r.get("ip_cidr").is_some()).then(|| r["ip_cidr"].clone()))
        .expect("direct server ips");
    let ips = direct_ips.as_array().unwrap();
    assert!(ips.contains(&serde_json::json!("198.51.100.9/32")));
    assert!(ips.contains(&serde_json::json!("203.0.113.7/32")));

    check_with_singbox("selector_group", &cfg);

    assert!(build_selector_config(&[], "id-1", &split, &opts(ConnectMode::Tun)).is_err());
    assert!(build_selector_config(&[("id-1", &p1)], "missing", &split, &opts(ConnectMode::Tun)).is_err());
}
