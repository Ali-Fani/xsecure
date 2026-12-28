// SPDX-License-Identifier: GPL-2.0-or-later

//! Per-group enable switches and explicit targets (visual split canvas).

use serde_json::Value;
use xsecure_core::singbox::{BuildOptions, ConnectMode, RuleSetUrls, TunStack, build_config};
use xsecure_core::{
    AppMatch, AppRoute, DomainMatch, Profile, Protocol, RouteTarget, RuleGroup, RuleGroups, Security,
    SplitMode, SplitTunnel, Transport, match_host,
};

fn opts() -> BuildOptions {
    BuildOptions {
        mode: ConnectMode::Tun,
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

fn profile() -> Profile {
    Profile {
        name: "p".into(),
        server: "de1.example.net".into(),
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

fn split(groups: RuleGroups) -> SplitTunnel {
    SplitTunnel {
        mode: SplitMode::Exclude,
        domains: vec![DomainMatch::Suffix("ir".into())],
        ips: vec!["10.0.0.0/8".into()],
        geoip: vec!["ir".into()],
        rule_groups: groups,
        ..SplitTunnel::default()
    }
}

fn route_rules(cfg: &Value) -> Vec<Value> {
    cfg["route"]["rules"].as_array().unwrap().clone()
}

fn find<'a>(rules: &'a [Value], key: &str) -> Option<&'a Value> {
    rules.iter().find(|r| r.get(key).is_some() && r.get("outbound").is_some())
}

#[test]
fn defaults_keep_domain_and_ip_in_one_rule() {
    let cfg = build_config(&profile(), &split(RuleGroups::default()), &opts()).unwrap();
    let rules = route_rules(&cfg);
    let r = find(&rules, "domain_suffix").expect("domain rule");
    assert_eq!(r["outbound"], "direct");
    assert!(r.get("ip_cidr").is_some(), "legacy combined rule preserved");
}

#[test]
fn explicit_targets_split_domain_and_ip_rules() {
    let groups = RuleGroups {
        ips: RuleGroup { enabled: true, target: Some(RouteTarget::Proxy) },
        ..RuleGroups::default()
    };
    let cfg = build_config(&profile(), &split(groups), &opts()).unwrap();
    let rules = route_rules(&cfg);
    let d = find(&rules, "domain_suffix").unwrap();
    assert_eq!(d["outbound"], "direct");
    assert!(d.get("ip_cidr").is_none());
    let i = rules.iter().find(|r| r.get("ip_cidr").is_some() && r["outbound"] == "proxy").expect("ip rule to proxy");
    assert!(i.get("domain_suffix").is_none());
}

#[test]
fn disabled_groups_emit_nothing() {
    let off = RuleGroup { enabled: false, target: None };
    let groups = RuleGroups { domains: off, ips: off, geo: off };
    let cfg = build_config(&profile(), &split(groups), &opts()).unwrap();
    let text = cfg.to_string();
    assert!(!text.contains("domain_suffix"));
    assert!(!text.contains("\"10.0.0.0/8\""));
    assert!(!text.contains("geoip-ir"));
}

#[test]
fn disabled_app_route_emits_nothing() {
    let mut s = split(RuleGroups::default());
    s.app_routes = vec![
        AppRoute::new(AppMatch::Name("on.exe".into()), RouteTarget::Proxy),
        AppRoute { enabled: false, ..AppRoute::new(AppMatch::Name("off.exe".into()), RouteTarget::Proxy) },
    ];
    let text = build_config(&profile(), &s, &opts()).unwrap().to_string();
    assert!(text.contains("on.exe"));
    assert!(!text.contains("off.exe"));
}

#[test]
fn match_host_honours_group_target_and_enable() {
    let groups = RuleGroups {
        domains: RuleGroup { enabled: true, target: Some(RouteTarget::Proxy) },
        ips: RuleGroup { enabled: false, target: None },
        geo: RuleGroup::default(),
    };
    let s = SplitTunnel { geoip: vec![], ..split(groups) };
    assert_eq!(match_host(&s, "a.ir").outbound, "proxy");
    // IP group disabled: 10.x falls to the fixed private rule, not the user rule.
    let r = match_host(&s, "10.1.2.3");
    assert_eq!(r.rule.as_deref(), Some("private"));
}
