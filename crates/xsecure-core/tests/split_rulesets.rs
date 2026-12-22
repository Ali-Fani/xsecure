// SPDX-License-Identifier: GPL-2.0-or-later

//! ADR 0005 correctness: how a `SplitTunnel` becomes sing-box rule-sets, route rules and DNS rules.
//! Structure is asserted on the JSON. Golden files and the sidecar checks live in `tests/singbox.rs`.

use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};
use xsecure_core::split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel};
use xsecure_core::*;

const MODES: [SplitMode; 3] = [SplitMode::Off, SplitMode::Include, SplitMode::Exclude];
const PATH: &str = r"C:\Tools\a.exe";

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

/// TCP-only sidecar endpoint: `udp_proxy` is false, so the UDP reject rules appear.
fn tcp_only_opts() -> BuildOptions {
    let mut o = opts(ConnectMode::Tun);
    o.sidecar = Some(SidecarEndpoint { port: 19050, username: None, password: None, udp: false });
    o
}

fn split(mode: SplitMode) -> SplitTunnel {
    SplitTunnel { mode, apps: vec![], ips: vec![], domains: vec![], geoip: vec![], geosite: vec![], app_routes: vec![], rule_groups: Default::default(), groups: vec![] }
}

/// Every matcher kind at once.
fn full(mode: SplitMode) -> SplitTunnel {
    SplitTunnel {
        groups: vec![],
        mode,
        apps: vec![AppMatch::Path(PATH.into()), AppMatch::Name("curl.exe".into())],
        ips: vec!["10.0.0.0/8".into()],
        domains: vec![
            DomainMatch::Exact("local.test".into()),
            DomainMatch::Suffix("example.com".into()),
            DomainMatch::Keyword("tracker".into()),
            DomainMatch::Regex(r"^ads\.".into()),
        ],
        geoip: vec!["ir".into()],
        geosite: vec!["ir".into()],
        app_routes: vec![],
        rule_groups: Default::default(),
    }
}

/// One case per matcher type, each in its own split (mode is set by the caller).
fn matcher_cases() -> Vec<(&'static str, SplitTunnel)> {
    vec![
        ("apps", SplitTunnel { apps: vec![AppMatch::Path(PATH.into()), AppMatch::Name("curl.exe".into())], ..split(SplitMode::Include) }),
        ("ips", SplitTunnel { ips: vec!["1.2.3.4/32".into(), "2001:db8::/32".into(), "9.9.9.9".into()], ..split(SplitMode::Include) }),
        ("domain_exact", SplitTunnel { domains: vec![DomainMatch::Exact("a.example".into())], ..split(SplitMode::Include) }),
        ("domain_suffix", SplitTunnel { domains: vec![DomainMatch::Suffix("b.example".into())], ..split(SplitMode::Include) }),
        ("domain_keyword", SplitTunnel { domains: vec![DomainMatch::Keyword("kw".into())], ..split(SplitMode::Include) }),
        ("domain_regex", SplitTunnel { domains: vec![DomainMatch::Regex(r"^ads\d+\.example$".into())], ..split(SplitMode::Include) }),
        ("geoip", SplitTunnel { geoip: vec!["ir".into()], ..split(SplitMode::Include) }),
        ("geoip_private", SplitTunnel { geoip: vec!["private".into()], ..split(SplitMode::Include) }),
        ("geosite", SplitTunnel { geosite: vec!["category-ads-all".into()], ..split(SplitMode::Include) }),
    ]
}

fn trojan() -> Profile {
    Profile {
        name: "n".into(),
        server: "tj.example.org".into(),
        port: 443,
        protocol: Protocol::Trojan {
            password: "pw".into(),
            security: Security::Tls {
                sni: Some("example.com".into()),
                alpn: vec!["h2".into()],
                fingerprint: Some("chrome".into()),
                insecure: false,
            },
            transport: Transport::Tcp,
            mux: false,
            fragment: None,
        },
    }
}

/// Tor is a sidecar with `supports_udp() == false`.
fn tor() -> Profile {
    Profile {
        name: "Tor".into(),
        server: "tor.local".into(),
        port: 9050,
        protocol: Protocol::Tor { bridges: vec![], transport: None },
    }
}

/// Writes `user-direct` / `user-proxy` source files and removes them on drop.
struct UserSets {
    dir: PathBuf,
    direct: String,
    proxy: String,
}

impl UserSets {
    fn new(tag: &str, direct: &Value, proxy: &Value) -> Self {
        let dir = std::env::temp_dir().join(format!("xsecure-split-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.join("user-direct.json");
        let p = dir.join("user-proxy.json");
        std::fs::write(&d, serde_json::to_vec(direct).unwrap()).unwrap();
        std::fs::write(&p, serde_json::to_vec(proxy).unwrap()).unwrap();
        Self { direct: d.to_string_lossy().into_owned(), proxy: p.to_string_lossy().into_owned(), dir }
    }

    fn for_split(tag: &str, split: &SplitTunnel) -> Self {
        let (d, p) = build_user_rule_sets(split).unwrap();
        Self::new(tag, &d, &p)
    }

    fn paths(&self) -> (String, String) {
        (self.direct.clone(), self.proxy.clone())
    }
}

impl Drop for UserSets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Runs `sing-box check` when `XSECURE_SINGBOX` is set; skipped otherwise.
fn singbox_check(name: &str, cfg: &Value) {
    let Some(bin) = std::env::var_os("XSECURE_SINGBOX") else { return };
    let tmp = std::env::temp_dir().join(format!("xsecure-split-check-{name}-{}.json", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec(cfg).unwrap()).unwrap();
    let out = Command::new(bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(out.status.success(), "{name}: sing-box check failed: {}", String::from_utf8_lossy(&out.stderr));
}

/// Every `outbound`, rule-set, DNS server and detour reference must be defined in the config.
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
        if s["type"] == "remote" {
            must(&outs, &s["download_detour"], "download_detour");
        }
    }
}

fn route_rules(cfg: &Value) -> &[Value] {
    cfg["route"]["rules"].as_array().unwrap()
}

fn pos(rules: &[Value], pred: impl Fn(&Value) -> bool, what: &str) -> usize {
    rules.iter().position(pred).unwrap_or_else(|| panic!("missing {what}"))
}

#[test]
fn user_rule_sets_follow_mode() {
    let active_split = SplitTunnel {
        apps: vec![AppMatch::Name("a.exe".into())],
        ips: vec!["10.0.0.0/8".into()],
        domains: vec![DomainMatch::Suffix("example.com".into())],
        geoip: vec!["ir".into()],
        geosite: vec!["ir".into()],
        ..split(SplitMode::Exclude)
    };
    let active = json!({"version": 3, "rules": [
        {"process_name": ["a.exe"]},
        {"domain_suffix": ["example.com"], "ip_cidr": ["10.0.0.0/8"]},
    ]});
    let empty = json!({"version": 3, "rules": []});

    let exclude = build_user_rule_sets(&SplitTunnel { mode: SplitMode::Exclude, ..active_split.clone() }).unwrap();
    assert_eq!(exclude, (active.clone(), empty.clone()), "Exclude: rules go to the direct set");

    let include = build_user_rule_sets(&SplitTunnel { mode: SplitMode::Include, ..active_split.clone() }).unwrap();
    assert_eq!(include, (empty.clone(), active), "Include: rules go to the proxy set");

    let off = build_user_rule_sets(&SplitTunnel { mode: SplitMode::Off, ..active_split.clone() }).unwrap();
    assert_eq!(off, (empty.clone(), empty.clone()), "Off: both sets empty");

    for mode in MODES {
        let (d, p) = build_user_rule_sets(&split(mode)).unwrap();
        assert_eq!(d, empty, "empty lists, {mode:?}");
        assert_eq!(p, empty, "empty lists, {mode:?}");
        assert_eq!(d["version"], 3);
        assert_eq!(p["version"], 3);
        assert_eq!(build_user_rule_sets(&active_split).unwrap(), build_user_rule_sets(&active_split).unwrap());
    }
    for mode in MODES {
        let s = SplitTunnel { mode, ..active_split.clone() };
        assert_eq!(build_user_rule_sets(&s).unwrap(), build_user_rule_sets(&s).unwrap(), "deterministic, {mode:?}");
    }
}

#[test]
fn user_rule_set_entries_are_validated() {
    let empty_app = SplitTunnel { apps: vec![AppMatch::Name("  ".into())], ..split(SplitMode::Exclude) };
    assert!(build_user_rule_sets(&empty_app).is_err());
    let bad_ip = SplitTunnel { ips: vec!["1.2.3.4/33".into()], ..split(SplitMode::Exclude) };
    assert!(build_user_rule_sets(&bad_ip).is_err());
    let bad_geo = SplitTunnel { geosite: vec!["Bad Name".into()], ..split(SplitMode::Exclude) };
    assert!(build_user_rule_sets(&bad_geo).is_err());
}

#[test]
fn apps_become_process_rules() {
    let s = SplitTunnel {
        apps: vec![AppMatch::Path(PATH.into()), AppMatch::Name("b.exe".into())],
        ..split(SplitMode::Exclude)
    };
    let (direct, proxy) = build_user_rule_sets(&s).unwrap();
    // Path and Name are separate rules: process_* fields AND with address fields, so they cannot share one.
    assert_eq!(direct["rules"], json!([{"process_path": [PATH]}, {"process_name": ["b.exe"]}]));
    assert_eq!(proxy["rules"], json!([]));
}

#[test]
fn domain_kinds_map_to_sing_box_fields() {
    let cases = [
        (DomainMatch::Exact("a.example".into()), "domain", "a.example"),
        (DomainMatch::Suffix("b.example".into()), "domain_suffix", "b.example"),
        (DomainMatch::Keyword("kw".into()), "domain_keyword", "kw"),
        (DomainMatch::Regex(r"^r\.example$".into()), "domain_regex", r"^r\.example$"),
    ];
    for (domain, key, value) in cases {
        let s = SplitTunnel { domains: vec![domain], ..split(SplitMode::Include) };
        let (_, proxy) = build_user_rule_sets(&s).unwrap();
        assert_eq!(proxy["rules"], json!([{ key: [value] }]), "{key}");
    }
}

#[test]
fn ip_and_mixed_entries_rule_shapes_and_counts() {
    // IPs alone: one ip_cidr rule. A bare IP is kept as written (no /32 normalization).
    let ips = SplitTunnel { ips: vec!["1.2.3.4/32".into(), "2001:db8::/32".into(), "9.9.9.9".into()], ..split(SplitMode::Include) };
    let (_, proxy) = build_user_rule_sets(&ips).unwrap();
    assert_eq!(proxy["rules"], json!([{"ip_cidr": ["1.2.3.4/32", "2001:db8::/32", "9.9.9.9"]}]));

    // Domains of several kinds plus IPs: all go into ONE object (fields OR together), not one rule per field.
    let mixed = SplitTunnel {
        ips: vec!["10.0.0.0/8".into()],
        domains: vec![
            DomainMatch::Exact("a.example".into()),
            DomainMatch::Suffix("b.example".into()),
            DomainMatch::Keyword("kw".into()),
            DomainMatch::Regex("^r$".into()),
        ],
        ..split(SplitMode::Include)
    };
    let (_, proxy) = build_user_rule_sets(&mixed).unwrap();
    assert_eq!(
        proxy["rules"],
        json!([{
            "domain": ["a.example"],
            "domain_suffix": ["b.example"],
            "domain_keyword": ["kw"],
            "domain_regex": ["^r$"],
            "ip_cidr": ["10.0.0.0/8"],
        }])
    );

    // Apps plus address matchers: process rules are separate from the address rule, so 2 + 1 = 3 rules.
    let apps_mixed = SplitTunnel {
        apps: vec![AppMatch::Path(PATH.into()), AppMatch::Name("b.exe".into())],
        ..mixed.clone()
    };
    let (_, proxy) = build_user_rule_sets(&apps_mixed).unwrap();
    assert_eq!(proxy["rules"].as_array().unwrap().len(), 3);
}

/// Overlap is not deduplicated: the output is pinned as-is. sing-box ORs the fields of one object,
/// so duplicates are harmless at runtime, but they are not minimised.
#[test]
fn overlapping_matchers_are_not_deduplicated() {
    let s = SplitTunnel {
        domains: vec![DomainMatch::Exact("x.example".into()), DomainMatch::Suffix("x.example".into())],
        ips: vec!["1.2.3.4/32".into(), "1.2.3.4/32".into()],
        ..split(SplitMode::Include)
    };
    let want = json!([{
        "domain": ["x.example"],
        "domain_suffix": ["x.example"],
        "ip_cidr": ["1.2.3.4/32", "1.2.3.4/32"],
    }]);
    let (_, proxy) = build_user_rule_sets(&s).unwrap();
    assert_eq!(proxy["rules"], want);

    // Inline (no user rule-sets): same single object on the route and in the DNS rules.
    let cfg = build_config(&trojan(), &s, &opts(ConnectMode::Tun)).unwrap();
    let rules = route_rules(&cfg);
    assert!(rules.contains(&json!({
        "domain": ["x.example"],
        "domain_suffix": ["x.example"],
        "ip_cidr": ["1.2.3.4/32", "1.2.3.4/32"],
        "outbound": "proxy",
    })));
    let dns = cfg["dns"]["rules"].as_array().unwrap();
    assert!(dns.contains(&json!({
        "domain": ["x.example"],
        "domain_suffix": ["x.example"],
        "action": "route",
        "server": "remote",
    })));
}

/// Order when `user_rule_set_paths` is set. Hand-written sets name the same host so the overlap is
/// real; the builder never reads the files.
#[test]
fn user_rule_set_route_and_dns_order() {
    let both = json!({"version": 3, "rules": [{"domain": ["shared.test"]}]});
    let sets = UserSets::new("order", &both, &both);

    for (profile, base) in [(trojan(), opts(ConnectMode::Tun)), (tor(), tcp_only_opts())] {
        let udp = profile.supports_udp();
        for mode in MODES {
            let mut o = base.clone();
            o.user_rule_set_paths = Some(sets.paths());
            let cfg = build_config(&profile, &full(mode), &o).unwrap();
            let tag = format!("order-{}-{mode:?}", profile.name);
            check_refs(&tag, &cfg);
            singbox_check(&tag, &cfg);

            let rules = route_rules(&cfg);
            // With user rule-sets, the inline app/IP/domain rules are replaced by the sets.
            assert!(!rules.iter().any(|r| r.get("process_path").is_some() || r.get("process_name").is_some()));

            let direct = pos(rules, |r| r["rule_set"] == json!(["user-direct"]), "user-direct rule");
            let proxy = pos(rules, |r| r["rule_set"] == json!(["user-proxy"]) && r["outbound"] == "proxy", "user-proxy rule");
            assert_eq!(rules[direct]["outbound"], "direct");
            // sing-box uses first match: user-direct precedes user-proxy, so direct wins on overlap.
            assert!(direct < proxy, "{tag}: user-direct must precede user-proxy");
            // The fixed private rule follows the user rules (ADR 0005), so a listed private CIDR wins.
            assert!(pos(rules, |r| r["ip_is_private"] == true, "private rule") > proxy, "{tag}");

            // Reject for user-proxy UDP only when the profile has no UDP (`!udp_proxy`), in every mode.
            let reject = rules.iter().position(|r| r["rule_set"] == json!(["user-proxy"]) && r["action"] == "reject");
            if udp {
                assert_eq!(reject, None, "{tag}: no user-proxy UDP reject when UDP is proxied");
            } else {
                assert_eq!(reject, Some(direct + 1), "{tag}: UDP reject sits between the two user rules");
                assert_eq!(rules[direct + 1]["network"], "udp");
                assert_eq!(proxy, direct + 2);
            }

            // Final UDP reject: only when !udp_proxy and mode is Off or Exclude.
            let final_reject = rules.contains(&json!({"network": "udp", "action": "reject"}));
            assert_eq!(final_reject, !udp && matches!(mode, SplitMode::Off | SplitMode::Exclude), "{tag}");

            // DNS: user-direct resolves local, user-proxy resolves remote, direct first.
            let dns = cfg["dns"]["rules"].as_array().unwrap();
            let dd = pos(dns, |r| r["rule_set"] == json!(["user-direct"]), "dns user-direct rule");
            let dp = pos(dns, |r| r["rule_set"] == json!(["user-proxy"]), "dns user-proxy rule");
            assert!(dd < dp, "{tag}: DNS user-direct must precede user-proxy");
            assert_eq!(dns[dd]["server"], "local");
            assert_eq!(dns[dp]["server"], "remote");
            assert!(!dns.iter().any(|r| r.get("process_path").is_some()));

            let (route_final, dns_final) = match mode {
                SplitMode::Off => ("proxy", "remote"),
                SplitMode::Include => ("direct", "local"),
                SplitMode::Exclude => ("proxy", "remote"),
            };
            assert_eq!(cfg["route"]["final"], route_final, "{tag}");
            assert_eq!(cfg["dns"]["final"], dns_final, "{tag}");
        }
    }
}

/// `final` for both route and DNS, with inline rules too.
#[test]
fn route_and_dns_finals_follow_mode() {
    for mode in MODES {
        let cfg = build_config(&trojan(), &full(mode), &opts(ConnectMode::Tun)).unwrap();
        let (route_final, dns_final) = match mode {
            SplitMode::Off => ("proxy", "remote"),
            SplitMode::Include => ("direct", "local"),
            SplitMode::Exclude => ("proxy", "remote"),
        };
        assert_eq!(cfg["route"]["final"], route_final, "{mode:?}");
        assert_eq!(cfg["dns"]["final"], dns_final, "{mode:?}");
    }
}

/// Without user rule-sets, matchers are inline with the mode's outbound. Off has none.
#[test]
fn inline_rules_for_each_mode() {
    for mode in MODES {
        let s = full(mode);
        let cfg = build_config(&trojan(), &s, &opts(ConnectMode::Tun)).unwrap();
        let rules = route_rules(&cfg);
        let geo_sets = json!([
            {"type": "remote", "tag": "geoip-ir", "format": "binary",
             "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs", "download_detour": "proxy"},
            {"type": "remote", "tag": "geosite-ir", "format": "binary",
             "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs", "download_detour": "proxy"},
        ]);
        let outbound = match mode {
            SplitMode::Off => None,
            SplitMode::Include => Some("proxy"),
            SplitMode::Exclude => Some("direct"),
        };
        let dns_server = match mode {
            SplitMode::Off => None,
            SplitMode::Include => Some("remote"),
            SplitMode::Exclude => Some("local"),
        };

        assert!(!rules.iter().any(|r| r.get("rule_set").is_some_and(|v| v.to_string().contains("user-"))));
        let Some(out) = outbound else {
            assert!(!rules.iter().any(|r| r.get("process_path").is_some() || r.get("domain_suffix").is_some()));
            assert!(cfg["route"].get("rule_set").is_none());
            continue;
        };
        let want = [
            json!({"process_path": [PATH], "outbound": out}),
            json!({"process_name": ["curl.exe"], "outbound": out}),
            json!({"domain": ["local.test"], "domain_suffix": ["example.com"], "domain_keyword": ["tracker"],
                   "domain_regex": [r"^ads\."], "ip_cidr": ["10.0.0.0/8"], "outbound": out}),
            json!({"rule_set": ["geoip-ir", "geosite-ir"], "outbound": out}),
        ];
        for w in &want {
            assert!(rules.contains(w), "{mode:?}: missing {w}");
        }
        assert_eq!(cfg["route"]["rule_set"], geo_sets, "{mode:?}");

        let dns = cfg["dns"]["rules"].as_array().unwrap();
        let dns_want = [
            json!({"process_path": [PATH], "action": "route", "server": dns_server.unwrap()}),
            json!({"process_name": ["curl.exe"], "action": "route", "server": dns_server.unwrap()}),
            json!({"domain": ["local.test"], "domain_suffix": ["example.com"], "domain_keyword": ["tracker"],
                   "domain_regex": [r"^ads\."], "action": "route", "server": dns_server.unwrap()}),
            json!({"rule_set": ["geosite-ir"], "action": "route", "server": dns_server.unwrap()}),
        ];
        for w in &dns_want {
            assert!(dns.contains(w), "{mode:?}: missing DNS rule {w}");
        }
        singbox_check(&format!("inline-{mode:?}"), &cfg);
    }
}

/// `build_group_config` (urltest over several nodes) carries the same split as `build_config`.
#[test]
fn group_config_carries_same_split_rules() {
    let a = trojan();
    let mut b = trojan();
    b.name = "second".into();
    for mode in MODES {
        for user in [false, true] {
            let s = full(mode);
            let sets = user.then(|| UserSets::for_split(&format!("group-{mode:?}"), &s));
            let mut o = opts(ConnectMode::Tun);
            o.user_rule_set_paths = sets.as_ref().map(UserSets::paths);
            let tag = format!("group-{mode:?}-user{user}");

            let single = build_config(&a, &s, &o).unwrap();
            let group = build_group_config(&[&a, &b], &s, &o).unwrap();
            check_refs(&tag, &group);
            singbox_check(&tag, &group);

            assert_eq!(group["route"]["rules"], single["route"]["rules"], "{tag}");
            assert_eq!(group["route"]["rule_set"], single["route"]["rule_set"], "{tag}");
            assert_eq!(group["route"]["final"], single["route"]["final"], "{tag}");
            assert_eq!(group["dns"]["rules"], single["dns"]["rules"], "{tag}");
            assert_eq!(group["dns"]["final"], single["dns"]["final"], "{tag}");

            // One profile falls back to build_config.
            assert_eq!(build_group_config(&[&a], &s, &o).unwrap(), single, "{tag}");
        }
    }
}

/// `build_urltest_config` takes no `SplitTunnel`: it is a delay-probe config with no split rules.
/// This pins that behaviour; the probe must not route through the user's split.
#[test]
fn urltest_probe_config_has_no_split_rules() {
    let a = trojan();
    let cfg = build_urltest_config(&[("a", &a)], 9090, "secret", r"C:\ProgramData\xsecure\probe.log").unwrap();
    assert_eq!(cfg["route"], json!({"final": "direct", "default_domain_resolver": "local"}));
    assert!(cfg["dns"].get("rules").is_none());
    assert!(cfg["route"].get("rule_set").is_none());
}

/// Every mode x every matcher type builds; `sing-box check` runs when `XSECURE_SINGBOX` is set.
/// The user rule-set variant is built for every case but checked only for the combined matchers.
#[test]
fn every_mode_and_matcher_builds_and_checks() {
    for mode in MODES {
        for (name, case) in matcher_cases() {
            let s = SplitTunnel { mode, ..case };
            let tag = format!("matrix-{name}-{mode:?}");
            let cfg = build_config(&trojan(), &s, &opts(ConnectMode::Tun)).unwrap_or_else(|e| panic!("{tag}: {e}"));
            check_refs(&tag, &cfg);
            singbox_check(&tag, &cfg);

            let sets = UserSets::for_split(&tag, &s);
            let mut o = opts(ConnectMode::Tun);
            o.user_rule_set_paths = Some(sets.paths());
            let ucfg = build_config(&trojan(), &s, &o).unwrap_or_else(|e| panic!("{tag} user: {e}"));
            check_refs(&format!("{tag}-user"), &ucfg);
        }

        let s = full(mode);
        let tag = format!("matrix-combined-{mode:?}");
        let sets = UserSets::for_split(&tag, &s);
        let mut o = opts(ConnectMode::Tun);
        o.user_rule_set_paths = Some(sets.paths());
        let cfg = build_config(&trojan(), &s, &o).unwrap();
        check_refs(&tag, &cfg);
        singbox_check(&tag, &cfg);
    }
}

/// Inline rules (no user rule-sets): proxy-server direct rules, then user rules and geo rule-sets,
/// then `ip_is_private -> direct`, then the UDP reject, then `final`.
#[test]
fn private_rule_follows_server_and_user_rules() {
    for mode in MODES {
        let cfg = build_config(&trojan(), &full(mode), &opts(ConnectMode::Tun)).unwrap();
        let tag = format!("private-order-{mode:?}");
        check_refs(&tag, &cfg);
        let rules = route_rules(&cfg);
        let private = pos(rules, |r| r["ip_is_private"] == true, "private rule");
        assert_eq!(rules[private]["outbound"], "direct", "{tag}");
        // The proxy server host stays first so the proxy never loops.
        let server = pos(rules, |r| r["domain"] == json!(["tj.example.org"]), "server direct rule");
        assert_eq!(rules[server]["outbound"], "direct", "{tag}");
        assert!(server < private, "{tag}");
        if mode != SplitMode::Off {
            let outbound = if mode == SplitMode::Include { "proxy" } else { "direct" };
            let inline = pos(rules, |r| r["ip_cidr"].is_array() && r["outbound"] == outbound, "inline ip rule");
            let geo = pos(rules, |r| r["rule_set"] == json!(["geoip-ir", "geosite-ir"]), "geo rule");
            assert!(server < inline && inline < private, "{tag}");
            assert!(geo < private, "{tag}");
        }
        // The final UDP reject stays after the private rule, so LAN UDP is not rejected.
        if let Some(reject) = rules.iter().position(|r| *r == json!({"network": "udp", "action": "reject"})) {
            assert!(private < reject, "{tag}");
        }
    }
}

/// Starts nothing: `sing-box check` on an Include config that proxies a listed private CIDR.
#[test]
fn include_with_listed_private_cidr_passes_sing_box_check() {
    let s = SplitTunnel {
        ips: vec!["10.0.0.0/8".into(), "192.168.50.0/24".into()],
        ..split(SplitMode::Include)
    };
    let cfg = build_config(&trojan(), &s, &opts(ConnectMode::Tun)).unwrap();
    check_refs("include-private-cidr", &cfg);
    singbox_check("include-private-cidr", &cfg);
}
