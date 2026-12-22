// SPDX-License-Identifier: GPL-2.0-or-later

//! Split-tunnel host matching and input validation (ADR 0005). Pins current behavior.
//! Cases that look like real bugs are kept and marked `#[ignore = "bug: ..."]`.

use serde_json::Value;
use xsecure_core::*;

fn split(mode: SplitMode) -> SplitTunnel {
    SplitTunnel { mode, apps: vec![], ips: vec![], domains: vec![], geoip: vec![], geosite: vec![], app_routes: vec![], rule_groups: Default::default(), groups: vec![] }
}

fn one(d: DomainMatch) -> SplitTunnel {
    SplitTunnel { domains: vec![d], ..split(SplitMode::Include) }
}

fn rm(outbound: &str, rule: Option<&str>) -> RouteMatch {
    RouteMatch { outbound: outbound.into(), rule: rule.map(Into::into), group: None }
}

fn check(cases: Vec<(&str, SplitTunnel, &str, RouteMatch)>) {
    for (what, s, host, want) in cases {
        assert_eq!(match_host(&s, host), want, "{what}: host {host:?}");
    }
}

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

fn trojan() -> Profile {
    let tls = Security::Tls {
        sni: Some("example.com".into()),
        alpn: vec!["h2".into()],
        fingerprint: Some("chrome".into()),
        insecure: false,
    };
    Profile {
        name: "n".into(),
        server: "tj.example.org".into(),
        port: 443,
        protocol: Protocol::Trojan {
            password: "pw".into(),
            security: tls,
            transport: Transport::Grpc { service_name: "svc".into() },
            mux: false,
            fragment: None,
        },
    }
}

fn build(s: &SplitTunnel) -> Value {
    build_config(&trojan(), s, &opts()).unwrap_or_else(|e| panic!("build failed: {e}"))
}

// ---- 1. Precedence -------------------------------------------------------------------------

#[test]
fn precedence_ip_is_checked_before_domains() {
    // An IP hit is reported even when a domain keyword also matches the same literal.
    let s = SplitTunnel {
        ips: vec!["10.0.0.0/8".into()],
        domains: vec![DomainMatch::Keyword("10".into())],
        ..split(SplitMode::Exclude)
    };
    check(vec![("ip before domain", s, "10.1.2.3", rm("direct", Some("ip:10.0.0.0/8")))]);
}

#[test]
fn precedence_domains_first_hit_in_list_order() {
    let dom = |d: Vec<DomainMatch>| SplitTunnel { domains: d, ..split(SplitMode::Include) };
    check(vec![
        // Keyword listed first wins even though the Exact entry also matches.
        (
            "keyword listed first",
            dom(vec![DomainMatch::Keyword("example".into()), DomainMatch::Exact("www.example.com".into())]),
            "www.example.com",
            rm("proxy", Some("keyword:example")),
        ),
        // Exact listed first wins over a later keyword.
        (
            "exact listed first",
            dom(vec![DomainMatch::Exact("www.example.com".into()), DomainMatch::Keyword("example".into())]),
            "www.example.com",
            rm("proxy", Some("exact:www.example.com")),
        ),
        // Suffix listed first wins over a later exact on the same host.
        (
            "suffix listed first",
            dom(vec![DomainMatch::Suffix("example.com".into()), DomainMatch::Exact("a.example.com".into())]),
            "a.example.com",
            rm("proxy", Some("suffix:example.com")),
        ),
        // Keyword listed before suffix wins.
        (
            "keyword before suffix",
            dom(vec![DomainMatch::Keyword("ample".into()), DomainMatch::Suffix("example.com".into())]),
            "www.example.com",
            rm("proxy", Some("keyword:ample")),
        ),
    ]);
}

#[test]
fn precedence_regex_is_evaluated_in_list_order() {
    // Regexes take part in list order like the other kinds: the first hit wins.
    let dom = |d: Vec<DomainMatch>| SplitTunnel { domains: d, ..split(SplitMode::Include) };
    check(vec![
        (
            "regex first, later suffix also hits",
            dom(vec![DomainMatch::Regex("^ads".into()), DomainMatch::Suffix("example.com".into())]),
            "ads.example.com",
            rm("proxy", Some("regex:^ads")),
        ),
        (
            "regex first misses, later keyword hits",
            dom(vec![DomainMatch::Regex("^zzz".into()), DomainMatch::Keyword("ads".into())]),
            "ads.x.com",
            rm("proxy", Some("keyword:ads")),
        ),
        ("regex hit", dom(vec![DomainMatch::Regex("^ads".into())]), "ads.x.com", rm("proxy", Some("regex:^ads"))),
        // A miss falls through to the mode default, not "unknown".
        ("regex miss falls to default", dom(vec![DomainMatch::Regex("^ads".into())]), "example.com", rm("direct", None)),
        // Several matching regexes: the first one in list order is reported.
        (
            "first matching regex reported",
            dom(vec![DomainMatch::Regex("^a".into()), DomainMatch::Regex("b$".into())]),
            "ab",
            rm("proxy", Some("regex:^a")),
        ),
    ]);
}

// ---- 2. Include vs Exclude overlap ---------------------------------------------------------

#[test]
fn include_and_exclude_with_same_lists_are_opposite() {
    let lists = |mode| SplitTunnel {
        ips: vec!["203.0.113.0/24".into()],
        domains: vec![DomainMatch::Suffix("example.com".into())],
        ..split(mode)
    };
    // Same host hits the same list: Include -> proxy, Exclude -> direct, same rule label.
    for (host, rule) in [("203.0.113.9", "ip:203.0.113.0/24"), ("www.example.com", "suffix:example.com")] {
        assert_eq!(match_host(&lists(SplitMode::Include), host), rm("proxy", Some(rule)), "{host}");
        assert_eq!(match_host(&lists(SplitMode::Exclude), host), rm("direct", Some(rule)), "{host}");
    }
    // Miss: Include falls to direct, Exclude falls to proxy.
    for host in ["198.51.100.1", "example.org"] {
        assert_eq!(match_host(&lists(SplitMode::Include), host), rm("direct", None), "{host}");
        assert_eq!(match_host(&lists(SplitMode::Exclude), host), rm("proxy", None), "{host}");
    }
    // Off always returns proxy, even with matching lists, regexes and geo set.
    let off = SplitTunnel {
        domains: vec![DomainMatch::Regex("x".into())],
        geoip: vec!["ir".into()],
        ..lists(SplitMode::Off)
    };
    assert_eq!(match_host(&off, "www.example.com"), rm("proxy", None));
    assert_eq!(match_host(&off, "x"), rm("proxy", None));
    assert_eq!(match_host(&off, "203.0.113.9"), rm("proxy", None));
}

// ---- 3. IP / CIDR --------------------------------------------------------------------------

#[test]
fn ip_cidr_table_in_exclude_mode() {
    // (host, cidr, expected match). Matched -> direct with "ip:<cidr>"; otherwise proxy.
    let cases = [
        // v4 /32, /24, /0, /8
        ("10.1.2.3", "10.1.2.3/32", true),
        ("10.1.2.4", "10.1.2.3/32", false),
        ("10.1.2.200", "10.1.2.0/24", true),
        ("10.1.3.1", "10.1.2.0/24", false),
        ("8.8.8.8", "0.0.0.0/0", true),
        ("10.9.9.9", "10.0.0.0/8", true),
        ("11.0.0.1", "10.0.0.0/8", false),
        // v6 /128, /64, /0
        ("2001:db8::1", "2001:db8::1/128", true),
        ("2001:db8::2", "2001:db8::1/128", false),
        ("2001:db8:0:1::5", "2001:db8:0:1::/64", true),
        ("2001:db8:0:2::5", "2001:db8:0:1::/64", false),
        ("2a00::1", "::/0", true),
        // Bare IP without prefix is /32 (v4) or /128 (v6).
        ("192.0.2.7", "192.0.2.7", true),
        ("192.0.2.8", "192.0.2.7", false),
        ("2001:db8::1", "2001:db8::1", true),
        // Address family mismatch never matches.
        ("1.2.3.4", "::/0", false),
        ("2001:db8::1", "0.0.0.0/0", false),
        // Host bits set: the CIDR is masked, so 10.1.2.3/8 behaves as 10.0.0.0/8.
        ("10.9.9.9", "10.1.2.3/8", true),
        // IPv4-mapped literal is parsed as v6; a v4 CIDR does not match it.
        ("::ffff:1.2.3.4", "1.2.3.4/32", false),
        // ...but a v6 CIDR covering the mapped range does.
        ("::ffff:1.2.3.4", "::ffff:0:0/96", true),
    ];
    for (host, cidr, want) in cases {
        let s = SplitTunnel { ips: vec![cidr.into()], ..split(SplitMode::Exclude) };
        let got = match_host(&s, host);
        if want {
            let label = format!("ip:{cidr}");
            assert_eq!(got, rm("direct", Some(label.as_str())), "{host} in {cidr}");
        } else if host.starts_with("10.") {
            // Private and unmatched: the fixed private rule sends it direct (after user rules).
            assert_eq!(got, rm("direct", Some("private")), "{host} not in {cidr}");
        } else {
            assert_eq!(got, rm("proxy", None), "{host} not in {cidr}");
        }
    }
}

#[test]
fn invalid_cidr_is_ignored_by_match_host_but_rejected_by_validation() {
    // A bad entry matches nothing. ::1 is loopback, so after the entry is ignored it is `private`
    // (direct), not the Exclude default (proxy). 1.2.3.4 is public and stays on the default.
    let proxy = rm("proxy", None);
    let private = rm("direct", Some("private"));
    for (bad, host, want) in [
        ("not-an-ip", "1.2.3.4", proxy.clone()),
        ("1.2.3.4/33", "1.2.3.4", proxy.clone()),
        ("::1/129", "::1", private),
        ("1.2.3.4/", "1.2.3.4", proxy.clone()),
        ("1.2.3.4/8/8", "1.2.3.4", proxy),
    ] {
        let s = SplitTunnel { ips: vec![bad.into()], ..split(SplitMode::Exclude) };
        assert_eq!(match_host(&s, host), want, "{bad}");
        assert!(matches!(validate_split(&s), Err(BuildError::BadIp(_))), "{bad}");
    }
}

#[test]
fn private_ip_literals_mirror_sing_box_ip_is_private() {
    // Private set per split_tunnel::is_private_ip. 100.64/10 and 0.0.0.0/8 are not private.
    let private = [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "::1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "febf::1",
        "::ffff:10.1.2.3",
        "[fd00::5]:443",
    ];
    let public = ["8.8.8.8", "172.32.0.1", "100.64.0.1", "0.0.0.1", "2001:db8::1", "fec0::1", "example.com"];
    let exclude = split(SplitMode::Exclude);
    for h in private {
        assert_eq!(match_host(&exclude, h), rm("direct", Some("private")), "{h}");
        // Include default is direct too, so the rule label is what tells private apart.
        assert_eq!(match_host(&split(SplitMode::Include), h), rm("direct", Some("private")), "{h}");
        // Off: the fixed rule still applies.
        assert_eq!(match_host(&split(SplitMode::Off), h), rm("direct", Some("private")), "{h}");
    }
    for h in public {
        assert_eq!(match_host(&exclude, h), rm("proxy", None), "{h}");
        assert_eq!(match_host(&split(SplitMode::Include), h), rm("direct", None), "{h}");
    }
}

#[test]
fn listed_private_cidr_beats_the_private_rule() {
    // Include: the listed range goes through the proxy; unlisted LAN stays direct.
    let inc = SplitTunnel { ips: vec!["10.0.0.0/8".into()], ..split(SplitMode::Include) };
    assert_eq!(match_host(&inc, "10.1.2.3"), rm("proxy", Some("ip:10.0.0.0/8")));
    assert_eq!(match_host(&inc, "192.168.1.5"), rm("direct", Some("private")));
    // Exclude: the listed range is direct by the user rule; unlisted LAN is direct by the private rule.
    let exc = SplitTunnel { ips: vec!["10.0.0.0/8".into()], ..split(SplitMode::Exclude) };
    assert_eq!(match_host(&exc, "10.1.2.3"), rm("direct", Some("ip:10.0.0.0/8")));
    assert_eq!(match_host(&exc, "192.168.1.5"), rm("direct", Some("private")));
}

#[test]
fn validation_accepts_edge_cidrs() {
    // Validation does not reject host bits set, and accepts /0 and v4-mapped literals.
    for ok in ["0.0.0.0/0", "10.1.2.3/8", "1.2.3.4", "1.2.3.4/32", "::/0", "::1/128", "::ffff:1.2.3.4"] {
        let s = SplitTunnel { ips: vec![ok.into()], ..split(SplitMode::Include) };
        assert!(validate_split(&s).is_ok(), "{ok}");
    }
}

// ---- 4. Domain edge cases ------------------------------------------------------------------

#[test]
fn domain_normalization_table() {
    check(vec![
        // Suffix "ir": label boundary, not raw string suffix.
        ("suffix matches subdomain", one(DomainMatch::Suffix("ir".into())), "a.ir", rm("proxy", Some("suffix:ir"))),
        ("suffix matches bare name", one(DomainMatch::Suffix("ir".into())), "ir", rm("proxy", Some("suffix:ir"))),
        ("suffix not inside label", one(DomainMatch::Suffix("ir".into())), "notir", rm("direct", None)),
        ("suffix not inside label, sub", one(DomainMatch::Suffix("ir".into())), "a.notir", rm("direct", None)),
        // Leading dot and uppercase in the list are normalized; the label keeps the original text.
        ("suffix leading dot", one(DomainMatch::Suffix(".ir".into())), "a.ir", rm("proxy", Some("suffix:.ir"))),
        ("suffix uppercase list", one(DomainMatch::Suffix("IR".into())), "A.Ir.", rm("proxy", Some("suffix:IR"))),
        ("suffix trailing dot in list", one(DomainMatch::Suffix("ir.".into())), "a.ir", rm("proxy", Some("suffix:ir."))),
        // Exact does not cover subdomains; trailing dot on the host is ignored.
        ("exact not subdomain", one(DomainMatch::Exact("example.com".into())), "www.example.com", rm("direct", None)),
        ("exact trailing dot", one(DomainMatch::Exact("example.com".into())), "example.com.", rm("proxy", Some("exact:example.com"))),
        ("exact uppercase list", one(DomainMatch::Exact("Example.COM".into())), "example.com", rm("proxy", Some("exact:Example.COM"))),
        // Keyword is a plain substring.
        ("keyword substring", one(DomainMatch::Keyword("track".into())), "mytracker.net", rm("proxy", Some("keyword:track"))),
        // Empty or whitespace-only entries never match anything.
        ("empty keyword", one(DomainMatch::Keyword(String::new())), "x.com", rm("direct", None)),
        ("blank keyword", one(DomainMatch::Keyword("  ".into())), "x.com", rm("direct", None)),
        ("empty suffix", one(DomainMatch::Suffix(String::new())), "x.com", rm("direct", None)),
        ("dot-only suffix", one(DomainMatch::Suffix(".".into())), "x.com", rm("direct", None)),
        ("empty exact", one(DomainMatch::Exact(String::new())), "x.com", rm("direct", None)),
        // Port is stripped for host:port, and only when the port is numeric.
        ("host with port", one(DomainMatch::Exact("example.com".into())), "example.com:443", rm("proxy", Some("exact:example.com"))),
        ("uppercase host with port", one(DomainMatch::Exact("example.com".into())), "EXAMPLE.COM:80", rm("proxy", Some("exact:example.com"))),
        ("non-numeric port kept", one(DomainMatch::Exact("example.com".into())), "example.com:abc", rm("direct", None)),
        // An IP literal is also compared as text against domain entries.
        ("ip literal with port vs exact", one(DomainMatch::Exact("1.2.3.4".into())), "1.2.3.4:443", rm("proxy", Some("exact:1.2.3.4"))),
        // Punycode matches punycode; there is no IDNA conversion, so Unicode does not match punycode.
        (
            "punycode suffix",
            one(DomainMatch::Suffix("xn--bcher-kva.example".into())),
            "shop.xn--bcher-kva.example",
            rm("proxy", Some("suffix:xn--bcher-kva.example")),
        ),
        (
            "unicode host vs punycode rule",
            one(DomainMatch::Suffix("xn--bcher-kva.example".into())),
            "shop.b\u{fc}cher.example",
            rm("direct", None),
        ),
        (
            "unicode exact vs unicode rule",
            one(DomainMatch::Exact("b\u{fc}cher.example".into())),
            "b\u{fc}cher.example",
            rm("proxy", Some("exact:b\u{fc}cher.example")),
        ),
        // Empty host and port-only host skip domain matching and use the mode default.
        ("empty host", one(DomainMatch::Suffix("ir".into())), "", rm("direct", None)),
        ("port-only host", one(DomainMatch::Suffix("ir".into())), ":443", rm("direct", None)),
        (
            "empty host in exclude",
            SplitTunnel { domains: vec![DomainMatch::Suffix("ir".into())], ..split(SplitMode::Exclude) },
            "",
            rm("proxy", None),
        ),
    ]);
}

// ---- 5. Geo -------------------------------------------------------------------------------

#[test]
fn geo_lists_make_unlisted_hosts_unknown() {
    let geoip = SplitTunnel {
        geoip: vec!["ir".into()],
        domains: vec![DomainMatch::Suffix("youtube.com".into())],
        ..split(SplitMode::Include)
    };
    check(vec![
        // Any geo list set: a host with no earlier hit becomes "unknown" with the geo names.
        ("geoip unmatched", geoip.clone(), "example.com", rm("unknown", Some("geoip:ir"))),
        (
            "geosite unmatched",
            SplitTunnel { geosite: vec!["category-ads-all".into()], ..split(SplitMode::Include) },
            "example.com",
            rm("unknown", Some("geosite:category-ads-all")),
        ),
        // Label lists geoip entries first, then geosite.
        (
            "geoip then geosite label",
            SplitTunnel { geoip: vec!["ir".into()], geosite: vec!["category-ads-all".into()], ..split(SplitMode::Include) },
            "example.com",
            rm("unknown", Some("geoip:ir,geosite:category-ads-all")),
        ),
        // A domain hit is decided before geo is consulted.
        ("domain hit beats geo", geoip.clone(), "www.youtube.com", rm("proxy", Some("suffix:youtube.com"))),
        // An unmatched IP literal is also "unknown" when geo is set.
        (
            "unmatched ip is unknown",
            SplitTunnel { ips: vec!["10.0.0.0/8".into()], geoip: vec!["ir".into()], ..split(SplitMode::Include) },
            "8.8.8.8",
            rm("unknown", Some("geoip:ir")),
        ),
        // Off returns proxy before geo is looked at.
        ("off ignores geo", SplitTunnel { mode: SplitMode::Off, ..geoip }, "example.com", rm("proxy", None)),
    ]);
}

#[test]
fn private_geoip_is_dropped_by_validation_and_build() {
    // "private" is handled by the fixed ip_is_private rule, so it adds no geo rule-set.
    let s = SplitTunnel { geoip: vec!["private".into()], ..split(SplitMode::Include) };
    assert!(validate_split(&s).is_ok());
    let cfg = build(&s);
    assert!(cfg["route"]["rule_set"].is_null(), "no rule-set expected: {}", cfg["route"]);
    assert!(!cfg.to_string().contains("geoip-private"));
}

#[test]
fn valid_geo_accepts_negation_and_category_markers() {
    for g in ["!ir", "@ads", "!", "@", "category-ads-all", "ir-2", "a@b!c"] {
        let s = SplitTunnel { geosite: vec![g.into()], ..split(SplitMode::Include) };
        assert!(validate_split(&s).is_ok(), "geosite {g:?}");
        let s = SplitTunnel { geoip: vec![g.into()], ..split(SplitMode::Include) };
        assert!(validate_split(&s).is_ok(), "geoip {g:?}");
    }
    // Uppercase and space are covered in tests/singbox.rs; these are the other rejected classes.
    for g in ["ir.cn", "ir_x", "ir\t", "ir\u{e9}", "PRIVATE"] {
        let s = SplitTunnel { geoip: vec![g.into()], ..split(SplitMode::Include) };
        assert!(matches!(validate_split(&s), Err(BuildError::BadGeoName(_))), "geoip {g:?}");
    }
}

// ---- 6. Duplicates and overlap --------------------------------------------------------------

#[test]
fn validation_does_not_dedupe_duplicate_matchers() {
    let s = SplitTunnel {
        ips: vec!["10.0.0.0/8".into(); 2],
        domains: vec![
            DomainMatch::Exact("example.com".into()),
            DomainMatch::Suffix("example.com".into()),
            DomainMatch::Exact("example.com".into()),
        ],
        ..split(SplitMode::Exclude)
    };
    assert!(validate_split(&s).is_ok());
    // Exclude: the active set is the first element.
    let (active, _) = build_user_rule_sets(&s).unwrap_or_else(|e| panic!("rule sets: {e}"));
    let addr = &active["rules"][0];
    assert_eq!(addr["ip_cidr"].as_array().map(Vec::len), Some(2));
    assert_eq!(addr["domain"].as_array().map(Vec::len), Some(2));
    assert_eq!(addr["domain_suffix"].as_array().map(Vec::len), Some(1));
}

#[test]
fn same_domain_as_exact_and_suffix_first_listed_wins() {
    let suffix_first = SplitTunnel {
        domains: vec![DomainMatch::Suffix("example.com".into()), DomainMatch::Exact("example.com".into())],
        ..split(SplitMode::Include)
    };
    let exact_first = SplitTunnel {
        domains: vec![DomainMatch::Exact("example.com".into()), DomainMatch::Suffix("example.com".into())],
        ..split(SplitMode::Include)
    };
    check(vec![
        ("suffix listed first", suffix_first, "example.com", rm("proxy", Some("suffix:example.com"))),
        ("exact listed first", exact_first, "example.com", rm("proxy", Some("exact:example.com"))),
    ]);
}

#[test]
fn duplicate_geosite_is_deduped_at_build_not_validation() {
    let s = SplitTunnel { geosite: vec!["ir".into(), "ir".into()], ..split(SplitMode::Include) };
    assert!(validate_split(&s).is_ok());
    let cfg = build(&s);
    let sets = cfg["route"]["rule_set"].as_array().expect("rule_set array");
    assert_eq!(sets.iter().filter(|r| r["tag"] == "geosite-ir").count(), 1);
}

// ---- 7. Regex -----------------------------------------------------------------------------

#[test]
fn invalid_regex_is_rejected_by_validation() {
    for pat in ["([unclosed", "*", "a{2,1}", "(?=a)"] {
        let s = one(DomainMatch::Regex(pat.into()));
        assert!(matches!(validate_split(&s), Err(BuildError::BadRegex(_))), "{pat}");
        assert!(build_user_rule_sets(&s).is_err(), "{pat}");
    }
}

#[test]
fn regex_length_limit_and_error_preview() {
    assert!(validate_split(&one(DomainMatch::Regex("a".repeat(1024)))).is_ok());
    let long = "a".repeat(1025);
    let err = validate_split(&one(DomainMatch::Regex(long.clone()))).expect_err("over 1024 chars");
    assert!(matches!(err, BuildError::BadRegex(_)));
    // The error never echoes the whole pattern.
    assert!(!err.to_string().contains(&long));
}

// ---- Known bugs (kept, ignored) -------------------------------------------------------------

#[test]
fn plus_prefix_cidr_is_not_matched_by_match_host() {
    let s = SplitTunnel { ips: vec!["10.0.0.0/+8".into()], ..split(SplitMode::Exclude) };
    assert!(matches!(validate_split(&s), Err(BuildError::BadIp(_))));
    // The entry is ignored, so 10.1.2.3 is unmatched and private: direct via the fixed rule.
    assert_eq!(match_host(&s, "10.1.2.3"), rm("direct", Some("private")));
}

#[test]
fn exact_with_leading_dot_is_rejected() {
    let s = one(DomainMatch::Exact(".example.com".into()));
    assert!(matches!(validate_split(&s), Err(BuildError::LeadingDotExact(_))));
    assert!(build_user_rule_sets(&s).is_err());
}

#[test]
fn suffix_with_leading_dot_is_accepted() {
    let s = one(DomainMatch::Suffix(".example.com".into()));
    assert!(validate_split(&s).is_ok());
    assert_eq!(match_host(&s, "www.example.com"), rm("proxy", Some("suffix:.example.com")));
}

#[test]
fn private_geoip_is_not_unknown_in_match_host() {
    let s = SplitTunnel { geoip: vec!["private".into()], ..split(SplitMode::Exclude) };
    assert_eq!(match_host(&s, "example.com"), rm("proxy", None));
}

#[test]
fn lan_ip_is_direct_in_exclude_mode() {
    let s = split(SplitMode::Exclude);
    assert_eq!(match_host(&s, "192.168.1.5"), rm("direct", Some("private")));
}
