// SPDX-License-Identifier: GPL-2.0-or-later

use std::net::Ipv4Addr;

use xsecure_ipquality::probes::behavioral::classify;
use xsecure_ipquality::probes::hygiene::{classify_ptr, parse_doh, parse_trace, reverse_name};
use xsecure_ipquality::net::http::Response;
use xsecure_ipquality::probes::network::summarize;
use xsecure_ipquality::profiles::{CapTrigger, Curve, PROBE_CLOUDFLARE, PROBE_GOOGLE};
use xsecure_ipquality::scorer::curve_score;
use xsecure_ipquality::*;

fn outcome(id: &str, verdict: Verdict) -> ProbeOutcome {
    ProbeOutcome {
        id: id.into(),
        verdict,
        status: None,
        detail: None,
    }
}

/// A fast, clean residential node with data for every built-in probe.
fn good() -> RawMetrics {
    RawMetrics {
        egress_ipv4: Some(Ipv4Addr::new(203, 0, 113, 7)),
        trace_country: Some("DE".into()),
        db_country: Some("DE".into()),
        ip_type: IpType::Residential,
        ptr_class: PtrClass::Residential,
        blocklist_hits: Some(Vec::new()),
        behavioral: builtin_probes().iter().map(|p| outcome(&p.id, Verdict::Pass)).collect(),
        network: Some(NetworkMetrics {
            attempts: 6,
            median_ms: Some(120.0),
            p95_ms: Some(180.0),
            jitter_ms: Some(5.0),
            throughput_mbps: Some(40.0),
            throughput_attempted: true,
            ..NetworkMetrics::default()
        }),
        ..RawMetrics::default()
    }
}

fn set(raw: &mut RawMetrics, id: &str, verdict: Verdict) {
    raw.behavioral.iter_mut().find(|o| o.id == id).unwrap().verdict = verdict;
}

#[test]
fn presets_are_valid_and_round_trip_as_json() {
    let presets = UseCaseProfile::presets();
    assert_eq!(presets.len(), 4);
    for p in presets {
        p.validate().unwrap();
        assert_eq!(UseCaseProfile::from_json(&p.to_json().unwrap()).unwrap(), p);
    }
}

#[test]
fn bad_profiles_are_rejected() {
    let mutate = |f: fn(&mut UseCaseProfile)| {
        let mut p = UseCaseProfile::balanced();
        f(&mut p);
        assert!(p.validate().is_err(), "{p:?}");
    };
    mutate(|p| p.weights.network = 0.31);
    mutate(|p| {
        p.weights.network = -0.1;
        p.weights.behavioral = 0.8;
    });
    mutate(|p| p.weights.hygiene = f64::NAN);
    mutate(|p| {
        p.thresholds.median_ms = Curve {
            best: 500.0,
            worst: 500.0,
        }
    });
    mutate(|p| p.probes.push("nope".into()));
    mutate(|p| p.caps[0].max_score = 101);
}

#[test]
fn sub_scores_are_normalized() {
    let c = Curve {
        best: 100.0,
        worst: 300.0,
    };
    assert_eq!(curve_score(50.0, c), 100.0);
    assert_eq!(curve_score(200.0, c), 50.0);
    assert_eq!(curve_score(900.0, c), 0.0);
    assert_eq!(curve_score(f64::NAN, c), 0.0);

    let r = rescore_with_profile(&good(), &UseCaseProfile::balanced());
    assert_eq!(r.final_score, 100);
    assert_eq!(r.tier, Tier::S);
    assert!(r.applied_caps.is_empty() && r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn tier_boundaries() {
    for (score, tier) in [
        (100, Tier::S),
        (85, Tier::S),
        (84, Tier::A),
        (70, Tier::A),
        (69, Tier::B),
        (50, Tier::B),
        (49, Tier::C),
        (0, Tier::C),
    ] {
        assert_eq!(Tier::from_score(score), tier, "{score}");
    }
}

#[test]
fn default_hard_caps_apply_after_averaging() {
    let p = UseCaseProfile::balanced();

    let mut raw = good();
    raw.blocklist_hits = Some(vec!["tor_exit".into()]);
    let r = rescore_with_profile(&raw, &p);
    assert_eq!((r.final_score, r.tier), (40, Tier::C));
    assert!(r.applied_caps[0].contains("tor_exit"));

    let mut raw = good();
    set(&mut raw, PROBE_GOOGLE, Verdict::Blocked);
    assert_eq!(rescore_with_profile(&raw, &p).final_score, 40);

    let mut raw = good();
    raw.network.as_mut().unwrap().failure_rate = 0.10;
    assert!(rescore_with_profile(&raw, &p).applied_caps.is_empty());
    raw.network.as_mut().unwrap().failure_rate = 0.17;
    assert_eq!(rescore_with_profile(&raw, &p).final_score, 45);
}

#[test]
fn caps_are_configurable() {
    let mut p = UseCaseProfile::balanced();
    p.caps = vec![xsecure_ipquality::profiles::CapRule {
        trigger: CapTrigger::GeoMismatch,
        max_score: 10,
    }];
    let mut raw = good();
    raw.blocklist_hits = Some(vec!["spamhaus_drop".into()]);
    raw.db_country = Some("US".into());
    assert_eq!(rescore_with_profile(&raw, &p).final_score, 10);
}

#[test]
fn rescoring_switches_between_all_presets() {
    let mut raw = good();
    raw.ip_type = IpType::Datacenter;
    set(&mut raw, PROBE_CLOUDFLARE, Verdict::Challenged);
    raw.network.as_mut().unwrap().median_ms = Some(320.0);

    let scores: Vec<(String, u8)> = UseCaseProfile::presets()
        .iter()
        .map(|p| {
            let r = rescore_with_profile(&raw, p);
            assert_eq!(r.raw_metrics, raw);
            (r.profile_used, r.final_score)
        })
        .collect();
    let score = |n: &str| scores.iter().find(|s| s.0 == n).unwrap().1;
    assert!(score("SensitiveAccounts") <= 60, "{scores:?}");
    assert!(score("SensitiveAccounts") < score("Balanced"), "{scores:?}");
    // Streaming scores neither Cloudflare nor much of the IP type.
    assert!(score("Streaming") > score("Balanced"), "{scores:?}");
    assert!(score("GamingRealtime") < score("Streaming"), "{scores:?}");
}

#[test]
fn missing_categories_renormalize_weights() {
    let mut raw = good();
    raw.ip_type = IpType::Unknown;
    raw.ptr_class = PtrClass::Unknown;
    raw.db_country = None;
    raw.blocklist_hits = None;
    let r = rescore_with_profile(&raw, &UseCaseProfile::balanced());
    assert_eq!(r.category_scores.ip_profile, None);
    assert_eq!(r.category_scores.hygiene, None);
    assert_eq!(r.final_score, 100);
    assert!(r.warnings.iter().any(|w| w.contains("ip_profile unavailable")));
}

#[test]
fn inconclusive_and_absent_probes_are_not_scored() {
    let mut raw = good();
    set(&mut raw, PROBE_CLOUDFLARE, Verdict::Failed);
    raw.behavioral.retain(|o| o.id != "youtube");
    let r = rescore_with_profile(&raw, &UseCaseProfile::balanced());
    assert_eq!(r.category_scores.behavioral, Some(100.0));
    assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
}

#[test]
fn dead_node_scores_zero() {
    let raw = RawMetrics {
        network: Some(summarize(&[None, None, None])),
        ..RawMetrics::default()
    };
    let r = rescore_with_profile(&raw, &UseCaseProfile::balanced());
    assert_eq!((r.final_score, r.tier), (0, Tier::C));
}

#[test]
fn latency_summary() {
    let ms = |v: u64| Some(std::time::Duration::from_millis(v));
    let m = summarize(&[ms(100), ms(110), ms(130), ms(400), None]);
    assert_eq!((m.attempts, m.failures), (5, 1));
    assert_eq!(m.median_ms, Some(120.0));
    assert_eq!(m.p95_ms, Some(400.0));
    assert_eq!(m.jitter_ms, Some(15.0));
    assert!((m.failure_rate - 0.2).abs() < 1e-9);
    assert_eq!(summarize(&[]).failure_rate, 0.0);
}

#[test]
fn cidr_prefix_matching() {
    let mut t = CidrTable::default();
    assert_eq!(t.add_list("a", "; comment\n198.51.100.0/24 ; SBL1\n203.0.113.5\n0.0.0.0/0\ngarbage\n1.2.3.4/33\n"), 2);
    assert_eq!(t.add_list("b", "# c\n198.51.0.0/16\n2001:db8::/32\n"), 2);
    let hits = |s: &str| t.matches(s.parse().unwrap());
    assert_eq!(hits("198.51.100.200"), ["a", "b"]);
    assert_eq!(hits("198.51.101.1"), ["b"]);
    assert_eq!(hits("203.0.113.5"), ["a"]);
    assert_eq!(hits("::ffff:203.0.113.5"), ["a"]);
    assert!(hits("203.0.113.6").is_empty());
    assert!(hits("8.8.8.8").is_empty());
    assert_eq!(hits("2001:db8:1::1"), ["b"]);
    assert!(hits("2001:db9::1").is_empty());
}

#[test]
fn ptr_and_asn_classification() {
    for (name, class) in [
        ("ec2-3-1-2-3.compute-1.amazonaws.com", PtrClass::Datacenter),
        ("static.1.2.3.4.clients.your-server.de", PtrClass::Datacenter),
        ("p5dd4.dip0.t-ipconnect.de", PtrClass::Residential),
        ("c-73-1-2-3.hsd1.ca.comcast.net.cable", PtrClass::Residential),
        ("host86-1.range86-1.btcentralplus.com", PtrClass::Residential),
        ("mail.example.org", PtrClass::Other),
    ] {
        assert_eq!(classify_ptr(name), class, "{name}");
    }
    let c = classify_ip;
    assert_eq!(c(Some(16509), None, PtrClass::Unknown), IpType::Datacenter);
    assert_eq!(c(Some(1), Some("Foo Hosting Ltd"), PtrClass::Unknown), IpType::Datacenter);
    assert_eq!(c(Some(3320), Some("Deutsche Telekom AG"), PtrClass::Residential), IpType::Residential);
    assert_eq!(c(Some(3320), Some("Deutsche Telekom AG"), PtrClass::Datacenter), IpType::Datacenter);
    assert_eq!(c(Some(2), Some("University of Somewhere"), PtrClass::Unknown), IpType::Business);
    assert_eq!(c(None, None, PtrClass::Missing), IpType::Unknown);
}

#[test]
fn hygiene_parsers() {
    let (ip, loc) = parse_trace("fl=1\nip=203.0.113.9\nts=1\nloc=nl\n");
    assert_eq!((ip, loc.as_deref()), (Some("203.0.113.9".parse().unwrap()), Some("NL")));
    assert_eq!(parse_trace("ip=1.2.3.4\nloc=T1\n").1, None);
    assert_eq!(parse_trace("2001:db8::1\n").0, Some("2001:db8::1".parse().unwrap()));
    assert_eq!(parse_trace("<html>").0, None);

    assert_eq!(reverse_name("1.2.3.4".parse().unwrap()), "4.3.2.1.in-addr.arpa");
    let v6 = reverse_name("2001:db8::1".parse().unwrap());
    assert!(v6.starts_with("1.0.0.0.") && v6.ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"), "{v6}");

    let found = br#"{"Status":0,"Answer":[{"type":12,"data":"One.Example.com."}]}"#;
    assert_eq!(parse_doh(found), PtrLookup::Found("one.example.com".into()));
    assert_eq!(parse_doh(br#"{"Status":3}"#), PtrLookup::Missing);
    assert_eq!(parse_doh(br#"{"Status":2}"#), PtrLookup::Unknown);
    assert_eq!(parse_doh(b"nope"), PtrLookup::Unknown);
}

#[test]
fn behavioral_classification() {
    let probes = builtin_probes();
    let spec = |id: &str| probes.iter().find(|p| p.id == id).unwrap();
    let response = |status: u16, headers: &[(&str, &str)], body: &str| Response {
        status,
        headers: headers.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
        body: body.as_bytes().to_vec(),
        ..Response::default()
    };
    let verdict = |id: &str, r: Response| classify(spec(id), &r).0;

    let sorry = response(302, &[("location", "https://www.google.com/sorry/index?x")], "");
    assert_eq!(verdict(PROBE_GOOGLE, sorry), Verdict::Blocked);
    assert_eq!(verdict(PROBE_GOOGLE, response(429, &[], "")), Verdict::Blocked);
    assert_eq!(verdict(PROBE_GOOGLE, response(200, &[], "results")), Verdict::Pass);

    let mitigated = response(403, &[("cf-mitigated", "challenge")], "");
    assert_eq!(verdict(PROBE_CLOUDFLARE, mitigated), Verdict::Challenged);
    let page = response(403, &[], "<div class=cf-turnstile>");
    assert_eq!(verdict(PROBE_CLOUDFLARE, page), Verdict::Challenged);
    // A login form with Turnstile on a normal page is not a challenge.
    assert_eq!(verdict(PROBE_CLOUDFLARE, response(200, &[], "cf-turnstile")), Verdict::Pass);
    assert_eq!(verdict(PROBE_CLOUDFLARE, response(403, &[], "no")), Verdict::Blocked);
    assert_eq!(verdict(PROBE_CLOUDFLARE, response(500, &[], "")), Verdict::Failed);
    assert_eq!(verdict("openai", response(200, &[], "unsupported_country")), Verdict::Blocked);
}

#[test]
fn absent_offline_files_degrade_gracefully() {
    let dir = std::env::temp_dir().join(format!("xsecure-ipq-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = OfflineDb::load(&dir);
    let info = db.lookup("8.8.8.8".parse().unwrap());
    assert_eq!(info, OfflineInfo::default());
    assert_eq!(db.warnings().len(), 5, "{:?}", db.warnings());
    assert!(needs_refresh(&dir, std::time::Duration::from_secs(3600)));

    // A corrupt database is reported, not fatal; a lone blocklist still works.
    std::fs::write(dir.join("dbip-asn-lite.mmdb"), b"junk").unwrap();
    std::fs::write(dir.join("tor_exit.txt"), "203.0.113.5\n").unwrap();
    let db = OfflineDb::load(&dir);
    let hits = db.lookup("203.0.113.5".parse().unwrap()).blocklist_hits.unwrap();
    assert_eq!(hits, ["tor_exit"]);
    assert!(db.warnings().iter().any(|w| w.contains("could not be read")));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn report_is_serializable() {
    let r = rescore_with_profile(&good(), &UseCaseProfile::streaming());
    let json = serde_json::to_string(&r).unwrap();
    assert_eq!(serde_json::from_str::<IpQualityReport>(&json).unwrap(), r);
}

fn game(udp: bool, received: u32, median: f64) -> GameResult {
    GameResult {
        id: "g".into(),
        udp,
        sent: 6,
        received,
        median_ms: (received > 0).then_some(median),
        jitter_ms: (received > 0).then_some(4.0),
    }
}

#[test]
fn games_count_only_where_the_profile_asks() {
    let gaming = UseCaseProfile::gaming_realtime();
    let with = |games: Vec<GameResult>| {
        let mut raw = good();
        let net = raw.network.as_mut().unwrap();
        net.games = games;
        net.games_attempted = true;
        raw
    };
    let near = with(vec![game(true, 6, 40.0), game(true, 6, 250.0), game(false, 2, 90.0)]);
    let far = with(vec![game(true, 6, 250.0), game(false, 0, 0.0)]);
    let blocked = with(vec![game(true, 0, 0.0), game(false, 2, 90.0)]);

    let score = |raw: &RawMetrics| rescore_with_profile(raw, &gaming);
    assert_eq!(score(&near).category_scores.network, Some(100.0));
    assert!(score(&far).category_scores.network.unwrap() < 80.0);
    let r = score(&blocked);
    assert_eq!(r.final_score, 60, "{:?}", r.applied_caps);
    assert!(r.applied_caps[0].contains("UDP"));

    let balanced = rescore_with_profile(&blocked, &UseCaseProfile::balanced());
    assert_eq!(balanced.final_score, 100);
    assert!(score(&good()).warnings.iter().any(|w| w.contains("game servers")));
}
