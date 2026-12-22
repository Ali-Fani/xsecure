// SPDX-License-Identifier: GPL-2.0-or-later

//! Performance guards for split-tunnel list handling (ADR 0005).
//!
//! Budgets are deliberately generous so these tests only fail on real regressions, including
//! on slow CI machines and in debug builds. For strict timings, run the release build:
//!
//! `cargo test -p xsecure-core --locked --release --test split_perf -- --nocapture`
//!
//! Each timed operation prints `split_perf: <op> n=<N> took=<ms>` (visible with `--nocapture`).

use std::net::Ipv4Addr;
use std::time::Instant;

use xsecure_core::split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel, match_host};
use xsecure_core::{build_user_rule_sets, validate_split};

const SIZES: [usize; 3] = [1_000, 10_000, 50_000];

// Budgets in ms for a debug build, each about 10x the time measured on the dev machine
// (measured: validate 3 / 50 / 140 ms, build 3 / 69 / 208 ms, match 1000 lookups 8596 ms,
// serialize 50k 262 ms; for N = 1k / 10k / 50k).
const VALIDATE_BUDGET_MS: [f64; 3] = [30.0, 500.0, 1_500.0];
const BUILD_BUDGET_MS: [f64; 3] = [35.0, 700.0, 2_100.0];
const MATCH_BUDGET_MS: f64 = 90_000.0;
const SERIALIZE_BUDGET_MS: f64 = 2_600.0;

/// Synthetic list with `n` apps, `n` IPs/CIDRs (IPv4 and IPv6) and `n` domains (exact, suffix,
/// keyword). Fully deterministic: no RNG.
fn synth(n: usize) -> SplitTunnel {
    let apps = (0..n)
        .map(|i| {
            if i % 2 == 0 {
                AppMatch::Path(format!(r"C:\Apps\app{i}\app{i}.exe"))
            } else {
                AppMatch::Name(format!("app{i}.exe"))
            }
        })
        .collect();
    let ips = (0..n)
        .map(|i| {
            if i % 2 == 0 {
                let base = 0x0B00_0000u32 + (i as u32) * 256;
                format!("{}/24", Ipv4Addr::from(base))
            } else {
                format!("2001:db8:{i:x}::/48")
            }
        })
        .collect();
    let domains = (0..n)
        .map(|i| match i % 3 {
            0 => DomainMatch::Exact(format!("host{i}.example.com")),
            1 => DomainMatch::Suffix(format!("site{i}.net")),
            _ => DomainMatch::Keyword(format!("kw{i}tracker")),
        })
        .collect();
    SplitTunnel { mode: SplitMode::Include, apps, ips, domains, geoip: vec![], geosite: vec![], app_routes: vec![], rule_groups: Default::default(), groups: vec![] }
}

/// IPv4 host outside every CIDR and domain of `synth`, so each lookup scans the full lists.
fn miss_host(i: usize) -> String {
    format!("203.0.113.{}", i % 250 + 1)
}

/// Runs `f` `runs` times and returns the last result with the fastest run in ms.
fn best_of<T>(runs: usize, mut f: impl FnMut() -> T) -> (T, f64) {
    let mut best = f64::MAX;
    let mut last = None;
    for _ in 0..runs {
        let start = Instant::now();
        let out = f();
        best = best.min(start.elapsed().as_secs_f64() * 1000.0);
        last = Some(out);
    }
    (last.expect("runs >= 1"), best)
}

/// Times `lookups` lookups of hosts that match nothing; returns the outbounds and elapsed ms.
/// Runs once: a single lookup batch against 10k lists is already slow in debug builds.
fn lookup_all(split: &SplitTunnel, lookups: usize) -> (Vec<String>, f64) {
    let hosts: Vec<String> = (0..lookups).map(miss_host).collect();
    best_of(1, || hosts.iter().map(|h| match_host(split, h).outbound).collect())
}

#[test]
fn validate_and_build_within_budget() {
    for (idx, &n) in SIZES.iter().enumerate() {
        let split = synth(n);
        let (_, validate_ms) = best_of(3, || validate_split(&split).expect("synthetic list is valid"));
        println!("split_perf: validate_split n={n} took={validate_ms:.3}ms");
        let (_, build_ms) = best_of(3, || build_user_rule_sets(&split).expect("synthetic list builds"));
        println!("split_perf: build_user_rule_sets n={n} took={build_ms:.3}ms");
        assert!(
            validate_ms < VALIDATE_BUDGET_MS[idx],
            "validate_split n={n} took {validate_ms:.1}ms, budget {}ms",
            VALIDATE_BUDGET_MS[idx]
        );
        assert!(
            build_ms < BUILD_BUDGET_MS[idx],
            "build_user_rule_sets n={n} took {build_ms:.1}ms, budget {}ms",
            BUILD_BUDGET_MS[idx]
        );
    }
}

#[test]
fn match_host_worst_case_lookups_within_budget() {
    let split = synth(10_000);
    let (outs, ms) = lookup_all(&split, 1_000);
    // Include mode: a non-matching host falls through to the default "direct".
    assert!(outs.iter().all(|o| o == "direct"), "worst-case lookups must match nothing");
    println!("split_perf: match_host n=10000 lookups=1000 took={ms:.3}ms");
    assert!(ms < MATCH_BUDGET_MS, "match_host took {ms:.1}ms, budget {MATCH_BUDGET_MS}ms");
}

/// Fails if a 10x larger list takes more than 30x as long (an accidental O(n^2) gives about 100x).
fn assert_not_quadratic(op: &str, t_small_ms: f64, t_large_ms: f64) {
    let ratio = t_large_ms.max(1.0) / t_small_ms.max(1.0);
    println!("split_perf: scaling {op} 10x ratio={ratio:.2}");
    assert!(ratio < 30.0, "{op}: 10x list grew {ratio:.1}x (limit 30x), possible O(n^2)");
}

#[test]
fn scaling_is_not_worse_than_quadratic() {
    let small = synth(1_000);
    let large = synth(10_000);

    let (_, v_small) = best_of(3, || validate_split(&small).expect("valid"));
    let (_, v_large) = best_of(3, || validate_split(&large).expect("valid"));
    assert_not_quadratic("validate_split", v_small, v_large);

    let (_, b_small) = best_of(3, || build_user_rule_sets(&small).expect("builds"));
    let (_, b_large) = best_of(3, || build_user_rule_sets(&large).expect("builds"));
    assert_not_quadratic("build_user_rule_sets", b_small, b_large);

    let (_, m_small) = lookup_all(&small, 100);
    let (_, m_large) = lookup_all(&large, 100);
    assert_not_quadratic("match_host", m_small, m_large);
}

#[test]
fn serialized_rule_set_is_small_and_deterministic() {
    let split = synth(50_000);
    let (_, proxy) = build_user_rule_sets(&split).expect("builds");
    let (json, ser_ms) = best_of(3, || serde_json::to_string(&proxy).expect("serializes"));
    println!("split_perf: serialize_rule_set n=50000 bytes={} took={ser_ms:.3}ms", json.len());

    assert!(json.len() < 20 * 1024 * 1024, "rule-set JSON is {} bytes, limit 20 MiB", json.len());
    assert!(ser_ms < SERIALIZE_BUDGET_MS, "serialize took {ser_ms:.1}ms, budget {SERIALIZE_BUDGET_MS}ms");

    let (_, again) = build_user_rule_sets(&split).expect("builds");
    assert_eq!(serde_json::to_string(&again).expect("serializes"), json, "rule-set output must be deterministic");
}
