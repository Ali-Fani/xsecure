// SPDX-License-Identifier: GPL-2.0-or-later

//! Real probes through a running engine inbound. Ignored by default:
//! `$env:XSECURE_IPQ_PROXY="socks5h://127.0.0.1:2080"; cargo test -p xsecure-ipquality --locked --test live -- --ignored --nocapture`
//! Set `XSECURE_IPQ_REFRESH=1` to also download the offline datasets first.

use xsecure_ipquality::*;

#[tokio::test]
#[ignore = "needs a running proxy and the internet"]
async fn live_evaluation() {
    let proxy = std::env::var("XSECURE_IPQ_PROXY").expect("XSECURE_IPQ_PROXY");
    let data = std::env::temp_dir().join("xsecure-ipq-live");
    if std::env::var_os("XSECURE_IPQ_REFRESH").is_some() {
        println!("{:#?}", refresh_offline_dbs_via(&data, &proxy.parse().unwrap()).await.unwrap());
    }
    let evaluator = Evaluator::new(&data);
    let options = EvaluateOptions {
        server_id: Some("live".into()),
        ..EvaluateOptions::default()
    };
    let started = std::time::Instant::now();
    let mut report = evaluator
        .evaluate_server(&proxy, &UseCaseProfile::streaming(), &options)
        .await
        .unwrap();
    println!("took {:?}", started.elapsed());
    for p in UseCaseProfile::presets() {
        let r = rescore_with_profile(&report.raw_metrics, &p);
        println!("{}: {} {:?} {:?} caps={:?}", r.profile_used, r.final_score, r.tier, r.category_scores, r.applied_caps);
    }
    // Keep addresses out of logs.
    report.raw_metrics.egress_ipv4 = report.raw_metrics.egress_ipv4.map(|_| [0, 0, 0, 0].into());
    report.raw_metrics.egress_ipv6 = report.raw_metrics.egress_ipv6.map(|_| 0u128.into());
    report.raw_metrics.ptr_record = report.raw_metrics.ptr_record.map(|_| "(redacted)".into());
    println!("{:#?}", report.raw_metrics);
    assert!(report.raw_metrics.egress_ipv4.is_some() || report.raw_metrics.egress_ipv6.is_some());
}
