// SPDX-License-Identifier: GPL-2.0-or-later

//! Orchestration with mocked probers: caching, cancellation, batch ranking.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use xsecure_ipquality::profiles::PROBE_GOOGLE;
use xsecure_ipquality::*;

#[derive(Default)]
struct Calls {
    exit: AtomicUsize,
    probe: AtomicUsize,
    sample: AtomicUsize,
    throughput: AtomicUsize,
    games: AtomicUsize,
    running: AtomicUsize,
    peak: AtomicUsize,
}

/// The proxy port picks the behaviour: 1 = clean, 2 = Google blocked, 3 = dead, 4 = hangs.
#[derive(Clone, Default)]
struct Mock(Arc<Calls>);

fn port(proxy: &ProxyUrl) -> u16 {
    format!("{proxy:?}").rsplit(':').next().unwrap().parse().unwrap()
}

impl BehavioralProber for Mock {
    async fn probe(&self, proxy: &ProxyUrl, spec: &ProbeSpec, _: Duration) -> ProbeOutcome {
        self.0.probe.fetch_add(1, Ordering::SeqCst);
        let verdict = match port(proxy) {
            2 if spec.id == PROBE_GOOGLE => Verdict::Blocked,
            3 => Verdict::Failed,
            _ => Verdict::Pass,
        };
        ProbeOutcome {
            id: spec.id.clone(),
            verdict,
            status: None,
            detail: None,
        }
    }
}

impl NetworkProber for Mock {
    async fn game(&self, _: &ProxyUrl, target: &'static GameTarget, _: Duration) -> Option<GameResult> {
        self.0.games.fetch_add(1, Ordering::SeqCst);
        Some(GameResult {
            id: target.id.into(),
            sent: 2,
            received: 2,
            median_ms: Some(80.0),
            ..GameResult::default()
        })
    }

    async fn sample(&self, proxy: &ProxyUrl, _: Duration) -> Result<Duration> {
        self.0.sample.fetch_add(1, Ordering::SeqCst);
        match port(proxy) {
            3 => Err(Error::Timeout),
            4 => {
                std::future::pending::<()>().await;
                unreachable!()
            }
            _ => Ok(Duration::from_millis(100)),
        }
    }

    async fn throughput(&self, _: &ProxyUrl, _: usize, _: Duration) -> Result<f64> {
        self.0.throughput.fetch_add(1, Ordering::SeqCst);
        Ok(50.0)
    }
}

impl HygieneProber for Mock {
    async fn exit_info(&self, proxy: &ProxyUrl, _: Duration) -> ExitInfo {
        self.0.exit.fetch_add(1, Ordering::SeqCst);
        let now = self.0.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.0.running.fetch_sub(1, Ordering::SeqCst);
        ExitInfo {
            ipv4: (port(proxy) != 3).then(|| [203, 0, 113, port(proxy) as u8].into()),
            ipv6: None,
            country: Some("NL".into()),
        }
    }

    async fn ptr(&self, _: &ProxyUrl, _: IpAddr, _: Duration) -> PtrLookup {
        PtrLookup::Found("pool-1.dsl.example.net".into())
    }
}

struct NoDb;

impl OfflineIpLookup for NoDb {
    fn lookup(&self, _: IpAddr) -> OfflineInfo {
        OfflineInfo::default()
    }
    fn warnings(&self) -> Vec<String> {
        vec!["no ASN database".into()]
    }
}

fn setup() -> (Evaluator<Mock>, Arc<Calls>) {
    let mock = Mock::default();
    let calls = Arc::clone(&mock.0);
    (Evaluator::with_parts(mock, Arc::new(NoDb)), calls)
}

fn proxy(port: u16) -> String {
    format!("socks5h://127.0.0.1:{port}")
}

fn options(id: &str) -> EvaluateOptions {
    EvaluateOptions {
        server_id: Some(id.into()),
        pace: Duration::ZERO,
        ..EvaluateOptions::default()
    }
}

fn counts(c: &Calls) -> [usize; 3] {
    [&c.exit, &c.probe, &c.sample].map(|a| a.load(Ordering::SeqCst))
}

#[tokio::test]
async fn cached_metrics_are_reused_across_profiles() {
    let (evaluator, calls) = setup();
    let first = evaluator
        .evaluate_server(&proxy(1), &UseCaseProfile::balanced(), &options("a"))
        .await
        .unwrap();
    assert_eq!(first.ip_type, IpType::Residential);
    assert_eq!(first.country_code.as_deref(), Some("NL"));
    assert!(first.warnings.contains(&"no ASN database".to_string()));
    let after_first = counts(&calls);
    assert_eq!(after_first, [1, builtin_probes().len(), 6]);

    for p in UseCaseProfile::presets() {
        evaluator.evaluate_server(&proxy(1), &p, &options("a")).await.unwrap();
        rescore_with_profile(&first.raw_metrics, &p);
    }
    assert_eq!(counts(&calls), after_first);
    // Only Streaming needs throughput, once.
    assert_eq!(calls.throughput.load(Ordering::SeqCst), 1);
    assert_eq!(calls.games.load(Ordering::SeqCst), GAME_TARGETS.len());

    let forced = EvaluateOptions {
        force_refresh: true,
        ..options("a")
    };
    evaluator
        .evaluate_server(&proxy(1), &UseCaseProfile::balanced(), &forced)
        .await
        .unwrap();
    assert!(counts(&calls).iter().zip(after_first).all(|(now, before)| *now > before));
}

#[tokio::test]
async fn servers_sharing_an_exit_ip_share_behavioral_results() {
    let (evaluator, calls) = setup();
    let p = UseCaseProfile::balanced();
    evaluator.evaluate_server(&proxy(1), &p, &options("a")).await.unwrap();
    let probes = calls.probe.load(Ordering::SeqCst);
    evaluator.evaluate_server(&proxy(1), &p, &options("b")).await.unwrap();
    assert_eq!(calls.probe.load(Ordering::SeqCst), probes);
    assert_eq!(calls.sample.load(Ordering::SeqCst), 12);
}

#[tokio::test]
async fn batch_is_ranked_and_bounded() {
    let (evaluator, calls) = setup();
    let servers = [("dead", 3), ("blocked", 2), ("clean", 1), ("bad-url", 0)]
        .map(|(id, port)| ServerTarget {
            server_id: id.into(),
            proxy_url: if port == 0 { "socks5://10.0.0.1:1".into() } else { proxy(port) },
        })
        .to_vec();
    let reports = evaluator
        .evaluate_batch(servers, &UseCaseProfile::balanced(), 2)
        .await
        .unwrap();
    let ranked: Vec<(&str, u8)> = reports
        .iter()
        .map(|r| (r.server_id.as_deref().unwrap(), r.final_score))
        .collect();
    assert_eq!(ranked[0].0, "clean", "{ranked:?}");
    assert_eq!(ranked[1], ("blocked", 40), "{ranked:?}");
    assert_eq!((ranked[2].1, ranked[3].1), (0, 0), "{ranked:?}");
    assert!(calls.peak.load(Ordering::SeqCst) <= 2);
}

#[tokio::test]
async fn cancellation_stops_hanging_probes() {
    let (evaluator, _) = setup();
    let opts = options("hang");
    let cancel = opts.cancel.clone();
    let servers = vec![
        ServerTarget {
            server_id: "ok".into(),
            proxy_url: proxy(1),
        },
        ServerTarget {
            server_id: "hang".into(),
            proxy_url: proxy(4),
        },
    ];
    let profile = UseCaseProfile::balanced();
    let batch = evaluator.evaluate_batch_with(servers, &profile, 2, &opts);
    let stop = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        cancel.cancel();
    };
    let (reports, ()) = tokio::join!(batch, stop);
    let ids: Vec<_> = reports.unwrap().into_iter().filter_map(|r| r.server_id).collect();
    assert_eq!(ids, ["ok"]);

    let again = evaluator.evaluate_server(&proxy(1), &profile, &opts).await;
    assert!(matches!(again, Err(Error::Cancelled)));
}
