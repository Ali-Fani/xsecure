// SPDX-License-Identifier: GPL-2.0-or-later

//! Latency, jitter, failure rate and optional throughput over real HTTPS requests.

use std::time::{Duration, Instant};

use super::{GameTarget, LiveProber, NetworkProber, games};
use crate::error::{Error, Result};
use crate::net::ProxyUrl;
use crate::net::http::{self, Limits};
use crate::types::{GameResult, NetworkMetrics};

const LATENCY_URLS: [&str; 2] = ["https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"];
const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=";

fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    // Nearest rank.
    let rank = (p * sorted.len() as f64).ceil() as usize;
    sorted.get(rank.saturating_sub(1)).copied()
}

fn median(sorted: &[f64]) -> Option<f64> {
    let n = sorted.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(sorted[n / 2]),
        _ => Some((sorted[n / 2 - 1] + sorted[n / 2]) / 2.0),
    }
}

/// Reduce samples (`None` = failed or timed out) to metrics.
pub fn summarize(samples: &[Option<Duration>]) -> NetworkMetrics {
    let mut ok: Vec<f64> = samples.iter().flatten().map(|d| d.as_secs_f64() * 1000.0).collect();
    ok.sort_by(f64::total_cmp);
    let mid = median(&ok);
    let jitter = mid.and_then(|m| {
        let mut dev: Vec<f64> = ok.iter().map(|v| (v - m).abs()).collect();
        dev.sort_by(f64::total_cmp);
        median(&dev)
    });
    let failures = samples.len() - ok.len();
    NetworkMetrics {
        attempts: samples.len() as u32,
        failures: failures as u32,
        median_ms: mid,
        p95_ms: percentile(&ok, 0.95),
        jitter_ms: jitter,
        failure_rate: if samples.is_empty() {
            0.0
        } else {
            failures as f64 / samples.len() as f64
        },
        throughput_mbps: None,
        throughput_attempted: false,
        games: Vec::new(),
        games_attempted: false,
    }
}

/// Run `count` requests one after another, `pace` apart.
pub async fn sample_latency<N: NetworkProber>(
    prober: &N,
    proxy: &ProxyUrl,
    count: u32,
    pace: Duration,
    timeout: Duration,
) -> NetworkMetrics {
    let mut samples = Vec::with_capacity(count as usize);
    for i in 0..count {
        if i > 0 {
            tokio::time::sleep(pace).await;
        }
        let sample = tokio::time::timeout(timeout, prober.sample(proxy, timeout)).await;
        samples.push(sample.ok().and_then(Result::ok));
    }
    summarize(&samples)
}

impl NetworkProber for LiveProber {
    async fn game(&self, proxy: &ProxyUrl, target: &'static GameTarget, timeout: Duration) -> Option<GameResult> {
        games::run(proxy, target, timeout).await
    }

    async fn sample(&self, proxy: &ProxyUrl, timeout: Duration) -> Result<Duration> {
        let limits = Limits { timeout, max_body: 0 };
        // One endpoint per sample keeps the numbers comparable; the second is only for outages.
        let mut last = Error::Timeout;
        let started = Instant::now();
        for url in LATENCY_URLS {
            match http::get(proxy, url, None, limits).await {
                Ok(r) if r.status == 204 => return Ok(r.ttfb),
                Ok(r) => last = Error::Protocol(format!("unexpected HTTP {}", r.status)),
                Err(e) => last = e,
            }
            if started.elapsed() >= timeout {
                break;
            }
        }
        Err(last)
    }

    async fn throughput(&self, proxy: &ProxyUrl, max_bytes: usize, timeout: Duration) -> Result<f64> {
        let url = format!("{DOWNLOAD_URL}{max_bytes}");
        let limits = Limits {
            timeout,
            max_body: max_bytes,
        };
        let started = Instant::now();
        let r = http::get(proxy, &url, Some("*/*"), limits).await?;
        if r.status != 200 || r.body.is_empty() {
            return Err(Error::Protocol(format!("unexpected HTTP {}", r.status)));
        }
        let seconds = started.elapsed().saturating_sub(r.ttfb).as_secs_f64().max(0.001);
        Ok(r.body.len() as f64 * 8.0 / 1_000_000.0 / seconds)
    }
}
