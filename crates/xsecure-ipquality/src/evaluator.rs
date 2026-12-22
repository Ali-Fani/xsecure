// SPDX-License-Identifier: GPL-2.0-or-later

//! Orchestrates probes, caches raw results and scores them.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::cache::TtlCache;
use crate::error::{Error, Result};
use crate::net::ProxyUrl;
use crate::offline_db::{OfflineDb, OfflineInfo, OfflineIpLookup, classify_ip};
use crate::probes::{
    BehavioralProber, ExitInfo, GAME_TARGETS, HygieneProber, LiveProber, NetworkProber, PtrLookup,
};
use crate::probes::{hygiene::classify_ptr, network::sample_latency};
use crate::profiles::{ProbeSpec, UseCaseProfile, builtin_probes};
use crate::scorer::rescore_with_profile;
use crate::types::{GameResult, IpQualityReport, NetworkMetrics, ProbeOutcome, PtrClass, RawMetrics, Verdict, unix_now};

/// TTL for results tied to an exit IP.
const IP_TTL: Duration = Duration::from_secs(45 * 60);
/// TTL for results tied to a server (path telemetry and which IP it exits from).
const SERVER_TTL: Duration = Duration::from_secs(7 * 60);
const MAX_SAMPLES: u32 = 20;
const MAX_THROUGHPUT_BYTES: usize = 4 * 1024 * 1024;

/// Cooperative cancellation shared between the caller and running evaluations.
#[derive(Debug, Clone)]
pub struct CancelToken(Arc<watch::Sender<bool>>);

impl Default for CancelToken {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.0.subscribe();
        // The sender lives in `self`, so this cannot fail.
        let _ = rx.wait_for(|v| *v).await;
    }
}

#[derive(Debug, Clone)]
pub struct EvaluateOptions {
    /// Stable identity used to cache per-server results. Without it nothing is cached by server.
    pub server_id: Option<String>,
    /// Ignore cached results.
    pub force_refresh: bool,
    /// Also run built-in probes the profile does not score, so switching profile is instant.
    pub probe_all_builtins: bool,
    /// Latency requests, clamped to `1..=20`.
    pub network_samples: u32,
    pub pace: Duration,
    pub probe_timeout: Duration,
    pub throughput_bytes: usize,
    pub throughput_timeout: Duration,
    /// Behavioral probes in flight per server.
    pub probe_concurrency: usize,
    pub cancel: CancelToken,
}

impl Default for EvaluateOptions {
    fn default() -> Self {
        Self {
            server_id: None,
            force_refresh: false,
            probe_all_builtins: true,
            network_samples: 6,
            pace: Duration::from_millis(150),
            probe_timeout: Duration::from_secs(8),
            throughput_bytes: 1_500_000,
            throughput_timeout: Duration::from_secs(10),
            probe_concurrency: 4,
            cancel: CancelToken::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerTarget {
    pub server_id: String,
    pub proxy_url: String,
}

#[derive(Debug, Clone, Default)]
struct IpEntry {
    ptr: Option<PtrLookup>,
    behavioral: Vec<(ProbeSpec, ProbeOutcome)>,
}

struct Inner<P> {
    prober: Arc<P>,
    offline: RwLock<Arc<dyn OfflineIpLookup>>,
    exits: TtlCache<String, ExitInfo>,
    networks: TtlCache<String, NetworkMetrics>,
    ips: TtlCache<IpAddr, IpEntry>,
}

/// Holds the caches and datasets; cheap to clone.
pub struct Evaluator<P = LiveProber> {
    inner: Arc<Inner<P>>,
}

impl<P> Clone for Evaluator<P> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Evaluator<LiveProber> {
    /// Live probes plus whatever datasets exist in `data_dir` (blocking file reads).
    pub fn new(data_dir: &Path) -> Self {
        Self::with_parts(LiveProber, Arc::new(OfflineDb::load(data_dir)))
    }
}

impl<P: BehavioralProber + NetworkProber + HygieneProber> Evaluator<P> {
    pub fn with_parts(prober: P, offline: Arc<dyn OfflineIpLookup>) -> Self {
        Self {
            inner: Arc::new(Inner {
                prober: Arc::new(prober),
                offline: RwLock::new(offline),
                exits: TtlCache::new(SERVER_TTL),
                networks: TtlCache::new(SERVER_TTL),
                ips: TtlCache::new(IP_TTL),
            }),
        }
    }

    /// Swap in freshly loaded datasets.
    pub fn set_offline(&self, offline: Arc<dyn OfflineIpLookup>) {
        *self.inner.offline.write().unwrap_or_else(PoisonError::into_inner) = offline;
    }

    pub fn reload_offline(&self, data_dir: &Path) {
        self.set_offline(Arc::new(OfflineDb::load(data_dir)));
    }

    pub fn clear_cache(&self) {
        self.inner.exits.clear();
        self.inner.networks.clear();
        self.inner.ips.clear();
    }

    /// Probe one server and score it. Dropping the future or cancelling stops all probes.
    pub async fn evaluate_server(
        &self,
        proxy_url: &str,
        profile: &UseCaseProfile,
        options: &EvaluateOptions,
    ) -> Result<IpQualityReport> {
        profile.validate()?;
        let proxy: ProxyUrl = proxy_url.parse()?;
        tokio::select! {
            biased;
            () = options.cancel.cancelled() => Err(Error::Cancelled),
            raw = self.collect(&proxy, profile, options) => Ok(rescore_with_profile(&raw, profile)),
        }
    }

    /// Evaluate many servers, best first. A server that cannot be probed scores 0.
    pub async fn evaluate_batch(
        &self,
        servers: Vec<ServerTarget>,
        profile: &UseCaseProfile,
        max_concurrency: usize,
    ) -> Result<Vec<IpQualityReport>> {
        self.evaluate_batch_with(servers, profile, max_concurrency, &EvaluateOptions::default())
            .await
    }

    /// Like [`Self::evaluate_batch`]. On cancellation the servers already finished are returned.
    pub async fn evaluate_batch_with(
        &self,
        servers: Vec<ServerTarget>,
        profile: &UseCaseProfile,
        max_concurrency: usize,
        options: &EvaluateOptions,
    ) -> Result<Vec<IpQualityReport>> {
        profile.validate()?;
        let permits = Arc::new(Semaphore::new(max_concurrency.clamp(1, Semaphore::MAX_PERMITS)));
        let profile = Arc::new(profile.clone());
        let mut tasks = JoinSet::new();
        for server in servers {
            let (this, permits, profile) = (self.clone(), Arc::clone(&permits), Arc::clone(&profile));
            let mut options = options.clone();
            options.server_id = Some(server.server_id.clone());
            tasks.spawn(async move {
                let _permit = tokio::select! {
                    biased;
                    () = options.cancel.cancelled() => return None,
                    p = permits.acquire_owned() => p.ok()?,
                };
                match this.evaluate_server(&server.proxy_url, &profile, &options).await {
                    Ok(report) => Some(report),
                    Err(Error::Cancelled) => None,
                    Err(e) => Some(failed_report(server.server_id, &e, &profile)),
                }
            });
        }
        let mut reports = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok(Some(report)) = joined {
                reports.push(report);
            }
        }
        sort_reports(&mut reports);
        Ok(reports)
    }

    async fn collect(&self, proxy: &ProxyUrl, profile: &UseCaseProfile, options: &EvaluateOptions) -> RawMetrics {
        let inner = &self.inner;
        let fresh = options.force_refresh;
        let id = options.server_id.clone();
        let offline = Arc::clone(&inner.offline.read().unwrap_or_else(PoisonError::into_inner));
        let mut warnings = offline.warnings();

        let cached_exit = id.as_ref().filter(|_| !fresh).and_then(|k| inner.exits.get(k));
        let exit = match cached_exit {
            Some(exit) => exit,
            None => {
                let exit = inner.prober.exit_info(proxy, options.probe_timeout).await;
                if let Some(k) = &id
                    && exit.primary().is_some()
                {
                    inner.exits.put(k.clone(), exit.clone(), false);
                }
                exit
            }
        };
        let ip = exit.primary();
        if ip.is_none() {
            warnings.push("exit IP could not be determined; IP checks skipped".into());
        }

        // Latency is measured alone so other probes do not inflate it.
        let network = self.network(proxy, profile, options).await;

        let cached = ip.filter(|_| !fresh).and_then(|ip| inner.ips.get(&ip));
        let had_entry = cached.is_some();
        let mut entry = cached.unwrap_or_default();

        let mut wanted = profile.probe_specs();
        if options.probe_all_builtins {
            for spec in builtin_probes() {
                if !wanted.iter().any(|w| w.id == spec.id) {
                    wanted.push(spec);
                }
            }
        }
        let missing: Vec<ProbeSpec> = wanted
            .iter()
            .filter(|w| !entry.behavioral.iter().any(|(s, _)| s == *w))
            .cloned()
            .collect();

        let need_ptr = entry.ptr.is_none();
        let ptr_lookup = async {
            match ip {
                Some(ip) if need_ptr => Some(inner.prober.ptr(proxy, ip, options.probe_timeout).await),
                _ => None,
            }
        };
        let (ptr, fetched) = tokio::join!(ptr_lookup, self.behavioral(proxy, missing, options));
        if let Some(ptr) = ptr.filter(|p| *p != PtrLookup::Unknown) {
            entry.ptr = Some(ptr);
        }
        let mut behavioral = Vec::new();
        for spec in &wanted {
            let found = fetched
                .iter()
                .find(|(s, _)| s == spec)
                .or_else(|| entry.behavioral.iter().find(|(s, _)| s == spec));
            if let Some((_, outcome)) = found {
                behavioral.push(outcome.clone());
            }
        }
        // Inconclusive results are retried next time.
        for (spec, outcome) in fetched.into_iter().filter(|(_, o)| o.verdict != Verdict::Failed) {
            entry.behavioral.retain(|(s, _)| s.id != spec.id);
            entry.behavioral.push((spec, outcome));
        }
        if let Some(ip) = ip {
            inner.ips.put(ip, entry.clone(), had_entry);
        }

        let info = ip.map_or_else(OfflineInfo::default, |ip| offline.lookup(ip));
        let (ptr_record, ptr_class) = match entry.ptr {
            Some(PtrLookup::Found(name)) => {
                let class = classify_ptr(&name);
                (Some(name), class)
            }
            Some(PtrLookup::Missing) => (None, PtrClass::Missing),
            _ => (None, PtrClass::Unknown),
        };
        RawMetrics {
            server_id: id,
            collected_at: unix_now(),
            egress_ipv4: exit.ipv4,
            egress_ipv6: exit.ipv6,
            trace_country: exit.country,
            db_country: info.country,
            ip_type: classify_ip(info.asn, info.org.as_deref(), ptr_class),
            asn: info.asn,
            asn_org: info.org,
            ptr_record,
            ptr_class,
            blocklist_hits: info.blocklist_hits,
            behavioral,
            network: Some(network),
            warnings,
        }
    }

    async fn network(&self, proxy: &ProxyUrl, profile: &UseCaseProfile, options: &EvaluateOptions) -> NetworkMetrics {
        let inner = &self.inner;
        let id = options.server_id.as_ref();
        let cached = id.filter(|_| !options.force_refresh).and_then(|k| inner.networks.get(k));
        let had_entry = cached.is_some();
        let mut metrics = match cached {
            Some(m) => m,
            None => {
                let count = options.network_samples.clamp(1, MAX_SAMPLES);
                sample_latency(&*inner.prober, proxy, count, options.pace, options.probe_timeout).await
            }
        };
        let wants_throughput = profile.throughput && !metrics.throughput_attempted && metrics.median_ms.is_some();
        if wants_throughput {
            let bytes = options.throughput_bytes.min(MAX_THROUGHPUT_BYTES);
            let timeout = options.throughput_timeout;
            let result = tokio::time::timeout(timeout, inner.prober.throughput(proxy, bytes, timeout)).await;
            metrics.throughput_mbps = result.ok().and_then(Result::ok);
            metrics.throughput_attempted = true;
        }
        let wants_games = (profile.games || options.probe_all_builtins)
            && !metrics.games_attempted
            && metrics.median_ms.is_some();
        if wants_games {
            metrics.games = self.games(proxy, options.probe_timeout).await;
            metrics.games_attempted = true;
        }
        // A fully dead result is not cached, so a retry measures again.
        if let Some(k) = id
            && metrics.median_ms.is_some()
            && (!had_entry || wants_throughput || wants_games)
        {
            inner.networks.put(k.clone(), metrics.clone(), had_entry);
        }
        metrics
    }

    /// All game targets at once: they are a few small packets each.
    async fn games(&self, proxy: &ProxyUrl, timeout: Duration) -> Vec<GameResult> {
        let mut tasks = JoinSet::new();
        for (index, target) in GAME_TARGETS.iter().enumerate() {
            let (prober, proxy) = (Arc::clone(&self.inner.prober), proxy.clone());
            tasks.spawn(async move { Some((index, prober.game(&proxy, target, timeout).await?)) });
        }
        let mut out = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok(Some(pair)) = joined {
                out.push(pair);
            }
        }
        out.sort_by_key(|(index, _)| *index);
        out.into_iter().map(|(_, result)| result).collect()
    }

    async fn behavioral(
        &self,
        proxy: &ProxyUrl,
        specs: Vec<ProbeSpec>,
        options: &EvaluateOptions,
    ) -> Vec<(ProbeSpec, ProbeOutcome)> {
        let permits = Arc::new(Semaphore::new(options.probe_concurrency.clamp(1, 16)));
        // Dropping the set aborts every probe still running.
        let mut tasks = JoinSet::new();
        for spec in specs {
            let (prober, permits, proxy) = (Arc::clone(&self.inner.prober), Arc::clone(&permits), proxy.clone());
            let timeout = options.probe_timeout;
            tasks.spawn(async move {
                let _permit = permits.acquire_owned().await.ok()?;
                let outcome = tokio::time::timeout(timeout, prober.probe(&proxy, &spec, timeout))
                    .await
                    .unwrap_or_else(|_| ProbeOutcome {
                        id: spec.id.clone(),
                        verdict: Verdict::Failed,
                        status: None,
                        detail: Some(Error::Timeout.to_string()),
                    });
                Some((spec, outcome))
            });
        }
        let mut out = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok(Some(pair)) = joined {
                out.push(pair);
            }
        }
        out
    }
}

fn failed_report(server_id: String, error: &Error, profile: &UseCaseProfile) -> IpQualityReport {
    let raw = RawMetrics {
        server_id: Some(server_id),
        collected_at: unix_now(),
        warnings: vec![format!("evaluation failed: {error}")],
        ..RawMetrics::default()
    };
    rescore_with_profile(&raw, profile)
}

/// Highest score first; ties go to lower latency, then server id.
fn sort_reports(reports: &mut [IpQualityReport]) {
    let latency = |r: &IpQualityReport| {
        r.raw_metrics
            .network
            .as_ref()
            .and_then(|m| m.median_ms)
            .unwrap_or(f64::MAX)
    };
    reports.sort_by(|a, b| {
        b.final_score
            .cmp(&a.final_score)
            .then_with(|| latency(a).total_cmp(&latency(b)))
            .then_with(|| a.server_id.cmp(&b.server_id))
    });
}
