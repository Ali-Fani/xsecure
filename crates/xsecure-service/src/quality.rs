// SPDX-License-Identifier: GPL-2.0-or-later

//! Background server quality checks: `xsecure-ipquality` probes each server through a temporary
//! loopback proxy, either a sing-box inbound or that server's own Xray sidecar.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use xsecure_core::{EngineKind, ProbeInbound, Profile, SidecarKind, build_probe_config};
use xsecure_ipc as ipc;
use xsecure_ipquality::{
    CancelToken, EvaluateOptions, Evaluator, ProxyUrl, UseCaseProfile, needs_refresh, refresh_offline_dbs_via,
    rescore_with_profile,
};

use crate::log_warn;
use crate::sidecar::RunningSidecar;
use crate::supervisor::{Job as ProcessJob, TempEngine, lock_or_recover, new_job, random_hex};

/// Profiles per temporary engine instance (and at most this many Xray sidecars at once).
const CHUNK: usize = 16;
/// Servers measured at once; more would distort each other's latency and throughput.
const CONCURRENCY: usize = 3;
const DATASET_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const DATASET_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Default)]
struct Job {
    state: ipc::QualityState,
    cancel: CancelToken,
}

/// What a check runs on.
pub struct Plan {
    pub targets: Vec<(String, Profile)>,
    /// Ids that cannot be checked, and why.
    pub rejected: Vec<(String, &'static str)>,
    pub remote_dns: String,
}

pub struct Quality {
    data_dir: PathBuf,
    engine_dir: PathBuf,
    run_dir: PathBuf,
    job: Mutex<Job>,
}

impl Quality {
    pub fn new(data_dir: PathBuf, engine_dir: PathBuf, run_dir: PathBuf) -> Self {
        Self { data_dir, engine_dir, run_dir, job: Mutex::default() }
    }

    pub fn state(&self) -> ipc::QualityState {
        lock_or_recover(&self.job).state.clone()
    }

    pub fn cancel(&self) {
        lock_or_recover(&self.job).cancel.cancel();
    }

    /// Replaces the previous results. Fails while a check is still running.
    ///
    /// `gate` is held for the whole check when it tests a provider's server. `plan` reads the servers
    /// only after that, so a check that waited never uses one that was replaced or removed meanwhile.
    /// It accounts for each of the `total` servers.
    pub fn start(
        this: &Arc<Self>,
        total: usize,
        gate: Option<Arc<Mutex<()>>>,
        plan: impl FnOnce() -> Plan + Send + 'static,
    ) -> Result<(), String> {
        let cancel = CancelToken::new();
        {
            let mut job = lock_or_recover(&this.job);
            if job.state.running {
                return Err("a quality check is already running".into());
            }
            job.cancel = cancel.clone();
            job.state = ipc::QualityState { running: true, done: 0, total: count(total), results: Vec::new() };
        }
        let this = Arc::clone(this);
        std::thread::spawn(move || {
            // Clears `running` even if the check panics.
            struct Finished(Arc<Quality>);
            impl Drop for Finished {
                fn drop(&mut self) {
                    lock_or_recover(&self.0.job).state.running = false;
                }
            }
            let guard = Finished(this);
            let _probes = gate.as_deref().map(lock_or_recover);
            if !cancel.is_cancelled() {
                let Plan { targets, rejected, remote_dns } = plan();
                for (id, why) in rejected {
                    guard.0.push(failed(id, why.to_string()));
                }
                guard.0.run(&targets, &remote_dns, &cancel);
            }
        });
        Ok(())
    }

    fn push(&self, entry: ipc::QualityEntry) {
        let mut job = lock_or_recover(&self.job);
        job.state.done += 1;
        job.state.results.push(entry);
    }

    fn run(self: &Arc<Self>, targets: &[(String, Profile)], remote_dns: &str, cancel: &CancelToken) {
        let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
            Ok(r) => r,
            Err(e) => {
                for (id, _) in targets {
                    self.push(failed(id.clone(), format!("start runtime: {e}")));
                }
                return;
            }
        };
        let evaluator = Evaluator::new(&self.data_dir);
        for chunk in targets.chunks(CHUNK) {
            if cancel.is_cancelled() {
                return;
            }
            self.run_chunk(&runtime, &evaluator, chunk, remote_dns, cancel);
        }
    }

    fn run_chunk(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Runtime,
        evaluator: &Evaluator,
        chunk: &[(String, Profile)],
        remote_dns: &str,
        cancel: &CancelToken,
    ) {
        let (xray, native): (Vec<_>, Vec<_>) =
            chunk.iter().partition(|(_, p)| p.engine() == EngineKind::Sidecar(SidecarKind::Xray));
        // Each proxy stays up until every server in the chunk has been checked.
        let mut urls = Vec::with_capacity(chunk.len());
        let _engine = match self.start_native(&native, remote_dns) {
            Ok(Some((engine, native_urls))) => {
                urls.extend(native_urls);
                Some(engine)
            }
            Ok(None) => None,
            Err(e) => {
                for (id, _) in &native {
                    self.push(failed(id.clone(), e.clone()));
                }
                None
            }
        };
        let mut sidecars = Vec::with_capacity(xray.len());
        for (id, profile) in xray {
            if cancel.is_cancelled() {
                return;
            }
            match self.start_xray(profile) {
                Ok((sidecar, url)) => {
                    urls.push((id.clone(), url));
                    sidecars.push(sidecar);
                }
                Err(e) => self.push(failed(id.clone(), e)),
            }
        }

        runtime.block_on(async {
            tokio::select! {
                () = cancel.cancelled() => {}
                () = refresh_datasets(&self.data_dir, evaluator, &urls) => {}
            }
            let permits = Arc::new(Semaphore::new(CONCURRENCY));
            let mut tasks = JoinSet::new();
            for (id, url) in urls {
                let (this, evaluator, permits) = (Arc::clone(self), evaluator.clone(), Arc::clone(&permits));
                let cancel = cancel.clone();
                tasks.spawn(async move {
                    let Ok(_permit) = permits.acquire_owned().await else { return };
                    if let Some(entry) = check(&evaluator, id, &url, cancel).await {
                        this.push(entry);
                    }
                });
            }
            while tasks.join_next().await.is_some() {}
        });
    }

    /// One temporary sing-box with a loopback inbound per server; `None` when there are none.
    fn start_native(
        &self,
        targets: &[&(String, Profile)],
        remote_dns: &str,
    ) -> Result<Option<(TempEngine, ProxyUrls)>, String> {
        if targets.is_empty() {
            return Ok(None);
        }
        let (user, password) = (random_hex::<8>()?, random_hex::<16>()?);
        // Listeners are held together so the ports differ, then freed for the engine.
        let listeners = targets
            .iter()
            .map(|_| TcpListener::bind("127.0.0.1:0"))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let ports = listeners
            .iter()
            .map(|l| l.local_addr().map(|a| a.port()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        drop(listeners);

        let engine = TempEngine::spawn("quality", &self.engine_dir, &self.run_dir, |clash_port, secret, log| {
            let inbounds: Vec<ProbeInbound> = targets
                .iter()
                .zip(&ports)
                .map(|((id, profile), &port)| ProbeInbound { id, profile, port })
                .collect();
            build_probe_config(&inbounds, &user, &password, remote_dns, clash_port, secret, log)
                .map_err(|e| e.to_string())
        })?;

        let urls = targets
            .iter()
            .zip(&ports)
            .map(|((id, _), &port)| (id.clone(), proxy_url(&user, &password, port)))
            .collect();
        Ok(Some((engine, urls)))
    }

    /// The server's own Xray sidecar, whose SOCKS inbound is the probe proxy: its config has no
    /// routing rules, so everything goes to that server.
    fn start_xray(&self, profile: &Profile) -> Result<(XrayProbe, String), String> {
        let job = new_job()?;
        // A stopped check is noticed between servers; a start takes at most the sidecar timeout.
        let never = AtomicBool::new(false);
        // A hub of one: its probe mode goes around our TUN.
        let sidecar = RunningSidecar::start_xray_hub(&[("probe", profile, false)], None, &self.engine_dir, &self.run_dir, &job, &never, true)
            // Engine output after the first line may quote the profile.
            .map_err(|e| e.lines().next().unwrap_or_default().trim_end_matches(':').to_string())?;
        let endpoint = sidecar.endpoint();
        let url = proxy_url(
            endpoint.username.as_deref().unwrap_or_default(),
            endpoint.password.as_deref().unwrap_or_default(),
            endpoint.port,
        );
        Ok((XrayProbe { _sidecar: sidecar, _job: job }, url))
    }
}

/// `(profile id, proxy URL)` pairs.
type ProxyUrls = Vec<(String, String)>;

struct XrayProbe {
    _sidecar: RunningSidecar,
    _job: ProcessJob,
}

fn proxy_url(user: &str, password: &str, port: u16) -> String {
    format!("socks5h://{user}:{password}@127.0.0.1:{port}")
}

/// Downloads missing or month-old IP datasets through the first servers that work. A failure
/// only leaves the affected checks out, with a warning in each report.
async fn refresh_datasets(data_dir: &Path, evaluator: &Evaluator, urls: &[(String, String)]) {
    if !needs_refresh(data_dir, DATASET_MAX_AGE) || std::fs::create_dir_all(data_dir).is_err() {
        return;
    }
    let attempt = async {
        for (_, url) in urls.iter().take(3) {
            let Ok(proxy) = url.parse::<ProxyUrl>() else { continue };
            match refresh_offline_dbs_via(data_dir, &proxy).await {
                Ok(report) if !report.updated.is_empty() => break,
                Ok(_) => log_warn!("IP dataset download failed through one server"),
                Err(e) => log_warn!("IP dataset download failed: {e}"),
            }
        }
    };
    if tokio::time::timeout(DATASET_TIMEOUT, attempt).await.is_err() {
        log_warn!("IP dataset download timed out");
    }
    evaluator.reload_offline(data_dir);
}

/// `None` when cancelled.
async fn check(evaluator: &Evaluator, id: String, url: &str, cancel: CancelToken) -> Option<ipc::QualityEntry> {
    let options = EvaluateOptions {
        server_id: Some(id.clone()),
        force_refresh: true,
        cancel: cancel.clone(),
        ..EvaluateOptions::default()
    };
    // Streaming is the preset that also measures throughput; the others are rescored from it.
    let report = evaluator.evaluate_server(url, &UseCaseProfile::streaming(), &options).await;
    if cancel.is_cancelled() {
        return None;
    }
    let raw = match report {
        Ok(report) => report.raw_metrics,
        Err(e) => return Some(failed(id, e.to_string())),
    };
    let answered = raw.egress_ipv4.is_some()
        || raw.egress_ipv6.is_some()
        || raw.network.as_ref().is_some_and(|n| n.median_ms.is_some());
    if !answered {
        return Some(failed(id, "server did not respond".to_string()));
    }
    let reports: BTreeMap<String, serde_json::Value> = UseCaseProfile::presets()
        .into_iter()
        .filter_map(|p| Some((p.name.clone(), serde_json::to_value(rescore_with_profile(&raw, &p)).ok()?)))
        .collect();
    Some(ipc::QualityEntry { id, reports, error: None })
}

fn failed(id: String, error: String) -> ipc::QualityEntry {
    ipc::QualityEntry { id, reports: BTreeMap::new(), error: Some(error) }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_of_a_provider_server_waits_for_the_other_test() {
        let dir = std::env::temp_dir().join(format!("xsecure-quality-gate-{}", std::process::id()));
        let quality = Arc::new(Quality::new(dir.clone(), dir.clone(), dir));
        let gate = Arc::new(Mutex::new(()));
        let held = gate.lock().unwrap();
        let plan = || -> Plan { panic!("the servers are read before the other test ended") };
        Quality::start(&quality, 1, Some(gate.clone()), plan).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!((quality.state().running, quality.state().done), (true, 0));

        quality.cancel();
        drop(held);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while quality.state().running {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(quality.state().done, 0, "cancelled while waiting: nothing is tested");
    }
}
