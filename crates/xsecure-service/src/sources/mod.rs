// SPDX-License-Identifier: GPL-2.0-or-later

//! Where servers or identities come from, apart from pasted text and subscriptions. A source reaches
//! the service only through its context: it never sees the store, the engine or their locks.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use xsecure_core::Profile;
use xsecure_ipc::providers::{ProviderAction, ProviderId, ProviderState, ProviderStatus, ProviderSummary};

use crate::log_warn;
use crate::subscriptions::FetchError;
use crate::supervisor::lock_or_recover;

mod aether;
mod vpngate;
mod warp;

/// Cap on one source's stored data. It is part of the state file, which is rewritten on every save.
const MAX_DATA: usize = 256 * 1024;

/// Only the host may put text built at run time in an error. A source has fixed texts, so what a
/// provider answered or the user typed cannot reach a client or the log.
#[derive(Debug)]
pub(crate) enum SourceError {
    Unavailable,
    Busy,
    Cancelled,
    /// The stored data is from a newer version. It is kept as it is.
    Unreadable,
    Fetch(FetchError),
    Refused(&'static str),
    /// Set by [`SourceHost`] only, with text that is already safe to show.
    Host(String),
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("this provider is not available in this version"),
            Self::Busy => f.write_str("this provider is already working on something"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::Unreadable => f.write_str("this provider's data was saved by a newer version"),
            Self::Fetch(e) => write!(f, "{e}"),
            Self::Refused(why) => f.write_str(why),
            Self::Host(why) => f.write_str(why),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "HTTP methods supported by the source transport")]
pub(crate) enum Verb {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// HTTPS on port 443. The host is a constant, so nothing stored or received can choose it.
/// No `Debug`: headers and body may carry secrets.
pub(crate) struct HttpRequest {
    pub verb: Verb,
    pub host: &'static str,
    /// Path and query, starting with `/`.
    pub path: String,
    pub user_agent: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_bytes: usize,
}

/// Any status is a response, redirects included; they are never followed.
pub(crate) struct HttpResponse {
    pub status: u32,
    pub body: Vec<u8>,
}

/// What the service does for a source. `ipc_server.rs` implements it; tests use a fake.
/// Methods take the service's locks themselves, so never call one while holding them.
pub(crate) trait SourceHost {
    fn data(&self, id: ProviderId) -> Option<Value>;
    fn save_data(&self, id: ProviderId, data: Value) -> Result<(), SourceError>;
    /// Id of the stored server this source calls `key`, unless the user removed it.
    fn server_id(&self, id: ProviderId, key: &str) -> Option<String>;
    fn put_server(&self, id: ProviderId, key: &str, profile: Profile) -> Result<String, SourceError>;
    fn remove_server(&self, id: ProviderId, key: &str) -> Result<(), SourceError>;
    /// While a connection is being made or rebuilt this waits for it. `cancel` ends the waiting here
    /// and in the methods below, not what follows it.
    fn fetch(&self, request: &HttpRequest, cancel: &AtomicBool) -> Result<HttpResponse, SourceError>;
    /// Saves the source's data and servers together: all of it is stored, or nothing changes.
    /// `None` removes that server. A running connection that uses a changed server is rebuilt, and a
    /// test that uses one ends first.
    fn commit(
        &self,
        _id: ProviderId,
        _data: Value,
        _servers: Vec<(&'static str, Option<Profile>)>,
        _cancel: &AtomicBool,
    ) -> Result<(), SourceError> {
        Err(SourceError::Unavailable)
    }
    /// Delay of one server with real traffic through a temporary engine, without storing it.
    /// None when it did not answer.
    fn probe(&self, _profile: &Profile, _cancel: &AtomicBool) -> Result<Option<u32>, SourceError> {
        Err(SourceError::Unavailable)
    }
}

/// Read-only access, for building what clients see.
#[derive(Clone, Copy)]
pub(crate) struct ViewCx<'a> {
    id: ProviderId,
    host: &'a dyn SourceHost,
}

impl<'a> ViewCx<'a> {
    pub fn new(id: ProviderId, host: &'a dyn SourceHost) -> Self {
        Self { id, host }
    }

    /// The source's own data, or its default when nothing was saved yet.
    pub fn load<T: DeserializeOwned + Default>(&self) -> Result<T, SourceError> {
        match self.host.data(self.id) {
            Some(data) => serde_json::from_value(data).map_err(|_| SourceError::Unreadable),
            None => Ok(T::default()),
        }
    }

    pub fn server_id(&self, key: &str) -> Option<String> {
        self.host.server_id(self.id, key)
    }
}

fn stored(data: &impl Serialize) -> Result<Value, SourceError> {
    let data = serde_json::to_value(data).map_err(|_| SourceError::Refused("cannot save the provider's data"))?;
    if data.to_string().len() > MAX_DATA {
        return Err(SourceError::Refused("the provider's data is too large"));
    }
    Ok(data)
}

/// Full access, only inside [`Source::run`]. A source runs one action at a time, so its data cannot
/// change between a load and the save that follows.
pub(crate) struct SourceCx<'a> {
    view: ViewCx<'a>,
    cancel: &'a AtomicBool,
}

impl<'a> SourceCx<'a> {
    pub fn new(view: ViewCx<'a>, cancel: &'a AtomicBool) -> Self {
        Self { view, cancel }
    }

    pub fn view(&self) -> ViewCx<'a> {
        self.view
    }

    /// Call between steps, and before one that cannot be undone.
    pub fn check_cancelled(&self) -> Result<(), SourceError> {
        if self.cancel.load(Ordering::SeqCst) { Err(SourceError::Cancelled) } else { Ok(()) }
    }

    /// Changes the stored data in one save. Data from a newer version is never overwritten.
    pub fn update<T, R>(&self, change: impl FnOnce(&mut T) -> R) -> Result<R, SourceError>
    where
        T: Serialize + DeserializeOwned + Default,
    {
        let mut data: T = self.view.load()?;
        let out = change(&mut data);
        self.view.host.save_data(self.view.id, stored(&data)?)?;
        Ok(out)
    }

    /// See [`SourceHost::commit`]. The caller loaded `data` from [`Self::view`] in this action.
    pub fn commit<T: Serialize>(&self, data: &T, servers: Vec<(&'static str, Option<Profile>)>) -> Result<(), SourceError> {
        self.view.host.commit(self.view.id, stored(data)?, servers, self.cancel)
    }

    /// Adds the server this source calls `key`, or replaces it and keeps its id. The same rules as
    /// `profiles.update` decide whether a running connection restarts.
    pub fn put_server(&self, key: &str, profile: Profile) -> Result<String, SourceError> {
        self.view.host.put_server(self.view.id, key, profile)
    }

    /// Does nothing when the server is already gone.
    #[allow(dead_code, reason = "supported for sources that replace owned servers")]
    pub fn remove_server(&self, key: &str) -> Result<(), SourceError> {
        self.view.host.remove_server(self.view.id, key)
    }

    /// Through the current connection when there is one, else direct. Never retried the other way, and
    /// never direct while a connection is being rebuilt.
    pub fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, SourceError> {
        self.check_cancelled()?;
        self.view.host.fetch(request, self.cancel)
    }

    /// See [`SourceHost::probe`].
    pub fn probe(&self, profile: &Profile) -> Result<Option<u32>, SourceError> {
        self.check_cancelled()?;
        self.view.host.probe(profile, self.cancel)
    }
}

/// One provider. Callers pick it with an exhaustive `match` on [`ProviderId`], so the messages stay
/// typed and a new provider does not compile until every caller handles it.
pub(crate) trait Source {
    type Action: Send + 'static;
    type State;

    const ID: ProviderId;
    /// False for a reserved name: nothing else here is then called.
    const AVAILABLE: bool;

    /// What clients see. No secrets, no network.
    fn state(cx: &ViewCx<'_>) -> Result<Self::State, SourceError>;

    /// Runs on its own thread, so it may block. The only place that changes anything.
    fn run(cx: &SourceCx<'_>, action: Self::Action) -> Result<(), SourceError>;

    /// Work the source wants done on its own now, asked every few minutes. `None` unless the user
    /// turned that on.
    fn due(cx: &ViewCx<'_>, now_unix: u64) -> Option<Self::Action>;
}

#[derive(Default)]
struct Job {
    cancel: Option<Arc<AtomicBool>>,
    error: Option<String>,
}

/// The running action of each source, and how its last one ended. Kept in memory only.
#[derive(Default)]
pub(crate) struct Jobs([Mutex<Job>; ProviderId::ALL.len()]);

impl Jobs {
    fn job(&self, id: ProviderId) -> MutexGuard<'_, Job> {
        lock_or_recover(&self.0[id as usize])
    }

    fn begin(self: &Arc<Self>, id: ProviderId) -> Result<Running, SourceError> {
        let mut job = self.job(id);
        if job.cancel.is_some() {
            return Err(SourceError::Busy);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        *job = Job { cancel: Some(cancel.clone()), error: None };
        Ok(Running { jobs: self.clone(), id, cancel, error: Some("the action stopped unexpectedly".into()) })
    }

    pub fn cancel(&self, id: ProviderId) {
        if let Some(cancel) = &self.job(id).cancel {
            cancel.store(true, Ordering::SeqCst);
        }
    }

    /// When the service stops.
    pub fn cancel_all(&self) {
        ProviderId::ALL.into_iter().for_each(|id| self.cancel(id));
    }
}

/// Holds a source's only slot. Dropping it frees the slot, after a panic too.
struct Running {
    jobs: Arc<Jobs>,
    id: ProviderId,
    cancel: Arc<AtomicBool>,
    error: Option<String>,
}

impl Running {
    fn finish(mut self, result: Result<(), SourceError>) {
        self.error = match result {
            Ok(()) | Err(SourceError::Cancelled) => None,
            Err(e) => {
                log_warn!("provider {}: {e}", self.id.as_str());
                Some(e.to_string())
            }
        };
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        *self.jobs.job(self.id) = Job { cancel: None, error: self.error.take() };
    }
}

fn start_as<S: Source>(
    jobs: &Arc<Jobs>,
    host: impl SourceHost + Send + 'static,
    action: S::Action,
) -> Result<(), SourceError> {
    if !S::AVAILABLE {
        return Err(SourceError::Unavailable);
    }
    let running = jobs.begin(S::ID)?;
    std::thread::spawn(move || {
        let result = S::run(&SourceCx::new(ViewCx::new(S::ID, &host), &running.cancel), action);
        running.finish(result);
    });
    Ok(())
}

fn state_as<S: Source>(host: &dyn SourceHost) -> Result<S::State, SourceError> {
    if !S::AVAILABLE {
        return Err(SourceError::Unavailable);
    }
    S::state(&ViewCx::new(S::ID, host))
}

fn start_due<S: Source>(jobs: &Arc<Jobs>, host: impl SourceHost + Send + 'static, now_unix: u64) {
    if S::AVAILABLE
        && let Some(action) = S::due(&ViewCx::new(S::ID, &host), now_unix)
    {
        // Busy: it is asked again next time.
        let _ = start_as::<S>(jobs, host, action);
    }
}

/// `providers.list`
pub(crate) fn list(jobs: &Jobs) -> Vec<ProviderSummary> {
    let available = |id| match id {
        ProviderId::Warp => warp::Warp::AVAILABLE,
        ProviderId::Vpngate => vpngate::VpnGate::AVAILABLE,
        ProviderId::Aether => aether::Aether::AVAILABLE,
    };
    ProviderId::ALL
        .into_iter()
        .map(|id| ProviderSummary { id, available: available(id), busy: jobs.job(id).cancel.is_some() })
        .collect()
}

/// `providers.get`
pub(crate) fn status(jobs: &Jobs, host: &dyn SourceHost, id: ProviderId) -> Result<ProviderStatus, SourceError> {
    // Before the state: a client that sees "not busy" must also see what the action changed.
    let (busy, error) = {
        let job = jobs.job(id);
        (job.cancel.is_some(), job.error.clone())
    };
    let state = match id {
        ProviderId::Warp => ProviderState::Warp(state_as::<warp::Warp>(host)?),
        ProviderId::Vpngate => ProviderState::Vpngate(state_as::<vpngate::VpnGate>(host)?),
        ProviderId::Aether => ProviderState::Aether(state_as::<aether::Aether>(host)?),
    };
    Ok(ProviderStatus { busy, error, state })
}

/// `providers.run`: returns as soon as the action has started.
pub(crate) fn start(
    jobs: &Arc<Jobs>,
    host: impl SourceHost + Send + 'static,
    action: ProviderAction,
) -> Result<(), SourceError> {
    match action {
        ProviderAction::Warp(a) => start_as::<warp::Warp>(jobs, host, a),
        ProviderAction::Vpngate(a) => start_as::<vpngate::VpnGate>(jobs, host, a),
        ProviderAction::Aether(a) => start_as::<aether::Aether>(jobs, host, a),
    }
}

/// Starts what each source wants done on its own.
pub(crate) fn run_due(jobs: &Arc<Jobs>, host: impl SourceHost + Clone + Send + 'static, now_unix: u64) {
    start_due::<warp::Warp>(jobs, host.clone(), now_unix);
    start_due::<vpngate::VpnGate>(jobs, host.clone(), now_unix);
    start_due::<aether::Aether>(jobs, host, now_unix);
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Instant;

    use serde_json::json;

    use super::*;

    #[derive(Clone, Default)]
    struct FakeHost(Arc<Mutex<Option<Value>>>);

    impl SourceHost for FakeHost {
        fn data(&self, _: ProviderId) -> Option<Value> {
            self.0.lock().unwrap().clone()
        }
        fn save_data(&self, _: ProviderId, data: Value) -> Result<(), SourceError> {
            *self.0.lock().unwrap() = Some(data);
            Ok(())
        }
        fn server_id(&self, _: ProviderId, _: &str) -> Option<String> {
            None
        }
        fn put_server(&self, _: ProviderId, _: &str, _: Profile) -> Result<String, SourceError> {
            unreachable!()
        }
        fn remove_server(&self, _: ProviderId, _: &str) -> Result<(), SourceError> {
            unreachable!()
        }
        fn fetch(&self, _: &HttpRequest, _: &AtomicBool) -> Result<HttpResponse, SourceError> {
            unreachable!()
        }
    }

    /// Waits for the test, then does what it was told.
    struct Fake;

    struct Step {
        started: Sender<()>,
        go: Receiver<Result<(), SourceError>>,
    }

    impl Source for Fake {
        type Action = Step;
        type State = u32;
        const ID: ProviderId = ProviderId::Warp;
        const AVAILABLE: bool = true;

        fn state(cx: &ViewCx<'_>) -> Result<u32, SourceError> {
            cx.load()
        }
        fn run(cx: &SourceCx<'_>, step: Step) -> Result<(), SourceError> {
            step.started.send(()).unwrap();
            step.go.recv().expect("the test wants a panic")?;
            cx.check_cancelled()?;
            cx.update(|n: &mut u32| *n += 1)
        }
        fn due(_: &ViewCx<'_>, _: u64) -> Option<Step> {
            None
        }
    }

    fn begin(jobs: &Arc<Jobs>, host: &FakeHost) -> Sender<Result<(), SourceError>> {
        let ((started, on_start), (go, wait)) = (channel(), channel());
        start_as::<Fake>(jobs, host.clone(), Step { started, go: wait }).unwrap();
        on_start.recv().unwrap();
        go
    }

    fn finished(jobs: &Jobs) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while jobs.job(ProviderId::Warp).cancel.is_some() {
            assert!(Instant::now() < deadline, "the slot was never freed");
            std::thread::sleep(Duration::from_millis(5));
        }
        jobs.job(ProviderId::Warp).error.clone()
    }

    #[test]
    fn a_source_runs_one_action_at_a_time_and_always_frees_its_slot() {
        let (jobs, host) = (Arc::new(Jobs::default()), FakeHost::default());

        let go = begin(&jobs, &host);
        let (started, _keep) = channel();
        let second = start_as::<Fake>(&jobs, host.clone(), Step { started, go: channel().1 });
        assert!(matches!(second, Err(SourceError::Busy)));
        assert!(list(&jobs)[0].busy && !list(&jobs)[1].busy);
        go.send(Ok(())).unwrap();
        assert_eq!(finished(&jobs), None);
        assert_eq!(state_as::<Fake>(&host).unwrap(), 1);

        begin(&jobs, &host).send(Err(SourceError::Refused("no"))).unwrap();
        assert_eq!(finished(&jobs).as_deref(), Some("no"));

        let go = begin(&jobs, &host);
        jobs.cancel(ProviderId::Vpngate);
        jobs.cancel(ProviderId::Warp);
        go.send(Ok(())).unwrap();
        assert_eq!(finished(&jobs), None, "cancelling is not a failure");
        assert_eq!(state_as::<Fake>(&host).unwrap(), 1, "nothing changes after a cancel");

        drop(begin(&jobs, &host));
        assert_eq!(finished(&jobs).as_deref(), Some("the action stopped unexpectedly"));
    }

    #[test]
    fn data_from_a_newer_version_is_never_overwritten() {
        let newer = json!({ "shape": "unknown" });
        let host = FakeHost(Arc::new(Mutex::new(Some(newer.clone()))));
        let cancel = AtomicBool::new(false);
        let cx = SourceCx::new(ViewCx::new(ProviderId::Warp, &host), &cancel);
        assert!(matches!(cx.update(|n: &mut u32| *n = 7), Err(SourceError::Unreadable)));
        assert_eq!(host.data(ProviderId::Warp), Some(newer));

        let host = FakeHost::default();
        let cx = SourceCx::new(ViewCx::new(ProviderId::Warp, &host), &cancel);
        assert!(cx.update(|s: &mut String| *s = "x".repeat(MAX_DATA)).is_err());
        assert_eq!(host.data(ProviderId::Warp), None);
    }

    #[test]
    fn reserved_sources_refuse_everything() {
        let jobs = Jobs::default();
        assert_eq!(list(&jobs).iter().map(|p| p.id).collect::<Vec<_>>(), ProviderId::ALL);
        for p in list(&jobs) {
            assert_eq!(p.id as usize, ProviderId::ALL.iter().position(|id| *id == p.id).unwrap());
            if !p.available {
                assert!(matches!(status(&jobs, &FakeHost::default(), p.id), Err(SourceError::Unavailable)));
            }
        }
    }
}
