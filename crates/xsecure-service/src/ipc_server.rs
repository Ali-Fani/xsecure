// SPDX-License-Identifier: GPL-2.0-or-later

//! Named-pipe IPC server (ADR 0003). The pipe is the trust boundary: every request is validated,
//! no path or binary ever comes from a client, errors never carry internal paths.
//!
//! Threading: plain std threads, no async runtime. One thread accepts, one per connection, one
//! monitors the engine. Long-running operations (starting the engine, DNS/TCP ping, subscription
//! download) execute outside `Inner` so other IPC calls and `disconnect` never stall.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE};
use windows_sys::Win32::System::IO::CancelIoEx;
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, PeekNamedPipe};
use xsecure_core::{
    AppMatch, ConnectMode, EngineKind, FirstHop, Profile, Protocol, ProtocolKind, RuleSetUrls, SidecarKind, SplitMode, SplitTunnel,
    chain_supports_udp,
};
use xsecure_ipc as ipc;
use xsecure_ipc::providers::{ProviderAction, ProviderId, ProviderParams};
use xsecure_ipc::{MAX_LINE, PROTOCOL_VERSION, Request, Response};

use crate::auto_select::{self, Book, Candidate, Decider, Decision, Scheduler};
use crate::clash;
use crate::bypass;
use crate::quality::{Plan, Quality};
use crate::sources::{self, HttpRequest, HttpResponse, Jobs, SourceError, SourceHost};
use crate::killswitch::Allow;
use crate::log;
use crate::netif;
use crate::platform::{killswitch as ks_plat, transport};
use crate::store::{self, Store, StoredProfile};
use crate::subscriptions::{self, FetchOptions};
use crate::supervisor::{Clash, EngineState, StartOptions, Supervisor, Target, lock_or_recover, probe_worker};
use crate::usage::UsageTracker;
use crate::winsec::Sd;
use crate::{log_debug, log_error, log_info, log_warn};

pub const DEFAULT_PIPE: &str = r"\\.\pipe\xsecure";
const MAX_CONNECTIONS: usize = 32;
const MAX_INFLIGHT_PER_CONN: usize = 16;
const MAX_SELECTOR_MEMBERS: usize = auto_select::MAX_MEMBERS;
/// How long an Auto connect waits for probe results before it chooses.
const SETTLE_BUDGET: Duration = Duration::from_secs(5);
const PROBE_THREADS: usize = 8;
const NO_REPLY: &str = "no server answered the speed check yet; staying on the first one and checking again";
const HELLO_DEADLINE: Duration = Duration::from_secs(30);
const REQUIRES_PRIV_TUN: &str = "requires_privileged_service: TUN mode requires the privileged background service";
const REQUIRES_PRIV_KS: &str = "requires_privileged_service: Kill Switch requires the privileged background service";
const REQUIRES_PRIV_KERNEL: &str = "requires_privileged_service: kernel tunnel engines (IKEv2) require the privileged background service";

/// Chosen by the code that builds the server (service host / tests), never by a client.
pub struct Config {
    pub pipe_name: String,
    /// Dev/test only: also give the pipe's owner (the unelevated developer account, not SYSTEM)
    /// full access, so the server can add instances of its own pipe. Production runs as SYSTEM.
    pub dev_owner_access: bool,
    pub engine_dir: PathBuf,
    /// Privileged daemon (default) vs unprivileged `--user-mode` (System Proxy only).
    pub runtime_mode: ipc::RuntimeMode,
    /// Tests only (no client or stored data can set it): latency check URL instead of the public one.
    pub probe_url: Option<String>,
    /// The machine's firewall; only tests replace it.
    #[doc(hidden)]
    pub firewall: Arc<dyn ks_plat::Firewall>,
}

impl Config {
    #[doc(hidden)]
    /// For tests whose servers listen on loopback: temporary engines are not bound to the network
    /// adapter, whatever adapters this PC knows of. Applies to the whole process.
    pub fn with_loopback_test_servers(self) -> Self {
        bypass::NEVER_PIN.store(true, Ordering::Relaxed);
        self
    }

    pub fn with_probe_url(mut self, url: &str) -> Self {
        self.probe_url = Some(url.to_string());
        self
    }

    #[doc(hidden)]
    pub fn with_firewall(mut self, firewall: Arc<dyn ks_plat::Firewall>) -> Self {
        self.firewall = firewall;
        self
    }

    pub fn privileged(pipe_name: String, dev_owner_access: bool, engine_dir: PathBuf) -> Self {
        Self { pipe_name, dev_owner_access, engine_dir, runtime_mode: ipc::RuntimeMode::PrivilegedDaemon, probe_url: None, firewall: Arc::new(ks_plat::SystemFirewall) }
    }

    pub fn user_mode(pipe_name: String, engine_dir: PathBuf) -> Self {
        Self { pipe_name, dev_owner_access: false, engine_dir, runtime_mode: ipc::RuntimeMode::UserMode, probe_url: None, firewall: Arc::new(ks_plat::SystemFirewall) }
    }
}

struct Inner {
    store: Store,
    sup: Option<Supervisor>,
    /// Mode of the running engine (the kill switch needs the TUN adapter only in TUN mode).
    mode: Option<ipc::Mode>,
    mixed_port: Option<u16>,
    active_profile_id: Option<String>,
    connected_target: Option<ipc::ConnectParams>,
    warning: Option<String>,
    tcp_only: bool,
    engine: Option<String>,
    sidecar_bins: Vec<PathBuf>,
    cancel: Option<Arc<AtomicBool>>,
}

/// The server automatic selection is using.
#[derive(Debug, Clone)]
struct Resolved {
    id: String,
    tcp_only: bool,
    engine: String,
}

impl Resolved {
    fn of(id: &str, p: &Profile, first_hop: Option<&Profile>) -> Self {
        Self { id: id.into(), tcp_only: tcp_only(p, first_hop), engine: p.engine_name().to_string() }
    }
}

fn tcp_only(profile: &Profile, first_hop: Option<&Profile>) -> bool {
    !first_hop.map_or_else(|| profile.supports_udp(), |first| chain_supports_udp(profile, first))
}

/// Present while the connection (or the one being made) is Auto.
#[derive(Debug, Clone)]
struct Auto {
    /// Tells apart successive Auto connections, so a probe round never applies to a newer one.
    epoch: u64,
    group: Option<String>,
    members: Vec<String>,
    /// False for sidecar-only lists, which cannot be switched live.
    live: bool,
    resolved: Option<Resolved>,
    /// Set once the connect has chosen; the controller waits for it.
    ready: bool,
    /// The next probe round picks the best server outright (Auto entered on a running engine).
    choose: bool,
    sched: Scheduler,
    decider: Decider,
    pushed_quality: Option<ipc::ServerQuality>,
    /// The `NO_REPLY` warning is showing.
    no_reply: bool,
}

impl Auto {
    fn new(group: Option<String>, members: Vec<String>, live: bool) -> Self {
        static EPOCH: AtomicU64 = AtomicU64::new(0);
        let now = Instant::now();
        Self {
            epoch: EPOCH.fetch_add(1, Ordering::Relaxed),
            group,
            members,
            live,
            resolved: None,
            ready: false,
            choose: false,
            sched: Scheduler::new(now),
            decider: Decider::new(now),
            pushed_quality: None,
            no_reply: false,
        }
    }
}

const REFRESH_FIRST: Duration = Duration::from_secs(60);
const REFRESH_EVERY: Duration = Duration::from_secs(12 * 3600);
/// How often each source is asked whether it wants to do something on its own.
const SOURCES_DUE_EVERY: Duration = Duration::from_secs(5 * 60);
const PROVIDER_MANAGED: &str = "This server is managed by its provider and cannot be viewed, exported or edited";
const MAX_SUBSCRIPTIONS: usize = 50;
const MAX_PING_IDS: usize = 200;
const PING_THREADS: usize = 8;
const PING_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_INFLIGHT_MAX: usize = 32;
/// How long a client's request waits for a test of a provider's server.
const PROBE_WAIT: Duration = Duration::from_secs(60);
const PROBE_BUSY: &str = "another server test is running; try again later";
/// How long a download waits for a connection that is being made.
const ROUTE_WAIT: Duration = Duration::from_secs(45);
const ROUTE_BUSY: &str = "the connection is still starting; try again when it is up";
const DELAY_URL: &str = "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204";
const CHAIN_QUALITY_UNAVAILABLE: &str = "quality check is unavailable for chained servers";
const AUTO_PROFILE_ID: &str = ipc::AUTO_PROFILE_ID;

struct Shared {
    inner: Mutex<Inner>,
    /// Serializes connect/disconnect/switch engine lifecycle transitions without holding `inner`.
    connect_op: Mutex<()>,
    /// Held while a temporary engine tests a provider's server, so one identity is never in two
    /// tests at once, and while such a server is changed or removed, so no test outlives its keys.
    /// Taken before `connect_op`. A test reads the servers only once it holds this.
    probes: Arc<Mutex<()>>,
    connect_gen: AtomicU64,
    ipv6_tun_failed: AtomicBool,
    status: Mutex<ipc::Status>,
    clients: Mutex<Vec<SyncSender<String>>>,
    pipe_name: String,
    engine_dir: PathBuf,
    run_dir: PathBuf,
    runtime_mode: ipc::RuntimeMode,
    usage: Arc<UsageTracker>,
    stop: AtomicBool,
    conns: AtomicUsize,
    /// True when this server instance raised (or adopted at production startup) WFP kill-switch filters.
    ks_active: AtomicBool,
    /// Held for a whole subscription refresh so refreshes never overlap.
    refresh_lock: Mutex<()>,
    /// Lock order: `connect_op`, `inner`, `auto`, `book`.
    auto: Mutex<Option<Auto>>,
    /// Probe history of the servers, kept across connects.
    book: Arc<Mutex<Book>>,
    /// Percent-encoded latency check URL.
    probe_url: String,
    quality: Arc<Quality>,
    firewall: Arc<dyn ks_plat::Firewall>,
    /// The running action of each provider.
    sources: Arc<Jobs>,
}

pub struct Server {
    shared: Arc<Shared>,
    sd: Sd,
    pending: HANDLE,
}

// SAFETY: `pending` is an unshared kernel handle owned by the Server.
unsafe impl Send for Server {}

#[derive(Clone)]
pub struct ServerHandle(Arc<Shared>);

impl ServerHandle {
    /// Ask `run` to return: sets the flag and connects once to wake the blocked accept.
    pub fn stop(&self) {
        self.0.stop.store(true, Ordering::SeqCst);
        self.0.quality.cancel();
        self.0.sources.cancel_all();
        let _ = File::open(&self.0.pipe_name);
    }
}

const ENTRY_UNAVAILABLE: &str = "The configured entry server is unavailable";

fn empty_status() -> ipc::Status {
    ipc::Status {
        state: ipc::State::Stopped,
        detail: String::new(),
        delay_ms: None,
        mode: None,
        proxy_port: None,
        active_profile_id: None,
        warning: None,
        tcp_only: false,
        engine: None,
        kill_switch_blocking: false,
        resolved_profile_id: None,
        quality: None,
        auto_candidates: None,
        auto_group: None,
    }
}

impl Server {
    /// Takes the pipe name (fails if it is already in use) and starts the engine monitor.
    pub fn new(store: Store, cfg: Config) -> io::Result<Self> {
        let sddl = match cfg.runtime_mode {
            ipc::RuntimeMode::UserMode => transport::user_mode_pipe_sddl()?,
            ipc::RuntimeMode::PrivilegedDaemon => transport::privileged_pipe_sddl(cfg.dev_owner_access),
        };
        let sd = Sd::from_sddl(&sddl)?;
        let pending = transport::create_pipe_instance(&cfg.pipe_name, true, &sd)?;
        log_info!("pipe accepted at {} (mode={:?})", cfg.pipe_name, cfg.runtime_mode);
        let run_dir = store.dir().join("run");
        let quality = Arc::new(Quality::new(store.dir().join("ipdb"), cfg.engine_dir.clone(), run_dir.clone()));
        let usage = Arc::new(UsageTracker::open(store.dir()));
        log_info!("pipe {} starting", cfg.pipe_name);
        log_info!("engine dir: {}", cfg.engine_dir.display());
        log_info!("run dir: {}", run_dir.display());
        // Drop secrets a crashed earlier run left behind; nothing is running yet.
        crate::supervisor::remove_run_secrets(&run_dir);
        crate::supervisor::sweep_run_folders(&run_dir);
        let auto = if cfg.runtime_mode == ipc::RuntimeMode::PrivilegedDaemon {
            let s = store.settings();
            if s.auto_connect {
                s.last_profile_id.clone().map(|id| {
                    let group = s.last_group.clone().filter(|_| id == AUTO_PROFILE_ID);
                    (id, s.last_mode.unwrap_or(ipc::Mode::Tun), group)
                })
            } else {
                None
            }
        } else {
            None
        };
        let ks_adopted = cfg.runtime_mode == ipc::RuntimeMode::PrivilegedDaemon
            && cfg.pipe_name == DEFAULT_PIPE
            && ks_plat::is_enabled();
        let mut status = empty_status();
        if store.entry_unavailable() {
            status.state = ipc::State::Failed;
            status.detail = ENTRY_UNAVAILABLE.into();
            status.kill_switch_blocking = ks_adopted;
        }
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                store,
                sup: None,
                mode: None,
                mixed_port: None,
                active_profile_id: None,
                connected_target: None,
                warning: None,
                tcp_only: false,
                engine: None,
                sidecar_bins: Vec::new(),
                cancel: None,
            }),
            connect_op: Mutex::new(()),
            probes: Arc::default(),
            connect_gen: AtomicU64::new(0),
            ipv6_tun_failed: AtomicBool::new(false),
            status: Mutex::new(status),
            clients: Mutex::new(Vec::new()),
            pipe_name: cfg.pipe_name,
            engine_dir: cfg.engine_dir,
            run_dir,
            quality,
            runtime_mode: cfg.runtime_mode,
            usage,
            stop: AtomicBool::new(false),
            conns: AtomicUsize::new(0),
            ks_active: AtomicBool::new(ks_adopted),
            refresh_lock: Mutex::new(()),
            auto: Mutex::new(None),
            book: Arc::default(),
            firewall: cfg.firewall,
            sources: Arc::default(),
            probe_url: cfg.probe_url.map_or_else(|| DELAY_URL.to_string(), |u| percent_encode(&u)),
        });
        let weak = Arc::downgrade(&shared);
        log::set_listener(Some(Arc::new(move |entry| {
            if let Some(sh) = weak.upgrade()
                && let Ok(val) = serde_json::to_value(entry)
            {
                sh.push("log", val);
            }
        })));
        for f in [monitor, traffic_loop, auto_loop] {
            let s = shared.clone();
            std::thread::spawn(move || f(&s));
        }
        let s = shared.clone();
        std::thread::spawn(move || refresher(&s));
        if let Some((profile_id, saved_mode, mut group)) = auto {
            let s = shared.clone();
            std::thread::spawn(move || {
                if !s.stop.load(Ordering::SeqCst) {
                    let forced_warn = if saved_mode != ipc::Mode::Tun {
                        log_warn!(
                            "auto-connect: saved mode was {:?}; enforcing TUN mode for privileged boot auto-connect",
                            saved_mode
                        );
                        Some("auto-connect enforced TUN mode (system proxy is not available without a user session)".to_string())
                    } else {
                        None
                    };
                    if let Some(g) = group.as_deref() {
                        let inner = lock_or_recover(&s.inner);
                        let in_group = |sp: &store::StoredProfile| {
                            sp.group.as_deref() == Some(g) && !is_info_banner_profile(&sp.profile)
                        };
                        if !inner.store.list().iter().any(in_group) {
                            log_warn!("auto-connect: the saved group has no servers any more; using all servers");
                            group = None;
                        }
                    }
                    log_info!("auto-connect: starting {profile_id} in tun mode");
                    if let Err(e) = connect_with_warning(
                        &s,
                        ipc::ConnectParams { profile_id, mode: ipc::Mode::Tun, group },
                        forced_warn,
                    ) {
                        log_warn!("auto-connect failed: {e}");
                    }
                }
            });
        }
        Ok(Self { shared, sd, pending })
    }

    pub fn handle(&self) -> ServerHandle {
        ServerHandle(self.shared.clone())
    }

    /// Accept loop; returns after `ServerHandle::stop`. The engine is stopped before returning.
    pub fn run(self) -> io::Result<()> {
        let mut cur = self.pending;
        let result = loop {
            if self.shared.stop.load(Ordering::SeqCst) {
                unsafe { CloseHandle(cur) };
                break Ok(());
            }
            // SAFETY: cur is a valid pipe instance.
            let connected = unsafe { ConnectNamedPipe(cur, null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            if self.shared.stop.load(Ordering::SeqCst) {
                unsafe { CloseHandle(cur) };
                break Ok(());
            }
            // Always hold a fresh listening instance before serving, so the name never lapses.
            let next = match transport::create_pipe_instance(&self.shared.pipe_name, false, &self.sd) {
                Ok(n) => n,
                Err(e) => {
                    log_error!("cannot create the next pipe instance: {e}");
                    unsafe { CloseHandle(cur) };
                    break Err(e);
                }
            };
            if connected && self.shared.conns.fetch_add(1, Ordering::SeqCst) < MAX_CONNECTIONS {
                // HANDLE is a raw pointer; pass it across as an integer.
                let (shared, raw) = (self.shared.clone(), cur as usize);
                std::thread::spawn(move || {
                    serve(&shared, raw as HANDLE);
                    shared.conns.fetch_sub(1, Ordering::SeqCst);
                });
            } else {
                if connected {
                    self.shared.conns.fetch_sub(1, Ordering::SeqCst);
                }
                unsafe { CloseHandle(cur) };
            }
            cur = next;
        };
        log_info!("accept loop ended");
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.usage.flush();
        let sup = {
            let mut inner = lock_or_recover(&self.shared.inner);
            if let Some(c) = inner.cancel.take() {
                c.store(true, Ordering::SeqCst);
            }
            inner.sup.take()
        };
        drop(sup);
        result
    }
}

impl Shared {
    #[allow(clippy::too_many_arguments)]
    fn set_status_ex(
        &self,
        state: ipc::State,
        detail: String,
        mode: Option<ipc::Mode>,
        proxy_port: Option<u16>,
        active_profile_id: Option<String>,
        warning: Option<String>,
        tcp_only: bool,
        engine: Option<String>,
        kill_switch_blocking: bool,
    ) {
        let st = ipc::Status {
            state,
            detail,
            delay_ms: None,
            mode,
            proxy_port,
            active_profile_id,
            warning,
            tcp_only,
            engine,
            kill_switch_blocking,
            resolved_profile_id: None,
            quality: None,
            auto_candidates: None,
            auto_group: None,
        };
        self.emit_state(st, None);
    }

    /// Fills the automatic-selection fields of an Auto status; a no-op for anything else.
    fn decorate(&self, st: &mut ipc::Status) {
        if st.active_profile_id.as_deref() != Some(AUTO_PROFILE_ID) {
            return;
        }
        let auto = lock_or_recover(&self.auto);
        let Some(a) = auto.as_ref() else { return };
        st.auto_group = a.group.clone();
        st.auto_candidates = Some(a.members.len() as u32);
        st.resolved_profile_id = None;
        st.quality = None;
        if st.state != ipc::State::Starting
            && let Some(r) = &a.resolved
        {
            st.resolved_profile_id = Some(r.id.clone());
            st.quality = lock_or_recover(&self.book).quality(&r.id);
            st.tcp_only = r.tcp_only;
            st.engine = Some(r.engine.clone());
        }
    }

    /// Stores and pushes a status. `reason` replaces `detail` in the event only, so a later `status`
    /// call does not repeat it.
    fn emit_state(&self, mut st: ipc::Status, reason: Option<&str>) -> ipc::Status {
        self.decorate(&mut st);
        *lock_or_recover(&self.status) = st.clone();
        let mut event = st.clone();
        if let Some(r) = reason {
            event.detail = r.to_string();
        }
        self.push("state", serde_json::to_value(event).unwrap());
        st
    }

    fn push(&self, event: &str, data: Value) {
        let ev = ipc::Event { event: event.into(), data };
        let line = serde_json::to_string(&ev).unwrap();
        let critical = event == "state";
        let mut clients = lock_or_recover(&self.clients);
        clients.retain(|tx| match tx.try_send(line.clone()) {
            Ok(()) => true,
            Err(TrySendError::Disconnected(_)) => false,
            // Never drop a client's subscription just because high-rate log/traffic messages filled the queue.
            Err(TrySendError::Full(_)) => !critical,
        });
    }

    /// Short single-line message with internal directories removed.
    fn scrub(&self, msg: &str) -> String {
        let mut s = msg.to_string();
        for p in [&self.engine_dir, &self.run_dir, self.run_dir.parent().unwrap_or(Path::new(""))] {
            let p = p.to_string_lossy();
            if !p.is_empty() {
                s = s.replace(&*p, "<dir>");
            }
        }
        s.replace(['\r', '\n'], " | ").chars().take(400).collect()
    }
}

const NO_V6: &str = "IPv6 unavailable on the tunnel adapter (another VPN client may disable it); IPv6 traffic is blocked instead";
const NO_V6_WINDOWS: &str = "IPv6 is disabled in Windows (Tcpip6 DisabledComponents); running IPv4-only tunnel";

fn ipv6_unavailable_warning() -> &'static str {
    if netif::windows_ipv6_disabled() { NO_V6_WINDOWS } else { NO_V6 }
}

const KS_BLOCKING: &str = "kill switch is on: traffic stays blocked until you disconnect";

fn target_meta(sh: &Shared, target: &Target) -> (bool, Option<String>, Vec<PathBuf>) {
    match target {
        Target::Single(p) => {
            let bins = match p.engine() {
                EngineKind::Sidecar(kind) => crate::sidecar::sidecar_binary_paths(kind, p, &sh.engine_dir),
                _ => Vec::new(),
            };
            (tcp_only(p, None), Some(p.engine_name().to_string()), bins)
        }
        Target::Selector { profiles, active_id, entry, .. } => {
            let active = profiles.iter().find(|(id, _)| id == active_id).map(|(_, p)| p);
            let tcp_only = active.is_some_and(|p| tcp_only(p, entry.as_ref().map(|h| &h.profile)));
            let engine = active.map_or("sing-box", |p| p.engine_name()).to_string();
            // Xray members share one process, which needs the same exemptions as a lone sidecar.
            let bins = profiles
                .iter()
                .map(|(_, p)| p).chain(entry.iter().map(|h| &h.profile))
                .find(|p| p.engine() == EngineKind::Sidecar(SidecarKind::Xray))
                .map_or_else(Vec::new, |p| {
                    crate::sidecar::sidecar_binary_paths(SidecarKind::Xray, p, &sh.engine_dir)
                });
            (tcp_only, Some(engine), bins)
        }
    }
}

fn ks_allow(sh: &Shared, extra_bins: &[PathBuf], luid: Option<u64>, allow_lan: bool) -> Allow {
    let mut app_paths = vec![sh.engine_dir.join("sing-box.exe")];
    app_paths.extend_from_slice(extra_bins);
    Allow {
        app_paths,
        tunnel_luids: luid.into_iter().collect(),
        allow_lan,
    }
}

/// Replaces the kill-switch policy. After an error the previous policy is still in force.
fn ks_set(sh: &Shared, extra_bins: &[PathBuf], luid: Option<u64>, allow_lan: bool) -> Result<(), String> {
    match sh.firewall.enable(&ks_allow(sh, extra_bins, luid, allow_lan)) {
        Ok(()) => {
            sh.ks_active.store(true, Ordering::SeqCst);
            Ok(())
        }
        Err(e) => {
            log_error!("kill switch update failed: {e}");
            Err("kill switch update failed".to_string())
        }
    }
}

/// Exactly what a running engine needs, so permissions of an earlier one end here.
fn ks_set_running(sh: &Shared, mode: ipc::Mode, tun_name: &str, extra_bins: &[PathBuf], allow_lan: bool) -> Result<(), String> {
    match mode {
        ipc::Mode::Tun => ks_enable_tun(sh, tun_name, extra_bins, allow_lan),
        ipc::Mode::SystemProxy => ks_set(sh, extra_bins, None, allow_lan),
    }
}

/// Opens the kill switch for the running TUN engine: waits (up to 5 s) for the adapter to appear,
/// then allows its LUID. On failure the engine-only rules stay, i.e. traffic remains blocked.
fn ks_enable_tun(sh: &Shared, name: &str, extra_bins: &[PathBuf], allow_lan: bool) -> Result<(), String> {
    let mut luid = None;
    for _ in 0..20 {
        luid = netif::tun_luid_named(name);
        if luid.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let luid = match luid {
        Some(l) => l,
        None => {
            log_warn!("kill switch: tunnel adapter '{name}' did not appear within 5 s");
            return Err("kill switch: tunnel adapter not found".to_string());
        }
    };
    ks_set(sh, extra_bins, Some(luid), allow_lan)
}

/// Every session kind that a connect or in-place restart must tear down first. Dropping them stops them.
type OldSessions = Option<Supervisor>;

fn take_sessions(inner: &mut Inner) -> OldSessions {
    inner.sup.take()
}

/// True when the IKEv2 connection under the engine is gone.
fn kernel_session_died(inner: &mut Inner) -> bool {
    inner.sup.as_ref().is_some_and(Supervisor::link_down)
}

/// A monitor status/kill-switch change applies only if no connect/disconnect bumped the generation since its snapshot.
fn monitor_update_is_current(snapshot_gen: u64, current_gen: u64) -> bool {
    snapshot_gen == current_gen
}

/// Turns an unexpected engine exit into `reconnecting` / `failed` states, and re-applies the
/// TUN kill-switch rule after an automatic restart (the adapter is recreated).
fn monitor(sh: &Shared) {
    let (mut attempt_seen, mut reconnecting) = (0u32, false);
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        // Lock order: connect_op, then inner. Serializes with connect/disconnect so this tick cannot
        // interleave with a lifecycle transition.
        let _op = lock_or_recover(&sh.connect_op);

        // Kernel (IKEv2) death: report and stop cleanly; the kill switch stays fail-closed.
        let dead = {
            let mut inner = lock_or_recover(&sh.inner);
            if kernel_session_died(&mut inner) {
                let sessions = inner.sup.take();
                inner.mode = None;
                inner.mixed_port = None;
                inner.active_profile_id = None;
                inner.connected_target = None;
                inner.warning = None;
                inner.tcp_only = false;
                inner.engine = None;
                inner.sidecar_bins.clear();
                *lock_or_recover(&sh.auto) = None;
                Some((inner.store.settings().kill_switch, sessions))
            } else {
                None
            }
        };
        if let Some((ks, sessions)) = dead {
            drop(sessions); // stops the kernel tunnel outside `inner`
            let mut detail = sh.scrub("kernel tunnel exited");
            if ks {
                detail = format!("{detail} | {KS_BLOCKING}");
            }
            log_error!("kernel tunnel exited unexpectedly");
            sh.set_status_ex(ipc::State::Failed, detail, None, None, None, None, false, None, ks);
            continue;
        }

        let (action, snap_gen) = {
            let mut inner = lock_or_recover(&sh.inner);
            let snap_gen = sh.connect_gen.load(Ordering::SeqCst);
            let Some(state) = inner.sup.as_ref().map(Supervisor::state) else {
                (attempt_seen, reconnecting) = (0, false);
                continue;
            };
            let action = match state {
                EngineState::Failed(m) => {
                    let ks = inner.store.settings().kill_switch;
                    inner.sup = None;
                    inner.mode = None;
                    inner.mixed_port = None;
                    inner.active_profile_id = None;
                    inner.connected_target = None;
                    inner.warning = None;
                    inner.tcp_only = false;
                    inner.engine = None;
                    inner.sidecar_bins.clear();
                    *lock_or_recover(&sh.auto) = None;
                    (attempt_seen, reconnecting) = (0, false);
                    Some((0u8, m, ks, false, None, None, None, None, String::new(), false, None, Vec::new()))
                }
                EngineState::Restarting { attempt } if attempt != attempt_seen => {
                    (attempt_seen, reconnecting) = (attempt, true);
                    Some((
                        1u8,
                        format!("attempt {attempt}"),
                        false,
                        false,
                        inner.mode,
                        inner.mixed_port,
                        inner.active_profile_id.clone(),
                        inner.warning.clone(),
                        String::new(),
                        inner.tcp_only,
                        inner.engine.clone(),
                        Vec::new(),
                    ))
                }
                EngineState::Running if reconnecting => {
                    (attempt_seen, reconnecting) = (0, false);
                    let settings = inner.store.settings();
                    let ks = settings.kill_switch;
                    let allow_lan = settings.allow_lan;
                    let tun_ipv6_wanted = settings.tun_ipv6;
                    let mode = inner.mode;
                    let mixed_port = inner.mixed_port;
                    let active_profile_id = inner.active_profile_id.clone();
                    let tun_ipv6 = inner.sup.as_ref().is_some_and(Supervisor::tun_ipv6);
                    let tun_name = inner.sup.as_ref().map_or_else(|| xsecure_core::TUN_NAME.to_string(), |s| s.tun_name().to_string());
                    let warn = if mode == Some(ipc::Mode::Tun) && tun_ipv6_wanted && !tun_ipv6 {
                        Some(ipv6_unavailable_warning().to_string())
                    } else {
                        inner.warning.clone()
                    };
                    inner.warning = warn.clone();
                    Some((
                        2u8,
                        String::new(),
                        ks,
                        allow_lan,
                        mode,
                        mixed_port,
                        active_profile_id,
                        warn,
                        tun_name,
                        inner.tcp_only,
                        inner.engine.clone(),
                        inner.sidecar_bins.clone(),
                    ))
                }
                _ => None,
            };
            (action, snap_gen)
        };
        let Some((kind, msg, ks, allow_lan, mode, mixed_port, active_profile_id, warn, tun_name, tcp_only, engine, sidecar_bins)) = action else {
            continue;
        };
        if !monitor_update_is_current(snap_gen, sh.connect_gen.load(Ordering::SeqCst)) {
            continue;
        }
        match kind {
            0 => {
                let mut detail = sh.scrub(&msg);
                if ks {
                    // Fail-closed: the kill switch is deliberately left in place.
                    detail = format!("{detail} | {KS_BLOCKING}");
                }
                log_error!("engine failed: {msg}");
                sh.set_status_ex(ipc::State::Failed, detail, None, None, None, None, false, None, ks);
            }
            1 => {
                log_warn!("engine restarting ({msg})");
                sh.set_status_ex(ipc::State::Reconnecting, msg, mode, mixed_port, active_profile_id, warn, tcp_only, engine, false);
            }
            2 => {
                sh.usage.reset_raw_baseline();
                let mut detail = warn.clone().unwrap_or_default();
                let mut blocked = false;
                if ks
                    && mode == Some(ipc::Mode::Tun)
                    && let Err(e) = ks_enable_tun(sh, &tun_name, &sidecar_bins, allow_lan)
                {
                    blocked = true;
                    detail = [format!("{e}; {KS_BLOCKING}"), detail].join(" | ").trim_end_matches(" | ").to_string();
                }
                log_info!("engine running again after a restart");
                sh.set_status_ex(ipc::State::Running, detail, mode, mixed_port, active_profile_id, warn, tcp_only, engine, blocked);
            }
            _ => {}
        }
    }
}

/// Polls clash_api `/connections` twice a second while running â€” EVEN with 0 connected IPC clients â€”
/// to keep persistent usage statistics accurate, and pushes enriched `traffic` events once a second
/// when clients are subscribed. Bytes a connection moves after its last sample cannot be attributed
/// to an app, so the interval bounds the "Unidentified" share.
fn traffic_loop(sh: &Shared) {
    // Rates of the first half of the current second, until the second half completes the event.
    let mut half: Option<(u64, u64)> = None;
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        let engine = {
            let inner = lock_or_recover(&sh.inner);
            inner
                .sup
                .as_ref()
                .filter(|s| s.state() == EngineState::Running)
                .map(|s| (s.clash(), inner.sidecar_bins.clone(), sh.connect_gen.load(Ordering::SeqCst)))
        };
        let Some((c, sidecar_bins, snap_gen)) = engine else {
            sh.usage.flush_if_due(Instant::now());
            half = None;
            continue;
        };
        let Ok(body) = c.get("/connections", Duration::from_secs(2)) else { continue };
        let Some(snap) = clash::parse_connections(&body) else { continue };
        let (up, down) = (snap.upload_total, snap.download_total);
        let unknown = sh.usage.unknown_profile_ids(&snap.connections);
        if !unknown.is_empty() {
            let names: Vec<(String, String)> = {
                let inner = lock_or_recover(&sh.inner);
                unknown
                    .into_iter()
                    .filter_map(|id| inner.store.get(&id).map(|sp| (id, sp.profile.name.clone())))
                    .collect()
            };
            for (id, name) in names {
                sh.usage.remember_profile_name(&id, &name);
            }
        }
        let now = Instant::now();
        let sample = {
            // Under `inner`, so the engine cannot be swapped (and the baseline reset) in between.
            let inner = lock_or_recover(&sh.inner);
            if inner.sup.is_none() || sh.connect_gen.load(Ordering::SeqCst) != snap_gen {
                continue;
            }
            sh.usage.record_sample(up, down, &snap.connections, &sidecar_bins, now, now_unix())
        };
        sh.usage.flush_if_due(now);
        let Some((first_up, first_down)) = half.take() else {
            half = Some((sample.up_bps, sample.down_bps));
            continue;
        };
        if !lock_or_recover(&sh.clients).is_empty() {
            let t = ipc::Traffic {
                up_bps: first_up.midpoint(sample.up_bps),
                down_bps: first_down.midpoint(sample.down_bps),
                up_total: up,
                down_total: down,
                session_up: sample.session_up,
                session_down: sample.session_down,
                all_time_up: sample.all_time_up,
                all_time_down: sample.all_time_down,
            };
            sh.push("traffic", serde_json::to_value(t).unwrap());
        }
    }
}

fn percent_encode(url: &str) -> String {
    url.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// The engine answers 503/504 when the server itself could not be reached; anything else (the API
/// gone, a malformed reply) says nothing about the server.
fn server_failed(error: &str) -> bool {
    ["engine API: HTTP/1.1 408", "engine API: HTTP/1.1 503", "engine API: HTTP/1.1 504"]
        .iter()
        .any(|p| error.starts_with(p) || error.starts_with(&p.replace("1.1", "1.0")))
}

/// Probes `ids` through the running engine on detached threads, so a slow server blocks nobody.
/// Yields `(id, delay)` with `None` for a failed server; disconnects when all workers are done.
/// Setting `cancel` or dropping the receiver stops the remaining work.
fn spawn_probes(clash: Clash, ids: Vec<String>, url: String, cancel: Arc<AtomicBool>) -> Receiver<(String, Option<u32>)> {
    let (tx, rx) = sync_channel(ids.len().max(1));
    let workers = ids.len().min(PROBE_THREADS);
    let (ids, next) = (Arc::new(ids), Arc::new(AtomicUsize::new(0)));
    for _ in 0..workers {
        let (clash, ids, next, url, cancel, tx) =
            (clash.clone(), ids.clone(), next.clone(), url.clone(), cancel.clone(), tx.clone());
        std::thread::spawn(move || {
            probe_worker(&clash, &ids, &next, &url, |i, res| {
                if cancel.load(Ordering::SeqCst) {
                    return false;
                }
                let delay = match res {
                    Ok(ms) => Some(ms),
                    Err(e) if server_failed(&e) => None,
                    Err(_) => return true,
                };
                tx.send((ids[i].clone(), delay)).is_ok()
            });
        });
    }
    rx
}

/// Moves the running selector to `id` and updates everything that names the server in use.
fn switch_member(sh: &Shared, inner: &mut Inner, id: &str, flush: bool) -> Result<(), String> {
    let stored = inner.store.get(id).ok_or("unknown profile")?;
    let profile = &stored.profile;
    let resolved = Resolved::of(id, profile, inner.store.entry().map(|h| &h.profile));
    inner.sup.as_ref().ok_or("not connected")?.switch_selector(id, flush)?;
    inner.tcp_only = resolved.tcp_only;
    inner.engine = Some(resolved.engine.clone());
    if let Some(a) = lock_or_recover(&sh.auto).as_mut() {
        a.resolved = Some(resolved);
    }
    sh.usage.on_switch(id, &profile.name, false, now_unix());
    Ok(())
}

/// The first choice of an Auto connection: probes every member through the running engine and moves
/// to the best within `SETTLE_BUDGET`; `keep` stays if it answers. The caller holds `connect_op` and
/// has published the engine. Returns a warning when nothing answered, `Err` when cancelled.
fn auto_settle(sh: &Shared, my_gen: u64, cancel: &Arc<AtomicBool>, keep: Option<&str>) -> Result<Option<String>, String> {
    let cancelled = || cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen;
    let (clash, pid, members, start) = {
        let inner = lock_or_recover(&sh.inner);
        if cancelled() {
            return Err("connection cancelled".into());
        }
        let mut auto = lock_or_recover(&sh.auto);
        let (Some(sup), Some(a)) = (inner.sup.as_ref(), auto.as_mut()) else { return Ok(None) };
        let Some(mut start) = a.resolved.as_ref().map(|r| r.id.clone()) else { return Ok(None) };
        let mounted = sup.selector_ids();
        let members: Vec<String> = a.members.iter().filter(|id| mounted.contains(id)).cloned().collect();
        // Xray may have refused some configs, including that of the server meant to start.
        if !mounted.contains(&start)
            && let Some((id, sp)) = members.first().and_then(|id| Some((id, inner.store.get(id)?)))
        {
            a.resolved = Some(Resolved::of(id, &sp.profile, inner.store.entry().map(|h| &h.profile)));
            start = id.clone();
        }
        (sup.clash(), sup.pid(), members, start)
    };
    let round = Instant::now();
    let rx = spawn_probes(clash, members.clone(), sh.probe_url.clone(), cancel.clone());
    let mut done = false;
    while !done && round.elapsed() < SETTLE_BUDGET {
        if cancelled() {
            return Err("connection cancelled".into());
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((id, delay)) => lock_or_recover(&sh.book).record(&id, round, delay),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => done = true,
        }
    }
    if !done {
        // Late answers still count for the next decision.
        let (book, cancel) = (sh.book.clone(), cancel.clone());
        std::thread::spawn(move || {
            for (id, delay) in rx {
                if cancel.load(Ordering::SeqCst) {
                    return;
                }
                lock_or_recover(&book).record(&id, round, delay);
            }
        });
    }

    let mut inner = lock_or_recover(&sh.inner);
    if cancelled() {
        return Err("connection cancelled".into());
    }
    let (best, start_ok) = {
        let book = lock_or_recover(&sh.book);
        let kept = keep.filter(|k| members.iter().any(|m| m == k) && book.responding(k)).map(String::from);
        (kept.or_else(|| auto_select::best_responding(&book, &members, round)), book.responding(&start))
    };
    if let Some(best) = best.as_deref().filter(|b| *b != start)
        && let Err(e) = switch_member(sh, &mut inner, best, !start_ok)
    {
        log_warn!("auto: could not move to the best server: {}", sh.scrub(&e));
    }
    // An engine restart while probing may have gone unseen by the monitor (it waits for `connect_op`).
    let mut ks_warning = None;
    let restarted = inner.sup.as_ref().filter(|s| s.pid() != pid && s.state() == EngineState::Running);
    if let Some(sup) = restarted {
        sh.usage.reset_raw_baseline();
        let settings = inner.store.settings();
        if settings.kill_switch
            && inner.mode == Some(ipc::Mode::Tun)
            && sh.runtime_mode == ipc::RuntimeMode::PrivilegedDaemon
        {
            ks_warning = ks_enable_tun(sh, sup.tun_name(), &inner.sidecar_bins, settings.allow_lan)
                .err()
                .map(|e| format!("{e}; {KS_BLOCKING}"));
        }
    }
    let mut auto = lock_or_recover(&sh.auto);
    let Some(a) = auto.as_mut() else { return Ok(None) };
    let now = Instant::now();
    a.ready = true;
    a.sched = Scheduler::new(now);
    a.decider = Decider::new(now);
    a.no_reply = best.is_none();
    let resolved = a.resolved.as_ref().map(|r| r.id.clone()).unwrap_or_default();
    a.pushed_quality = lock_or_recover(&sh.book).quality(&resolved);
    if best.is_none() {
        a.sched.after_round(1, now);
        log_warn!("auto: {NO_REPLY}");
    } else {
        log_info!("auto: using {resolved}");
    }
    let warnings: Vec<String> = ks_warning.into_iter().chain(best.is_none().then(|| NO_REPLY.to_string())).collect();
    Ok((!warnings.is_empty()).then(|| warnings.join(" | ")))
}

/// While an Auto connection runs: probes on schedule and switches when the rules say so.
fn auto_loop(sh: &Shared) {
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        auto_round(sh);
    }
}

fn auto_round(sh: &Shared) {
    // Snapshot, then probe holding no locks.
    let (clash, snap_gen, epoch, cancel, current, due) = {
        let inner = lock_or_recover(&sh.inner);
        let Some(sup) = inner.sup.as_ref().filter(|s| s.state() == EngineState::Running) else { return };
        let Some(cancel) = inner.cancel.clone() else { return };
        let mut auto = lock_or_recover(&sh.auto);
        let Some(a) = auto.as_mut().filter(|a| a.live && a.ready) else { return };
        let Some(current) = a.resolved.as_ref().map(|r| r.id.clone()) else { return };
        let members: Vec<String> = a.members.iter().filter(|id| inner.store.get(id).is_some()).cloned().collect();
        let mut book = lock_or_recover(&sh.book);
        book.retain(|id| inner.store.get(id).is_some());
        let due = a.sched.due(&book, &current, &members, Instant::now());
        if due.is_empty() {
            return;
        }
        (sup.clash(), sh.connect_gen.load(Ordering::SeqCst), a.epoch, cancel, current, due)
    };
    let stale = || sh.stop.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != snap_gen;
    let round = Instant::now();
    let rx = spawn_probes(clash, due, sh.probe_url.clone(), cancel);
    let mut results = Vec::new();
    loop {
        if stale() {
            return;
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(r) => results.push(r),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    let _op = lock_or_recover(&sh.connect_op);
    let mut inner = lock_or_recover(&sh.inner);
    let running = inner.sup.as_ref().is_some_and(|s| s.state() == EngineState::Running);
    if stale() || !running || lock_or_recover(&sh.status).state != ipc::State::Running {
        return;
    }
    let now = Instant::now();
    let (decision, choose) = {
        let mut auto = lock_or_recover(&sh.auto);
        let Some(a) = auto.as_mut().filter(|a| a.ready && a.epoch == epoch) else { return };
        if a.resolved.as_ref().is_none_or(|r| r.id != current) {
            return;
        }
        let members: Vec<String> = a.members.iter().filter(|id| inner.store.get(id).is_some()).cloned().collect();
        let mut book = lock_or_recover(&sh.book);
        // Several servers and none answered: most likely the local network, so only the current
        // server is charged with the failure.
        let outage = results.len() > 1 && results.iter().all(|(_, d)| d.is_none());
        for (id, delay) in &results {
            if !outage || *id == current {
                book.record(id, round, *delay);
            }
        }
        let choose = std::mem::take(&mut a.choose);
        let decision = if choose {
            match auto_select::best_responding(&book, &members, round) {
                Some(best) if best != current && !book.responding(&current) => Decision::Failover(best),
                Some(best) if best != current => Decision::Better(best),
                _ => Decision::Stay,
            }
        } else {
            a.decider.decide(&book, &current, &members, now)
        };
        (decision, choose)
    };
    let switched = match &decision {
        Decision::Stay => None,
        Decision::Failover(id) => Some((id, true, "auto_failover")),
        Decision::Better(id) => Some((id, false, "auto_better")),
    };
    let mut reason = None;
    if let Some((id, flush, why)) = switched {
        match switch_member(sh, &mut inner, id, flush) {
            Ok(()) => {
                log_info!("auto: {why} {current} -> {id}");
                // Choosing right after entering Auto is what the user asked for, not a surprise.
                reason = (!choose).then_some(why);
                if let Some(a) = lock_or_recover(&sh.auto).as_mut() {
                    a.decider.switched(now);
                }
            }
            Err(e) => log_warn!("auto: switch failed: {}", sh.scrub(&e)),
        }
    }

    let (changed, cleared) = {
        let mut auto = lock_or_recover(&sh.auto);
        let Some(a) = auto.as_mut() else { return };
        let Some(resolved) = a.resolved.as_ref().map(|r| r.id.clone()) else { return };
        let book = lock_or_recover(&sh.book);
        a.sched.after_round(book.failures_in_a_row(&resolved), now);
        let quality = book.quality(&resolved);
        let changed = resolved != current || auto_select::quality_changed(a.pushed_quality, quality);
        let cleared = a.no_reply && book.responding(&resolved);
        if changed || cleared {
            a.pushed_quality = quality;
        }
        a.no_reply &= !cleared;
        (changed, cleared)
    };
    if !changed && !cleared {
        return;
    }
    let mut st = lock_or_recover(&sh.status).clone();
    if cleared {
        let strip = |w: &str| w.replace(NO_REPLY, "").trim_matches([' ', '|']).to_string();
        inner.warning = inner.warning.as_deref().map(strip).filter(|w| !w.is_empty());
        st.warning = inner.warning.clone();
        st.detail = strip(&st.detail);
    }
    drop(inner);
    sh.emit_state(st, reason);
}

/// Refreshes every subscription 1 min after start, then every 12 h. Sources are asked for due
/// work 1 min after start, then every 5 min.
fn refresher(sh: &Arc<Shared>) {
    let mut wait = REFRESH_FIRST;
    let mut sources_due = Instant::now() + REFRESH_FIRST;
    loop {
        let until = Instant::now() + wait;
        while Instant::now() < until {
            if sh.stop.load(Ordering::SeqCst) {
                return;
            }
            if Instant::now() >= sources_due {
                sources::run_due(&sh.sources, Host(sh.clone()), now_unix());
                sources_due = Instant::now() + SOURCES_DUE_EVERY;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        // A connection that was still starting is asked again soon, not in 12 hours.
        wait = if refresh(sh, None).is_err_and(|e| e == ROUTE_BUSY) { REFRESH_FIRST } else { REFRESH_EVERY };
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The proxy for the service's own downloads: the current connection's private one in every mode, or
/// none when not connected. TUN mode needs it too: an engine torn down mid-download must fail the
/// request rather than let it carry on outside the tunnel. `Err` while a connection is being made,
/// rebuilt or restarted.
fn route(inner: &Inner) -> Result<Option<String>, ()> {
    match &inner.sup {
        Some(sup) if sup.state() == EngineState::Running => Ok(Some(sup.service_proxy().to_string())),
        None if inner.connected_target.is_none() => Ok(None),
        _ => Err(()),
    }
}

/// Waits until there is a [`route`]. Call it for every download, holding no lock.
fn wait_for_route(sh: &Shared, cancel: &AtomicBool) -> Result<Option<String>, SourceError> {
    let deadline = Instant::now() + ROUTE_WAIT;
    loop {
        if let Ok(proxy) = route(&lock_or_recover(&sh.inner)) {
            return Ok(proxy);
        }
        check_waiting(sh, cancel)?;
        if Instant::now() >= deadline {
            return Err(SourceError::Refused(ROUTE_BUSY));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Takes `probes`, waiting for a running test to end, for ever when there is no `limit`. Holding
/// `connect_op` or `inner` here would deadlock.
fn claim_probes<'a>(sh: &'a Shared, cancel: &AtomicBool, limit: Option<Duration>) -> Result<MutexGuard<'a, ()>, SourceError> {
    let start = Instant::now();
    loop {
        match sh.probes.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {}
        }
        check_waiting(sh, cancel)?;
        if limit.is_some_and(|limit| start.elapsed() >= limit) {
            return Err(SourceError::Refused(PROBE_BUSY));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn check_waiting(sh: &Shared, cancel: &AtomicBool) -> Result<(), SourceError> {
    if sh.stop.load(Ordering::SeqCst) {
        return Err(SourceError::Host("service is stopping".into()));
    }
    if cancel.load(Ordering::SeqCst) { Err(SourceError::Cancelled) } else { Ok(()) }
}

/// [`claim_probes`] for a client's request that changes server `id`; None when no provider owns it.
fn claim_probes_for<'a>(sh: &'a Shared, id: Option<&str>) -> Result<Option<MutexGuard<'a, ()>>, String> {
    let owned = id.is_some_and(|id| lock_or_recover(&sh.inner).store.provider_of(id).is_some());
    owned.then(|| claim_probes(sh, &AtomicBool::new(false), Some(PROBE_WAIT))).transpose().map_err(|e| e.to_string())
}

/// Fetch, parse and apply one subscription (or all). Never refreshes concurrently with itself;
/// the store lock is not held while downloading. Failures keep the old profiles.
fn refresh(sh: &Arc<Shared>, id: Option<&str>) -> Result<Vec<ipc::RefreshItem>, String> {
    struct RefreshTarget {
        id: String,
        url: String,
        user_agent: Option<String>,
    }
    let _one_at_a_time = lock_or_recover(&sh.refresh_lock);
    let targets = {
        let inner = lock_or_recover(&sh.inner);
        match id {
            Some(i) => {
                let s = inner.store.subscription(i).ok_or("unknown subscription")?;
                vec![RefreshTarget { id: s.id.clone(), url: s.url.clone(), user_agent: s.user_agent.clone() }]
            }
            None => inner
                .store
                .subscriptions()
                .iter()
                .map(|s| RefreshTarget { id: s.id.clone(), url: s.url.clone(), user_agent: s.user_agent.clone() })
                .collect(),
        }
    };
    log_info!("refreshing {} subscription(s)", targets.len());
    let mut out = Vec::new();
    for RefreshTarget { id, url, user_agent } in targets {
        // For each one: applying the last one, or the user, may have changed the connection.
        let proxy = wait_for_route(sh, &AtomicBool::new(false)).map_err(|e| e.to_string())?;
        let mut opts = FetchOptions { proxy, ..FetchOptions::default() };
        if let Some(u) = user_agent.filter(|s| !s.trim().is_empty()) {
            opts.user_agent = u;
        }
        let res = subscriptions::fetch(&url, &opts)
            .map_err(|e| e.to_string().replace(&url, "<subscription-url>"))
            .and_then(|body| {
                let (ok, bad) = subscriptions::parse_subscription(&body);
                if ok.is_empty() { Err(format!("no profiles found ({} entries rejected)", bad.len())) } else { Ok(ok) }
            });
        let error = res.as_ref().err().cloned();
        let n = {
            let _op = lock_or_recover(&sh.connect_op);
            let mut inner = lock_or_recover(&sh.inner);
            let had_entry = inner.store.entry().is_some();
            let n = inner.store.apply_refresh(&id, res, now_unix()).map_err(io_err)?;
            if had_entry && inner.store.entry().is_none() {
                reload_entry(sh, &mut inner);
            }
            n
        };
        match &error {
            Some(e) => log_warn!("subscription {id}: refresh failed: {e}"),
            None => log_info!("subscription {id}: refreshed, {} profile(s)", n.unwrap_or(0)),
        }
        out.push(ipc::RefreshItem { id, profiles: n.unwrap_or(0), error });
    }
    Ok(out)
}

/// TCP connect time to each profile's server:port, at most `PING_THREADS` at a time. While our
/// TUN is up the connections are sent around it, straight from the physical adapter.
fn ping(sh: &Shared, ids: Vec<String>) -> Result<Vec<ipc::PingEntry>, String> {
    if ids.len() > MAX_PING_IDS || !ids.iter().all(|i| valid_id(i)) {
        return Err("invalid ids".into());
    }
    let targets: Vec<_> = {
        let inner = lock_or_recover(&sh.inner);
        ids.into_iter()
            .map(|i| {
                let t = match inner.store.get(&i) {
                    None => Err("unknown profile"),
                    Some(_) if inner.store.settings().entry.is_some() => Err("use the URL test for chained servers"),
                    Some(p) => Ok((p.profile.server.clone(), p.profile.port)),
                };
                (i, t)
            })
            .collect()
    };
    let bypass = bypass::tunnel_up();
    // The kill switch does not permit this process; open TCP for it only while the test runs.
    let _permit = if bypass && targets.iter().any(|(_, target)| target.is_ok()) && sh.ks_active.load(Ordering::SeqCst) {
        Some(crate::killswitch::KillSwitch::permit_probes().map_err(|e| {
            log_warn!("ping: could not open the kill switch for the test: {e}");
            "cannot test servers while the kill switch is on".to_string()
        })?)
    } else {
        None
    };
    let next = AtomicUsize::new(0);
    let results = Mutex::new(vec![None; targets.len()]);
    std::thread::scope(|sc| {
        for _ in 0..PING_THREADS.min(targets.len()) {
            sc.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some((id, t)) = targets.get(i) else { return };
                    let (ms, error) = match t {
                        Err(e) => (None, Some((*e).to_string())),
                        Ok((host, port)) => match tcp_ms(host, *port, bypass) {
                            Ok(ms) => (Some(ms), None),
                            Err(e) => (None, Some(e)),
                        },
                    };
                    lock_or_recover(&results)[i] = Some(ipc::PingEntry { id: id.clone(), ms, error });
                }
            });
        }
    });
    Ok(results.into_inner().unwrap_or_else(PoisonError::into_inner).into_iter().flatten().collect())
}

/// Real URL latency test via a temporary inbound-less `sing-box` instance, batched by 50.
fn urltest(sh: &Shared, ids: Vec<String>) -> Result<Vec<ipc::PingEntry>, String> {
    if ids.len() > MAX_PING_IDS || !ids.iter().all(|i| valid_id(i)) {
        return Err("invalid ids".into());
    }
    let mut entries: Vec<Option<ipc::PingEntry>> = vec![None; ids.len()];
    let mut compat: Vec<(String, xsecure_core::Profile)> = Vec::new();
    let mut seen_compat = BTreeSet::new();

    // Taken before reading the servers, so a test that waited uses them as they are now. Asked again
    // under the lock that reads them: the entry may have become a provider's server meanwhile.
    let mut probes = None;
    let (remote_dns, entry) = {
        let inner = loop {
            let inner = lock_or_recover(&sh.inner);
            let mut used = ids.iter().chain(inner.store.settings().entry.as_ref());
            if probes.is_some() || !used.any(|id| inner.store.provider_of(id).is_some()) {
                break inner;
            }
            drop(inner);
            probes = Some(lock_or_recover(&sh.probes));
        };
        if inner.store.entry_unavailable() {
            return Err(ENTRY_UNAVAILABLE.into());
        }
        for (i, id) in ids.iter().enumerate() {
            match inner.store.get(id) {
                None => {
                    entries[i] = Some(ipc::PingEntry {
                        id: id.clone(),
                        ms: None,
                        error: Some("unknown profile".to_string()),
                    });
                }
                Some(stored) => {
                    if is_info_banner_profile(&stored.profile) {
                        entries[i] = Some(ipc::PingEntry {
                            id: id.clone(),
                            ms: None,
                            error: Some("info banner (not a server)".to_string()),
                        });
                    } else {
                        if !is_probeable_stored(&inner.store, stored) {
                            entries[i] = Some(ipc::PingEntry {
                                id: id.clone(),
                                ms: None,
                                error: Some(exit_reason(stored, inner.store.entry()).unwrap_or_else(|| "unsupported protocol for URL test".into())),
                            });
                        } else if seen_compat.insert(id.clone()) {
                            compat.push((id.clone(), stored.profile.clone()));
                        }
                    }
                }
            }
        }
        (inner.store.settings().remote_dns.clone(), first_hop(&inner.store))
    };

    let mut results_by_id: HashMap<String, Result<u32, String>> = HashMap::new();
    // Every batch starts an engine. A VPN entry logs in at each start, so it gets a single batch.
    let batch = if entry.as_ref().is_some_and(|h| h.profile.logs_in_on_start()) { MAX_PING_IDS } else { 50 };
    for chunk in compat.chunks(batch) {
        match Supervisor::urltest(chunk, entry.as_deref(), &remote_dns, &sh.probe_url, &sh.engine_dir, &sh.run_dir) {
            Ok(res) => {
                for (id, r) in res {
                    results_by_id.insert(id, r);
                }
            }
            Err(e) => {
                for (id, _) in chunk {
                    results_by_id.insert(id.clone(), Err(e.clone()));
                }
            }
        }
    }

    for (i, id) in ids.into_iter().enumerate() {
        if entries[i].is_none() {
            let (ms, error) = match results_by_id.get(&id) {
                Some(Ok(ms)) => (Some(*ms), None),
                Some(Err(e)) => (None, Some(e.clone())),
                None => (None, Some("urltest failed".to_string())),
            };
            entries[i] = Some(ipc::PingEntry { id, ms, error });
        }
    }

    Ok(entries.into_iter().flatten().collect())
}

/// Starts a background quality check; results are read with `quality.status`.
fn quality_start(sh: &Arc<Shared>, ids: Vec<String>) -> Result<(), String> {
    if ids.len() > MAX_PING_IDS || !ids.iter().all(|i| valid_id(i)) {
        return Err("invalid ids".into());
    }
    let mut seen = BTreeSet::new();
    let ids: Vec<String> = ids.into_iter().filter(|id| seen.insert(id.clone())).collect();
    let provider_probe = {
        let inner = lock_or_recover(&sh.inner);
        ids.iter().any(|id| inner.store.provider_of(id).is_some())
    };
    let gate = provider_probe.then(|| sh.probes.clone());
    let total = ids.len();
    let shared = sh.clone();
    Quality::start(&sh.quality, total, gate, move || quality_plan(&shared, ids))
}

/// The servers as they are now. Called when the check starts, not when it is asked for.
fn quality_plan(sh: &Shared, ids: Vec<String>) -> Plan {
    let mut targets = Vec::new();
    let mut rejected = Vec::new();
    let remote_dns = {
        let inner = lock_or_recover(&sh.inner);
        for id in ids {
            match inner.store.get(&id) {
                None => rejected.push((id, "unknown profile")),
                Some(_) if inner.store.settings().entry.is_some() => rejected.push((id, CHAIN_QUALITY_UNAVAILABLE)),
                Some(s) if is_info_banner_profile(&s.profile) => rejected.push((id, "info banner (not a server)")),
                Some(s) if !is_probeable(&id, &s.profile) => {
                    rejected.push((id, "unsupported protocol for quality check"))
                }
                Some(s) => targets.push((id, s.profile.clone())),
            }
        }
        inner.store.settings().remote_dns.clone()
    };
    Plan { targets, rejected, remote_dns }
}

static DNS_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn resolve_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let cur = DNS_INFLIGHT.fetch_add(1, Ordering::SeqCst);
    if cur >= DNS_INFLIGHT_MAX {
        DNS_INFLIGHT.fetch_sub(1, Ordering::SeqCst);
        return Err("resolver busy".into());
    }
    let host_owned = host.to_string();
    let (tx, rx) = sync_channel(1);
    std::thread::spawn(move || {
        let res = (host_owned.as_str(), port).to_socket_addrs().map(|mut it| it.next());
        DNS_INFLIGHT.fetch_sub(1, Ordering::SeqCst);
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(Some(addr))) => Ok(addr),
        Ok(Ok(None)) | Ok(Err(_)) => Err("cannot resolve host".into()),
        Err(_) => Err("dns timed out".into()),
    }
}

fn tcp_ms(host: &str, port: u16, bypass: bool) -> Result<u32, String> {
    let addr = resolve_with_timeout(host, port, PING_TIMEOUT)?;
    // A loopback server is not reachable through the physical adapter, and needs no bypass.
    let connected = if bypass && !addr.ip().is_loopback() {
        // Never fall back to an ordinary socket: its time would be the TUN's, not the server's.
        let adapter = bypass::physical_interface(addr.is_ipv6()).ok_or("no network adapter for this address")?;
        bypass::connect_ms(addr, adapter.index, PING_TIMEOUT)
    } else {
        let t = Instant::now();
        TcpStream::connect_timeout(&addr, PING_TIMEOUT).map(|_| t.elapsed().as_millis() as u32)
    };
    match connected {
        Ok(ms) => Ok(ms),
        Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => Err("timed out".into()),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Err("connection refused".into()),
        Err(_) => Err("connect failed".into()),
    }
}

/// Delay through the proxy outbound via the engine's own delay test; None on any failure.
fn proxy_delay(c: &Clash, url: &str) -> Option<u32> {
    let path = format!("/proxies/proxy/delay?url={url}&timeout=5000");
    let v: Value = serde_json::from_str(&c.get(&path, Duration::from_secs(7)).ok()?).ok()?;
    v["delay"].as_u64().map(|d| d as u32)
}

fn peek(h: HANDLE) -> io::Result<u32> {
    let mut avail = 0u32;
    // SAFETY: h is a valid pipe handle; only the availability out-parameter is requested.
    let ok = unsafe { PeekNamedPipe(h, null_mut(), 0, null_mut(), &mut avail, null_mut()) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(avail) }
}

/// Start time of the write currently blocked on one connection (None when no write is in progress).
type WriteClock = Arc<Mutex<Option<Instant>>>;

/// A write blocked longer than this means the client stopped reading; its connection is closed.
const WRITE_STALL_LIMIT: Duration = Duration::from_secs(15);

/// Pure timing decision for the write watchdog.
fn write_stalled(started: Option<Instant>, now: Instant, limit: Duration) -> bool {
    started.is_some_and(|t| now.saturating_duration_since(t) > limit)
}

/// Cancels a write stuck past `WRITE_STALL_LIMIT`. Dropping it stops and joins the thread, so it
/// never touches the handle after the connection has closed it.
// shortcut: cancels blocking synchronous pipe I/O with CancelIoEx; overlapped I/O with per-write timeouts is the proper fix.
struct WriteWatchdog {
    stop: Option<SyncSender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl WriteWatchdog {
    fn spawn(h: HANDLE, clock: WriteClock) -> Self {
        let (stop, stop_rx) = sync_channel::<()>(0);
        let h = h as usize;
        let thread = std::thread::spawn(move || {
            // Ends when the sender drops (connection over) or a stalled write was cancelled.
            while let Err(RecvTimeoutError::Timeout) = stop_rx.recv_timeout(Duration::from_secs(1)) {
                let started = *lock_or_recover(&clock);
                if write_stalled(started, Instant::now(), WRITE_STALL_LIMIT) {
                    log_warn!("pipe client stopped reading; closing its connection");
                    // SAFETY: the handle is open: Drop joins this thread before the File closes it.
                    unsafe { CancelIoEx(h as HANDLE, null()) };
                    return;
                }
            }
        });
        Self { stop: Some(stop), thread: Some(thread) }
    }
}

impl Drop for WriteWatchdog {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn write_line(f: &mut File, clock: &WriteClock, line: &str) -> io::Result<()> {
    let mut b = Vec::with_capacity(line.len() + 1);
    b.extend_from_slice(line.as_bytes());
    b.push(b'\n');
    *lock_or_recover(clock) = Some(Instant::now());
    let r = f.write_all(&b);
    *lock_or_recover(clock) = None;
    r
}

fn reply(id: u64, r: Result<Value, String>) -> String {
    let resp = match r {
        Ok(v) => Response { id, result: Some(v), error: None },
        Err(e) => Response { id, result: None, error: Some(e) },
    };
    serde_json::to_string(&resp).unwrap()
}

/// One connection. Owns `h` (closed when the `File` drops).
fn serve(sh: &Arc<Shared>, h: HANDLE) {
    let t = Instant::now();
    log_info!("client connected ({} active)", sh.conns.load(Ordering::SeqCst));
    serve_conn(sh, h);
    log_debug!("client disconnected after {:?}", t.elapsed());
}

fn serve_conn(sh: &Arc<Shared>, h: HANDLE) {
    // SAFETY: we own h; File closes it.
    let mut f = unsafe { File::from_raw_handle(h as RawHandle) };
    let clock: WriteClock = Arc::new(Mutex::new(None));
    // Declared after `f`, so it drops first: the watchdog is joined before the handle closes.
    let _watchdog = WriteWatchdog::spawn(h, Arc::clone(&clock));
    let (tx, rx): (SyncSender<String>, Receiver<String>) = sync_channel(256);
    let inflight = Arc::new(AtomicUsize::new(0));
    let (mut greeted, mut buf, mut chunk, start) = (false, Vec::<u8>::new(), vec![0u8; 64 * 1024], Instant::now());
    while !sh.stop.load(Ordering::SeqCst) {
        while let Ok(line) = rx.try_recv() {
            if write_line(&mut f, &clock, &line).is_err() {
                return;
            }
        }
        let avail = match peek(h) {
            Ok(a) => a,
            Err(_) => return, // client went away
        };
        if avail == 0 {
            if !greeted && start.elapsed() > HELLO_DEADLINE {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        let want = (avail as usize).min(chunk.len());
        match f.read(&mut chunk[..want]) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            if line.len() > MAX_LINE + 1 {
                let _ = write_line(&mut f, &clock, &reply(0, Err("request too large".into())));
                return;
            }
            let raw = &line[..line.len() - 1];
            if !greeted {
                let (out, close, now_greeted) = handle_hello(raw, sh.runtime_mode);
                if write_line(&mut f, &clock, &out).is_err() || close {
                    return;
                }
                if now_greeted {
                    greeted = true;
                    lock_or_recover(&sh.clients).push(tx.clone());
                }
                continue;
            }

            let Ok(req) = serde_json::from_slice::<Request>(raw) else {
                log_warn!("malformed request ({} bytes) from a client", raw.len());
                let _ = write_line(&mut f, &clock, &reply(0, Err("malformed request".into())));
                return;
            };

            let prev = inflight.fetch_add(1, Ordering::SeqCst);
            if prev >= MAX_INFLIGHT_PER_CONN {
                inflight.fetch_sub(1, Ordering::SeqCst);
                let _ = tx.send(reply(req.id, Err("too many concurrent requests".into())));
                continue;
            }

            let sh_w = Arc::clone(sh);
            let tx_w = tx.clone();
            let inflight_w = Arc::clone(&inflight);
            std::thread::spawn(move || {
                let t = Instant::now();
                let r = dispatch(&sh_w, &req.method, req.params);
                let ms = t.elapsed().as_millis();
                match &r {
                    Err(e) => log_warn!("{} failed in {} ms: {}", req.method, ms, e),
                    Ok(_) if ms >= 500 => log_info!("{} took {} ms", req.method, ms),
                    Ok(_) => log_debug!("{} ok in {} ms", req.method, ms),
                }
                let _ = tx_w.send(reply(req.id, r));
                inflight_w.fetch_sub(1, Ordering::SeqCst);
            });
        }
        if buf.len() > MAX_LINE {
            let _ = write_line(&mut f, &clock, &reply(0, Err("request too large".into())));
            return;
        }
    }
}

fn params<T: DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|_| "invalid params".to_string())
}

fn json<T: Serialize>(v: T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|_| "internal error".to_string())
}

/// Handles the initial `hello` handshake. Returns `(response line, close connection, greeted)`.
fn handle_hello(line: &[u8], runtime_mode: ipc::RuntimeMode) -> (String, bool, bool) {
    let Ok(req) = serde_json::from_slice::<Request>(line) else {
        log_warn!("malformed request ({} bytes) from a client", line.len());
        return (reply(0, Err("malformed request".into())), true, false);
    };
    if req.method != "hello" {
        return (reply(req.id, Err("hello must be the first request".into())), true, false);
    }
    match params::<ipc::HelloParams>(req.params) {
        Ok(p) if p.protocol_version == PROTOCOL_VERSION => {
            let capabilities = match runtime_mode {
                ipc::RuntimeMode::PrivilegedDaemon => ipc::Capabilities::privileged_default(),
                ipc::RuntimeMode::UserMode => ipc::Capabilities::user_mode(),
            };
            let r = ipc::HelloResult {
                protocol_version: PROTOCOL_VERSION,
                service_version: env!("CARGO_PKG_VERSION").into(),
                runtime_mode,
                capabilities,
                platform: std::env::consts::OS.to_string(),
            };
            log_debug!("client greeted (protocol {PROTOCOL_VERSION}, mode {runtime_mode:?})");
            (reply(req.id, json(r)), false, true)
        }
        Ok(_) => (reply(req.id, Err("unsupported protocol version".into())), true, false),
        Err(e) => (reply(req.id, Err(e)), true, false),
    }
}

fn io_err(e: io::Error) -> String {
    log_error!("storage error: {e}");
    if matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData) {
        e.to_string()
    } else {
        "storage error".into()
    }
}

/// Saves a changed or added server and restarts the connection when the change affects it: the
/// server is the entry, or is mounted behind one.
///
/// `replaces`: the id whose settings change; None when a server is only added.
fn save_server(
    sh: &Arc<Shared>,
    replaces: Option<&str>,
    profile: Profile,
    save: impl FnOnce(&mut Store, Profile) -> io::Result<String>,
) -> Result<String, String> {
    let _probes = claim_probes_for(sh, replaces)?;
    let _op = lock_or_recover(&sh.connect_op);
    let mut inner = lock_or_recover(&sh.inner);
    let changed_entry = replaces.filter(|id| inner.store.settings().entry.as_deref() == Some(*id));
    if let Some(id) = changed_entry {
        let proposed = StoredProfile { id: id.into(), profile: profile.clone(), group: None };
        validate_entry_change(&inner, &proposed)?;
    }
    let changed_entry = changed_entry.is_some();
    let stale = replaces.is_some_and(|old| {
        inner.store.provider_of(old).is_some()
            && inner.store.get(old).is_some_and(|s| connects_differently(&s.profile, &profile))
            && holds_server(&inner, old)
    });
    let id = save(&mut inner.store, profile).map_err(io_err)?;
    let changed_exit = replaces.is_some_and(|old| {
        inner.store.entry().is_some() && inner.sup.as_ref().is_some_and(|s| s.selector_ids().iter().any(|i| i == old))
    });
    if stale {
        rebuild_without_old_keys(sh, &mut inner);
    } else if changed_entry || changed_exit {
        reload_entry(sh, &mut inner);
    }
    Ok(id)
}

/// Removes a server. False when there is no such server.
fn delete_server(sh: &Arc<Shared>, id: &str) -> Result<bool, String> {
    let _probes = claim_probes_for(sh, Some(id))?;
    let _op = lock_or_recover(&sh.connect_op);
    let mut inner = lock_or_recover(&sh.inner);
    let removed_entry = inner.store.settings().entry.as_deref() == Some(id);
    let stale = inner.store.provider_of(id).is_some() && holds_server(&inner, id);
    let removed = inner.store.remove(id).map_err(io_err)?;
    if removed && stale {
        rebuild_without_old_keys(sh, &mut inner);
    } else if removed && removed_entry {
        reload_entry(sh, &mut inner);
    }
    Ok(removed)
}

fn connects_differently(a: &Profile, b: &Profile) -> bool {
    a.server != b.server || a.port != b.port || a.protocol != b.protocol
}

/// True when the running engine, or a connection being made, may hold this server's keys.
fn holds_server(inner: &Inner, id: &str) -> bool {
    match &inner.sup {
        Some(sup) => {
            sup.selector_ids().iter().any(|i| i == id)
                || inner.active_profile_id.as_deref() == Some(id)
                || inner.store.settings().entry.as_deref() == Some(id)
        }
        None => inner.connected_target.is_some(),
    }
}

/// Stops the engine here, not on the restart thread, so nothing uses the old keys once the change is
/// reported. The kill switch stays up meanwhile.
fn rebuild_without_old_keys(sh: &Arc<Shared>, inner: &mut Inner) {
    drop(take_sessions(inner));
    reload_entry(sh, inner);
}

/// A provider's server holds secrets the user never typed, so clients cannot read it back.
fn refuse_provider_server(store: &Store, id: &str) -> Result<(), String> {
    if store.provider_of(id).is_some() { Err(PROVIDER_MANAGED.into()) } else { Ok(()) }
}

/// What the service does for a provider. Every method takes the locks it needs itself.
#[derive(Clone)]
struct Host(Arc<Shared>);

impl Host {
    fn check_running(&self) -> Result<(), SourceError> {
        if self.0.stop.load(Ordering::SeqCst) {
            return Err(SourceError::Host("service is stopping".into()));
        }
        Ok(())
    }
}

fn storage(e: io::Error) -> SourceError {
    SourceError::Host(io_err(e))
}

impl SourceHost for Host {
    fn data(&self, id: ProviderId) -> Option<Value> {
        lock_or_recover(&self.0.inner).store.provider_data(id.as_str()).cloned()
    }

    fn save_data(&self, id: ProviderId, data: Value) -> Result<(), SourceError> {
        self.check_running()?;
        lock_or_recover(&self.0.inner).store.set_provider_data(id.as_str(), data).map_err(storage)
    }

    fn server_id(&self, id: ProviderId, key: &str) -> Option<String> {
        lock_or_recover(&self.0.inner).store.provider_server(id.as_str(), key).map(|s| s.id.clone())
    }

    fn put_server(&self, id: ProviderId, key: &str, profile: Profile) -> Result<String, SourceError> {
        self.check_running()?;
        let profile = xsecure_core::links::validate_edit(&profile).map_err(|e| SourceError::Host(e.to_string()))?;
        let current = {
            let inner = lock_or_recover(&self.0.inner);
            match inner.store.provider_server(id.as_str(), key) {
                Some(stored) if stored.profile == profile => return Ok(stored.id.clone()),
                stored => stored.map(|s| s.id.clone()),
            }
        };
        save_server(&self.0, current.as_deref(), profile, |store, profile| {
            store.put_provider_server(id.as_str(), key, profile)
        })
        .map_err(SourceError::Host)
    }

    fn remove_server(&self, id: ProviderId, key: &str) -> Result<(), SourceError> {
        self.check_running()?;
        match self.server_id(id, key) {
            Some(server) => delete_server(&self.0, &server).map(|_| ()).map_err(SourceError::Host),
            None => Ok(()),
        }
    }

    fn commit(
        &self,
        id: ProviderId,
        data: Value,
        servers: Vec<(&'static str, Option<Profile>)>,
        cancel: &AtomicBool,
    ) -> Result<(), SourceError> {
        self.check_running()?;
        let servers = servers
            .into_iter()
            .map(|(key, profile)| {
                let profile = profile.map(|p| xsecure_core::links::validate_edit(&p)).transpose();
                Ok((key, profile.map_err(|e| SourceError::Host(e.to_string()))?))
            })
            .collect::<Result<Vec<_>, SourceError>>()?;
        // Until this action ends only the user can touch these servers, by removing them, so what is
        // asked here still holds below. No time limit: giving up would lose a new registration.
        let retires_keys = {
            let inner = lock_or_recover(&self.0.inner);
            servers.iter().any(|(key, profile)| {
                inner.store.provider_server(id.as_str(), key).is_some_and(|old| {
                    profile.as_ref().is_none_or(|p| connects_differently(&old.profile, p))
                })
            })
        };
        let _probes = retires_keys.then(|| claim_probes(&self.0, cancel, None)).transpose()?;
        let _op = lock_or_recover(&self.0.connect_op);
        let mut inner = lock_or_recover(&self.0.inner);
        let (mut stale, mut entry_removed) = (false, false);
        for (key, profile) in &servers {
            let Some(old) = inner.store.provider_server(id.as_str(), key) else { continue };
            if profile.as_ref().is_some_and(|p| !connects_differently(&old.profile, p)) {
                continue;
            }
            let is_entry = inner.store.settings().entry.as_deref() == Some(old.id.as_str());
            match profile {
                Some(p) if is_entry => {
                    let proposed = StoredProfile { id: old.id.clone(), profile: p.clone(), group: None };
                    validate_entry_change(&inner, &proposed).map_err(SourceError::Host)?;
                }
                Some(_) => {}
                None => entry_removed |= is_entry,
            }
            stale |= holds_server(&inner, &old.id);
        }
        inner.store.commit_provider(id.as_str(), data, servers).map_err(storage)?;
        if stale {
            rebuild_without_old_keys(&self.0, &mut inner);
        } else if entry_removed {
            reload_entry(&self.0, &mut inner);
        }
        Ok(())
    }

    fn fetch(&self, request: &HttpRequest, cancel: &AtomicBool) -> Result<HttpResponse, SourceError> {
        // As in `refresh`: through the current connection when there is one.
        let proxy = wait_for_route(&self.0, cancel)?;
        subscriptions::send(request, proxy.as_deref()).map_err(SourceError::Fetch)
    }

    fn probe(&self, profile: &Profile, cancel: &AtomicBool) -> Result<Option<u32>, SourceError> {
        self.check_running()?;
        // Waits for a URL test or quality check of a provider's server to end.
        let _probes = claim_probes(&self.0, cancel, Some(PROBE_WAIT))?;
        // Held for the test, so no connection starts with the same identity meanwhile.
        let _op = lock_or_recover(&self.0.connect_op);
        let remote_dns = {
            let inner = lock_or_recover(&self.0.inner);
            if inner.sup.is_some() {
                return Err(SourceError::Refused("disconnect before testing endpoints"));
            }
            // Never a silent direct attempt when a first hop is set.
            if inner.store.settings().entry.is_some() {
                return Err(SourceError::Refused("turn off the entry server before testing endpoints"));
            }
            inner.store.settings().remote_dns.clone()
        };
        let one = [("provider-probe".to_string(), profile.clone())];
        let results = Supervisor::urltest(&one, None, &remote_dns, &self.0.probe_url, &self.0.engine_dir, &self.0.run_dir)
            .map_err(|_| SourceError::Refused("the engine could not start for the test"))?;
        Ok(results.into_iter().find_map(|(_, delay)| delay.ok()))
    }
}

fn dispatch(sh: &Arc<Shared>, method: &str, p: Value) -> Result<Value, String> {
    if sh.stop.load(Ordering::SeqCst) {
        return Err("service is stopping".into());
    }
    match method {
        "hello" => Err("already greeted".into()),
        "status" => {
            let mut st = lock_or_recover(&sh.status).clone();
            sh.decorate(&mut st);
            if st.state == ipc::State::Running {
                // try_lock: never stall `status` behind any long lock.
                let clash = sh.inner.try_lock().ok().and_then(|i| i.sup.as_ref().map(Supervisor::clash));
                st.delay_ms = clash.and_then(|c| proxy_delay(&c, &sh.probe_url));
            } else if st.state == ipc::State::Failed && !st.kill_switch_blocking && sh.ks_active.load(Ordering::SeqCst) {
                st.kill_switch_blocking = true;
            }
            json(st)
        }
        "profiles.list" => {
            let inner = lock_or_recover(&sh.inner);
            json(
                inner
                    .store
                    .list()
                    .iter()
                    .map(|s| profile_summary(&s.id, &s.profile, s.group.clone(), inner.store.provider_of(&s.id)))
                    .collect::<Vec<_>>(),
            )
        }
        "profiles.import" => {
            let p: ipc::ImportParams = params(p)?;
            let (added, errors, duplicates) = lock_or_recover(&sh.inner).store.import_links(&p.text).map_err(io_err)?;
            json(ipc::ImportResult { added, errors, duplicates })
        }
        "profiles.remove" => {
            let p: ipc::IdParams = params(p)?;
            if !valid_id(&p.id) {
                return Err("invalid id".into());
            }
            if delete_server(sh, &p.id)? { Ok(Value::Null) } else { Err("unknown profile".into()) }
        }
        "profiles.export" => {
            let p: ipc::IdParams = params(p)?;
            if !valid_id(&p.id) {
                return Err("invalid id".into());
            }
            let inner = lock_or_recover(&sh.inner);
            refuse_provider_server(&inner.store, &p.id)?;
            let sp = inner.store.get(&p.id).ok_or("unknown profile")?;
            json(ipc::ExportResult { link: xsecure_core::to_link(&sp.profile) })
        }
        "profiles.get" => {
            let p: ipc::IdParams = params(p)?;
            if !valid_id(&p.id) {
                return Err("invalid id".into());
            }
            let inner = lock_or_recover(&sh.inner);
            refuse_provider_server(&inner.store, &p.id)?;
            let sp = inner.store.get(&p.id).ok_or("unknown profile")?;
            let profile = serde_json::to_value(&sp.profile).map_err(|_| "cannot read profile")?;
            json(ipc::ProfileDetail { profile, managed: inner.store.is_managed(&p.id) })
        }
        "profiles.update" => {
            let p: ipc::UpdateProfileParams = params(p)?;
            if !valid_id(&p.id) {
                return Err("invalid id".into());
            }
            refuse_provider_server(&lock_or_recover(&sh.inner).store, &p.id)?;
            // Serde errors can quote field values, so they are not passed on.
            let profile: xsecure_core::Profile =
                serde_json::from_value(p.profile).map_err(|_| "a setting is missing or has the wrong type")?;
            let profile = xsecure_core::links::validate_edit(&profile).map_err(|e| e.to_string())?;
            let replaces = (!p.as_copy).then_some(p.id.as_str());
            let id = save_server(sh, replaces, profile, |store, profile| store.update_profile(&p.id, profile, p.as_copy))?;
            json(ipc::IdParams { id })
        }
        "chain.get" => {
            let p: ipc::ChainGetParams = params(p)?;
            let inner = lock_or_recover(&sh.inner);
            let exit = p.exit.as_deref().map(|id| inner.store.get(id).ok_or("Unknown exit server")).transpose()?;
            let entry = inner.store.entry();
            let items = inner.store.list().iter().map(|server| {
                let entry_reason = entry_reason(server, exit);
                let exit_reason = if entry.is_none() && inner.store.settings().entry.is_some() {
                    Some(ENTRY_UNAVAILABLE.into())
                } else {
                    exit_reason(server, entry)
                };
                ipc::ChainItem {
                    id: server.id.clone(),
                    as_entry: entry_reason.is_none(),
                    as_exit: exit_reason.is_none(),
                    entry_reason,
                    exit_reason,
                }
            }).collect();
            json(ipc::ChainGetResult { entry: inner.store.settings().entry.clone(), items })
        }
        "chain.set_entry" => {
            let p: ipc::ChainSetEntryParams = params(p)?;
            let _op = lock_or_recover(&sh.connect_op);
            let mut inner = lock_or_recover(&sh.inner);
            if let Some(id) = &p.id {
                let entry = inner.store.get(id).ok_or("Unknown entry server")?;
                validate_entry_change(&inner, entry)?;
            }
            let previous = inner.store.settings().entry.clone();
            if p.id != previous {
                let was_missing = inner.store.entry_unavailable();
                inner.store.set_entry(p.id.clone()).map_err(io_err)?;
                if let Err(e) = restart_for_entry(sh, &mut inner) {
                    inner.store.set_entry(previous).map_err(io_err)?;
                    return Err(e);
                }
                if was_missing && !sh.ks_active.load(Ordering::SeqCst) {
                    sh.emit_state(empty_status(), None);
                }
            }
            json(ipc::ChainEntry { entry: p.id })
        }
        "chain.path" => {
            let _: ipc::Empty = params(p)?;
            json(chain_path(sh))
        }
        "providers.list" => {
            let _: ipc::Empty = params(p)?;
            json(sources::list(&sh.sources))
        }
        "providers.get" => {
            let p: ProviderParams = params(p)?;
            let status = sources::status(&sh.sources, &Host(sh.clone()), p.provider);
            json(status.map_err(|e| e.to_string())?)
        }
        "providers.run" => {
            let action: ProviderAction = params(p)?;
            sources::start(&sh.sources, Host(sh.clone()), action).map_err(|e| e.to_string())?;
            json(())
        }
        "providers.cancel" => {
            let p: ProviderParams = params(p)?;
            sh.sources.cancel(p.provider);
            json(())
        }
        "routing.list" => {
            let inner = lock_or_recover(&sh.inner);
            let (r, active) = inner.store.routing();
            json(ipc::RoutingSet {
                routing: r
                    .iter()
                    .map(|r| ipc::RoutingProfile { id: r.id.clone(), name: r.name.clone(), split: r.split.clone() })
                    .collect(),
                active: active.map(str::to_string),
            })
        }
        "routing.set" => {
            let p: ipc::RoutingSet = params(p)?;
            validate_routing(&p)?;
            let routing = p
                .routing
                .into_iter()
                .map(|r| store::RoutingProfile { id: r.id, name: r.name, split: r.split })
                .collect();
            lock_or_recover(&sh.inner).store.set_routing(routing, p.active).map_err(io_err)?;
            json(ipc::ApplyResult { applied: apply_routing_change(sh, &[])? })
        }
        "routing.upsert" => {
            let p: ipc::RoutingProfile = params(p)?;
            validate_routing_profile(&p)?;
            {
                let mut inner = lock_or_recover(&sh.inner);
                let (existing, _) = inner.store.routing();
                if !existing.iter().any(|r| r.id == p.id) && existing.len() >= 100 {
                    return Err("too many routing profiles".into());
                }
                inner
                    .store
                    .upsert_routing(store::RoutingProfile { id: p.id, name: p.name, split: p.split })
                    .map_err(io_err)?;
            }
            json(ipc::ApplyResult { applied: apply_routing_change(sh, &[])? })
        }
        "routing.remove" => {
            let p: ipc::IdParams = params(p)?;
            if !valid_id(&p.id) {
                return Err("invalid id".into());
            }
            if lock_or_recover(&sh.inner).store.remove_routing(&p.id).map_err(io_err)? {
                json(ipc::ApplyResult { applied: apply_routing_change(sh, &[])? })
            } else {
                Err("unknown routing profile".into())
            }
        }
        "routing.activate" => {
            let p: ipc::ActivateRoutingParams = params(p)?;
            if let Some(ref id) = p.id
                && !valid_id(id)
            {
                return Err("invalid id".into());
            }
            lock_or_recover(&sh.inner).store.activate_routing(p.id).map_err(io_err)?;
            json(ipc::ApplyResult { applied: apply_routing_change(sh, &[])? })
        }
        "routing.add_domains" => edit_domains(sh, params(p)?, true),
        "routing.remove_domains" => edit_domains(sh, params(p)?, false),
        "routing.match" => {
            let p: ipc::RouteMatchParams = params(p)?;
            let split = active_split(&lock_or_recover(&sh.inner).store);
            let m = xsecure_core::match_host(&split, &p.host);
            json(ipc::RouteMatchResult { outbound: m.outbound, rule: m.rule, group: m.group })
        }
        "profiles.ping" => {
            let p: ipc::PingParams = params(p)?;
            json(ping(sh, p.ids)?)
        }
        "profiles.urltest" => {
            let p: ipc::PingParams = params(p)?;
            json(urltest(sh, p.ids)?)
        }
        "quality.start" => {
            let p: ipc::PingParams = params(p)?;
            json(quality_start(sh, p.ids)?)
        }
        "quality.status" => {
            let mut state = sh.quality.state();
            let inner = lock_or_recover(&sh.inner);
            for entry in &mut state.results {
                if inner.store.settings().entry.is_some() {
                    entry.reports.clear();
                    entry.error = Some(CHAIN_QUALITY_UNAVAILABLE.into());
                }
            }
            json(state)
        }
        "quality.cancel" => {
            sh.quality.cancel();
            json(())
        }
        "subscriptions.add" => {
            let p: ipc::SubscriptionAddParams = params(p)?;
            if p.name.is_empty() || p.name.len() > 64 || p.name.chars().any(char::is_control) {
                return Err("invalid subscription name".into());
            }
            if p.url.len() > 2048 {
                return Err("url too long".into());
            }
            let ua = p.user_agent.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
            if let Some(ref u) = ua
                && (u.len() > 256 || u.chars().any(char::is_control))
            {
                return Err("invalid user-agent".into());
            }
            subscriptions::validate_url(&p.url, false).map_err(|e| e.to_string())?;
            let mut inner = lock_or_recover(&sh.inner);
            if inner.store.subscriptions().len() >= MAX_SUBSCRIPTIONS {
                return Err("too many subscriptions".into());
            }
            let id = inner.store.add_subscription_with_ua(p.name, p.url, ua).map_err(io_err)?;
            json(ipc::IdParams { id })
        }
        "subscriptions.list" => {
            let inner = lock_or_recover(&sh.inner);
            json(
                inner
                    .store
                    .subscriptions()
                    .iter()
                    .map(|s| ipc::SubscriptionSummary {
                        id: s.id.clone(),
                        name: s.name.clone(),
                        // Host only: the full URL is a credential.
                        host: subscriptions::validate_url(&s.url, false).map(|u| u.host).unwrap_or_default(),
                        last_updated_unix: s.last_updated_unix,
                        last_error: s.last_error.clone(),
                        profile_count: s.profile_ids.len(),
                        user_agent: s.user_agent.clone(),
                    })
                    .collect::<Vec<_>>(),
            )
        }
        "subscriptions.remove" => {
            let p: ipc::IdParams = params(p)?;
            if !valid_id(&p.id) {
                return Err("invalid id".into());
            }
            let _op = lock_or_recover(&sh.connect_op);
            let mut inner = lock_or_recover(&sh.inner);
            let had_entry = inner.store.entry().is_some();
            if inner.store.remove_subscription(&p.id).map_err(io_err)? {
                if had_entry && inner.store.entry().is_none() {
                    reload_entry(sh, &mut inner);
                }
                Ok(Value::Null)
            } else {
                Err("unknown subscription".into())
            }
        }
        "subscriptions.refresh" => {
            let p: ipc::SubscriptionRefreshParams = params(p)?;
            if p.id.as_deref().is_some_and(|i| !valid_id(i)) {
                return Err("invalid id".into());
            }
            json(refresh(sh, p.id.as_deref())?)
        }
        "settings.get" => {
            let inner = lock_or_recover(&sh.inner);
            json(ipc::Settings::from(inner.store.settings()))
        }
        "settings.set" => {
            let p: ipc::Settings = params(p)?;
            set_settings(sh, p)
        }
        "connect" => connect(sh, params(p)?),
        "disconnect" => disconnect(sh),
        "server.switch" => server_switch(sh, params(p)?),
        "usage.get" => json(sh.usage.snapshot()),
        "usage.reset" => {
            let p: ipc::UsageResetParams = params(p)?;
            let stats = sh.usage.reset(p.scope).map_err(io_err)?;
            json(stats)
        }
        "connections.list" => {
            let clash = sh.inner.try_lock().ok().and_then(|i| i.sup.as_ref().map(Supervisor::clash));
            let Some(c) = clash else {
                return json(Vec::<ipc::ConnectionInfo>::new());
            };
            let Ok(body) = c.get("/connections", Duration::from_secs(2)) else {
                return json(Vec::<ipc::ConnectionInfo>::new());
            };
            let list = clash::parse_connections(&body).map(|c| c.connections).unwrap_or_default();
            json(list)
        }
        "logs.tail" => {
            let p: ipc::LogsTailParams = params(p)?;
            let limit = p.limit.unwrap_or(200).min(500);
            json(log::recent(limit))
        }

        _ => Err("unknown method".into()),
    }
}

fn profile_summary(
    id: &str,
    p: &xsecure_core::Profile,
    group: Option<String>,
    source: Option<&str>,
) -> ipc::ProfileSummary {
    ipc::ProfileSummary {
        id: id.into(),
        name: p.name.clone(),
        server: p.server.clone(),
        port: p.port,
        protocol: p.protocol_name().into(),
        group,
        tcp_only: !p.supports_udp(),
        engine: Some(p.engine_name().to_string()),
        source: source.map(str::to_string),
    }
}

fn active_split(store: &Store) -> SplitTunnel {
    let (routing, active) = store.routing();
    active
        .and_then(|a| routing.iter().find(|r| r.id == a))
        .map(|r| r.split.clone())
        .unwrap_or(SplitTunnel {
            mode: SplitMode::Off,
            apps: vec![],
            ips: vec![],
            domains: vec![],
            geoip: vec![],
            geosite: vec![],
            app_routes: vec![],
            rule_groups: Default::default(),
            groups: vec![],
        })
}

/// Subscriptions often embed account-quota / expiry notices as fake VLESS links with port 1,
/// numeric-only "hosts" (e.g. quota bytes `730215254:1`), or unspecified (`0.0.0.0` / `::`) hosts.
fn is_info_banner_profile(p: &xsecure_core::Profile) -> bool {
    if p.port == 1 {
        return true;
    }
    let srv = p.server.trim();
    if !srv.is_empty() && srv.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    !matches!(p.protocol, Protocol::Tor { .. } | Protocol::Psiphon { .. })
        && matches!(srv.to_ascii_lowercase().as_str(), "0.0.0.0" | "::")
}

fn pick_best_sidecar(candidates: Vec<(String, xsecure_core::Profile)>) -> Option<(String, xsecure_core::Profile)> {
    if candidates.len() <= 1 {
        return candidates.into_iter().next();
    }
    let next = AtomicUsize::new(0);
    let results = Mutex::new(vec![None::<u32>; candidates.len()]);
    let threads = 16.min(candidates.len());
    let bypass = bypass::tunnel_up();
    // Without a permit the probes just fail under a kill switch, and the first candidate is used.
    let _permit = (bypass && crate::killswitch::KillSwitch::is_enabled())
        .then(|| crate::killswitch::KillSwitch::permit_probes().ok());
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some((_, p)) = candidates.get(i) else { return };
                    if let Ok(ms) = tcp_ms(&p.server, p.port, bypass) {
                        lock_or_recover(&results)[i] = Some(ms);
                    }
                }
            });
        }
    });
    let latencies = results.into_inner().unwrap_or_else(PoisonError::into_inner);
    let best_idx = latencies
        .iter()
        .enumerate()
        .filter_map(|(i, ms)| ms.map(|v| (i, v)))
        .min_by_key(|&(_, v)| v)
        .map_or(0, |(i, _)| i);
    candidates.into_iter().nth(best_idx)
}

fn is_buildable_singbox(id: &str, p: &xsecure_core::Profile) -> bool {
    p.kind() == ProtocolKind::SingBox
        && !p.logs_in_on_start()
        && !matches!(p.protocol, Protocol::Naive { .. })
        && xsecure_core::build_urltest_config(&[(id, p)], 1, "s", "l.log").is_ok()
}

/// Servers that can be checked, pinged and picked by Auto: sing-box's own, and Xray ones through
/// their sidecar.
fn is_probeable(id: &str, p: &xsecure_core::Profile) -> bool {
    p.engine() == EngineKind::Sidecar(SidecarKind::Xray) || is_buildable_singbox(id, p)
}

fn chain_error(error: xsecure_core::singbox::BuildError) -> String {
    match error {
        xsecure_core::singbox::BuildError::Unsupported(reason) => reason.into(),
        _ => "This server has unsupported protocol settings".into(),
    }
}

fn entry_reason(entry: &StoredProfile, exit: Option<&StoredProfile>) -> Option<String> {
    if is_info_banner_profile(&entry.profile) {
        return Some("This subscription notice is not a server".into());
    }
    if let Some(exit) = exit {
        return exit_reason(exit, Some(entry));
    }
    xsecure_core::singbox::validate_chain_hop(&entry.profile, true).err().map(chain_error)
}

fn exit_reason(exit: &StoredProfile, entry: Option<&StoredProfile>) -> Option<String> {
    let entry = entry?;
    if exit.id == entry.id {
        return Some("The entry and exit must be different servers".into());
    }
    if is_info_banner_profile(&exit.profile) || is_info_banner_profile(&entry.profile) {
        return Some("This subscription notice is not a server".into());
    }
    xsecure_core::validate_chain(&exit.profile, &entry.profile).err().map(chain_error)
}

/// Servers a batch (Auto or the URL test) may mount as exits. A valid pair is not enough: one that
/// logs in on start would connect just by being listed.
fn is_probeable_stored(store: &Store, stored: &StoredProfile) -> bool {
    if let Some(entry) = store.entry() {
        return !stored.profile.logs_in_on_start() && exit_reason(stored, Some(entry)).is_none();
    }
    is_probeable(&stored.id, &stored.profile)
}

fn is_selector_member(store: &Store, stored: &StoredProfile) -> bool {
    if store.entry().is_some() {
        return !stored.profile.logs_in_on_start() && exit_reason(stored, store.entry()).is_none();
    }
    is_buildable_singbox(&stored.id, &stored.profile)
}

fn first_hop(store: &Store) -> Option<Box<FirstHop>> {
    let entry = store.entry()?;
    Some(Box::new(FirstHop { id: entry.id.clone(), profile: entry.profile.clone() }))
}

fn profile_display_name(store: &Store, id: &str) -> String {
    store.get(id).map_or_else(|| id.to_string(), |sp| sp.profile.name.clone())
}

/// What a connect will start. Built under `inner`; `resolve` finishes it outside.
enum Built {
    Manual(Target),
    /// Native members of the Auto selector, the starting one first.
    Auto { group: Option<String>, profiles: Vec<(String, Profile)>, entry: Option<Box<FirstHop>> },
    /// Only sidecar servers can be used; one is picked by TCP ping.
    AutoSidecar { group: Option<String>, candidates: Vec<(String, xsecure_core::Profile)> },
}

impl Built {
    /// The Auto state before a server is chosen; `None` for a manual connection.
    fn auto_state(&self) -> Option<Auto> {
        let (group, list, live) = match self {
            Built::Manual(_) => return None,
            Built::Auto { group, profiles, .. } => (group, profiles, true),
            Built::AutoSidecar { group, candidates } => (group, candidates, false),
        };
        Some(Auto::new(group.clone(), list.iter().map(|(id, _)| id.clone()).collect(), live))
    }

    /// The engine target and, for Auto, its state with the starting server. May ping servers over
    /// the network, so never call it holding `inner`. `prefer` avoids pinging on a restart.
    fn resolve(self, prefer: Option<&str>) -> Result<(Target, Option<Auto>), String> {
        let mut auto = self.auto_state();
        let none = || "no compatible servers available for auto-select".to_string();
        let (target, start) = match self {
            Built::Manual(target) => (target, None),
            Built::Auto { profiles, entry, .. } => {
                let (id, p) = profiles.first().ok_or_else(none)?;
                let start = Resolved::of(id, p, entry.as_ref().map(|h| &h.profile));
                (Target::Selector { active_id: id.clone(), profiles, entry, require_active: false }, Some(start))
            }
            Built::AutoSidecar { mut candidates, .. } => {
                let (id, p) = match candidates.iter().position(|(id, _)| Some(id.as_str()) == prefer) {
                    Some(i) => candidates.swap_remove(i),
                    None => pick_best_sidecar(candidates).ok_or_else(none)?,
                };
                let start = Resolved::of(&id, &p, None);
                (Target::Single(Box::new(p)), Some(start))
            }
        };
        if let Some(a) = auto.as_mut() {
            a.resolved = start;
        }
        Ok((target, auto))
    }
}

fn build_target(store: &Store, p: &ipc::ConnectParams, book: &Mutex<Book>, prefer: Option<&str>) -> Result<Built, String> {
    if store.entry_unavailable() {
        return Err(ENTRY_UNAVAILABLE.into());
    }
    if p.profile_id == AUTO_PROFILE_ID {
        let group = p.group.clone();
        let usable: Vec<_> = store.list().iter().filter(|sp| !is_info_banner_profile(&sp.profile)).collect();
        let candidates: Vec<Candidate> = usable
            .iter()
            .filter(|sp| group.is_none() || sp.group == group)
            .filter(|sp| is_probeable_stored(store, sp))
            .map(|sp| Candidate { id: sp.id.clone(), tcp_only: tcp_only(&sp.profile, store.entry().map(|h| &h.profile)), group: sp.group.clone() })
            .collect();
        let members = {
            let mut book = lock_or_recover(book);
            book.retain(|id| store.get(id).is_some());
            auto_select::select_members(&candidates, group.as_deref(), prefer, &book)
        };
        if !members.is_empty() {
            let profiles: Vec<_> =
                members.into_iter().filter_map(|id| store.get(&id).map(|sp| (id, sp.profile.clone()))).collect();
            let entry = first_hop(store);
            return Ok(Built::Auto { group, profiles, entry });
        }
        if store.settings().entry.is_some() {
            return Err("No compatible exit servers behind the entry".into());
        }
        let sidecars: Vec<_> = usable
            .iter()
            .filter(|sp| group.is_none() || sp.group == group)
            .filter(|sp| sp.profile.engine() == EngineKind::Sidecar(SidecarKind::AmneziaWg))
            .map(|sp| (sp.id.clone(), sp.profile.clone()))
            .collect();
        if !sidecars.is_empty() {
            return Ok(Built::AutoSidecar { group, candidates: sidecars });
        }
        Err("no compatible servers available for auto-select".into())
    } else {
        let sp = store.get(&p.profile_id).ok_or("unknown profile")?;
        if let Some(reason) = exit_reason(sp, store.entry()) {
            return Err(reason);
        }
        let chained = store.entry().is_some();
        let eager_entry = store.entry().is_some_and(|h| h.profile.logs_in_on_start());
        if chained || is_selector_member(store, sp) {
            let mut profiles = vec![(sp.id.clone(), sp.profile.clone())];
            if !sp.profile.logs_in_on_start() && !eager_entry {
                for other in store.list() {
                    if profiles.len() >= MAX_SELECTOR_MEMBERS {
                        break;
                    }
                    if other.id != sp.id && !is_info_banner_profile(&other.profile) && is_selector_member(store, other) {
                        profiles.push((other.id.clone(), other.profile.clone()));
                    }
                }
            }
            if chained || profiles.len() > 1 {
                let entry = first_hop(store);
                return Ok(Built::Manual(Target::Selector {
                    profiles, active_id: sp.id.clone(), entry, require_active: true,
                }));
            }
        }
        Ok(Built::Manual(Target::Single(Box::new(sp.profile.clone()))))
    }
}

/// The server Auto is using now, if the connection is Auto.
fn resolved_id(sh: &Shared) -> Option<String> {
    lock_or_recover(&sh.auto).as_ref().and_then(|a| a.resolved.as_ref().map(|r| r.id.clone()))
}

fn edit_domains(sh: &Arc<Shared>, p: ipc::DomainEditParams, add: bool) -> Result<Value, String> {
    if let Some(ref id) = p.id
        && !valid_id(id)
    {
        return Err("invalid id".into());
    }
    let changed_hosts: Vec<String> = p
        .domains
        .iter()
        .filter_map(|d| match d {
            xsecure_core::DomainMatch::Exact(v) | xsecure_core::DomainMatch::Suffix(v) => Some(v.clone()),
            _ => None,
        })
        .collect();
    let (profile_id, mode, before_len, after_len) = {
        let mut inner = lock_or_recover(&sh.inner);
        let target_id = p
            .id
            .or_else(|| inner.store.routing().1.map(str::to_string))
            .ok_or_else(|| "no active routing profile".to_string())?;
        let mut prof = inner
            .store
            .routing()
            .0
            .iter()
            .find(|r| r.id == target_id)
            .cloned()
            .ok_or_else(|| "unknown routing profile".to_string())?;
        let before_len = prof.split.domains.len();
        if add {
            for d in p.domains {
                if !prof.split.domains.contains(&d) {
                    prof.split.domains.push(d);
                }
            }
        } else {
            prof.split.domains.retain(|d| !p.domains.contains(d));
        }
        validate_routing_profile(&ipc::RoutingProfile {
            id: prof.id.clone(),
            name: prof.name.clone(),
            split: prof.split.clone(),
        })?;
        let meta = (prof.id.clone(), prof.split.mode, before_len, prof.split.domains.len());
        inner.store.upsert_routing(prof).map_err(io_err)?;
        meta
    };
    log_info!(
        "routing.{} profile={} mode={:?} changed={:?} before={} after={}",
        if add { "add_domains" } else { "remove_domains" },
        profile_id,
        mode,
        changed_hosts,
        before_len,
        after_len
    );
    let applied = apply_routing_change(sh, &changed_hosts)?;
    log_info!("routing.{} result={:?}", if add { "add_domains" } else { "remove_domains" }, applied);
    json(ipc::ApplyResult { applied })
}

fn apply_routing_change(sh: &Arc<Shared>, changed_domains: &[String]) -> Result<ipc::AppliedKind, String> {
    sh.push("routing", serde_json::json!({}));
    let mut inner = lock_or_recover(&sh.inner);
    if inner.sup.is_none() {
        log_info!("routing change deferred (engine not running): next_connect");
        return Ok(ipc::AppliedKind::NextConnect);
    }
    let split = active_split(&inner.store);
    if let Some(sup) = inner.sup.as_ref()
        && sup.can_live_update(&split)
    {
        sup.update_user_rules(&split, changed_domains)?;
        log_info!("applied routing update live (domains={})", split.domains.len());
        return Ok(ipc::AppliedKind::Live);
    }
    let Some(target_params) = inner.connected_target.clone() else {
        log_info!("routing change deferred (no connected target): next_connect");
        return Ok(ipc::AppliedKind::NextConnect);
    };
    log_info!("routing change requires engine restart (mode/geoip/geosite changed)");
    let settings = inner.store.settings().clone();
    trigger_restart_in_place(sh, &mut inner, settings, target_params, false)
}

fn validate_entry_change(inner: &Inner, entry: &StoredProfile) -> Result<(), String> {
    let exit = inner.connected_target.as_ref().and_then(|target| inner.store.get(&target.profile_id));
    if let Some(reason) = entry_reason(entry, exit) {
        return Err(reason);
    }
    Ok(())
}

fn restart_for_entry(sh: &Arc<Shared>, inner: &mut Inner) -> Result<(), String> {
    lock_or_recover(&sh.book).retain(|_| false);
    // Report a lost first hop even when there is no active target.
    if inner.store.entry_unavailable() {
        return Err(ENTRY_UNAVAILABLE.into());
    }
    if let Some(target) = inner.connected_target.clone() {
        let settings = inner.store.settings().clone();
        trigger_restart_in_place(sh, inner, settings, target, true)?;
    }
    Ok(())
}

fn reload_entry(sh: &Arc<Shared>, inner: &mut Inner) {
    if let Err(e) = restart_for_entry(sh, inner) {
        if let Some(cancel) = inner.cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        sh.connect_gen.fetch_add(1, Ordering::SeqCst);
        let old = take_sessions(inner);
        inner.mode = None;
        inner.mixed_port = None;
        inner.active_profile_id = None;
        inner.connected_target = None;
        inner.warning = None;
        inner.tcp_only = false;
        inner.engine = None;
        inner.sidecar_bins.clear();
        *lock_or_recover(&sh.auto) = None;
        sh.usage.end_session();
        drop(old);
        sh.set_status_ex(ipc::State::Failed, e, None, None, None, None, false, None, sh.ks_active.load(Ordering::SeqCst));
    }
}

fn chain_path(sh: &Shared) -> ipc::ChainPath {
    let inner = lock_or_recover(&sh.inner);
    let Some(sup) = inner.sup.as_ref().filter(|s| s.state() == EngineState::Running) else {
        return ipc::ChainPath::default();
    };
    let hop = |p: &StoredProfile| ipc::Hop {
        id: p.id.clone(),
        name: p.profile.name.clone(),
        protocol: p.profile.protocol_name().into(),
        server: p.profile.server.clone(),
    };
    let entry = inner.store.entry().map(hop);
    let exit = resolved_id(sh).or_else(|| inner.active_profile_id.clone())
        .and_then(|id| inner.store.get(&id)).map(hop);
    let info = entry.as_ref().or(exit.as_ref())
        .map_or_else(Default::default, |first| sup.path_probe.read(sup.pid(), &first.server));
    ipc::ChainPath { entry, exit, in_ip: info.in_ip, out_ip: info.out_ip, out_country: info.out_country }
}

fn trigger_restart_in_place(
    sh: &Arc<Shared>,
    inner: &mut Inner,
    settings: store::Settings,
    p: ipc::ConnectParams,
    enable_ks_before: bool,
) -> Result<ipc::AppliedKind, String> {
    let prefer = resolved_id(sh).filter(|_| p.profile_id == AUTO_PROFILE_ID);
    let built = build_target(&inner.store, &p, &sh.book, prefer.as_deref())?;
    let split = active_split(&inner.store);
    if let Some(prev_cancel) = inner.cancel.take() {
        prev_cancel.store(true, Ordering::SeqCst);
    }
    let my_gen = sh.connect_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let my_cancel = Arc::new(AtomicBool::new(false));
    inner.cancel = Some(my_cancel.clone());
    let old = take_sessions(inner);
    inner.mode = None;
    inner.mixed_port = None;
    inner.warning = None;
    inner.tcp_only = false;
    inner.engine = None;
    inner.sidecar_bins.clear();
    inner.active_profile_id = Some(p.profile_id.clone());
    inner.connected_target = Some(p.clone());
    *lock_or_recover(&sh.auto) = built.auto_state();

    let sh_bg = sh.clone();
    std::thread::spawn(move || {
        log_info!("restarting engine in place");
        if let Err(e) =
            start_engine_lifecycle(
                &sh_bg, p, built, prefer, split, settings, my_gen, my_cancel, old, enable_ks_before, None, false, None,
            )
        {
            log_warn!("in-place restart failed: {e}");
        }
    });
    Ok(ipc::AppliedKind::Restarting)
}

fn connect(sh: &Shared, p: ipc::ConnectParams) -> Result<Value, String> {
    connect_with_warning(sh, p, None)
}

fn connect_with_warning(sh: &Shared, p: ipc::ConnectParams, extra_warning: Option<String>) -> Result<Value, String> {
    if sh.runtime_mode == ipc::RuntimeMode::UserMode && p.mode == ipc::Mode::Tun {
        return Err(REQUIRES_PRIV_TUN.into());
    }
    let (built, split, settings, my_gen, my_cancel, old) = {
        let mut inner = lock_or_recover(&sh.inner);
        let built = build_target(&inner.store, &p, &sh.book, None)?;
        if sh.runtime_mode == ipc::RuntimeMode::UserMode
            && matches!(&built, Built::Manual(Target::Single(prof)) if prof.engine() == EngineKind::KernelTunnel)
        {
            return Err(REQUIRES_PRIV_KERNEL.into());
        }
        let split = active_split(&inner.store);
        let settings = inner.store.settings().clone();
        if let Some(prev_cancel) = inner.cancel.take() {
            prev_cancel.store(true, Ordering::SeqCst);
        }
        let my_gen = sh.connect_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let my_cancel = Arc::new(AtomicBool::new(false));
        inner.cancel = Some(my_cancel.clone());
        let old = take_sessions(&mut inner);
        inner.mode = None;
        inner.mixed_port = None;
        inner.warning = None;
        inner.tcp_only = false;
        inner.engine = None;
        inner.sidecar_bins.clear();
        inner.active_profile_id = Some(p.profile_id.clone());
        inner.connected_target = Some(p.clone());
        *lock_or_recover(&sh.auto) = built.auto_state();
        (built, split, settings, my_gen, my_cancel, old)
    };
    start_engine_lifecycle(sh, p, built, None, split, settings, my_gen, my_cancel, old, true, extra_warning, true, None)?;
    Ok(Value::Null)
}

/// Enters Auto on the running engine when its selector already holds everything Auto would use.
/// `None` when the engine has to be rebuilt instead.
fn enter_auto_live(sh: &Shared, inner: &mut Inner, mode: ipc::Mode) -> Result<Option<ipc::Status>, String> {
    let Some(sup) = inner.sup.as_ref().filter(|s| s.state() == EngineState::Running) else { return Ok(None) };
    let params = ipc::ConnectParams { profile_id: AUTO_PROFILE_ID.into(), mode, group: None };
    let active = inner.active_profile_id.clone();
    let built = build_target(&inner.store, &params, &sh.book, active.as_deref())?;
    let Built::Auto { profiles, .. } = &built else { return Ok(None) };
    if !profiles.iter().all(|(id, _)| sup.selector_ids().contains(id)) {
        return Ok(None);
    }
    let start = profiles[0].0.clone();
    let Some(mut auto) = built.auto_state() else { return Ok(None) };
    auto.ready = true;
    auto.choose = true;
    auto.sched.probe_all_now(Instant::now());
    *lock_or_recover(&sh.auto) = Some(auto);
    if let Err(e) = switch_member(sh, inner, &start, false) {
        *lock_or_recover(&sh.auto) = None;
        return Err(e);
    }
    inner.active_profile_id = Some(params.profile_id.clone());
    inner.connected_target = Some(params);
    let _ = inner.store.set_last_connection(AUTO_PROFILE_ID.into(), mode, None);
    Ok(Some(running_status(inner, mode)))
}

/// A `running` status describing the engine held by `inner`.
fn running_status(inner: &Inner, mode: ipc::Mode) -> ipc::Status {
    ipc::Status {
        state: ipc::State::Running,
        detail: inner.warning.clone().unwrap_or_default(),
        mode: Some(mode),
        proxy_port: inner.mixed_port,
        active_profile_id: inner.active_profile_id.clone(),
        warning: inner.warning.clone(),
        tcp_only: inner.tcp_only,
        engine: inner.engine.clone(),
        ..empty_status()
    }
}

/// Live server switching (`server.switch`):
/// - Fast path (`< 50 ms`, zero TUN drop): if the requested profile is in the running `selector`
///   group, switch via Clash API `PUT /proxies/proxy` (+ optional `DELETE /connections` flush).
/// - Sidecar / cross-engine path: emit `State::Switching` (keeping `active_profile_id = old_id`),
///   permit the new helper in the kill switch, pre-start & health-check any new sidecar on a fresh loopback port while holding the WFP Kill
///   Switch closed, swap cleanly, and roll back to the previous active profile on failure.
///
/// `__auto__` enters automatic selection over all servers; a real id leaves it.
fn server_switch(sh: &Shared, p: ipc::SwitchParams) -> Result<Value, String> {
    if !valid_id(&p.profile_id) {
        return Err("invalid profile id".into());
    }
    let to_auto = p.profile_id == AUTO_PROFILE_ID;
    // Held throughout, so the Auto controller cannot override the user's choice.
    let _op = lock_or_recover(&sh.connect_op);
    let (
        old_id,
        old_mode,
        old_mixed_port,
        old_warning,
        old_tcp_only,
        old_engine,
        old_sidecar_bins,
        old_connected_target,
        old_built,
        old_auto,
        new_built,
        split,
        settings,
        my_gen,
        cancel,
        prev_cancel,
    ) = {
        let mut inner = lock_or_recover(&sh.inner);
        let has_running = inner.sup.is_some();
        if !has_running {
            return Err("not connected".into());
        }
        let old_id = inner.active_profile_id.clone().ok_or("not connected")?;
        let old_mode = inner.mode.unwrap_or(ipc::Mode::SystemProxy);

        if !to_auto {
            let exit = inner.store.get(&p.profile_id).ok_or("unknown profile")?;
            if let Some(reason) = exit_reason(exit, inner.store.entry()) {
                return Err(reason);
            }
        }

        // Fast path: already on this profile (or already in Auto).
        if old_id == p.profile_id {
            drop(inner);
            let mut st = lock_or_recover(&sh.status).clone();
            sh.decorate(&mut st);
            return json(st);
        }

        if !to_auto {
            let new_prof = &inner.store.get(&p.profile_id).ok_or("unknown profile")?.profile;
            if sh.runtime_mode == ipc::RuntimeMode::UserMode && new_prof.engine() == EngineKind::KernelTunnel {
                return Err(REQUIRES_PRIV_KERNEL.into());
            }
            if new_prof.engine() == EngineKind::KernelTunnel && old_mode == ipc::Mode::SystemProxy {
                return Err("kernel tunnel engines (IKEv2) only support TUN mode".into());
            }

            // Fast path: native sing-box selector hot-swap (< 50 ms, zero TUN drop).
            if inner
                .sup
                .as_ref()
                .is_some_and(|s| s.state() == EngineState::Running && s.selector_ids().contains(&p.profile_id))
            {
                switch_member(sh, &mut inner, &p.profile_id, p.flush_connections)?;
                *lock_or_recover(&sh.auto) = None;
                inner.active_profile_id = Some(p.profile_id.clone());
                inner.connected_target =
                    Some(ipc::ConnectParams { profile_id: p.profile_id.clone(), mode: old_mode, group: None });
                let _ = inner.store.set_last_connection(p.profile_id.clone(), old_mode, None);
                let mut st = running_status(&inner, old_mode);
                drop(inner);
                st = sh.emit_state(st, None);
                log_info!("server.switch fast-path selector -> {}", p.profile_id);
                return json(st);
            }
        } else if let Some(st) = enter_auto_live(sh, &mut inner, old_mode)? {
            drop(inner);
            let st = sh.emit_state(st, None);
            log_info!("server.switch entered Auto on the running engine");
            return json(st);
        }

        let old_connected_target = inner.connected_target.clone();
        let old_auto = lock_or_recover(&sh.auto).clone();
        let old_resolved = old_auto.as_ref().and_then(|a| a.resolved.as_ref().map(|r| r.id.clone()));
        let old_built = old_connected_target
            .as_ref()
            .and_then(|ct| build_target(&inner.store, ct, &sh.book, old_resolved.as_deref()).ok().map(|b| (b, old_resolved)));
        let new_built = build_target(
            &inner.store,
            &ipc::ConnectParams { profile_id: p.profile_id.clone(), mode: old_mode, group: None },
            &sh.book,
            to_auto.then_some(old_id.as_str()),
        )?;
        let split = active_split(&inner.store);
        let settings = inner.store.settings().clone();
        // A disconnect or a new connect from here on cancels this switch.
        let my_gen = sh.connect_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = Arc::new(AtomicBool::new(false));
        let prev_cancel = inner.cancel.replace(cancel.clone());
        (
            old_id,
            old_mode,
            inner.mixed_port,
            inner.warning.clone(),
            inner.tcp_only,
            inner.engine.clone(),
            inner.sidecar_bins.clone(),
            old_connected_target,
            old_built,
            old_auto,
            new_built,
            split,
            settings,
            my_gen,
            cancel,
            prev_cancel,
        )
    };
    let superseded = || cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen;

    // Emit State::Switching while keeping active_profile_id = old_id (truthfulness rule).
    sh.set_status_ex(
        ipc::State::Switching,
        String::new(),
        Some(old_mode),
        old_mixed_port,
        Some(old_id.clone()),
        old_warning.clone(),
        old_tcp_only,
        old_engine.clone(),
        false,
    );
    let keep_old = |detail: String| {
        sh.set_status_ex(
            ipc::State::Running,
            detail,
            Some(old_mode),
            old_mixed_port,
            Some(old_id.clone()),
            old_warning.clone(),
            old_tcp_only,
            old_engine.clone(),
            false,
        );
    };

    let connect_mode = match old_mode {
        ipc::Mode::Tun => ConnectMode::Tun,
        ipc::Mode::SystemProxy => ConnectMode::SystemProxy,
    };
    let mut rule_set_urls = RuleSetUrls::default();
    if let Some(u) = &settings.geoip_url {
        rule_set_urls.geoip = u.clone();
    }
    if let Some(u) = &settings.geosite_url {
        rule_set_urls.geosite = u.clone();
    }
    let start_opts = StartOptions {
        mode: connect_mode,
        mixed_port: settings.proxy_port,
        remote_dns: settings.remote_dns.clone(),
        local_dns: settings.local_dns.clone(),
        rule_set_urls,
        cancel: cancel.clone(),
        prefer_ipv4_tun: !settings.tun_ipv6
            || sh.ipv6_tun_failed.load(Ordering::SeqCst)
            || netif::windows_ipv6_disabled(),
        tun_stack: settings.tun_stack.parse().unwrap_or_default(),
    };

    let (new_target, new_auto) = match new_built.resolve(None) {
        Ok(r) => r,
        Err(e) => {
            keep_old(e.clone());
            return Err(e);
        }
    };

    // Permit the new helper BEFORE it starts, next to everything the running connection needs. Any
    // failure from here until the swap goes back to exactly the old policy.
    let (new_tcp_only, new_engine, new_sidecar_bins) = target_meta(sh, &new_target);
    let ks = sh.runtime_mode == ipc::RuntimeMode::PrivilegedDaemon && settings.kill_switch;
    let old_tun = if old_mode == ipc::Mode::Tun {
        lock_or_recover(&sh.inner).sup.as_ref().map(|s| s.tun_name().to_string())
    } else {
        None
    };
    let old_luid = old_tun.as_deref().and_then(netif::tun_luid_named);
    let restore_policy = |detail: String| {
        match ks.then(|| ks_set(sh, &old_sidecar_bins, old_luid, settings.allow_lan)) {
            Some(Err(e)) => format!("{detail} | {e}"),
            _ => detail,
        }
    };
    if ks {
        let mut union_bins = old_sidecar_bins.clone();
        for b in &new_sidecar_bins {
            if !union_bins.contains(b) {
                union_bins.push(b.clone());
            }
        }
        let permitted = if old_tun.is_some() && old_luid.is_none() {
            // Without the adapter the new policy would cut off the working tunnel.
            Err("kill switch: tunnel adapter not found".to_string())
        } else {
            ks_set(sh, &union_bins, old_luid, settings.allow_lan)
        };
        if let Err(e) = permitted {
            log_warn!("server.switch refused for {}: {e}; keeping {old_id}", p.profile_id);
            if !superseded() {
                keep_old(e.clone());
            }
            return Err(e);
        }
    }

    // Make-before-break: if the target is a sidecar, start and verify it on a fresh loopback port
    // in its own folder BEFORE touching the currently running engine!
    let sidecar_prof = match &new_target {
        Target::Single(prof) if matches!(prof.engine(), EngineKind::Sidecar(_)) => Some(prof),
        _ => None,
    };
    let prestarted = if let Some(new_prof) = sidecar_prof {
        match Supervisor::prestart_sidecar(new_prof, &sh.engine_dir, &sh.run_dir, &cancel) {
            Ok(pair) => Some(pair),
            Err(e) => {
                let scrubbed = restore_policy(sh.scrub(&e));
                log_warn!("server.switch prestart failed for {}: {scrubbed}; keeping {old_id}", p.profile_id);
                if !superseded() {
                    keep_old(scrubbed.clone());
                }
                return Err(scrubbed);
            }
        }
    } else {
        None
    };

    // The kill switch stays closed during the swap; it is never disabled.
    let old_sessions = {
        let mut inner = lock_or_recover(&sh.inner);
        if superseded() {
            drop(inner);
            drop(prestarted);
            return Err(restore_policy("connection cancelled".into()));
        }
        // Stop probes still running against the engine that is about to go.
        if let Some(c) = prev_cancel {
            c.store(true, Ordering::SeqCst);
        }
        take_sessions(&mut inner)
    };
    drop(old_sessions);

    let start_id = new_auto.as_ref().and_then(|a| a.resolved.as_ref()).map_or_else(|| p.profile_id.clone(), |r| r.id.clone());
    let live_auto = new_auto.as_ref().is_some_and(|a| a.live);
    // An engine the kill switch does not let through is a failed switch: it is stopped here and the
    // previous server comes back below.
    let started = Supervisor::start_with_sidecar(&new_target, &split, &start_opts, &sh.engine_dir, &sh.run_dir, prestarted)
        .and_then(|sup| {
            if ks {
                ks_set_running(sh, old_mode, sup.tun_name(), &new_sidecar_bins, settings.allow_lan)?;
            }
            Ok(sup)
        });
    match started {
        Ok(new_sup) => {
            let mixed_port = new_sup.mixed_port();
            let new_params = ipc::ConnectParams {
                profile_id: p.profile_id.clone(),
                mode: old_mode,
                group: None,
            };
            {
                let mut inner = lock_or_recover(&sh.inner);
                if superseded() {
                    drop(inner);
                    drop(new_sup);
                    return Err("connection cancelled".into());
                }
                // Before `sup` is visible to `traffic_loop`: this resets the counter baseline.
                sh.usage.on_switch(&start_id, &profile_display_name(&inner.store, &start_id), true, now_unix());
                *lock_or_recover(&sh.auto) = new_auto;
                inner.sup = Some(new_sup);
                inner.mode = Some(old_mode);
                inner.mixed_port = mixed_port;
                inner.active_profile_id = Some(p.profile_id.clone());
                inner.connected_target = Some(new_params);
                inner.warning = None;
                inner.tcp_only = new_tcp_only;
                inner.engine = new_engine;
                inner.sidecar_bins = new_sidecar_bins.clone();
                let _ = inner.store.set_last_connection(p.profile_id.clone(), old_mode, None);
            }
            let warning = if live_auto { auto_settle(sh, my_gen, &cancel, None)? } else { None };
            let st = {
                let mut inner = lock_or_recover(&sh.inner);
                if superseded() {
                    return Err("connection cancelled".into());
                }
                inner.warning = warning;
                running_status(&inner, old_mode)
            };
            let st = sh.emit_state(st, None);
            log_info!("server.switch swapped cleanly -> {}", p.profile_id);
            json(st)
        }
        Err(e) => {
            if superseded() {
                return Err("connection cancelled".into());
            }
            let scrubbed = sh.scrub(&e);
            log_warn!("server.switch failed for {}: {scrubbed}; rolling back to {old_id}", p.profile_id);

            // Roll back to previous active profile.
            if let Some((built, prefer)) = old_built
                && let Ok((target, rebuilt)) = built.resolve(prefer.as_deref())
                && let Ok(restored) = Supervisor::start_with(&target, &split, &start_opts, &sh.engine_dir, &sh.run_dir)
            {
                let tun_name = restored.tun_name().to_string();
                let mixed_port = restored.mixed_port();
                {
                    let mut inner = lock_or_recover(&sh.inner);
                    if superseded() {
                        drop(inner);
                        drop(restored);
                        return Err("connection cancelled".into());
                    }
                    sh.usage.reset_raw_baseline();
                    *lock_or_recover(&sh.auto) = old_auto.zip(rebuilt).map(|(mut old, new)| {
                        old.members = new.members;
                        old.resolved = new.resolved;
                        old
                    });
                    inner.sup = Some(restored);
                    inner.mode = Some(old_mode);
                    inner.mixed_port = mixed_port;
                    inner.active_profile_id = Some(old_id.clone());
                    inner.connected_target = old_connected_target;
                    inner.warning = old_warning.clone();
                    inner.tcp_only = old_tcp_only;
                    inner.engine = old_engine.clone();
                    inner.sidecar_bins = old_sidecar_bins.clone();
                    if let Some(id) = resolved_id(sh) {
                        sh.usage.on_switch(&id, &profile_display_name(&inner.store, &id), false, now_unix());
                    }
                }
                let (mut scrubbed, mut blocked) = (scrubbed, false);
                if ks
                    && let Err(e) = ks_set_running(sh, old_mode, &tun_name, &old_sidecar_bins, settings.allow_lan)
                {
                    // Only a TUN needs the update to pass traffic; the proxy's engine is already permitted.
                    blocked = old_mode == ipc::Mode::Tun;
                    scrubbed = if blocked { format!("{scrubbed} | {e}; {KS_BLOCKING}") } else { format!("{scrubbed} | {e}") };
                }
                sh.set_status_ex(
                    ipc::State::Running,
                    scrubbed.clone(),
                    Some(old_mode),
                    mixed_port,
                    Some(old_id),
                    old_warning,
                    old_tcp_only,
                    old_engine,
                    blocked,
                );
                return Err(scrubbed);
            }

            {
                let mut inner = lock_or_recover(&sh.inner);
                if superseded() {
                    return Err("connection cancelled".into());
                }
                inner.active_profile_id = None;
                inner.connected_target = None;
                inner.mode = None;
                inner.mixed_port = None;
                inner.warning = None;
                inner.tcp_only = false;
                inner.engine = None;
                inner.sidecar_bins.clear();
                *lock_or_recover(&sh.auto) = None;
                sh.usage.end_session();
            }
            // Nothing runs any more: still blocked, and no helper keeps its permission.
            let detail = match ks.then(|| ks_set(sh, &[], None, settings.allow_lan)) {
                Some(Err(e)) => format!("{scrubbed} | {e}"),
                _ => scrubbed,
            };
            sh.set_status_ex(ipc::State::Failed, detail.clone(), None, None, None, None, false, None, ks);
            Err(detail)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn start_engine_lifecycle(
    sh: &Shared,
    p: ipc::ConnectParams,
    built: Built,
    prefer: Option<String>,
    split: SplitTunnel,
    settings: store::Settings,
    my_gen: u64,
    my_cancel: Arc<AtomicBool>,
    old: OldSessions,
    enable_ks_before: bool,
    extra_warning: Option<String>,
    start_new_session: bool,
    prestarted: Option<(Arc<crate::supervisor::Job>, Arc<crate::sidecar::RunningSidecar>)>,
) -> Result<(), String> {
    drop(old);

    let _op = lock_or_recover(&sh.connect_op);
    if my_cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen {
        return Err("connection cancelled".into());
    }

    // May ping servers (sidecar-only Auto), so outside `inner`.
    let (target, auto) = built.resolve(prefer.as_deref())?;
    if my_cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen {
        return Err("connection cancelled".into());
    }
    let group = auto.as_ref().and_then(|a| a.group.clone());

    if let Target::Single(ref prof) = target
        && prof.engine() == EngineKind::KernelTunnel
        && p.mode == ipc::Mode::SystemProxy
    {
        let detail = "kernel tunnel engines (IKEv2) only support TUN mode".to_string();
        let mut inner = lock_or_recover(&sh.inner);
        if inner.active_profile_id.as_deref() == Some(&p.profile_id) && sh.connect_gen.load(Ordering::SeqCst) == my_gen {
            inner.active_profile_id = None;
            inner.connected_target = None;
            inner.tcp_only = false;
            inner.engine = None;
            inner.sidecar_bins.clear();
            *lock_or_recover(&sh.auto) = None;
            sh.usage.end_session();
        }
        drop(inner);
        sh.set_status_ex(ipc::State::Failed, detail.clone(), None, None, None, None, false, None, false);
        return Err(detail);
    }

    let (tcp_only, engine, sidecar_bins) = target_meta(sh, &target);
    let ks = sh.runtime_mode == ipc::RuntimeMode::PrivilegedDaemon && settings.kill_switch;
    // A restart in place may bring helpers the current policy does not know, and the proxy mode has
    // no later update that would narrow it.
    if ks && (enable_ks_before || !sidecar_bins.is_empty() || p.mode == ipc::Mode::SystemProxy) {
        // Up BEFORE the engine starts, allowing only the engine (and sidecar) exes; fail closed if it cannot be raised.
        match ks_set(sh, &sidecar_bins, None, settings.allow_lan) {
            Ok(()) => {}
            Err(_) => {
                let detail = "kill switch could not be enabled; not connecting".to_string();
                let mut inner = lock_or_recover(&sh.inner);
                if inner.active_profile_id.as_deref() == Some(&p.profile_id) && sh.connect_gen.load(Ordering::SeqCst) == my_gen {
                    inner.active_profile_id = None;
                    inner.connected_target = None;
                    inner.tcp_only = false;
                    inner.engine = None;
                    inner.sidecar_bins.clear();
                    *lock_or_recover(&sh.auto) = None;
                    sh.usage.end_session();
                }
                drop(inner);
                // An earlier policy that could not be replaced still blocks.
                let blocked = sh.ks_active.load(Ordering::SeqCst);
                sh.set_status_ex(ipc::State::Failed, detail.clone(), None, None, None, None, false, None, blocked);
                return Err(detail);
            }
        }
    }

    sh.set_status_ex(
        ipc::State::Starting,
        String::new(),
        Some(p.mode),
        None,
        Some(p.profile_id.clone()),
        None,
        tcp_only,
        engine.clone(),
        false,
    );
    let t = Instant::now();
    log_info!(
        "connect: profile {} mode {} (kill switch {})",
        p.profile_id,
        if p.mode == ipc::Mode::Tun { "tun" } else { "system-proxy" },
        if ks { "on" } else { "off" }
    );
    let mode = match p.mode {
        ipc::Mode::Tun => ConnectMode::Tun,
        ipc::Mode::SystemProxy => ConnectMode::SystemProxy,
    };
    let mut rule_set_urls = RuleSetUrls::default();
    if let Some(u) = &settings.geoip_url {
        rule_set_urls.geoip = u.clone();
    }
    if let Some(u) = &settings.geosite_url {
        rule_set_urls.geosite = u.clone();
    }
    let start_opts = StartOptions {
        mode,
        mixed_port: settings.proxy_port,
        remote_dns: settings.remote_dns.clone(),
        local_dns: settings.local_dns.clone(),
        rule_set_urls,
        cancel: my_cancel.clone(),
        prefer_ipv4_tun: !settings.tun_ipv6 || sh.ipv6_tun_failed.load(Ordering::SeqCst) || netif::windows_ipv6_disabled(),
        tun_stack: settings.tun_stack.parse().unwrap_or_default(),
    };

    // Start the supervisor outside `sh.inner` so status, profiles, routing, settings, and disconnect never stall.
    let res = Supervisor::start_with_sidecar(&target, &split, &start_opts, &sh.engine_dir, &sh.run_dir, prestarted);
    match res {
        Ok(s) => {
            if my_cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen {
                drop(s);
                return Err("connection cancelled".into());
            }
            let tun_ipv6 = s.tun_ipv6();
            if p.mode == ipc::Mode::Tun && settings.tun_ipv6 {
                sh.ipv6_tun_failed.store(!tun_ipv6, Ordering::SeqCst);
            }
            let tun_name = s.tun_name().to_string();
            let mixed_port = s.mixed_port();
            let mut warnings = Vec::new();
            if let Some(w) = extra_warning {
                warnings.push(w);
            }
            if p.mode == ipc::Mode::Tun && settings.tun_ipv6 && !tun_ipv6 {
                warnings.push(ipv6_unavailable_warning().to_string());
            }
            if p.mode == ipc::Mode::Tun && (!split.apps.is_empty() || !split.app_routes.is_empty()) {
                let conflicts = netif::detect_conflicting_vpns();
                if !conflicts.is_empty() {
                    warnings.push(format!(
                        "Other VPN adapter(s) detected ({}); app split-tunneling may not match processes reliably.",
                        conflicts.join(", ")
                    ));
                }
            }
            let warning = (!warnings.is_empty()).then(|| warnings.join(" | "));
            let mut detail = warning.clone().unwrap_or_default();
            log_info!(
                "engine running after {:?} (mode {}, ipv6 {})",
                t.elapsed(),
                if p.mode == ipc::Mode::Tun { "tun" } else { "system-proxy" },
                tun_ipv6
            );

            let live_auto = auto.as_ref().is_some_and(|a| a.live);
            {
                let mut inner = lock_or_recover(&sh.inner);
                if my_cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen {
                    drop(inner);
                    drop(s);
                    return Err("connection cancelled".into());
                }
                // The usage session is set up before `sup` is visible, so `traffic_loop` cannot
                // sample this engine first.
                let real = auto.as_ref().and_then(|a| a.resolved.as_ref()).map_or(&p.profile_id, |r| &r.id);
                let name = profile_display_name(&inner.store, real);
                if start_new_session {
                    sh.usage.start_session(real, &name, now_unix());
                } else {
                    sh.usage.reset_raw_baseline();
                    if auto.is_some() {
                        sh.usage.on_switch(real, &name, false, now_unix());
                    }
                }
                *lock_or_recover(&sh.auto) = auto.map(|mut a| {
                    a.ready = !a.live;
                    a
                });
                inner.sup = Some(s);
                inner.mode = Some(p.mode);
                inner.mixed_port = mixed_port;
                inner.active_profile_id = Some(p.profile_id.clone());
                inner.connected_target = Some(p.clone());
                inner.warning = warning.clone();
                inner.tcp_only = tcp_only;
                inner.engine = engine.clone();
                inner.sidecar_bins = sidecar_bins.clone();
                let _ = inner.store.set_last_connection(p.profile_id.clone(), p.mode, group);
            }

            let mut blocked = false;
            if ks
                && p.mode == ipc::Mode::Tun
                && let Err(e) = ks_enable_tun(sh, &tun_name, &sidecar_bins, settings.allow_lan)
            {
                blocked = true;
                detail = [format!("{e}; {KS_BLOCKING}"), detail].join(" | ").trim_end_matches(" | ").to_string();
            }
            // Probe after the kill switch is in place; `running` is reported only once chosen.
            let mut warning = warning;
            if live_auto && let Some(w) = auto_settle(sh, my_gen, &my_cancel, prefer.as_deref())? {
                detail = if detail.is_empty() { w.clone() } else { format!("{detail} | {w}") };
                warning = Some(warning.map_or_else(|| w.clone(), |old| format!("{old} | {w}")));
                let mut inner = lock_or_recover(&sh.inner);
                if sh.connect_gen.load(Ordering::SeqCst) == my_gen {
                    inner.warning = warning.clone();
                }
            }
            if live_auto {
                let inner = lock_or_recover(&sh.inner);
                if my_cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen {
                    return Err("connection cancelled".into());
                }
                // Restarting or failed while probing: the monitor reports that instead.
                if inner.sup.as_ref().is_some_and(|s| s.state() != EngineState::Running) {
                    return Ok(());
                }
            }
            sh.set_status_ex(
                ipc::State::Running,
                detail,
                Some(p.mode),
                mixed_port,
                Some(p.profile_id),
                warning,
                tcp_only,
                engine,
                blocked,
            );
            Ok(())
        }
        Err(e) => {
            let cancelled = my_cancel.load(Ordering::SeqCst) || sh.connect_gen.load(Ordering::SeqCst) != my_gen;
            if cancelled {
                return Err("connection cancelled".into());
            }
            {
                let mut inner = lock_or_recover(&sh.inner);
                if sh.connect_gen.load(Ordering::SeqCst) == my_gen {
                    inner.active_profile_id = None;
                    inner.connected_target = None;
                    inner.mode = None;
                    inner.mixed_port = None;
                    inner.warning = None;
                    inner.tcp_only = false;
                    inner.engine = None;
                    inner.sidecar_bins.clear();
                    *lock_or_recover(&sh.auto) = None;
                    sh.usage.end_session();
                }
            }
            log_error!("connect failed after {:?}: {e}", t.elapsed());
            let mut detail = sh.scrub(&e);
            if ks {
                // Fail-closed: the engine-only kill switch stays up until `disconnect`.
                detail = format!("{detail} | {KS_BLOCKING}");
            }
            sh.set_status_ex(ipc::State::Failed, detail.clone(), None, None, None, None, false, None, ks);
            Err(detail)
        }
    }
}

fn disconnect(sh: &Shared) -> Result<Value, String> {
    log_info!("disconnect requested");
    let old = {
        let mut inner = lock_or_recover(&sh.inner);
        if let Some(c) = inner.cancel.take() {
            c.store(true, Ordering::SeqCst);
        }
        sh.connect_gen.fetch_add(1, Ordering::SeqCst);
        inner.mode = None;
        inner.mixed_port = None;
        inner.active_profile_id = None;
        inner.connected_target = None;
        inner.warning = None;
        inner.tcp_only = false;
        inner.engine = None;
        inner.sidecar_bins.clear();
        *lock_or_recover(&sh.auto) = None;
        take_sessions(&mut inner)
    };
    drop(old);
    sh.usage.end_session();
    let _op = lock_or_recover(&sh.connect_op);
    let ks = sh.runtime_mode == ipc::RuntimeMode::PrivilegedDaemon
        && lock_or_recover(&sh.inner).store.settings().kill_switch;
    let mut warning = None;
    if ks || sh.ks_active.load(Ordering::SeqCst) {
        match sh.firewall.disable() {
            Ok(()) => sh.ks_active.store(false, Ordering::SeqCst),
            Err(e) => {
                log_error!("kill switch disable failed: {e}");
                warning = Some("kill switch could not be removed (administrator rights needed); traffic may stay blocked".to_string());
            }
        }
    }
    sh.set_status_ex(ipc::State::Stopped, String::new(), None, None, None, warning, false, None, false);
    Ok(Value::Null)
}

fn normalize_opt(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn set_settings(sh: &Arc<Shared>, p: ipc::Settings) -> Result<Value, String> {
    if sh.runtime_mode == ipc::RuntimeMode::UserMode && p.kill_switch {
        return Err(REQUIRES_PRIV_KS.into());
    }
    let remote_dns = p.remote_dns.trim().to_string();
    xsecure_core::validate_dns_url(&remote_dns).map_err(|e| e.to_string())?;
    let local_dns = normalize_opt(p.local_dns);
    if let Some(ref ld) = local_dns {
        xsecure_core::validate_dns_url(ld).map_err(|e| e.to_string())?;
    }
    let geoip_url = normalize_opt(p.geoip_url);
    if let Some(ref u) = geoip_url {
        xsecure_core::validate_rule_set_template(u).map_err(|e| e.to_string())?;
    }
    let geosite_url = normalize_opt(p.geosite_url);
    if let Some(ref u) = geosite_url {
        xsecure_core::validate_rule_set_template(u).map_err(|e| e.to_string())?;
    }
    if p.proxy_port.is_some_and(|port| port < 1024) {
        return Err("proxy port must be between 1024 and 65535 (or empty for automatic)".into());
    }
    if p.last_profile_id.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err("last profile id is invalid".into());
    }
    let tun_stack = p.tun_stack.trim().to_ascii_lowercase();
    if !matches!(tun_stack.as_str(), "mixed" | "system" | "gvisor") {
        return Err("tun_stack must be 'mixed', 'system', or 'gvisor'".into());
    }

    let (connected, tun, tun_name, sidecar_bins, need_enable, restarted) = {
        let mut inner = lock_or_recover(&sh.inner);
        let prev = inner.store.settings().clone();
        let rollback = prev.clone();
        let next = store::Settings {
            kill_switch: p.kill_switch,
            allow_lan: p.allow_lan,
            remote_dns,
            local_dns,
            geoip_url,
            geosite_url,
            auto_connect: p.auto_connect,
            proxy_port: p.proxy_port,
            last_profile_id: p.last_profile_id.or(prev.last_profile_id),
            last_mode: p.last_mode.or(prev.last_mode),
            last_group: p.last_group.or(prev.last_group),
            tun_stack,
            tun_ipv6: p.tun_ipv6,
            entry: prev.entry,
        };
        inner.store.set_settings(next.clone()).map_err(io_err)?;
        if next.tun_ipv6 && !prev.tun_ipv6 {
            sh.ipv6_tun_failed.store(false, Ordering::SeqCst);
        }
        if !next.kill_switch && sh.ks_active.load(Ordering::SeqCst) {
            // Also when disconnected: clears filters left behind by a crash in production.
            match sh.firewall.disable() {
                Ok(()) => sh.ks_active.store(false, Ordering::SeqCst),
                Err(e) => {
                    log_error!("kill switch disable failed: {e}");
                    // Roll the save back so the stored setting matches the kill switch that is still on.
                    let _ = inner.store.set_settings(rollback);
                    return Err("could not remove the kill switch (administrator rights needed)".into());
                }
            }
        }
        log_info!(
            "settings saved (kill_switch={}, allow_lan={}, proxy_port={:?}, tun_ipv6={})",
            next.kill_switch,
            next.allow_lan,
            next.proxy_port,
            next.tun_ipv6
        );
        let connected = inner.sup.is_some();
        let tun = inner.mode == Some(ipc::Mode::Tun);
        let tun_name = inner.sup.as_ref().map_or_else(|| xsecure_core::TUN_NAME.to_string(), |s| s.tun_name().to_string());
        let sidecar_bins = inner.sidecar_bins.clone();
        let need_enable = connected && next.kill_switch && (!prev.kill_switch || prev.allow_lan != next.allow_lan);
        let engine_changed = prev.remote_dns != next.remote_dns
            || prev.local_dns != next.local_dns
            || prev.geoip_url != next.geoip_url
            || prev.geosite_url != next.geosite_url
            || (inner.mode == Some(ipc::Mode::Tun) && (prev.tun_stack != next.tun_stack || prev.tun_ipv6 != next.tun_ipv6))
            || (inner.mode == Some(ipc::Mode::SystemProxy) && prev.proxy_port != next.proxy_port);
        let restarted = if connected && engine_changed {
            if let Some(target_params) = inner.connected_target.clone() {
                Some(trigger_restart_in_place(sh, &mut inner, next, target_params, need_enable)?)
            } else {
                None
            }
        } else {
            None
        };
        (connected, tun, tun_name, sidecar_bins, need_enable, restarted)
    };

    if let Some(applied) = restarted {
        return json(ipc::ApplyResult { applied });
    }
    if !connected {
        return json(ipc::ApplyResult { applied: ipc::AppliedKind::NextConnect });
    }
    if need_enable {
        let r = if tun {
            ks_enable_tun(sh, &tun_name, &sidecar_bins, p.allow_lan)
        } else {
            ks_set(sh, &sidecar_bins, None, p.allow_lan)
        };
        r.map_err(|e| format!("{e}; setting saved"))?;
    }
    json(ipc::ApplyResult { applied: ipc::AppliedKind::Live })
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// ADR 0003: app paths are match data only, but still must be absolute local drive paths.
fn valid_app_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() > 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
        && !p.contains(['\0', '\n'])
        && !p.split(['\\', '/']).any(|s| s == "..")
}

fn validate_routing_profile(p: &ipc::RoutingProfile) -> Result<(), String> {
    if !valid_id(&p.id) || p.name.is_empty() || p.name.len() > 128 || p.name.chars().any(char::is_control) {
        return Err("invalid routing profile id or name".into());
    }
    for a in &p.split.apps {
        if let AppMatch::Path(path) = a
            && !valid_app_path(path)
        {
            return Err("app path must be an absolute local path".into());
        }
    }
    for ar in &p.split.app_routes {
        if let AppMatch::Path(path) = &ar.matcher
            && !valid_app_path(path)
        {
            return Err("app path must be an absolute local path".into());
        }
    }
    validate_groups(&p.split.groups)?;
    xsecure_core::validate_split(&p.split).map_err(|e| e.to_string())?;
    Ok(())
}

const MAX_GROUPS: usize = 50;

/// Group ids and names are labels only; errors never echo them. Entries are checked by
/// `validate_split`.
fn validate_groups(groups: &[ipc::NamedGroup]) -> Result<(), String> {
    if groups.len() > MAX_GROUPS {
        return Err("too many groups in a routing profile".into());
    }
    let mut seen = BTreeSet::new();
    for g in groups {
        if !valid_id(&g.id) || !seen.insert(g.id.as_str()) {
            return Err("invalid or duplicate group id".into());
        }
        let len = g.name.trim().chars().count();
        if len == 0 || len > 64 || g.name.chars().any(char::is_control) {
            return Err("group name must be 1 to 64 characters without control characters".into());
        }
    }
    Ok(())
}

fn validate_routing(r: &ipc::RoutingSet) -> Result<(), String> {
    if r.routing.len() > 100 {
        return Err("too many routing profiles".into());
    }
    let mut seen = BTreeSet::new();
    for p in &r.routing {
        validate_routing_profile(p)?;
        if !seen.insert(&p.id) {
            return Err("duplicate routing profile id".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const WARP_LINK: &str = "trojan://pw@192.0.2.1:443?sni=example.com#warp";

    /// A server that never runs: no pipe clients and no engine binaries. Holds one WARP server.
    fn idle_server() -> (Server, String) {
        let name = format!("xsecure-unit-{}", store::new_id());
        let dir = std::env::temp_dir().join(&name);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(dir.clone()).unwrap();
        let id = store.put_provider_server("warp", "main", xsecure_core::parse_link(WARP_LINK).unwrap()).unwrap();
        let config = Config::user_mode(format!(r"\\.\pipe\{name}"), dir.join("no-engines"));
        (Server::new(store, config).unwrap(), id)
    }

    fn soon(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "never happened: {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Long enough for a thread that does not wait to be done.
    fn still_waiting<T>(thread: &JoinHandle<T>) -> bool {
        std::thread::sleep(Duration::from_millis(400));
        !thread.is_finished()
    }

    #[test]
    fn a_queued_quality_check_does_not_use_a_removed_identity() {
        let (server, id) = idle_server();
        let sh = &server.shared;
        let test = lock_or_recover(&sh.probes);
        quality_start(sh, vec![id.clone(), id.clone()]).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!((sh.quality.state().total, sh.quality.state().done), (1, 0));
        lock_or_recover(&sh.inner).store.remove(&id).unwrap();
        drop(test);
        soon("the check ends", || !sh.quality.state().running);
        let results = sh.quality.state().results;
        assert_eq!((results.len(), results[0].error.as_deref()), (1, Some("unknown profile")));
    }

    #[test]
    fn an_identity_changes_only_after_the_test_that_uses_it() {
        let (server, id) = idle_server();
        let sh = &server.shared;
        let stored = || lock_or_recover(&sh.inner).store.get(&id).map(|s| s.profile.clone());
        let commit = |profile: Option<Profile>, cancel: &Arc<AtomicBool>| {
            let (host, cancel) = (Host(sh.clone()), cancel.clone());
            std::thread::spawn(move || host.commit(ProviderId::Warp, serde_json::json!({}), vec![("main", profile)], &cancel))
        };
        let (go, cancelled) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let old = stored().unwrap();
        let new = xsecure_core::parse_link(&WARP_LINK.replace("pw@", "other@")).unwrap();

        // Replaced by its provider, removed by its provider, removed by the user.
        let test = lock_or_recover(&sh.probes);
        let replace = commit(Some(new.clone()), &go);
        assert!(still_waiting(&replace) && stored() == Some(old.clone()));
        // Nothing else stalls meanwhile.
        drop(sh.connect_op.try_lock().expect("a waiting change holds no other lock"));
        drop(test);
        replace.join().unwrap().unwrap();
        assert!(stored() == Some(new.clone()));

        let test = lock_or_recover(&sh.probes);
        let remove = commit(None, &cancelled);
        assert!(still_waiting(&remove));
        cancelled.store(true, Ordering::SeqCst);
        assert!(matches!(remove.join().unwrap(), Err(SourceError::Cancelled)));
        assert!(stored() == Some(new.clone()), "cancelled while waiting: nothing changes");

        // The same keys under another name are no reason to wait.
        let renamed = Profile { name: "renamed".into(), ..new };
        Host(sh.clone()).commit(ProviderId::Warp, serde_json::json!({}), vec![("main", Some(renamed))], &go).unwrap();

        let (shared, server_id) = (sh.clone(), id.clone());
        let remove = std::thread::spawn(move || delete_server(&shared, &server_id));
        assert!(still_waiting(&remove) && stored().is_some());
        drop(test);
        assert_eq!(remove.join().unwrap(), Ok(true));
        assert!(stored().is_none());
    }

    #[test]
    fn downloads_wait_while_a_connection_is_rebuilt() {
        let (server, id) = idle_server();
        let sh = &server.shared;
        // Loopback is refused before anything is sent, so this test stays on this machine.
        let request = || HttpRequest {
            verb: sources::Verb::Get,
            host: "127.0.0.1",
            path: "/".into(),
            user_agent: "test",
            headers: Vec::new(),
            body: Vec::new(),
            timeout: Duration::from_secs(1),
            max_bytes: 1,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let fetch = || {
            let (host, cancel, request) = (Host(sh.clone()), cancel.clone(), request());
            std::thread::spawn(move || host.fetch(&request, &cancel).map(|_| ()))
        };
        // As `trigger_restart_in_place` leaves it until the new engine runs.
        let rebuilding = |on: bool| {
            let target = ipc::ConnectParams { profile_id: id.clone(), mode: ipc::Mode::SystemProxy, group: None };
            lock_or_recover(&sh.inner).connected_target = on.then_some(target);
        };

        let sub = lock_or_recover(&sh.inner).store.add_subscription("s".into(), "https://127.0.0.1/s".into()).unwrap();
        rebuilding(true);
        let provider = fetch();
        let shared = sh.clone();
        let subscription = std::thread::spawn(move || refresh(&shared, Some(&sub)));
        assert!(still_waiting(&provider) && !subscription.is_finished());
        cancel.store(true, Ordering::SeqCst);
        assert!(matches!(provider.join().unwrap(), Err(SourceError::Cancelled)));

        // Disconnected: directly again.
        rebuilding(false);
        assert!(subscription.join().unwrap().unwrap()[0].error.is_some());
        cancel.store(false, Ordering::SeqCst);
        assert!(matches!(fetch().join().unwrap(), Err(SourceError::Fetch(_))));
    }

    #[test]
    fn named_groups_are_bounded_and_checked() {
        let group = |id: &str, name: &str| ipc::NamedGroup {
            id: id.into(),
            name: name.into(),
            enabled: true,
            target: ipc::RouteTarget::Proxy,
            domains: vec![],
            ips: vec![],
        };
        assert!(validate_groups(&[group("a", "Work"), group("b", &"x".repeat(64))]).is_ok());
        for bad in [group("a b", "n"), group("", "n"), group("a", "  "), group("a", "x\ny"), group("a", &"x".repeat(65))] {
            assert!(validate_groups(&[bad]).is_err());
        }
        assert!(validate_groups(&[group("a", "n"), group("a", "m")]).is_err());
        let many: Vec<_> = (0..MAX_GROUPS + 1).map(|i| group(&format!("g{i}"), "n")).collect();
        assert!(validate_groups(&many).is_err());
        assert!(validate_groups(&many[..MAX_GROUPS]).is_ok());
    }

    #[test]
    fn write_watchdog_decision() {
        let now = Instant::now();
        let limit = Duration::from_secs(15);
        // No write in progress: never stalled.
        assert!(!write_stalled(None, now, limit));
        assert!(!write_stalled(Some(now - Duration::from_secs(14)), now, limit));
        assert!(!write_stalled(Some(now - limit), now, limit));
        assert!(write_stalled(Some(now - Duration::from_secs(16)), now, limit));
    }

    #[test]
    fn monitor_update_skipped_after_connect_or_disconnect() {
        assert!(monitor_update_is_current(5, 5));
        // A connect or disconnect bumped the generation after the snapshot: do nothing.
        assert!(!monitor_update_is_current(5, 6));
        assert!(!monitor_update_is_current(5, 7));
    }

    #[test]
    fn app_paths() {
        assert!(valid_app_path(r"C:\Program Files\App\app.exe"));
        assert!(!valid_app_path(r"\\server\share\a.exe"));
        assert!(!valid_app_path(r"app.exe"));
        assert!(!valid_app_path(r"C:\a\..\b.exe"));
    }

    #[test]
    fn app_path_edge_cases() {
        assert!(valid_app_path("C:/Program Files/app.exe"));
        assert!(!valid_app_path("C:"));
        assert!(!valid_app_path(r"C:\"));
        assert!(!valid_app_path("C:\\a\\b\0.exe"));
        assert!(!valid_app_path("C:\\a\\b\n.exe"));
        assert!(!valid_app_path("C:\\a/../b.exe"));
        assert!(!valid_app_path("1:\\a.exe"));
    }

    fn routing_profile(id: &str, name: &str) -> ipc::RoutingProfile {
        ipc::RoutingProfile {
            id: id.into(),
            name: name.into(),
            split: SplitTunnel {
                mode: SplitMode::Include,
                apps: vec![],
                ips: vec![],
                domains: vec![],
                geoip: vec![],
                geosite: vec![],
                app_routes: vec![],
                rule_groups: Default::default(),
                groups: vec![],
            },
        }
    }

    fn routing_set(profiles: Vec<ipc::RoutingProfile>) -> ipc::RoutingSet {
        ipc::RoutingSet { routing: profiles, active: None }
    }

    #[test]
    fn routing_profile_cap_is_100() {
        let ok: Vec<_> = (0..100).map(|i| routing_profile(&format!("p{i}"), "n")).collect();
        assert!(validate_routing(&routing_set(ok)).is_ok());
        let too_many: Vec<_> = (0..101).map(|i| routing_profile(&format!("p{i}"), "n")).collect();
        assert!(validate_routing(&routing_set(too_many)).is_err());
    }

    #[test]
    fn routing_duplicate_ids_rejected() {
        let set = routing_set(vec![routing_profile("same", "a"), routing_profile("same", "b")]);
        assert_eq!(validate_routing(&set).unwrap_err(), "duplicate routing profile id");
    }

    #[test]
    fn routing_profile_name_rules() {
        assert!(validate_routing_profile(&routing_profile("ok", &"x".repeat(128))).is_ok());
        assert!(validate_routing_profile(&routing_profile("ok", &"x".repeat(129))).is_err());
        assert!(validate_routing_profile(&routing_profile("ok", "")).is_err());
        assert!(validate_routing_profile(&routing_profile("ok", "bad\tname")).is_err());
        assert!(validate_routing_profile(&routing_profile("ok", "bad\u{7}name")).is_err());
        assert!(validate_routing_profile(&routing_profile("bad id", "n")).is_err());
        assert!(validate_routing_profile(&routing_profile("", "n")).is_err());
    }

    #[test]
    fn routing_app_path_must_be_absolute_local() {
        let with_app = |path: &str| {
            let mut p = routing_profile("ok", "n");
            p.split.apps = vec![AppMatch::Path(path.into())];
            p
        };
        assert!(validate_routing_profile(&with_app(r"C:\Program Files\App\app.exe")).is_ok());
        assert!(validate_routing_profile(&with_app(r"\\server\share\a.exe")).is_err());
        assert!(validate_routing_profile(&with_app("app.exe")).is_err());
        assert!(validate_routing_profile(&with_app(r"C:\a\..\b.exe")).is_err());
    }

    #[test]
    fn routing_bad_ip_or_cidr_propagates_error() {
        for bad in ["not-an-ip", "10.0.0.0/33", "10.0.0.1/"] {
            let mut p = routing_profile("ok", "n");
            p.split.ips = vec![bad.into()];
            assert!(validate_routing(&routing_set(vec![p])).is_err(), "{bad} should be rejected");
        }
        let mut p = routing_profile("ok", "n");
        p.split.ips = vec!["10.0.0.0/8".into(), "2001:db8::/32".into(), "1.2.3.4".into()];
        assert!(validate_routing(&routing_set(vec![p])).is_ok());
    }

    #[test]
    fn resolve_literal_and_invalid() {
        let addr = resolve_with_timeout("1.1.1.1", 443, Duration::from_secs(1)).unwrap();
        assert_eq!(addr.to_string(), "1.1.1.1:443");
        let addr6 = resolve_with_timeout("[2606:4700::1111]", 443, Duration::from_secs(1)).unwrap();
        assert_eq!(addr6.port(), 443);
        assert!(resolve_with_timeout("invalid.invalid.example.", 443, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn auto_skips_info_banners_and_includes_xray_servers() {
        let banner1 = xsecure_core::parse_link("vless://11111111-1111-1111-1111-111111111111@730215254:1#Quota").unwrap();
        let banner2 = xsecure_core::parse_link("vless://11111111-1111-1111-1111-111111111111@0.0.0.0:443#Banner").unwrap();
        let real_xray = xsecure_core::parse_link(
            "vless://11111111-1111-1111-1111-111111111111@cdn.example.com:54238?type=xhttp&security=tls#DE",
        )
        .unwrap();
        let tor = xsecure_core::parse_link("tor://direct#Tor").unwrap();

        assert!(is_info_banner_profile(&banner1));
        assert!(is_info_banner_profile(&banner2));
        assert!(!is_info_banner_profile(&real_xray));
        assert!(!is_info_banner_profile(&tor));

        let tmp = std::env::temp_dir().join(format!("xsecure-auto-fallback-{}", store::new_id()));
        let mut st = Store::open(tmp.clone()).unwrap();
        let (ids, errs, _) = st
            .import_links(
                "vless://11111111-1111-1111-1111-111111111111@730215254:1#Quota\nvless://11111111-1111-1111-1111-111111111111@cdn.example.com:54238?type=xhttp&security=tls#DE",
            )
            .unwrap();
        assert!(errs.is_empty());
        assert_eq!(ids.len(), 2);

        let params = ipc::ConnectParams { profile_id: AUTO_PROFILE_ID.into(), mode: ipc::Mode::Tun, group: None };
        let (target, auto) = build_target(&st, &params, &Mutex::default(), None).unwrap().resolve(None).unwrap();
        assert!(auto.is_some_and(|a| a.live && a.resolved.is_some() && a.members.len() == 1));
        match target {
            Target::Selector { profiles, .. } => assert_eq!(profiles[0].1.server, "cdn.example.com"),
            Target::Single(..) => panic!("expected the Xray server in the Auto group"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn auto_builds_a_selector_even_for_one_server_and_honours_the_group() {
        let tmp = std::env::temp_dir().join(format!("xsecure-auto-build-{}", store::new_id()));
        let mut st = Store::open(tmp.clone()).unwrap();
        let (ids, _, _) = st.import_links("trojan://pw@127.0.0.1:9?sni=a.example#A").unwrap();
        let mut params = ipc::ConnectParams { profile_id: AUTO_PROFILE_ID.into(), mode: ipc::Mode::Tun, group: None };
        let (target, auto) = build_target(&st, &params, &Mutex::default(), None).unwrap().resolve(None).unwrap();
        assert!(matches!(target, Target::Selector { ref active_id, .. } if *active_id == ids[0]));
        assert_eq!(auto.and_then(|a| a.resolved).map(|r| r.id), Some(ids[0].clone()));
        params.group = Some("nothing here".into());
        assert!(build_target(&st, &params, &Mutex::default(), None).is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn probe_url_and_failure_classification() {
        assert_eq!(percent_encode("https://www.gstatic.com/generate_204"), "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204");
        assert!(server_failed("engine API: HTTP/1.1 503 Service Unavailable"));
        assert!(server_failed("engine API: HTTP/1.0 504 Gateway Timeout"));
        assert!(!server_failed("engine API: HTTP/1.1 404 Not Found"));
        assert!(!server_failed("connection refused"));
    }

    #[test]
    fn summary_has_no_secrets() {
        let p = xsecure_core::parse_link("trojan://hunter2-SECRET@example.com:443#t").unwrap();
        let json = serde_json::to_string(&profile_summary("id1", &p, None, None)).unwrap();
        assert!(!json.contains("hunter2-SECRET"), "{json}");
        assert!(json.contains(r#""protocol":"trojan""#));
        assert!(json.contains(r#""tcp_only":false"#));
        assert!(json.contains(r#""engine":"sing-box""#));

        let tor = xsecure_core::parse_link(
            "tor://bridges?transport=obfs4&bridge=obfs4%201.2.3.4%3A443%20SECRET-BRIDGE#tor",
        )
        .unwrap();
        let tor_summary = profile_summary("id2", &tor, None, None);
        assert!(tor_summary.tcp_only);
        assert_eq!(tor_summary.engine.as_deref(), Some("tor"));
        let tor_json = serde_json::to_string(&tor_summary).unwrap();
        assert!(!tor_json.contains("SECRET-BRIDGE"), "{tor_json}");

        let ps = xsecure_core::parse_link("psiphon://US?sponsor=SPONSOR-SECRET#psi").unwrap();
        let ps_summary = profile_summary("id3", &ps, None, None);
        assert!(ps_summary.tcp_only);
        assert_eq!(ps_summary.engine.as_deref(), Some("psiphon"));
        let ps_json = serde_json::to_string(&ps_summary).unwrap();
        assert!(!ps_json.contains("SPONSOR-SECRET"), "{ps_json}");

        let ovpn = xsecure_core::parse_link(
            "openvpn://secretuser:secretpass@vpn.example.com:1194?proto=udp#ovpn",
        )
        .unwrap();
        let ovpn_summary = profile_summary("id4", &ovpn, None, None);
        assert!(!ovpn_summary.tcp_only);
        assert_eq!(ovpn_summary.engine.as_deref(), Some("sing-box"));
        let ovpn_json = serde_json::to_string(&ovpn_summary).unwrap();
        assert!(!ovpn_json.contains("secretpass"), "{ovpn_json}");

        let ike =
            xsecure_core::parse_link("ikev2://ikeuser:ikepass@ike.example.com:500#ike").unwrap();
        let ike_summary = profile_summary("id5", &ike, None, None);
        assert!(!ike_summary.tcp_only);
        assert_eq!(ike_summary.engine.as_deref(), Some("kernel-tunnel"));
        let ike_json = serde_json::to_string(&ike_summary).unwrap();
        assert!(!ike_json.contains("ikepass"), "{ike_json}");
    }
}
