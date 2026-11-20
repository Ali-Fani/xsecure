// SPDX-License-Identifier: GPL-2.0-or-later

//! Named-pipe IPC server (ADR 0003). The pipe is the trust boundary: every request is validated,
//! no path or binary ever comes from a client, errors never carry internal paths.
//!
//! Threading: plain std threads, no async runtime. One thread accepts, one per connection, one
//! monitors the engine. A connection thread never blocks in `ReadFile` (it polls
//! `PeekNamedPipe`), because a synchronous pipe handle serialises reads and writes: a blocked
//! read would stall event delivery on the same handle. Polling at 20 ms is plenty for a control
//! channel and avoids overlapped I/O.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe,
};
use xsecure_core::{AppMatch, ConnectMode, SplitMode, SplitTunnel};
use xsecure_ipc as ipc;
use xsecure_ipc::{MAX_LINE, PROTOCOL_VERSION, Request, Response};

use crate::killswitch::{Allow, KillSwitch};
use crate::netif;
use crate::store::{self, Store};
use crate::subscriptions::{self, FetchOptions};
use crate::supervisor::{Clash, EngineState, Supervisor};
use crate::winsec::Sd;

pub const DEFAULT_PIPE: &str = r"\\.\pipe\xsecure";
/// SYSTEM, Administrators: full. Interactive users: 0x12018B = FILE_READ_DATA 0x1 | FILE_WRITE_DATA 0x2 | FILE_WRITE_ATTRIBUTES 0x100 (std open needs it) |
/// FILE_READ_EA 0x8 | FILE_READ_ATTRIBUTES 0x80 | READ_CONTROL 0x20000 | SYNCHRONIZE 0x100000, i.e. no
/// FILE_APPEND_DATA (= FILE_CREATE_PIPE_INSTANCE), so they cannot add instances of our pipe name.
/// Clients must therefore open with exactly FILE_READ_DATA | FILE_WRITE_DATA, not GENERIC_*.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)";
const MAX_CONNECTIONS: usize = 32;
const HELLO_DEADLINE: Duration = Duration::from_secs(30);

/// Chosen by the code that builds the server (tests), never by a client.
pub struct Config {
    pub pipe_name: String,
    /// Dev/test only: also give the pipe's owner (the unelevated developer account, not SYSTEM)
    /// full access, so the server can add instances of its own pipe. Production runs as SYSTEM.
    pub dev_owner_access: bool,
    pub engine_dir: PathBuf,
}

struct Inner {
    store: Store,
    sup: Option<Supervisor>,
    /// Mode of the running engine (the kill switch needs the TUN adapter only in TUN mode).
    mode: Option<ipc::Mode>,
}

const REFRESH_FIRST: Duration = Duration::from_secs(60);
const REFRESH_EVERY: Duration = Duration::from_secs(12 * 3600);
const MAX_SUBSCRIPTIONS: usize = 50;
const MAX_PING_IDS: usize = 200;
const PING_THREADS: usize = 8;
const PING_TIMEOUT: Duration = Duration::from_secs(3);
const DELAY_URL: &str = "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204";

struct Shared {
    inner: Mutex<Inner>,
    status: Mutex<ipc::Status>,
    clients: Mutex<Vec<SyncSender<String>>>,
    pipe_name: String,
    engine_dir: PathBuf,
    run_dir: PathBuf,
    stop: AtomicBool,
    conns: AtomicUsize,
    /// Held for a whole subscription refresh so refreshes never overlap.
    refresh_lock: Mutex<()>,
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
        let _ = File::open(&self.0.pipe_name);
    }
}

fn create_instance(name: &str, first: bool, sd: &Sd) -> io::Result<HANDLE> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        // Fails with ACCESS_DENIED if any instance of the name already exists (anti-squatting).
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: wide is NUL-terminated; sa points at a live descriptor.
    let h = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    };
    if h == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(h) }
}

impl Server {
    /// Takes the pipe name (fails if it is already in use) and starts the engine monitor.
    pub fn new(store: Store, cfg: Config) -> io::Result<Self> {
        let sddl = if cfg.dev_owner_access { format!("{PIPE_SDDL}(A;;GA;;;OW)") } else { PIPE_SDDL.to_string() };
        let sd = Sd::from_sddl(&sddl)?;
        let pending = create_instance(&cfg.pipe_name, true, &sd)?;
        let run_dir = store.dir().join("run");
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner { store, sup: None, mode: None }),
            status: Mutex::new(ipc::Status { state: ipc::State::Stopped, detail: String::new(), delay_ms: None }),
            clients: Mutex::new(Vec::new()),
            pipe_name: cfg.pipe_name,
            engine_dir: cfg.engine_dir,
            run_dir,
            stop: AtomicBool::new(false),
            conns: AtomicUsize::new(0),
            refresh_lock: Mutex::new(()),
        });
        for f in [monitor, traffic_loop, refresher] {
            let s = shared.clone();
            std::thread::spawn(move || f(&s));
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
            // SAFETY: cur is a valid pipe instance.
            let connected = unsafe { ConnectNamedPipe(cur, null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            if self.shared.stop.load(Ordering::SeqCst) {
                unsafe { CloseHandle(cur) };
                break Ok(());
            }
            // Always hold a fresh listening instance before serving, so the name never lapses.
            let next = match create_instance(&self.shared.pipe_name, false, &self.sd) {
                Ok(n) => n,
                Err(e) => {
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
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.inner.lock().unwrap().sup.take();
        result
    }
}

impl Shared {
    fn set_status(&self, state: ipc::State, detail: String) {
        let st = ipc::Status { state, detail, delay_ms: None };
        *self.status.lock().unwrap() = st.clone();
        self.push("state", serde_json::to_value(st).unwrap());
    }

    fn push(&self, event: &str, data: Value) {
        let ev = ipc::Event { event: event.into(), data };
        let line = serde_json::to_string(&ev).unwrap();
        // A full queue (stuck client) or a closed one both drop the subscription.
        self.clients.lock().unwrap().retain(|tx| tx.try_send(line.clone()).is_ok());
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

const KS_BLOCKING: &str = "kill switch is on: traffic stays blocked until you disconnect";

fn ks_allow(sh: &Shared, luid: Option<u64>) -> Allow {
    Allow { app_paths: vec![sh.engine_dir.join("sing-box.exe")], tunnel_luids: luid.into_iter().collect(), allow_lan: false }
}

/// Opens the kill switch for the running TUN engine: waits (up to 5 s) for the adapter to appear,
/// then allows its LUID. On failure the engine-only rules stay, i.e. traffic remains blocked.
fn ks_enable_tun(sh: &Shared, name: &str) -> Result<(), String> {
    let mut luid = None;
    for _ in 0..20 {
        luid = netif::tun_luid_named(name);
        if luid.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let luid = luid.ok_or("tunnel adapter not found")?;
    KillSwitch::enable(&ks_allow(sh, Some(luid))).map_err(|e| {
        eprintln!("kill switch update failed: {e}");
        "kill switch update failed".to_string()
    })
}

/// Turns an unexpected engine exit into `reconnecting` / `failed` states, and re-applies the
/// TUN kill-switch rule after an automatic restart (the adapter is recreated).
fn monitor(sh: &Shared) {
    let (mut attempt_seen, mut reconnecting) = (0u32, false);
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        let mut inner = sh.inner.lock().unwrap();
        let Some(state) = inner.sup.as_ref().map(Supervisor::state) else {
            (attempt_seen, reconnecting) = (0, false);
            continue;
        };
        match state {
            EngineState::Failed(m) => {
                let ks = inner.store.settings().kill_switch;
                inner.sup = None;
                inner.mode = None;
                (attempt_seen, reconnecting) = (0, false);
                let mut detail = sh.scrub(&m);
                if ks {
                    // Fail-closed: the kill switch is deliberately left in place.
                    detail = format!("{detail} | {KS_BLOCKING}");
                }
                eprintln!("engine failed: {m}");
                sh.set_status(ipc::State::Failed, detail);
            }
            EngineState::Restarting { attempt } if attempt != attempt_seen => {
                (attempt_seen, reconnecting) = (attempt, true);
                sh.set_status(ipc::State::Reconnecting, format!("attempt {attempt}"));
            }
            EngineState::Running if reconnecting => {
                (attempt_seen, reconnecting) = (0, false);
                let mut detail = if inner.sup.as_ref().is_some_and(|s| !s.tun_ipv6()) { NO_V6.to_string() } else { String::new() };
                if inner.store.settings().kill_switch
                    && inner.mode == Some(ipc::Mode::Tun)
                    && let Err(e) = ks_enable_tun(sh, inner.sup.as_ref().map_or(xsecure_core::TUN_NAME, |s| s.tun_name()))
                {
                    detail = [format!("{e}; {KS_BLOCKING}"), detail].join(" | ").trim_end_matches(" | ").to_string();
                }
                sh.set_status(ipc::State::Running, detail);
            }
            _ => {}
        }
    }
}

/// Polls clash_api `/connections` every second while running and pushes `traffic` events.
fn traffic_loop(sh: &Shared) {
    let mut prev: Option<(u64, u64, Instant)> = None;
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(1));
        let clash = {
            let inner = sh.inner.lock().unwrap();
            inner.sup.as_ref().filter(|s| s.state() == EngineState::Running).map(Supervisor::clash)
        };
        let nobody = sh.clients.lock().unwrap().is_empty();
        let Some(c) = clash.filter(|_| !nobody) else {
            prev = None;
            continue;
        };
        let Ok(body) = c.get("/connections", Duration::from_secs(2)) else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&body) else { continue };
        let up = v["uploadTotal"].as_u64().unwrap_or(0);
        let down = v["downloadTotal"].as_u64().unwrap_or(0);
        let now = Instant::now();
        let (up_bps, down_bps) = match prev {
            Some((pu, pd, t)) => {
                let ms = now.duration_since(t).as_millis().max(1) as u64;
                (up.saturating_sub(pu) * 1000 / ms, down.saturating_sub(pd) * 1000 / ms)
            }
            None => (0, 0),
        };
        prev = Some((up, down, now));
        let t = ipc::Traffic { up_bps, down_bps, up_total: up, down_total: down };
        sh.push("traffic", serde_json::to_value(t).unwrap());
    }
}

/// Refreshes every subscription 1 min after start, then every 12 h.
fn refresher(sh: &Shared) {
    let mut wait = REFRESH_FIRST;
    loop {
        let until = Instant::now() + wait;
        while Instant::now() < until {
            if sh.stop.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let _ = refresh(sh, None);
        wait = REFRESH_EVERY;
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Fetch, parse and apply one subscription (or all). Never refreshes concurrently with itself;
/// the store lock is not held while downloading. Failures keep the old profiles.
fn refresh(sh: &Shared, id: Option<&str>) -> Result<Vec<ipc::RefreshItem>, String> {
    let _one_at_a_time = sh.refresh_lock.lock().unwrap();
    let targets: Vec<(String, String)> = {
        let inner = sh.inner.lock().unwrap();
        match id {
            Some(i) => {
                let s = inner.store.subscription(i).ok_or("unknown subscription")?;
                vec![(s.id.clone(), s.url.clone())]
            }
            None => inner.store.subscriptions().iter().map(|s| (s.id.clone(), s.url.clone())).collect(),
        }
    };
    let mut out = Vec::new();
    for (id, url) in targets {
        // shortcut: fetched from the SYSTEM service over the physical network; fetch via the
        // proxy when connected (with the kill switch on this fetch is blocked, which is fail-closed).
        let res = subscriptions::fetch(&url, &FetchOptions::default()).map_err(|e| e.to_string()).and_then(|body| {
            let (ok, bad) = subscriptions::parse_subscription(&body);
            if ok.is_empty() { Err(format!("no profiles found ({} entries rejected)", bad.len())) } else { Ok(ok) }
        });
        let error = res.as_ref().err().cloned();
        let n = sh.inner.lock().unwrap().store.apply_refresh(&id, res, now_unix()).map_err(io_err)?;
        out.push(ipc::RefreshItem { id, profiles: n.unwrap_or(0), error });
    }
    Ok(out)
}

/// TCP connect time to each profile's server:port, at most `PING_THREADS` at a time.
// shortcut: name resolution has no timeout of its own (std); wrap it when a slow resolver bites.
fn ping(sh: &Shared, ids: Vec<String>) -> Result<Vec<ipc::PingEntry>, String> {
    if ids.len() > MAX_PING_IDS || !ids.iter().all(|i| valid_id(i)) {
        return Err("invalid ids".into());
    }
    let targets: Vec<(String, Option<(String, u16)>)> = {
        let inner = sh.inner.lock().unwrap();
        ids.into_iter()
            .map(|i| {
                let t = inner.store.get(&i).map(|p| (p.profile.server.clone(), p.profile.port));
                (i, t)
            })
            .collect()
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
                        None => (None, Some("unknown profile".to_string())),
                        Some((host, port)) => match tcp_ms(host, *port) {
                            Ok(ms) => (Some(ms), None),
                            Err(e) => (None, Some(e)),
                        },
                    };
                    results.lock().unwrap()[i] = Some(ipc::PingEntry { id: id.clone(), ms, error });
                }
            });
        }
    });
    Ok(results.into_inner().unwrap().into_iter().flatten().collect())
}

fn tcp_ms(host: &str, port: u16) -> Result<u32, String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|_| "cannot resolve host".to_string())?
        .next()
        .ok_or("cannot resolve host")?;
    let t = Instant::now();
    match TcpStream::connect_timeout(&addr, PING_TIMEOUT) {
        Ok(_) => Ok(t.elapsed().as_millis() as u32),
        Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => Err("timed out".into()),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Err("connection refused".into()),
        Err(_) => Err("connect failed".into()),
    }
}

/// Delay through the proxy outbound via the engine's own delay test; None on any failure.
fn proxy_delay(c: &Clash) -> Option<u32> {
    let path = format!("/proxies/proxy/delay?url={DELAY_URL}&timeout=5000");
    let v: Value = serde_json::from_str(&c.get(&path, Duration::from_secs(7)).ok()?).ok()?;
    v["delay"].as_u64().map(|d| d as u32)
}

fn peek(h: HANDLE) -> io::Result<u32> {
    let mut avail = 0u32;
    // SAFETY: h is a valid pipe handle; only the availability out-parameter is requested.
    let ok = unsafe { PeekNamedPipe(h, null_mut(), 0, null_mut(), &mut avail, null_mut()) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(avail) }
}

fn write_line(f: &mut File, line: &str) -> io::Result<()> {
    let mut b = Vec::with_capacity(line.len() + 1);
    b.extend_from_slice(line.as_bytes());
    b.push(b'\n');
    f.write_all(&b)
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
    // SAFETY: we own h; File closes it.
    let mut f = unsafe { File::from_raw_handle(h as RawHandle) };
    let (tx, rx): (SyncSender<String>, Receiver<String>) = sync_channel(64);
    let (mut greeted, mut buf, mut chunk, start) = (false, Vec::<u8>::new(), vec![0u8; 64 * 1024], Instant::now());
    while !sh.stop.load(Ordering::SeqCst) {
        while let Ok(line) = rx.try_recv() {
            if write_line(&mut f, &line).is_err() {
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
            let (out, close, now_greeted) = if line.len() > MAX_LINE + 1 {
                (reply(0, Err("request too large".into())), true, greeted)
            } else {
                handle_line(sh, &line[..line.len() - 1], greeted)
            };
            if write_line(&mut f, &out).is_err() || close {
                return;
            }
            if now_greeted && !greeted {
                greeted = true;
                sh.clients.lock().unwrap().push(tx.clone());
            }
        }
        if buf.len() > MAX_LINE {
            let _ = write_line(&mut f, &reply(0, Err("request too large".into())));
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

/// Returns (response line, close connection, greeted).
fn handle_line(sh: &Shared, line: &[u8], greeted: bool) -> (String, bool, bool) {
    let Ok(req) = serde_json::from_slice::<Request>(line) else {
        return (reply(0, Err("malformed request".into())), true, greeted);
    };
    if !greeted {
        if req.method != "hello" {
            return (reply(req.id, Err("hello must be the first request".into())), true, false);
        }
        return match params::<ipc::HelloParams>(req.params) {
            Ok(p) if p.protocol_version == PROTOCOL_VERSION => {
                let r = ipc::HelloResult {
                    protocol_version: PROTOCOL_VERSION,
                    service_version: env!("CARGO_PKG_VERSION").into(),
                };
                (reply(req.id, json(r)), false, true)
            }
            Ok(_) => (reply(req.id, Err("unsupported protocol version".into())), true, false),
            Err(e) => (reply(req.id, Err(e)), true, false),
        };
    }
    (reply(req.id, dispatch(sh, &req.method, req.params)), false, true)
}

fn io_err(e: io::Error) -> String {
    eprintln!("storage error: {e}");
    if e.kind() == io::ErrorKind::InvalidInput { e.to_string() } else { "storage error".into() }
}

fn dispatch(sh: &Shared, method: &str, p: Value) -> Result<Value, String> {
    if sh.stop.load(Ordering::SeqCst) {
        return Err("service is stopping".into());
    }
    match method {
        "hello" => Err("already greeted".into()),
        "status" => {
            let mut st = sh.status.lock().unwrap().clone();
            if st.state == ipc::State::Running {
                // try_lock: never stall `status` behind a connect that holds the lock.
                let clash = sh.inner.try_lock().ok().and_then(|i| i.sup.as_ref().map(Supervisor::clash));
                st.delay_ms = clash.and_then(|c| proxy_delay(&c));
            }
            json(st)
        }
        "profiles.list" => {
            let inner = sh.inner.lock().unwrap();
            json(inner.store.list().iter().map(|s| ipc::ProfileSummary::new(&s.id, &s.profile)).collect::<Vec<_>>())
        }
        "profiles.import" => {
            let p: ipc::ImportParams = params(p)?;
            let (added, errors) = sh.inner.lock().unwrap().store.add_from_links(&p.text).map_err(io_err)?;
            json(ipc::ImportResult { added, errors })
        }
        "profiles.remove" => {
            let p: ipc::IdParams = params(p)?;
            if sh.inner.lock().unwrap().store.remove(&p.id).map_err(io_err)? {
                Ok(Value::Null)
            } else {
                Err("unknown profile".into())
            }
        }
        "routing.list" => {
            let inner = sh.inner.lock().unwrap();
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
            sh.inner.lock().unwrap().store.set_routing(routing, p.active).map_err(io_err)?;
            Ok(Value::Null)
        }
        "profiles.ping" => {
            let p: ipc::PingParams = params(p)?;
            json(ping(sh, p.ids)?)
        }
        "subscriptions.add" => {
            let p: ipc::SubscriptionAddParams = params(p)?;
            if p.name.is_empty() || p.name.len() > 64 || p.name.chars().any(char::is_control) {
                return Err("invalid subscription name".into());
            }
            if p.url.len() > 2048 {
                return Err("url too long".into());
            }
            subscriptions::validate_url(&p.url, false).map_err(|e| e.to_string())?;
            let mut inner = sh.inner.lock().unwrap();
            if inner.store.subscriptions().len() >= MAX_SUBSCRIPTIONS {
                return Err("too many subscriptions".into());
            }
            let id = inner.store.add_subscription(p.name, p.url).map_err(io_err)?;
            json(ipc::IdParams { id })
        }
        "subscriptions.list" => {
            let inner = sh.inner.lock().unwrap();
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
                    })
                    .collect::<Vec<_>>(),
            )
        }
        "subscriptions.remove" => {
            let p: ipc::IdParams = params(p)?;
            if !valid_id(&p.id) {
                return Err("invalid id".into());
            }
            if sh.inner.lock().unwrap().store.remove_subscription(&p.id).map_err(io_err)? {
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
        "settings.get" => json(ipc::Settings { kill_switch: sh.inner.lock().unwrap().store.settings().kill_switch }),
        "settings.set" => {
            let p: ipc::Settings = params(p)?;
            set_kill_switch(sh, p.kill_switch)
        }
        "connect" => connect(sh, params(p)?),
        "disconnect" => {
            let mut inner = sh.inner.lock().unwrap();
            inner.sup = None; // Drop stops the engine
            inner.mode = None;
            if inner.store.settings().kill_switch
                && let Err(e) = KillSwitch::disable()
            {
                eprintln!("kill switch disable failed: {e}");
            }
            sh.set_status(ipc::State::Stopped, String::new());
            Ok(Value::Null)
        }

        _ => Err("unknown method".into()),
    }
}

fn connect(sh: &Shared, p: ipc::ConnectParams) -> Result<Value, String> {
    let mut inner = sh.inner.lock().unwrap();
    let profile = inner.store.get(&p.profile_id).ok_or("unknown profile")?.profile.clone();
    let (routing, active) = inner.store.routing();
    let split = active.and_then(|a| routing.iter().find(|r| r.id == a)).map(|r| r.split.clone()).unwrap_or(
        SplitTunnel { mode: SplitMode::Off, apps: vec![], ips: vec![], domains: vec![], geoip: vec![], geosite: vec![] },
    );
    inner.sup = None; // stop any running engine first
    inner.mode = None;
    let ks = inner.store.settings().kill_switch;
    if ks {
        // Up BEFORE the engine starts, allowing only the engine exe; fail closed if it cannot be raised.
        if let Err(e) = KillSwitch::enable(&ks_allow(sh, None)) {
            eprintln!("kill switch enable failed: {e}");
            let detail = "kill switch could not be enabled; not connecting".to_string();
            sh.set_status(ipc::State::Failed, detail.clone());
            return Err(detail);
        }
    }
    sh.set_status(ipc::State::Starting, String::new());
    let mode = match p.mode {
        ipc::Mode::Tun => ConnectMode::Tun,
        ipc::Mode::SystemProxy => ConnectMode::SystemProxy,
    };
    match Supervisor::start(&profile, &split, mode, &sh.engine_dir, &sh.run_dir) {
        Ok(s) => {
            let mut detail = if s.tun_ipv6() { String::new() } else { NO_V6.to_string() };
            inner.sup = Some(s);
            inner.mode = Some(p.mode);
            if ks
                && p.mode == ipc::Mode::Tun
                && let Err(e) = ks_enable_tun(sh, inner.sup.as_ref().map_or(xsecure_core::TUN_NAME, |s| s.tun_name()))
            {
                detail = [format!("{e}; {KS_BLOCKING}"), detail].join(" | ").trim_end_matches(" | ").to_string();
            }
            sh.set_status(ipc::State::Running, detail);
            Ok(Value::Null)
        }
        Err(e) => {
            eprintln!("connect failed: {e}");
            let mut detail = sh.scrub(&e);
            if ks {
                // Fail-closed: the engine-only kill switch stays up until `disconnect`.
                detail = format!("{detail} | {KS_BLOCKING}");
            }
            sh.set_status(ipc::State::Failed, detail.clone());
            Err(detail)
        }
    }
}

fn set_kill_switch(sh: &Shared, on: bool) -> Result<Value, String> {
    let mut inner = sh.inner.lock().unwrap();
    if !on && KillSwitch::is_enabled() {
        // Also when disconnected: clears filters left behind by a crash.
        KillSwitch::disable().map_err(|e| {
            eprintln!("kill switch disable failed: {e}");
            "could not remove the kill switch (administrator rights needed)".to_string()
        })?;
    }
    inner.store.set_kill_switch(on).map_err(io_err)?;
    if on && inner.sup.is_some() {
        let tun = inner.mode == Some(ipc::Mode::Tun);
        let r = if tun {
            ks_enable_tun(sh, inner.sup.as_ref().map_or(xsecure_core::TUN_NAME, |s| s.tun_name()))
        } else {
            KillSwitch::enable(&ks_allow(sh, None)).map_err(|_| "kill switch enable failed".to_string())
        };
        r.map_err(|e| format!("{e}; setting saved"))?;
    }
    Ok(Value::Null)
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

fn validate_routing(r: &ipc::RoutingSet) -> Result<(), String> {
    if r.routing.len() > 100 {
        return Err("too many routing profiles".into());
    }
    for (i, p) in r.routing.iter().enumerate() {
        if !valid_id(&p.id) || p.name.is_empty() || p.name.len() > 128 || p.name.chars().any(char::is_control) {
            return Err("invalid routing profile id or name".into());
        }
        if r.routing[..i].iter().any(|q| q.id == p.id) {
            return Err("duplicate routing profile id".into());
        }
        for a in &p.split.apps {
            if let AppMatch::Path(path) = a
                && !valid_app_path(path)
            {
                return Err("app path must be an absolute local path".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_paths() {
        assert!(valid_app_path(r"C:\Program Files\App\app.exe"));
        assert!(!valid_app_path(r"\\server\share\a.exe"));
        assert!(!valid_app_path(r"app.exe"));
        assert!(!valid_app_path(r"C:\a\..\b.exe"));
    }
}
