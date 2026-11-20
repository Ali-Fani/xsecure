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
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

use crate::store::{self, Store};
use crate::supervisor::{EngineState, Supervisor};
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
}

struct Shared {
    inner: Mutex<Inner>,
    status: Mutex<ipc::Status>,
    clients: Mutex<Vec<SyncSender<String>>>,
    pipe_name: String,
    engine_dir: PathBuf,
    run_dir: PathBuf,
    stop: AtomicBool,
    conns: AtomicUsize,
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
            inner: Mutex::new(Inner { store, sup: None }),
            status: Mutex::new(ipc::Status { state: ipc::State::Stopped, detail: String::new() }),
            clients: Mutex::new(Vec::new()),
            pipe_name: cfg.pipe_name,
            engine_dir: cfg.engine_dir,
            run_dir,
            stop: AtomicBool::new(false),
            conns: AtomicUsize::new(0),
        });
        let s = shared.clone();
        std::thread::spawn(move || monitor(&s));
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
        let st = ipc::Status { state, detail };
        *self.status.lock().unwrap() = st.clone();
        let ev = ipc::Event { event: "state".into(), data: serde_json::to_value(st).unwrap() };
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

/// Turns an unexpected engine exit into a `failed` state.
fn monitor(sh: &Shared) {
    while !sh.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        let mut inner = sh.inner.lock().unwrap();
        let failed = match &inner.sup {
            Some(s) => match s.state() {
                EngineState::Failed(m) => Some(m),
                _ => None,
            },
            None => None,
        };
        if let Some(m) = failed {
            inner.sup = None;
            let detail = sh.scrub(&m);
            eprintln!("engine failed: {m}");
            sh.set_status(ipc::State::Failed, detail);
        }
    }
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
        "status" => json(sh.status.lock().unwrap().clone()),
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
        "connect" => connect(sh, params(p)?),
        "disconnect" => {
            let mut inner = sh.inner.lock().unwrap();
            inner.sup = None; // Drop stops the engine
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
    sh.set_status(ipc::State::Starting, String::new());
    let mode = match p.mode {
        ipc::Mode::Tun => ConnectMode::Tun,
        ipc::Mode::SystemProxy => ConnectMode::SystemProxy,
    };
    match Supervisor::start(&profile, &split, mode, &sh.engine_dir, &sh.run_dir) {
        Ok(s) => {
            inner.sup = Some(s);
            sh.set_status(ipc::State::Running, String::new());
            Ok(Value::Null)
        }
        Err(e) => {
            eprintln!("connect failed: {e}");
            let detail = sh.scrub(&e);
            sh.set_status(ipc::State::Failed, detail.clone());
            Err(detail)
        }
    }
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
