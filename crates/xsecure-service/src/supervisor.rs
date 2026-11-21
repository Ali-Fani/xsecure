// SPDX-License-Identifier: GPL-2.0-or-later

//! Runs sing-box (ADR 0001/0003): hash-checked exe, generated config, Job Object, health check.
//! No user/profile string ever reaches a command line or a file path.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use xsecure_core::singbox::{
    BuildOptions, ConnectMode, RuleSetUrls, TUN_NAME, build_config, build_group_config, build_urltest_config,
    build_user_rule_sets,
};
use xsecure_core::{EngineKind, Profile, SplitMode, SplitTunnel};

use crate::netif;
use crate::sidecar::{RunningSidecar, open_verified_exe_with};
use crate::{log_info, log_warn};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_SUSPENDED: u32 = 0x0000_0004;

// std's Command cannot resume a thread (it drops the thread handle); NtResumeProcess resumes
// every suspended thread of the process, i.e. the initial one. Stable since Windows XP.
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtResumeProcess(process: HANDLE) -> i32;
}
const PINS: &str = include_str!("../../../engines/versions.toml");

/// Pins from `engines/versions.toml`: `[table]` headers and `key = "value"` lines only.
pub struct EnginePins(HashMap<(String, String), String>);

impl EnginePins {
    pub fn embedded() -> Self {
        Self::parse(PINS)
    }

    pub fn parse(text: &str) -> Self {
        let mut map = HashMap::new();
        let mut table = String::new();
        for line in text.lines().map(str::trim) {
            if let Some(t) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                table = t.to_string();
            } else if let Some((k, v)) = line.split_once('=')
                && !line.starts_with('#')
            {
                map.insert((table.clone(), k.trim().to_string()), v.trim().trim_matches('"').to_string());
            }
        }
        Self(map)
    }

    pub fn get(&self, table: &str, key: &str) -> Option<&str> {
        self.0.get(&(table.to_string(), key.to_string())).map(String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineState {
    Starting,
    Running,
    /// Engine exited unexpectedly; waiting out the backoff before restart number `attempt` (1-based).
    Restarting { attempt: u32 },
    Stopped,
    Failed(String),
}

#[derive(Debug, Clone)]
pub enum Target {
    Single(Box<Profile>),
    Group(Vec<Profile>),
}

#[derive(Debug, Clone)]
pub struct StartOptions {
    pub mode: ConnectMode,
    pub mixed_port: Option<u16>,
    pub remote_dns: String,
    pub local_dns: Option<String>,
    pub rule_set_urls: RuleSetUrls,
    pub cancel: Arc<AtomicBool>,
    pub prefer_ipv4_tun: bool,
}

pub(crate) struct Job(HANDLE);
// SAFETY: a job handle is just a kernel object reference, usable from any thread.
unsafe impl Send for Job {}
unsafe impl Sync for Job {}
impl Drop for Job {
    fn drop(&mut self) {
        // Closing kills any process still in the job (KILL_ON_JOB_CLOSE).
        unsafe { CloseHandle(self.0) };
    }
}

pub(crate) fn new_job() -> Result<Job, String> {
    // SAFETY: plain Win32 calls with valid, initialised arguments.
    unsafe {
        let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if h.is_null() {
            return Err(format!("CreateJobObject: {}", std::io::Error::last_os_error()));
        }
        let job = Job(h);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            return Err(format!("SetInformationJobObject: {}", std::io::Error::last_os_error()));
        }
        Ok(job)
    }
}

type Shared<T> = Arc<Mutex<T>>;

/// State plus a condvar so `stop()` can cut a backoff wait short.
struct StateCell {
    state: Mutex<EngineState>,
    cv: Condvar,
}

pub struct Supervisor {
    child: Shared<Child>,
    sidecar: Option<Arc<RunningSidecar>>,
    cell: Arc<StateCell>,
    pid: Arc<AtomicU32>,
    clash: Clash,
    tun_ipv6: bool,
    tun_name: String,
    mixed_port: Option<u16>,
    active_mode: SplitMode,
    active_geoip: Vec<String>,
    active_geosite: Vec<String>,
    user_rule_paths: (PathBuf, PathBuf),
    _exe_lock: Arc<File>,
    _job: Arc<Job>,
}

fn write_json_atomic(path: &Path, val: &serde_json::Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(val).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

const MAX_RESTARTS: u32 = 5;
const HEALTHY_RESET: Duration = Duration::from_secs(60);

/// 1s, 2s, 4s, 8s, 16s, capped at 30s.
fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << (attempt - 1).min(5)).min(30))
}

/// Open `exe` with read-only sharing (denying write/delete) and verify its SHA-256 without TOCTOU.
fn open_verified_exe(exe: &Path, want: &str) -> Result<File, String> {
    open_verified_exe_with(exe, want, "sing-box.exe")
}

/// Spawns `cmd` suspended, assigns it to `job`, and resumes its main thread.
pub(crate) fn spawn_in_job(cmd: &mut Command, job: &Job, label: &str) -> Result<Child, String> {
    spawn_in_job_with_stdin(cmd, job, label, None)
}

/// Spawns `cmd` suspended, assigns it to `job`, resumes its main thread, and optionally writes `stdin_bytes` + `\n` before closing stdin.
pub(crate) fn spawn_in_job_with_stdin(
    cmd: &mut Command,
    job: &Job,
    label: &str,
    stdin_bytes: Option<&[u8]>,
) -> Result<Child, String> {
    let stdin_cfg = if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() };
    let mut child = cmd
        .creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED)
        .stdin(stdin_cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {label}: {e}"))?;
    // The child is born suspended, so it runs no code until it is in the kill-on-close job:
    // a service crash can never orphan a running engine.
    let raw = child.as_raw_handle() as HANDLE;
    // SAFETY: both handles are valid for the lifetime of this call; NtResumeProcess lowers
    // the suspend count of the child's (only) initial thread.
    let err = unsafe {
        if AssignProcessToJobObject(job.0, raw) == 0 {
            Some(format!("AssignProcessToJobObject: {}", std::io::Error::last_os_error()))
        } else if NtResumeProcess(raw) < 0 {
            Some("NtResumeProcess failed".to_string())
        } else {
            None
        }
    };
    if let Some(e) = err {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    if let Some(secret) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        let mut buf = Vec::with_capacity(secret.len() + 1);
        buf.extend_from_slice(secret);
        buf.push(b'\n');
        if let Err(e) = stdin.write_all(&buf).and_then(|()| stdin.flush()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("write {label} stdin: {e}"));
        }
        // ChildStdin drops here so EOF reaches the child immediately.
    }
    Ok(child)
}

/// Spawns sing-box suspended, puts it in the job, resumes it and starts the log pumps.
fn spawn_engine(exe: &Path, run_dir: &Path, job: &Job, lines: &Shared<VecDeque<String>>) -> Result<Child, String> {
    let mut cmd = Command::new(exe);
    cmd.args(["run", "-c"]).arg(run_dir.join("config.json")).arg("-D").arg(run_dir);
    let mut child = spawn_in_job(&mut cmd, job, "sing-box")?;
    pump(child.stdout.take().unwrap(), lines.clone());
    pump(child.stderr.take().unwrap(), lines.clone());
    Ok(child)
}

pub(crate) fn free_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(l.local_addr().map_err(|e| e.to_string())?.port())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn lines_text(lines: &Shared<VecDeque<String>>) -> String {
    lines.lock().unwrap().iter().cloned().collect::<Vec<_>>().join("\n")
}

pub(crate) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            for n in it.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Last 20 lines of sing-box's own log file (it logs there, not to stdout/stderr), ANSI stripped.
fn log_tail(run_dir: &Path) -> String {
    let text = std::fs::read(run_dir.join("sing-box.log")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    strip_ansi(&lines[lines.len().saturating_sub(20)..].join("\n"))
}

/// Everything the engine said: captured stdout/stderr plus the tail of its log file.
fn engine_output(lines: &Shared<VecDeque<String>>, run_dir: &Path) -> String {
    format!("{}\n--- sing-box.log (tail) ---\n{}", strip_ansi(&lines_text(lines)), log_tail(run_dir))
}

const TUN_NAME_ALT: &str = "xsecure-tun2";

/// Waits (up to 10 s) for the previous attempt's Wintun adapter to disappear; if it lingers,
/// the retry uses another interface name instead of colliding with it.
fn free_tun_name(cancel: &AtomicBool) -> Result<&'static str, String> {
    let t = Instant::now();
    while netif::luid_by_alias(TUN_NAME).is_some() {
        if cancel.load(Ordering::SeqCst) {
            return Err("connection cancelled".into());
        }
        if t.elapsed() > Duration::from_secs(10) {
            log_warn!("adapter {TUN_NAME} still present after 10s; retrying as {TUN_NAME_ALT}");
            return Ok(TUN_NAME_ALT);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    log_info!("adapter {TUN_NAME} gone after {:?}", t.elapsed());
    Ok(TUN_NAME)
}

fn pump(src: impl Read + Send + 'static, lines: Shared<VecDeque<String>>) {
    std::thread::spawn(move || {
        for line in BufReader::new(src).lines().map_while(Result::ok) {
            let clean = strip_ansi(&line);
            if !clean.trim().is_empty() {
                crate::log::write_source(crate::log::Level::Info, "engine", format_args!("{clean}"));
            }
            let mut l = lines.lock().unwrap();
            if l.len() >= 20 {
                l.pop_front();
            }
            l.push_back(line);
        }
    });
}

fn health_ok(port: u16, secret: &str) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
    let req = format!(
        "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
    );
    let mut resp = String::new();
    s.write_all(req.as_bytes()).is_ok() && s.read_to_string(&mut resp).is_ok() && resp.starts_with("HTTP/1.1 200")
}

/// Loopback clash_api endpoint of the running engine. The secret stays inside this type: it can
/// make requests but never hands the secret out, so it cannot leak over IPC by accident.
#[derive(Clone)]
pub struct Clash {
    port: u16,
    secret: String,
}

impl Clash {
    /// `GET path`, returns the body of a 200 response. HTTP/1.0 so the server neither chunks nor keeps alive.
    pub fn get(&self, path: &str, timeout: Duration) -> Result<String, String> {
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).map_err(|e| e.to_string())?;
        let _ = s.set_read_timeout(Some(timeout));
        let req = format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n", self.secret);
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut resp = String::new();
        s.take(8 * 1024 * 1024).read_to_string(&mut resp).map_err(|e| e.to_string())?;
        let (head, body) = resp.split_once("\r\n\r\n").ok_or("malformed response")?;
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(format!("engine API: {}", head.lines().next().unwrap_or("")));
        }
        Ok(body.to_string())
    }
}

impl Supervisor {
    pub fn clash(&self) -> Clash {
        self.clash.clone()
    }

    /// Whether the TUN got an IPv6 address (false after the automatic IPv4-only retry).
    pub fn tun_ipv6(&self) -> bool {
        self.tun_ipv6
    }

    /// Interface name of the TUN adapter this engine actually uses.
    pub fn tun_name(&self) -> &str {
        &self.tun_name
    }

    /// Loopback mixed proxy port when started in `SystemProxy` mode.
    pub fn mixed_port(&self) -> Option<u16> {
        self.mixed_port
    }

    /// True if `split` can be applied live by rewriting `user-direct.json` / `user-proxy.json`
    /// without rebuilding `config.json` (same mode and same geoip/geosite lists).
    pub fn can_live_update(&self, split: &SplitTunnel) -> bool {
        split.mode == self.active_mode && split.geoip == self.active_geoip && split.geosite == self.active_geosite
    }

    /// Atomically rewrites `user-direct.json` and `user-proxy.json` so sing-box reloads them live.
    pub fn update_user_rules(&self, split: &SplitTunnel) -> Result<(), String> {
        let (direct_rs, proxy_rs) = build_user_rule_sets(split).map_err(|e| e.to_string())?;
        write_json_atomic(&self.user_rule_paths.0, &direct_rs)?;
        write_json_atomic(&self.user_rule_paths.1, &proxy_rs)?;
        Ok(())
    }

    /// Starts a single profile with default DNS and rule-set URLs. Kept for existing tests/callers.
    pub fn start(
        profile: &Profile,
        split: &SplitTunnel,
        mode: ConnectMode,
        engine_dir: &Path,
        run_dir: &Path,
    ) -> Result<Self, String> {
        Self::start_with(
            &Target::Single(Box::new(profile.clone())),
            split,
            &StartOptions {
                mode,
                mixed_port: None,
                remote_dns: xsecure_ipc::default_remote_dns(),
                local_dns: None,
                rule_set_urls: RuleSetUrls::default(),
                cancel: Arc::new(AtomicBool::new(false)),
                prefer_ipv4_tun: false,
            },
            engine_dir,
            run_dir,
        )
    }

    /// Starts the engine. In TUN mode, if sing-box cannot set an IPv6 address on the adapter
    /// (another VPN client disabling IPv6 binding), retries once IPv4-only: with strict_route
    /// IPv6 is then blocked rather than leaked.
    pub fn start_with(
        target: &Target,
        split: &SplitTunnel,
        opts: &StartOptions,
        engine_dir: &Path,
        run_dir: &Path,
    ) -> Result<Self, String> {
        if opts.cancel.load(Ordering::SeqCst) {
            return Err("connection cancelled".into());
        }
        let try_v6 = !opts.prefer_ipv4_tun;
        match Self::start_once(target, split, opts, engine_dir, run_dir, try_v6, TUN_NAME) {
            Err(e) if try_v6 && opts.mode == ConnectMode::Tun && e.contains("set ipv6 address") && !opts.cancel.load(Ordering::SeqCst) => {
                log_warn!("TUN IPv6 address failed; retrying IPv4-only: {e}");
                let tun_name = free_tun_name(&opts.cancel)?;
                Self::start_once(target, split, opts, engine_dir, run_dir, false, tun_name)
            }
            r => r,
        }
    }

    fn start_once(
        target: &Target,
        split: &SplitTunnel,
        start_opts: &StartOptions,
        engine_dir: &Path,
        run_dir: &Path,
        tun_ipv6: bool,
        tun_name: &str,
    ) -> Result<Self, String> {
        let t0 = Instant::now();
        let pins = EnginePins::embedded();
        let want = pins.get("sing-box", "exe_sha256").ok_or("exe_sha256 pin missing")?;
        let exe = engine_dir.join("sing-box.exe");
        // Hold the read-shared handle across spawn and runtime so sing-box.exe cannot be swapped on disk.
        let exe_lock = Arc::new(open_verified_exe(&exe, want)?);

        let secret = {
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).map_err(|e| e.to_string())?;
            hex(&b)
        };
        let mixed_port = match (start_opts.mode, start_opts.mixed_port) {
            (ConnectMode::SystemProxy, Some(port)) => {
                let probe = TcpListener::bind(("127.0.0.1", port))
                    .map_err(|e| format!("system proxy port {port} is unavailable: {e}"))?;
                drop(probe);
                port
            }
            _ => free_port()?,
        };
        let mut clash_port = None;
        for _ in 0..16 {
            let p = free_port()?;
            if p != mixed_port {
                clash_port = Some(p);
                break;
            }
        }
        let clash_port = clash_port.ok_or_else(|| "could not allocate clash api port".to_string())?;
        std::fs::create_dir_all(run_dir).map_err(|e| e.to_string())?;
        let user_direct = run_dir.join("user-direct.json");
        let user_proxy = run_dir.join("user-proxy.json");
        let (direct_rs, proxy_rs) = build_user_rule_sets(split).map_err(|e| format!("{e}"))?;
        write_json_atomic(&user_direct, &direct_rs)?;
        write_json_atomic(&user_proxy, &proxy_rs)?;

        let job = Arc::new(new_job()?);
        let sidecar = match target {
            Target::Single(p) => match p.engine() {
                EngineKind::Sidecar(kind) => Some(Arc::new(RunningSidecar::start(
                    p,
                    kind,
                    engine_dir,
                    run_dir,
                    &job,
                    &start_opts.cancel,
                )?)),
                EngineKind::SingBox => None,
                EngineKind::KernelTunnel => {
                    return Err(format!("{} requires kernel tunnel support (not yet implemented)", p.protocol_name()));
                }
            },
            Target::Group(_) => None,
        };

        let opts = BuildOptions {
            mode: start_opts.mode,
            clash_api_port: clash_port,
            clash_api_secret: secret.clone(),
            mixed_port,
            log_path: run_dir.join("sing-box.log").to_string_lossy().into_owned(),
            sidecar: sidecar.as_ref().map(|s| s.endpoint()),
            sidecar_binaries: sidecar.as_ref().map_or_else(Vec::new, |s| s.binary_paths_strings()),
            remote_dns: start_opts.remote_dns.clone(),
            local_dns: start_opts.local_dns.clone(),
            rule_set_base_url: start_opts.rule_set_urls.clone(),
            tun_ipv6,
            tun_name: Some(tun_name.to_string()),
            cache_path: Some(run_dir.join("cache.db").to_string_lossy().into_owned()),
            user_rule_set_paths: Some((
                user_direct.to_string_lossy().into_owned(),
                user_proxy.to_string_lossy().into_owned(),
            )),
        };
        let cfg = match target {
            Target::Single(p) => build_config(p, split, &opts),
            Target::Group(ps) => {
                let refs: Vec<&Profile> = ps.iter().collect();
                build_group_config(&refs, split, &opts)
            }
        }
        .map_err(|e| format!("{e}"))?;

        std::fs::write(run_dir.join("config.json"), serde_json::to_vec(&cfg).map_err(|e| e.to_string())?)
            .map_err(|e| format!("write config: {e}"))?;

        let _ = std::fs::remove_file(run_dir.join("sing-box.log")); // so a failure shows only this attempt
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let child = spawn_engine(&exe, run_dir, &job, &lines)?;
        log_info!("sing-box spawned pid {} (+{:?})", child.id(), t0.elapsed());
        let pid = Arc::new(AtomicU32::new(child.id()));
        let child = Arc::new(Mutex::new(child));
        let cell = Arc::new(StateCell { state: Mutex::new(EngineState::Starting), cv: Condvar::new() });
        let w = Watcher {
            child: child.clone(),
            sidecar: sidecar.clone(),
            cell: cell.clone(),
            pid: pid.clone(),
            job: job.clone(),
            lines: lines.clone(),
            exe,
            _exe_lock: exe_lock.clone(),
            run_dir: run_dir.to_path_buf(),
            port: clash_port,
            secret: secret.clone(),
        };
        std::thread::spawn(move || w.run());

        let sup = Self {
            child,
            sidecar,
            cell,
            pid,
            clash: Clash { port: clash_port, secret: secret.clone() },
            tun_ipv6,
            tun_name: tun_name.to_string(),
            mixed_port: matches!(start_opts.mode, ConnectMode::SystemProxy).then_some(mixed_port),
            active_mode: split.mode,
            active_geoip: split.geoip.clone(),
            active_geosite: split.geosite.clone(),
            user_rule_paths: (user_direct, user_proxy),
            _exe_lock: exe_lock,
            _job: job,
        };
        let secs = if start_opts.mode == ConnectMode::Tun { 20 } else { 10 };
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut adapter_seen = start_opts.mode != ConnectMode::Tun;
        loop {
            if start_opts.cancel.load(Ordering::SeqCst) {
                sup.stop();
                return Err("connection cancelled".into());
            }
            if let EngineState::Failed(msg) = sup.state() {
                return Err(msg);
            }
            if !adapter_seen && netif::luid_by_alias(tun_name).is_some() {
                adapter_seen = true;
                log_info!("tun adapter {tun_name} up (+{:?})", t0.elapsed());
            }
            if health_ok(clash_port, &secret) {
                log_info!("sing-box healthy (+{:?})", t0.elapsed());
                let mut st = sup.cell.state.lock().unwrap();
                if *st == EngineState::Starting {
                    *st = EngineState::Running;
                }
                drop(st);
                return Ok(sup);
            }
            if Instant::now() > deadline {
                let msg = format!(
                    "sing-box did not become healthy in {secs}s (adapter {tun_name} up: {adapter_seen}):\n{}",
                    engine_output(&lines, run_dir)
                );
                sup.stop();
                return Err(msg);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Spawn a temporary inbound-less `sing-box` instance and probe `/proxies/p-{id}/delay`
    /// in parallel (up to 8 threads) for each profile. Cleans up its temp dir before returning.
    #[allow(clippy::type_complexity)]
    pub fn urltest(
        profiles: &[(String, Profile)],
        engine_dir: &Path,
        run_dir: &Path,
    ) -> Result<Vec<(String, Result<u32, String>)>, String> {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        if profiles.is_empty() {
            return Ok(Vec::new());
        }

        let nonce = {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).map_err(|e| e.to_string())?;
            hex(&b)
        };
        let tmp_dir = run_dir.join(format!("urltest-{nonce}"));
        std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("create urltest dir: {e}"))?;
        let dir_guard = TempDirGuard(tmp_dir.clone());

        let pins = EnginePins::embedded();
        let want = pins.get("sing-box", "exe_sha256").ok_or("exe_sha256 pin missing")?;
        let exe = engine_dir.join("sing-box.exe");
        let exe_lock = open_verified_exe(&exe, want)?;

        let clash_port = free_port()?;
        let secret = {
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).map_err(|e| e.to_string())?;
            hex(&b)
        };

        let refs: Vec<(&str, &Profile)> = profiles.iter().map(|(id, p)| (id.as_str(), p)).collect();
        let log_path = tmp_dir.join("sing-box.log").to_string_lossy().into_owned();
        let cfg = build_urltest_config(&refs, clash_port, &secret, &log_path).map_err(|e| e.to_string())?;
        std::fs::write(tmp_dir.join("config.json"), serde_json::to_vec(&cfg).map_err(|e| e.to_string())?)
            .map_err(|e| format!("write config: {e}"))?;

        let job = new_job()?;
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let mut child_guard = ChildGuard(Some(spawn_engine(&exe, &tmp_dir, &job, &lines)?));

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child_guard
                .0
                .as_mut()
                .expect("child present")
                .try_wait()
                .map_err(|e| e.to_string())?
            {
                let detail = engine_output(&lines, &tmp_dir);
                return Err(format!("sing-box exited early ({status}): {detail}"));
            }
            if health_ok(clash_port, &secret) {
                break;
            }
            if Instant::now() >= deadline {
                let detail = engine_output(&lines, &tmp_dir);
                return Err(format!("sing-box urltest health check timed out: {detail}"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let clash = Clash { port: clash_port, secret };
        let next = AtomicUsize::new(0);
        let slots: Vec<Mutex<Option<Result<u32, String>>>> = (0..profiles.len()).map(|_| Mutex::new(None)).collect();
        let workers = profiles.len().min(8);

        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= profiles.len() {
                            break;
                        }
                        let path = format!(
                            "/proxies/p-{}/delay?url=https://www.gstatic.com/generate_204&timeout=5000",
                            profiles[i].0
                        );
                        let res = match clash.get(&path, Duration::from_secs(7)) {
                            Ok(body) => serde_json::from_str::<serde_json::Value>(&body)
                                .ok()
                                .and_then(|v| v.get("delay").and_then(|d| d.as_u64()))
                                .and_then(|d| u32::try_from(d).ok())
                                .ok_or_else(|| "missing delay in engine response".to_string()),
                            Err(e) => Err(e),
                        };
                        *slots[i].lock().unwrap() = Some(res);
                    }
                });
            }
        });

        let out = profiles
            .iter()
            .zip(slots)
            .map(|((id, _), slot)| (id.clone(), slot.into_inner().unwrap().expect("probed")))
            .collect();

        drop(child_guard);
        drop(job);
        drop(exe_lock);
        drop(dir_guard);
        Ok(out)
    }

    pub fn state(&self) -> EngineState {
        self.cell.state.lock().unwrap().clone()
    }

    /// Pid of the current engine process; changes after an automatic restart.
    pub fn pid(&self) -> u32 {
        self.pid.load(Ordering::SeqCst)
    }

    /// Kill and wait; cancels a pending restart. Idempotent.
    pub fn stop(&self) {
        let mut child = self.child.lock().unwrap();
        *self.cell.state.lock().unwrap() = EngineState::Stopped;
        self.cell.cv.notify_all();
        let _ = child.kill();
        let _ = child.wait();
        if let Some(ref sc) = self.sidecar {
            sc.stop();
        }
    }
}

enum ExitKind {
    SingBox(String),
    Sidecar(String),
}

/// Watches the engine and restarts it with backoff after an unexpected exit.
struct Watcher {
    child: Shared<Child>,
    sidecar: Option<Arc<RunningSidecar>>,
    cell: Arc<StateCell>,
    pid: Arc<AtomicU32>,
    job: Arc<Job>,
    lines: Shared<VecDeque<String>>,
    exe: std::path::PathBuf,
    _exe_lock: Arc<File>,
    run_dir: std::path::PathBuf,
    port: u16,
    secret: String,
}

impl Watcher {
    /// Sets the state unless stop() already won.
    fn set(&self, st: EngineState) {
        let mut g = self.cell.state.lock().unwrap();
        if *g != EngineState::Stopped {
            *g = st;
        }
    }

    fn stopped(&self) -> bool {
        *self.cell.state.lock().unwrap() == EngineState::Stopped
    }

    /// Blocks until the current child (or attached sidecar) exits; None when stop() was called.
    fn wait_exit(&self) -> Option<ExitKind> {
        loop {
            std::thread::sleep(Duration::from_millis(200));
            let exited = self.child.lock().unwrap().try_wait();
            if self.stopped() {
                return None;
            }
            if let Ok(Some(code)) = exited {
                std::thread::sleep(Duration::from_millis(100)); // let pumps drain
                return Some(ExitKind::SingBox(format!(
                    "sing-box exited ({code}):\n{}",
                    engine_output(&self.lines, &self.run_dir)
                )));
            }
            if let Some(ref sc) = self.sidecar
                && let Ok(Some(code)) = sc.try_wait()
            {
                std::thread::sleep(Duration::from_millis(100));
                let mut child = self.child.lock().unwrap();
                let _ = child.kill();
                let _ = child.wait();
                return Some(ExitKind::Sidecar(format!("sidecar exited ({code}):\n{}", sc.output())));
            }
        }
    }

    fn run(self) {
        let mut failures = 0u32;
        let mut healthy_since = Instant::now();
        loop {
            let msg = match self.wait_exit() {
                None => return,
                Some(ExitKind::Sidecar(msg)) => {
                    self.set(EngineState::Failed(msg));
                    return;
                }
                Some(ExitKind::SingBox(msg)) => msg,
            };
            if *self.cell.state.lock().unwrap() != EngineState::Running {
                // Died while starting (or a restart that never got healthy): no further restart.
                self.set(EngineState::Failed(msg));
                return;
            }
            if healthy_since.elapsed() >= HEALTHY_RESET {
                failures = 0;
            }
            failures += 1;
            if failures > MAX_RESTARTS {
                self.set(EngineState::Failed(format!("giving up after {MAX_RESTARTS} restarts; {msg}")));
                return;
            }
            // Backoff; stop() sets Stopped and notifies, which ends the wait at once.
            let mut g = self.cell.state.lock().unwrap();
            if *g == EngineState::Stopped {
                return;
            }
            *g = EngineState::Restarting { attempt: failures };
            let (g, _) = self
                .cell
                .cv
                .wait_timeout_while(g, backoff(failures), |s| matches!(s, EngineState::Restarting { .. }))
                .unwrap();
            if *g == EngineState::Stopped {
                return;
            }
            drop(g);
            match spawn_engine(&self.exe, &self.run_dir, &self.job, &self.lines) {
                Ok(c) => {
                    self.pid.store(c.id(), Ordering::SeqCst);
                    *self.child.lock().unwrap() = c;
                    self.set(EngineState::Starting);
                }
                Err(e) => {
                    self.set(EngineState::Failed(e));
                    return;
                }
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while !self.stopped() && Instant::now() < deadline && !health_ok(self.port, &self.secret) {
                std::thread::sleep(Duration::from_millis(200));
            }
            if self.stopped() {
                let _ = self.child.lock().unwrap().kill(); // spawned after stop() ran
                return;
            }
            if health_ok(self.port, &self.secret) {
                self.set(EngineState::Running);
                healthy_since = Instant::now();
            } else {
                self.set(EngineState::Failed(format!(
                    "sing-box restart did not become healthy in 10s:\n{}",
                    engine_output(&self.lines, &self.run_dir)
                )));
                let _ = self.child.lock().unwrap().kill();
                return;
            }
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_stripped() {
        assert_eq!(strip_ansi("\x1b[31mFATAL\x1b[0m[0003] x"), "FATAL[0003] x");
    }

    #[test]
    fn pins_parse() {
        let p = EnginePins::embedded();
        assert_eq!(p.get("sing-box", "version"), Some("1.14.4"));
        assert_eq!(p.get("sing-box", "exe_sha256").map(str::len), Some(64));
    }
}
