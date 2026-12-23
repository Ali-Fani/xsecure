// SPDX-License-Identifier: GPL-2.0-or-later

//! Runs sing-box (ADR 0001/0003): hash-checked exe, generated config, Job Object, health check.
//! No user/profile string ever reaches a command line or a file path.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use xsecure_core::singbox::{
    BuildOptions, ConnectMode, FirstHop, RuleSetUrls, SidecarEndpoint, TUN_NAME, add_proxy_inbound, add_service_inbound, build_config, build_link_config,
    build_selector_config_with, build_urltest_config_with_via, build_user_rule_sets,
};
use xsecure_core::{EngineKind, Profile, SidecarKind, SplitMode, SplitTunnel};

use crate::chain_path::PathProbe;
use crate::engine_text::{Redactor, failure_reason};
use crate::kernel_tunnel::{IkeV2Session, KernelTunnelState};
use crate::netif;
use crate::sidecar::{RunningSidecar, open_verified_exe_with};
use crate::{log_error, log_info, log_warn};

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
    /// Mounts multiple native `SingBox` profiles in a `selector` outbound group for `< 50 ms`
    /// live hot-switching via Clash API `PUT /proxies/proxy`.
    Selector {
        profiles: Vec<(String, Profile)>,
        active_id: String,
        entry: Option<Box<FirstHop>>,
        require_active: bool,
    },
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
    pub tun_stack: xsecure_core::singbox::TunStack,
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

/// A short-lived `sing-box` in its own run directory. Dropping it kills the process and removes
/// the directory, which holds server credentials.
pub(crate) struct TempEngine {
    pub clash_port: u16,
    pub secret: String,
    // Field order is drop order.
    _child: KillOnDrop,
    _job: Job,
    _exe_lock: File,
    _dir: RunFolder,
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Open without sharing while the folder's owner is alive, so a sweep can tell it is in use.
const OWNER_FILE: &str = "owner.lock";

/// The private folder of one engine start, removed on drop: it holds server credentials.
pub(crate) struct RunFolder {
    path: PathBuf,
    lock: Option<File>,
}

impl RunFolder {
    /// `prefix` must be one that [`sweep_run_folders`] knows.
    pub(crate) fn create(run_dir: &Path, prefix: &str) -> Result<Self, String> {
        let path = run_dir.join(format!("{prefix}-{}", random_hex::<8>()?));
        std::fs::create_dir_all(&path).map_err(|e| format!("create {prefix} dir: {e}"))?;
        let mut folder = Self { path, lock: None };
        let lock = std::fs::OpenOptions::new().write(true).create_new(true).share_mode(0).open(folder.path.join(OWNER_FILE));
        folder.lock = Some(lock.map_err(|e| format!("lock {prefix} dir: {e}"))?);
        Ok(folder)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RunFolder {
    fn drop(&mut self) {
        drop(self.lock.take());
        remove_run_folder(&self.path);
    }
}

fn remove_files(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            remove_files(&entry.path());
        } else {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A helper's own child (Tor's lyrebird) may keep the folder busy for a moment after the helper is
/// killed, so the files go first and the folder itself is retried.
fn remove_run_folder(path: &Path) {
    remove_files(path);
    for attempt in 1.. {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 20 => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                log_warn!("could not remove run folder {name}: {e}; it is removed at the next service start");
                return;
            }
        }
    }
}

/// Removes engine folders that a crashed run or an older version left behind, skipping those whose
/// owner is still running.
pub(crate) fn sweep_run_folders(run_dir: &Path) {
    for entry in std::fs::read_dir(run_dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let ours = name == "sidecar" || ["sidecar-", "urltest-", "quality-"].iter().any(|p| name.starts_with(p));
        if !ours || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        match std::fs::remove_file(entry.path().join(OWNER_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {}
            _ => remove_run_folder(&entry.path()),
        }
    }
}

impl TempEngine {
    /// `config` gets the clash port, its secret and the log path. Returns once the engine answers.
    pub(crate) fn spawn(
        prefix: &str,
        engine_dir: &Path,
        run_dir: &Path,
        config: impl FnOnce(u16, &str, &str) -> Result<serde_json::Value, String>,
    ) -> Result<Self, String> {
        let dir = RunFolder::create(run_dir, prefix)?;
        let tmp_dir = dir.path().to_path_buf();

        let pins = EnginePins::embedded();
        let want = pins.get("sing-box", "exe_sha256").ok_or("exe_sha256 pin missing")?;
        let exe = engine_dir.join("sing-box.exe");
        let exe_lock = open_verified_exe(&exe, want)?;

        let clash_port = free_port()?;
        let secret = random_hex::<16>()?;
        let log_path = tmp_dir.join("sing-box.log").to_string_lossy().into_owned();
        let mut cfg = config(clash_port, &secret, &log_path)?;
        // Otherwise the running TUN captures this instance and tests go through the current server.
        crate::bypass::pin_engine_config(&mut cfg)?;
        std::fs::write(tmp_dir.join("config.json"), serde_json::to_vec(&cfg).map_err(|e| e.to_string())?)
            .map_err(|e| format!("write config: {e}"))?;

        let job = new_job()?;
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let mut child = KillOnDrop(spawn_engine(&exe, &tmp_dir, &job, &lines)?);

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.0.try_wait().map_err(|e| e.to_string())? {
                let detail = engine_failure(&lines, &tmp_dir);
                return Err(format!("sing-box exited early ({status}): {detail}"));
            }
            if health_ok(clash_port, &secret) {
                break;
            }
            if Instant::now() >= deadline {
                let detail = engine_failure(&lines, &tmp_dir);
                return Err(format!("sing-box {prefix} health check timed out: {detail}"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(Self { clash_port, secret, _child: child, _job: job, _exe_lock: exe_lock, _dir: dir })
    }
}

pub(crate) fn random_hex<const N: usize>() -> Result<String, String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(hex(&b))
}

pub struct Supervisor {
    child: Shared<Child>,
    sidecar: Option<Arc<RunningSidecar>>,
    /// The Windows IKEv2 connection the engine sends through; dropped after the engine stops.
    link: Option<IkeV2Session>,
    run_dir: PathBuf,
    cell: Arc<StateCell>,
    pid: Arc<AtomicU32>,
    clash: Clash,
    tun_ipv6: bool,
    tun_name: String,
    mixed_port: Option<u16>,
    pub(crate) path_probe: PathProbe,
    service_proxy: String,
    active_mode: SplitMode,
    active_geoip: Vec<String>,
    active_geosite: Vec<String>,
    selector_ids: Vec<String>,
    /// The selector member the service wants; re-applied after every engine (re)start.
    selected: Shared<Option<String>>,
    user_rule_paths: (PathBuf, PathBuf),
    /// Per session: set by `stop()` under the `child` lock, checked by the watcher before each respawn.
    stopped: Arc<AtomicBool>,
    _exe_lock: Arc<File>,
    _job: Arc<Job>,
}

/// Points the `proxy` selector at `p-{id}`. sing-box restores the previous choice from `cache.db`
/// and ignores the configured `default`, so this is needed after every start, not only on a switch.
fn select_member(clash: &Clash, profile_id: &str) -> Result<(), String> {
    let body = serde_json::json!({ "name": format!("p-{profile_id}") });
    clash.put("/proxies/proxy", &body, Duration::from_secs(2))
}

/// Latency of member `p-{id}` through a running engine; `url` must be percent-encoded or plain.
pub(crate) fn probe_delay(clash: &Clash, profile_id: &str, url: &str) -> Result<u32, String> {
    let path = format!("/proxies/p-{profile_id}/delay?url={url}&timeout=5000");
    let body = clash.get(&path, Duration::from_secs(7))?;
    serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("delay").and_then(|d| d.as_u64()))
        .and_then(|d| u32::try_from(d).ok())
        .ok_or_else(|| "missing delay in engine response".to_string())
}

/// One probe worker: takes the next id until the list is done or `report` returns false.
pub(crate) fn probe_worker(
    clash: &Clash,
    ids: &[String],
    next: &AtomicUsize,
    url: &str,
    mut report: impl FnMut(usize, Result<u32, String>) -> bool,
) {
    loop {
        let i = next.fetch_add(1, Ordering::Relaxed);
        let Some(id) = ids.get(i) else { return };
        if !report(i, probe_delay(clash, id, url)) {
            return;
        }
    }
}

/// Spawns into `slot` only while `stopped` is clear. Runs under the `slot` lock, which `stop()`
/// also takes before setting `stopped`, so a respawn cannot interleave with a stop.
fn spawn_unless_stopped<T>(stopped: &AtomicBool, slot: &Mutex<T>, spawn: impl FnOnce() -> Result<T, String>) -> Result<bool, String> {
    let mut guard = lock_or_recover(slot);
    if stopped.load(Ordering::SeqCst) {
        return Ok(false);
    }
    *guard = spawn()?;
    Ok(true)
}

fn is_xray(profile: &Profile) -> bool {
    profile.engine() == EngineKind::Sidecar(SidecarKind::Xray)
}

fn xray_members<'a>(
    profiles: &[(&'a str, &'a Profile)],
    entry: Option<&'a FirstHop>,
) -> Vec<(&'a str, &'a Profile, bool)> {
    let mut members: Vec<_> = profiles.iter().filter(|(_, p)| is_xray(p))
        .map(|&(id, p)| (id, p, entry.is_some())).collect();
    if let Some(entry) = entry.filter(|h| is_xray(&h.profile)) {
        members.push((&entry.id, &entry.profile, false));
    }
    members
}

fn reserve_loopback(excluded: &[u16]) -> Result<(TcpListener, SidecarEndpoint), String> {
    for _ in 0..16 {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        if !excluded.contains(&port) {
            let endpoint = SidecarEndpoint {
                port, udp: true, username: Some(random_hex::<16>()?), password: Some(random_hex::<16>()?),
            };
            return Ok((listener, endpoint));
        }
    }
    Err("could not reserve a loopback proxy port".into())
}

fn add_entry_bridge(
    cfg: &mut serde_json::Value,
    bridge: Option<&SidecarEndpoint>,
    entry: Option<&FirstHop>,
    remote_dns: &str,
) -> Result<(), String> {
    if let Some((bridge, entry)) = bridge.zip(entry) {
        let resolver = entry.profile.is_ip_tunnel().then_some((remote_dns, entry.profile.supports_udp()));
        add_proxy_inbound(cfg, "entry-bridge", &format!("via-{}", entry.id), bridge, resolver)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn require_xray_entry(entry: Option<&FirstHop>, hub: Option<&RunningSidecar>) -> Result<(), String> {
    if entry.is_some_and(|h| is_xray(&h.profile) && hub.is_none_or(|s| !s.members().contains_key(&h.id))) {
        return Err("Xray could not start the entry server".into());
    }
    Ok(())
}


/// Live-update gate: `split` can reuse the running engine's config when its mode and geoip/geosite
/// lists match the active ones. Matcher edits (apps, IPs, domains) never change `config.json`.
fn can_live_update(active_mode: SplitMode, active_geoip: &[String], active_geosite: &[String], split: &SplitTunnel) -> bool {
    split.mode == active_mode && split.geoip == active_geoip && split.geosite == active_geosite
}

fn write_json_atomic(path: &Path, val: &serde_json::Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(val).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("write {}: {e}", tmp.display())
    })?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename {}: {e}", path.display())
    })
}

/// Rename attempts `write_json_live` makes before falling back to an in-place rewrite.
const LIVE_RENAME_TRIES: u32 = 10;
const LIVE_RENAME_RETRY: Duration = Duration::from_millis(20);

/// Live rule-set replace: temp file + rename over `path`, so sing-box never reads a partial file.
/// On Windows the rename fails while sing-box holds the target open, so it is retried. If every
/// attempt fails, falls back to `write_json_in_place` (not atomic) and logs a WARN.
/// Returns the failed rename attempts; `LIVE_RENAME_TRIES` means the in-place fallback ran.
fn write_json_live(path: &Path, val: &serde_json::Value) -> Result<u32, String> {
    let bytes = serde_json::to_vec(val).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("write {}: {e}", tmp.display())
    })?;
    let mut failed: u32 = 0;
    let mut last_err = String::new();
    while failed < LIVE_RENAME_TRIES {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(failed),
            Err(e) => {
                failed += 1;
                last_err = e.to_string();
                if failed < LIVE_RENAME_TRIES {
                    std::thread::sleep(LIVE_RENAME_RETRY);
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    log_warn!(
        "atomic replace of {} failed after {failed} tries ({last_err}); rewriting in place",
        path.display()
    );
    write_json_in_place(path, val)?;
    Ok(failed)
}

/// Non-atomic fallback for `write_json_live`: truncates and rewrites the file in place.
fn write_json_in_place(path: &Path, val: &serde_json::Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(val).map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    f.write_all(&bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    let _ = f.sync_all();
    Ok(())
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
    let config = std::fs::read(run_dir.join("config.json")).unwrap_or_default();
    let redactor = Arc::new(Redactor::new([config.as_slice()]));
    pump(child.stdout.take().unwrap(), lines.clone(), redactor.clone());
    pump(child.stderr.take().unwrap(), lines.clone(), redactor);
    Ok(child)
}

static POISON_LOGGED: AtomicBool = AtomicBool::new(false);

/// Locks a std mutex and recovers the data if a previous holder panicked (a poisoned lock
/// would otherwise make every later RPC and the monitor loop panic with the kill switch up).
pub(crate) fn lock_or_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| {
        if !POISON_LOGGED.swap(true, Ordering::Relaxed) {
            log_warn!("a state mutex was poisoned by an earlier panic; continuing with its last state");
        }
        e.into_inner()
    })
}

pub(crate) fn free_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(l.local_addr().map_err(|e| e.to_string())?.port())
}

fn remove_secret_file(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
            log_warn!("failed to remove secret file {name}: {e}");
        }
    }
}

/// Removes the main engine's plaintext secrets from the run dir, leaving logs, caches and rule-sets
/// alone. Sidecars and temporary engines own a [`RunFolder`] instead.
pub(crate) fn remove_run_secrets(run_dir: &Path) {
    remove_secret_file(&run_dir.join("config.json"));
    let entries = match std::fs::read_dir(run_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            log_warn!("failed to read run dir {}: {e}", run_dir.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_secret = name.ends_with(".ovpn")
            || (name.starts_with("openvpn-auth-") && name.ends_with(".txt"))
            || (name.starts_with("openvpn-mgmt-") && name.ends_with(".pw"));
        if is_secret {
            remove_secret_file(&path);
        }
    }
}

/// Removes run-dir secrets on drop unless disarmed, so a failed start does not leave them behind.
pub(crate) struct RunSecretsGuard<'a> {
    pub(crate) run_dir: &'a Path,
    pub(crate) armed: bool,
}

impl Drop for RunSecretsGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            remove_run_secrets(self.run_dir);
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn lines_text(lines: &Shared<VecDeque<String>>) -> String {
    lock_or_recover(lines).iter().cloned().collect::<Vec<_>>().join("\n")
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

/// Why the engine failed, as a fixed text: its raw output may quote the server's settings.
fn engine_failure(lines: &Shared<VecDeque<String>>, run_dir: &Path) -> &'static str {
    failure_reason(&format!("{}\n{}", strip_ansi(&lines_text(lines)), log_tail(run_dir)))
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

fn pump(src: impl Read + Send + 'static, lines: Shared<VecDeque<String>>, redactor: Arc<Redactor>) {
    std::thread::spawn(move || {
        for line in BufReader::new(src).lines().map_while(Result::ok) {
            let clean = strip_ansi(&line);
            if !clean.trim().is_empty() {
                crate::log::write_source(crate::log::Level::Info, "engine", format_args!("{}", redactor.line(&clean)));
            }
            let mut l = lock_or_recover(&lines);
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

    /// `PUT path` with a JSON body, accepting 200 or 204 responses.
    pub fn put(&self, path: &str, body: &serde_json::Value, timeout: Duration) -> Result<(), String> {
        let payload = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).map_err(|e| e.to_string())?;
        let _ = s.set_read_timeout(Some(timeout));
        let head_req = format!(
            "PUT {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            self.secret,
            payload.len()
        );
        s.write_all(head_req.as_bytes()).map_err(|e| e.to_string())?;
        s.write_all(&payload).map_err(|e| e.to_string())?;
        let mut resp = String::new();
        s.take(1024 * 1024).read_to_string(&mut resp).map_err(|e| e.to_string())?;
        let head = resp.split("\r\n\r\n").next().unwrap_or("");
        if !head.starts_with("HTTP/1.1 200")
            && !head.starts_with("HTTP/1.0 200")
            && !head.starts_with("HTTP/1.1 204")
            && !head.starts_with("HTTP/1.0 204")
        {
            return Err(format!("engine API: {}", head.lines().next().unwrap_or("")));
        }
        Ok(())
    }

    /// `DELETE path`, accepting 200 or 204 responses.
    pub fn delete(&self, path: &str, timeout: Duration) -> Result<(), String> {
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).map_err(|e| e.to_string())?;
        let _ = s.set_read_timeout(Some(timeout));
        let req = format!("DELETE {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n", self.secret);
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut resp = String::new();
        s.take(1024 * 1024).read_to_string(&mut resp).map_err(|e| e.to_string())?;
        let head = resp.split("\r\n\r\n").next().unwrap_or("");
        if !head.starts_with("HTTP/1.1 200")
            && !head.starts_with("HTTP/1.0 200")
            && !head.starts_with("HTTP/1.1 204")
            && !head.starts_with("HTTP/1.0 204")
        {
            return Err(format!("engine API: {}", head.lines().next().unwrap_or("")));
        }
        Ok(())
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

    /// The proxy for the service's own downloads, with its password: never log it or send it to a
    /// client.
    pub(crate) fn service_proxy(&self) -> &str {
        &self.service_proxy
    }

    /// Profile IDs mounted inside the live `selector` outbound group (empty for single/group targets).
    pub fn selector_ids(&self) -> &[String] {
        &self.selector_ids
    }



    /// Hot-switches the active outbound inside a `selector` group via Clash API `PUT /proxies/proxy`.
    /// Optionally flushes stale connections (`DELETE /connections`).
    pub fn switch_selector(&self, profile_id: &str, flush_connections: bool) -> Result<(), String> {
        if !self.selector_ids.iter().any(|id| id == profile_id) {
            return Err("profile is not in the active selector group".into());
        }
        {
            let mut selected = lock_or_recover(&self.selected);
            select_member(&self.clash, profile_id)?;
            *selected = Some(profile_id.to_string());
            self.path_probe.reset();
        }
        if flush_connections {
            let _ = self.clash.delete("/connections", Duration::from_secs(2));
        }
        Ok(())
    }

    /// Starts and health-checks a sidecar in its own folder on a fresh loopback port without disturbing any currently running engine. Used by `server.switch` for
    /// atomic make-before-break sidecar switching.
    pub(crate) fn prestart_sidecar(
        profile: &Profile,
        engine_dir: &Path,
        run_dir: &Path,
        cancel: &Arc<AtomicBool>,
    ) -> Result<(Arc<Job>, Arc<RunningSidecar>), String> {
        let EngineKind::Sidecar(kind) = profile.engine() else {
            return Err("target profile is not a sidecar engine".into());
        };
        let job = Arc::new(new_job()?);
        let sidecar = Arc::new(RunningSidecar::start(profile, kind, engine_dir, run_dir, &job, cancel)?);
        Ok((job, sidecar))
    }

    /// True if `split` can be applied live by rewriting `user-direct.json` / `user-proxy.json`
    /// without rebuilding `config.json` (same mode and same geoip/geosite lists).
    /// True when the engine's underlying IKEv2 connection has dropped.
    pub fn link_down(&self) -> bool {
        self.link.as_ref().is_some_and(|l| matches!(l.query_status(), Ok(KernelTunnelState::Disconnected)))
    }

    pub fn can_live_update(&self, split: &SplitTunnel) -> bool {
        can_live_update(self.active_mode, &self.active_geoip, &self.active_geosite, split)
    }

    /// Atomically replaces `user-direct.json` and `user-proxy.json` (see `write_json_live`) so sing-box reloads them live,
    /// then flushes active connections so TCP/QUIC/IP sockets immediately pick up the new route.
    pub fn update_user_rules(&self, split: &SplitTunnel, _changed_domains: &[String]) -> Result<(), String> {
        let t0 = Instant::now();
        let (direct_rs, proxy_rs) = build_user_rule_sets(split).map_err(|e| e.to_string())?;
        let direct_rules = direct_rs["rules"].as_array().map_or(0, Vec::len);
        let proxy_rules = proxy_rs["rules"].as_array().map_or(0, Vec::len);
        write_json_live(&self.user_rule_paths.0, &direct_rs)?;
        write_json_live(&self.user_rule_paths.1, &proxy_rs)?;
        log_info!(
            "updated live rule-sets (mode={:?}, direct_rules={}, proxy_rules={}, domains={})",
            split.mode,
            direct_rules,
            proxy_rules,
            split.domains.len() + split.groups.iter().filter(|g| g.enabled).map(|g| g.domains.len()).sum::<usize>()
        );
        // Brief yield so sing-box's file watcher reloads the rule-set before new sockets open.
        std::thread::sleep(Duration::from_millis(150));
        match self.clash.delete("/connections", Duration::from_secs(2)) {
            Ok(()) => log_info!("flushed active sing-box connections in {} ms", t0.elapsed().as_millis()),
            Err(e) => log_warn!("failed to flush active sing-box connections: {e}"),
        }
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
                tun_stack: xsecure_core::singbox::TunStack::default(),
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
        Self::start_with_sidecar(target, split, opts, engine_dir, run_dir, None)
    }

    /// Like [`Supervisor::start_with`], optionally reusing an already-started and health-checked
    /// sidecar (and its owning Job Object) for atomic make-before-break switching.
    pub(crate) fn start_with_sidecar(
        target: &Target,
        split: &SplitTunnel,
        opts: &StartOptions,
        engine_dir: &Path,
        run_dir: &Path,
        prestarted: Option<(Arc<Job>, Arc<RunningSidecar>)>,
    ) -> Result<Self, String> {
        remove_run_secrets(run_dir);
        if opts.cancel.load(Ordering::SeqCst) {
            return Err("connection cancelled".into());
        }
        let try_v6 = !opts.prefer_ipv4_tun;
        let pre = prestarted;
        match Self::start_once(target, split, opts, engine_dir, run_dir, try_v6, TUN_NAME, pre.clone()) {
            Err(e) if try_v6 && opts.mode == ConnectMode::Tun && e.contains("set ipv6 address") && !opts.cancel.load(Ordering::SeqCst) => {
                log_warn!("TUN IPv6 address failed; retrying IPv4-only: {e}");
                let tun_name = free_tun_name(&opts.cancel)?;
                // The failed attempt stopped its sidecar and removed its config; start a new one then.
                let pre = pre.filter(|(_, sidecar)| matches!(sidecar.try_wait(), Ok(None)));
                Self::start_once(target, split, opts, engine_dir, run_dir, false, tun_name, pre)
            }
            r => r,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_once(
        target: &Target,
        split: &SplitTunnel,
        start_opts: &StartOptions,
        engine_dir: &Path,
        run_dir: &Path,
        tun_ipv6: bool,
        tun_name: &str,
        prestarted: Option<(Arc<Job>, Arc<RunningSidecar>)>,
    ) -> Result<Self, String> {
        let mut secrets = RunSecretsGuard { run_dir, armed: true };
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

        let mut selector: Vec<(&str, &Profile)> = match target {
            Target::Selector { profiles, .. } => profiles.iter().map(|(id, p)| (id.as_str(), p)).collect(),
            Target::Single(..) => Vec::new(),
        };
        let entry = match target {
            Target::Selector { entry, .. } => entry.as_deref(),
            _ => None,
        };
        let xray = xray_members(&selector, entry);
        let bridge = xray.iter().any(|(_, _, chained)| *chained)
            .then(|| reserve_loopback(&[mixed_port, clash_port])).transpose()?;
        let bridge_endpoint = bridge.as_ref().map(|(_, ep)| ep);
        let (path_listener, path_endpoint) = reserve_loopback(&[mixed_port, clash_port])?;
        let (service_listener, service_endpoint) = reserve_loopback(&[mixed_port, clash_port])?;
        let (job, sidecar) = if let Some((j, sc)) = prestarted {
            (j, Some(sc))
        } else {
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
                    // Dialled below; it needs no helper process.
                    EngineKind::KernelTunnel => None,
                },
                Target::Selector { .. } => {
                    match (!xray.is_empty())
                        .then(|| RunningSidecar::start_xray_hub(&xray, bridge_endpoint, engine_dir, run_dir, &job, &start_opts.cancel, false))
                    {
                        Some(Ok(hub)) => Some(Arc::new(hub)),
                        // The other servers still work without Xray.
                        Some(Err(e)) if xray.len() < selector.len() && !start_opts.cancel.load(Ordering::SeqCst) => {
                            log_warn!("continuing without Xray servers: {}", e.lines().next().unwrap_or_default());
                            None
                        }
                        Some(Err(e)) => return Err(e),
                        None => None,
                    }
                }
            };
            (job, sidecar)
        };
        let link = match target {
            Target::Single(p) if p.engine() == EngineKind::KernelTunnel => {
                if start_opts.mode != ConnectMode::Tun {
                    return Err("kernel tunnel engines (IKEv2) only support TUN mode".into());
                }
                // Resolved before dialling, so the engine can keep the outer connection out of its TUN.
                let server_ips: Vec<String> = (p.server.as_str(), 0)
                    .to_socket_addrs()
                    .map(|a| a.map(|a| a.ip().to_string()).collect())
                    .unwrap_or_default();
                Some((IkeV2Session::start(p, start_opts.cancel.clone())?, server_ips))
            }
            _ => None,
        };
        require_xray_entry(entry, sidecar.as_deref())?;
        let members = sidecar.as_ref().map(|s| s.members().clone()).unwrap_or_default();
        selector.retain(|(id, p)| !is_xray(p) || members.contains_key(*id));

        let opts = BuildOptions {
            mode: start_opts.mode,
            tun_stack: start_opts.tun_stack,
            clash_api_port: clash_port,
            clash_api_secret: secret.clone(),
            mixed_port,
            log_path: run_dir.join("sing-box.log").to_string_lossy().into_owned(),
            sidecar: sidecar.as_ref().filter(|_| matches!(target, Target::Single(..))).map(|s| s.endpoint()),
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
        let selector_ids: Vec<String> = selector.iter().map(|(id, _)| (*id).to_string()).collect();
        // The requested member, or the first one left when Xray refused its config.
        let active = match target {
            Target::Selector { active_id, require_active, .. } => {
                if *require_active && !selector_ids.contains(active_id) {
                    return Err("Xray could not start the selected exit server".into());
                }
                selector_ids.iter().find(|id| *id == active_id).or_else(|| selector_ids.first()).cloned()
            }
            Target::Single(..) => None,
        };
        let selected = Arc::new(Mutex::new(active.clone()));
        let mut cfg = match target {
            Target::Single(p) => match &link {
                Some((link, server_ips)) => {
                    build_link_config(&p.server, server_ips, link.adapter_name(), link.has_ipv6(), split, &opts)
                }
                None => build_config(p, split, &opts),
            },
            Target::Selector { .. } => {
                build_selector_config_with(&selector, active.as_deref().unwrap_or_default(), split, &opts, &members, entry)
            }
        }
        .map_err(|e| format!("{e}"))?;

        add_entry_bridge(&mut cfg, bridge_endpoint, entry, &opts.remote_dns)?;
        add_proxy_inbound(&mut cfg, "path-probe", "proxy", &path_endpoint, Some(("https://1.1.1.1/dns-query", true)))
            .map_err(|e| e.to_string())?;
        add_service_inbound(&mut cfg, &service_endpoint).map_err(|e| e.to_string())?;

        std::fs::write(run_dir.join("config.json"), serde_json::to_vec(&cfg).map_err(|e| e.to_string())?)
            .map_err(|e| format!("write config: {e}"))?;

        let _ = std::fs::remove_file(run_dir.join("sing-box.log")); // so a failure shows only this attempt
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        drop((bridge, path_listener, service_listener));
        let child = spawn_engine(&exe, run_dir, &job, &lines)?;
        log_info!("sing-box spawned pid {} (+{:?})", child.id(), t0.elapsed());
        let pid = Arc::new(AtomicU32::new(child.id()));
        let child = Arc::new(Mutex::new(child));
        let cell = Arc::new(StateCell { state: Mutex::new(EngineState::Starting), cv: Condvar::new() });
        let stopped = Arc::new(AtomicBool::new(false));
        let secs = if start_opts.mode == ConnectMode::Tun { 20 } else { 10 };
        let start_timeout = Duration::from_secs(secs);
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
            stopped: stopped.clone(),
            start_timeout,
            selected: selected.clone(),
            tun_name: matches!(start_opts.mode, ConnectMode::Tun).then(|| tun_name.to_string()),
        };
        std::thread::spawn(move || w.run());

        let sup = Self {
            child,
            sidecar,
            link: link.map(|(link, _)| link),
            run_dir: run_dir.to_path_buf(),
            cell,
            pid,
            clash: Clash { port: clash_port, secret: secret.clone() },
            tun_ipv6,
            tun_name: tun_name.to_string(),
            mixed_port: matches!(start_opts.mode, ConnectMode::SystemProxy).then_some(mixed_port),
            path_probe: PathProbe::new(path_endpoint),
            service_proxy: format!(
                "http://{}:{}@127.0.0.1:{}",
                service_endpoint.username.unwrap_or_default(),
                service_endpoint.password.unwrap_or_default(),
                service_endpoint.port
            ),
            active_mode: split.mode,
            active_geoip: split.geoip.clone(),
            active_geosite: split.geosite.clone(),
            selector_ids,
            selected,
            user_rule_paths: (user_direct, user_proxy),
            stopped,
            _exe_lock: exe_lock,
            _job: job,
        };
        let deadline = Instant::now() + start_timeout;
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
                // Never report Running while the engine may be on another member than the service thinks.
                let wanted = lock_or_recover(&sup.selected).clone();
                if let Some(id) = wanted
                    && let Err(e) = sup.switch_selector(&id, true)
                {
                    sup.stop();
                    return Err(format!("could not select the server in the engine: {e}"));
                }
                let mut st = lock_or_recover(&sup.cell.state);
                if *st == EngineState::Starting {
                    *st = EngineState::Running;
                }
                drop(st);
                secrets.armed = false;
                return Ok(sup);
            }
            if Instant::now() > deadline {
                let msg = format!(
                    "sing-box did not become healthy in {secs}s (adapter {tun_name} up: {adapter_seen}): {}",
                    engine_failure(&lines, run_dir)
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
        entry: Option<&FirstHop>,
        remote_dns: &str,
        probe_url: &str,
        engine_dir: &Path,
        run_dir: &Path,
    ) -> Result<Vec<(String, Result<u32, String>)>, String> {
        if profiles.is_empty() {
            return Ok(Vec::new());
        }
        let mut refs: Vec<(&str, &Profile)> = profiles.iter().map(|(id, p)| (id.as_str(), p)).collect();
        let xray = xray_members(&refs, entry);
        let mut bridge = xray.iter().any(|(_, _, chained)| *chained)
            .then(|| reserve_loopback(&[])).transpose()?;
        // Xray servers are reached through a temporary shared Xray, stopped with this call.
        let mut failed = Vec::new();
        let mut hub = None;
        if !xray.is_empty() {
            let job = new_job()?;
            match RunningSidecar::start_xray_hub(&xray, bridge.as_ref().map(|(_, ep)| ep), engine_dir, run_dir, &job, &AtomicBool::new(false), true) {
                Ok(sidecar) => hub = Some((sidecar, job)),
                Err(e) => log_warn!("urltest without Xray servers: {}", e.lines().next().unwrap_or_default()),
            }
        }
        require_xray_entry(entry, hub.as_ref().map(|(sidecar, ..)| sidecar))?;
        let members = hub.as_ref().map(|(s, ..)| s.members().clone()).unwrap_or_default();
        refs.retain(|(id, p)| {
            let usable = !is_xray(p) || members.contains_key(*id);
            if !usable {
                failed.push(((*id).to_string(), Err("xray could not start this server".to_string())));
            }
            usable
        });
        if refs.is_empty() {
            return Ok(failed);
        }
        let engine = TempEngine::spawn("urltest", engine_dir, run_dir, |clash_port, secret, log_path| {
            let mut cfg = build_urltest_config_with_via(&refs, clash_port, secret, log_path, &members, entry, remote_dns)
                .map_err(|e| e.to_string())?;
            if let Some((_listener, ep)) = bridge.take() {
                add_entry_bridge(&mut cfg, Some(&ep), entry, remote_dns)?;
            }
            Ok(cfg)
        })?;
        let (clash_port, secret) = (engine.clash_port, engine.secret.clone());

        let clash = Clash { port: clash_port, secret };
        let next = AtomicUsize::new(0);
        let ids: Vec<String> = refs.iter().map(|(id, _)| (*id).to_string()).collect();
        let slots: Vec<Mutex<Option<Result<u32, String>>>> = (0..ids.len()).map(|_| Mutex::new(None)).collect();
        let workers = ids.len().min(8);

        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    probe_worker(&clash, &ids, &next, probe_url, |i, res| {
                        *lock_or_recover(&slots[i]) = Some(res);
                        true
                    });
                });
            }
        });

        let mut out: Vec<_> = ids
            .into_iter()
            .zip(slots)
            .map(|(id, slot)| (id, slot.into_inner().unwrap_or_else(PoisonError::into_inner).expect("probed")))
            .collect();
        out.append(&mut failed);

        drop(engine);
        Ok(out)
    }

    pub fn state(&self) -> EngineState {
        lock_or_recover(&self.cell.state).clone()
    }

    /// Pid of the current engine process; changes after an automatic restart.
    pub fn pid(&self) -> u32 {
        self.pid.load(Ordering::SeqCst)
    }

    /// Kill and wait; cancels a pending restart. Idempotent.
    pub fn stop(&self) {
        let mut child = lock_or_recover(&self.child);
        self.stopped.store(true, Ordering::SeqCst); // before the kill: a watcher respawn now sees it
        *lock_or_recover(&self.cell.state) = EngineState::Stopped;
        self.cell.cv.notify_all();
        let _ = child.kill();
        let _ = child.wait();
        if let Some(ref sc) = self.sidecar {
            sc.stop();
        }
        remove_run_secrets(&self.run_dir);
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
    stopped: Arc<AtomicBool>,
    start_timeout: Duration,
    selected: Shared<Option<String>>,
    tun_name: Option<String>,
}

impl Watcher {
    /// Sets the state unless stop() already won.
    fn set(&self, st: EngineState) {
        let mut g = lock_or_recover(&self.cell.state);
        if *g != EngineState::Stopped {
            *g = st;
        }
    }

    fn stopped(&self) -> bool {
        *lock_or_recover(&self.cell.state) == EngineState::Stopped
    }

    /// Blocks until the current child (or attached sidecar) exits; None when stop() was called.
    fn wait_exit(&self) -> Option<ExitKind> {
        let mut hub_restarts = 0u32;
        let mut hub_retry_at: Option<Instant> = None;
        let mut hub_healthy_since = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(200));
            let exited = lock_or_recover(&self.child).try_wait();
            if self.stopped() {
                return None;
            }
            if let Ok(Some(code)) = exited {
                std::thread::sleep(Duration::from_millis(100)); // let pumps drain
                return Some(ExitKind::SingBox(format!(
                    "sing-box exited ({code}): {}",
                    engine_failure(&self.lines, &self.run_dir)
                )));
            }
            // A shared Xray serves only some group members, so it is restarted by itself.
            if let Some(sc) = self.sidecar.as_ref().filter(|s| !s.members().is_empty()) {
                if let Some(at) = hub_retry_at {
                    if Instant::now() >= at {
                        hub_retry_at = None;
                        hub_healthy_since = Instant::now();
                        if let Err(e) = sc.respawn(&self.job, &self.stopped) {
                            log_warn!("could not restart xray: {e}");
                        }
                    }
                } else if let Ok(Some(code)) = sc.try_wait() {
                    if hub_healthy_since.elapsed() >= HEALTHY_RESET {
                        hub_restarts = 0;
                    }
                    if hub_restarts < MAX_RESTARTS {
                        hub_restarts += 1;
                        log_warn!("xray exited ({code}); restarting it (attempt {hub_restarts})");
                        hub_retry_at = Some(Instant::now() + backoff(hub_restarts));
                    } else if hub_restarts == MAX_RESTARTS {
                        hub_restarts += 1;
                        log_error!("xray keeps exiting; its servers stay unavailable until reconnect");
                    }
                }
            } else if let Some(ref sc) = self.sidecar
                && let Ok(Some(code)) = sc.try_wait()
            {
                std::thread::sleep(Duration::from_millis(100));
                let mut child = lock_or_recover(&self.child);
                let _ = child.kill();
                let _ = child.wait();
                return Some(ExitKind::Sidecar(format!("sidecar exited ({code}): {}", sc.failure())));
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
            if *lock_or_recover(&self.cell.state) != EngineState::Running {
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
            let mut g = lock_or_recover(&self.cell.state);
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
            if let Some(ref name) = self.tun_name {
                let wait_until = Instant::now() + Duration::from_secs(5);
                while !self.stopped() && Instant::now() < wait_until && netif::luid_by_alias(name).is_some() {
                    std::thread::sleep(Duration::from_millis(200));
                }
                if self.stopped() {
                    return;
                }
            }
            let respawn = spawn_unless_stopped(&self.stopped, &self.child, || {
                let c = spawn_engine(&self.exe, &self.run_dir, &self.job, &self.lines)?;
                self.pid.store(c.id(), Ordering::SeqCst);
                Ok(c)
            });
            match respawn {
                Ok(true) => self.set(EngineState::Starting),
                Ok(false) => return, // stop() ran during the backoff: never start sing-box again
                Err(e) => {
                    self.set(EngineState::Failed(e));
                    return;
                }
            }
            let deadline = Instant::now() + self.start_timeout;
            while !self.stopped() && Instant::now() < deadline && !health_ok(self.port, &self.secret) {
                std::thread::sleep(Duration::from_millis(200));
            }
            if self.stopped() {
                let _ = lock_or_recover(&self.child).kill(); // spawned after stop() ran
                return;
            }
            if health_ok(self.port, &self.secret) {
                let clash = Clash { port: self.port, secret: self.secret.clone() };
                let selected = lock_or_recover(&self.selected);
                if let Some(Err(e)) = selected.as_deref().map(|id| select_member(&clash, id)) {
                    self.set(EngineState::Failed(format!("could not select the server in the engine: {e}")));
                    let _ = lock_or_recover(&self.child).kill();
                    return;
                }
                self.set(EngineState::Running);
                healthy_since = Instant::now();
            } else {
                self.set(EngineState::Failed(format!(
                    "sing-box restart did not become healthy in {}s: {}",
                    self.start_timeout.as_secs(),
                    engine_failure(&self.lines, &self.run_dir)
                )));
                let _ = lock_or_recover(&self.child).kill();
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
    fn lock_or_recover_returns_data_after_poison() {
        let m = Arc::new(Mutex::new(41));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("poison the mutex");
        })
        .join();
        assert!(m.is_poisoned());
        assert_eq!(*lock_or_recover(&m), 41);
        *lock_or_recover(&m) += 1;
        assert_eq!(*lock_or_recover(&m), 42);
    }

    #[test]
    fn spawn_unless_stopped_respects_flag() {
        use std::cell::Cell;
        let slot = Mutex::new(0u32);
        let calls = Cell::new(0);
        let fake = || {
            calls.set(calls.get() + 1);
            Ok(7u32)
        };

        // Stopped: the spawner must not run and the slot must stay untouched.
        let stopped = AtomicBool::new(true);
        assert_eq!(spawn_unless_stopped(&stopped, &slot, fake), Ok(false));
        assert_eq!(calls.get(), 0);
        assert_eq!(*slot.lock().unwrap(), 0);

        // Not stopped: spawns once and stores the new value.
        stopped.store(false, Ordering::SeqCst);
        assert_eq!(spawn_unless_stopped(&stopped, &slot, fake), Ok(true));
        assert_eq!(calls.get(), 1);
        assert_eq!(*slot.lock().unwrap(), 7);

        // Spawn failure: error propagates and the slot keeps its old value.
        assert_eq!(spawn_unless_stopped(&stopped, &slot, || Err::<u32, _>("boom".into())), Err("boom".to_string()));
        assert_eq!(*slot.lock().unwrap(), 7);
    }

    #[test]
    fn ansi_stripped() {
        assert_eq!(strip_ansi("\x1b[31mFATAL\x1b[0m[0003] x"), "FATAL[0003] x");
    }

    #[test]
    fn pins_parse() {
        let p = EnginePins::embedded();
        assert_eq!(p.get("sing-box", "version"), Some("1.14.10"));
        assert_eq!(p.get("sing-box", "exe_sha256").map(str::len), Some(64));
    }

    use std::time::{SystemTime, UNIX_EPOCH};
    use xsecure_core::singbox::build_user_rule_sets;
    use xsecure_core::{AppMatch, DomainMatch};

    fn base_split() -> SplitTunnel {
        SplitTunnel {
            mode: SplitMode::Include,
            apps: vec![],
            ips: vec![],
            domains: vec![],
            geoip: vec!["ir".into()],
            geosite: vec!["ir".into()],
            app_routes: vec![],
            rule_groups: Default::default(),
            groups: vec![],
        }
    }

    #[test]
    fn live_update_for_matcher_edits_and_identical_split() {
        let geoip = vec!["ir".to_string()];
        let geosite = vec!["ir".to_string()];
        assert!(can_live_update(SplitMode::Include, &geoip, &geosite, &base_split()));

        let mut s = base_split();
        s.apps.push(AppMatch::Name("app.exe".into()));
        assert!(can_live_update(SplitMode::Include, &geoip, &geosite, &s));

        let mut s = base_split();
        s.ips.push("10.0.0.0/8".into());
        assert!(can_live_update(SplitMode::Include, &geoip, &geosite, &s));

        let mut s = base_split();
        s.domains.push(DomainMatch::Suffix("example.com".into()));
        assert!(can_live_update(SplitMode::Include, &geoip, &geosite, &s));

        let mut s = base_split();
        s.groups.push(xsecure_core::NamedGroup {
            id: "g".into(),
            name: "g".into(),
            enabled: true,
            target: xsecure_core::RouteTarget::Direct,
            domains: vec![DomainMatch::Suffix("example.com".into())],
            ips: vec![],
        });
        assert!(can_live_update(SplitMode::Include, &geoip, &geosite, &s));
    }

    #[test]
    fn mode_change_requires_restart() {
        let geoip = vec!["ir".to_string()];
        let geosite = vec!["ir".to_string()];
        let s = SplitTunnel { mode: SplitMode::Exclude, ..base_split() };
        assert!(!can_live_update(SplitMode::Include, &geoip, &geosite, &s));
        let s = SplitTunnel { mode: SplitMode::Off, ..base_split() };
        assert!(!can_live_update(SplitMode::Include, &geoip, &geosite, &s));
    }

    #[test]
    fn geoip_or_geosite_change_requires_restart() {
        let geoip = vec!["ir".to_string()];
        let geosite = vec!["ir".to_string()];
        let mut s = base_split();
        s.geoip.push("cn".into());
        assert!(!can_live_update(SplitMode::Include, &geoip, &geosite, &s));
        let mut s = base_split();
        s.geosite = vec!["category-ads-all".into()];
        assert!(!can_live_update(SplitMode::Include, &geoip, &geosite, &s));
    }

    /// Scratch directory under the OS temp dir with a unique name; removed on drop.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let dir = std::env::temp_dir().join(format!("xsecure-svc-test-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn remove_run_secrets_deletes_secrets_and_keeps_state() {
        let dir = ScratchDir::new("secrets");
        let run = &dir.0;
        let secrets = [
            run.join("config.json"),
            run.join("openvpn-abc.ovpn"),
            run.join("openvpn-auth-abc.txt"),
            run.join("openvpn-mgmt-abc.pw"),
        ];
        for p in &secrets {
            std::fs::write(p, "secret").unwrap();
        }
        let kept = [
            run.join("sing-box.log"),
            run.join("user-direct.json"),
            run.join("user-proxy.json"),
            run.join("cache.db"),
        ];
        for p in &kept {
            std::fs::write(p, "keep").unwrap();
        }

        remove_run_secrets(run);

        for p in &secrets {
            assert!(!p.exists(), "{} was not removed", p.display());
        }
        for p in &kept {
            assert!(p.exists(), "{} was removed", p.display());
        }
    }

    #[test]
    fn run_folders_are_separate_and_removed_on_drop() {
        let dir = ScratchDir::new("run-folder");
        let (a, b) = (RunFolder::create(&dir.0, "sidecar").unwrap(), RunFolder::create(&dir.0, "sidecar").unwrap());
        assert_ne!(a.path(), b.path());
        for f in [&a, &b] {
            std::fs::create_dir(f.path().join("data")).unwrap();
            std::fs::write(f.path().join("torrc"), "secret").unwrap();
        }
        let (gone, kept) = (a.path().to_path_buf(), b.path().join("torrc"));
        drop(a);
        assert!(!gone.exists());
        assert!(kept.exists());
    }

    #[test]
    fn sweep_removes_leftovers_but_not_a_live_folder() {
        let dir = ScratchDir::new("sweep");
        let live = RunFolder::create(&dir.0, "sidecar").unwrap();
        std::fs::write(live.path().join("xray.json"), "secret").unwrap();
        // What a crash leaves: the owner file exists but nobody holds it.
        let crashed = dir.0.join("sidecar-00ff");
        let old = dir.0.join("sidecar");
        for d in [&crashed, &old] {
            std::fs::create_dir_all(d.join("data")).unwrap();
            std::fs::write(d.join("xray.json"), "secret").unwrap();
        }
        std::fs::write(crashed.join(OWNER_FILE), "").unwrap();
        std::fs::create_dir(dir.0.join("ipdb")).unwrap();

        sweep_run_folders(&dir.0);

        assert!(live.path().join("xray.json").exists());
        assert!(!crashed.exists() && !old.exists());
        assert!(dir.0.join("ipdb").exists());
    }

    #[test]
    fn remove_run_secrets_is_idempotent_and_ignores_missing_dir() {
        let dir = ScratchDir::new("secrets-missing");
        remove_run_secrets(&dir.0);
        remove_run_secrets(&dir.0);
        remove_run_secrets(&dir.0.join("does-not-exist"));
    }

    fn doc(n: usize) -> serde_json::Value {
        let suffixes: Vec<String> = (0..n).map(|i| format!("d{i}.example")).collect();
        serde_json::json!({ "version": 3, "rules": [{ "domain_suffix": suffixes }] })
    }

    #[test]
    fn writes_produce_exact_json() {
        let dir = ScratchDir::new("exact");
        let val = doc(20);
        let want = serde_json::to_vec(&val).unwrap();

        let in_place = dir.0.join("in-place.json");
        write_json_in_place(&in_place, &val).unwrap();
        assert_eq!(std::fs::read(&in_place).unwrap(), want);

        let atomic = dir.0.join("atomic.json");
        write_json_atomic(&atomic, &val).unwrap();
        assert_eq!(std::fs::read(&atomic).unwrap(), want);
    }

    #[test]
    fn second_write_replaces_longer_file_without_tail() {
        let dir = ScratchDir::new("tail");
        let long = doc(500);
        let short = doc(2);
        let want = serde_json::to_vec(&short).unwrap();

        let in_place = dir.0.join("in-place.json");
        write_json_in_place(&in_place, &long).unwrap();
        write_json_in_place(&in_place, &short).unwrap();
        assert_eq!(std::fs::read(&in_place).unwrap(), want);

        let atomic = dir.0.join("atomic.json");
        write_json_atomic(&atomic, &long).unwrap();
        write_json_atomic(&atomic, &short).unwrap();
        assert_eq!(std::fs::read(&atomic).unwrap(), want);
    }

    #[test]
    fn atomic_write_leaves_no_tmp_file() {
        let dir = ScratchDir::new("tmp");
        let path = dir.0.join("rules.json");
        write_json_atomic(&path, &doc(3)).unwrap();
        assert!(path.exists());
        let leftovers = std::fs::read_dir(&dir.0)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
    }

    const STRESS_WRITES: usize = 500;

    #[derive(Debug, Default)]
    struct StressStats {
        reads: usize,
        bad_reads: usize,
        /// Reader open/read failures (for example a sharing violation during a rename). Not bad reads.
        reader_io_errors: usize,
        rename_retries: u64,
        fallbacks: usize,
    }

    /// Writes `doc(50)` / `doc(5000)` alternately while a reader loops over the file. The reader
    /// opens without FILE_SHARE_DELETE (like sing-box) and sleeps 1 ms between reads, so renames
    /// sometimes hit a held target and exercise the retry path.
    fn torn_read_stress(write: impl Fn(&Path, &serde_json::Value) -> Result<u32, String>) -> StressStats {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ_WRITE: u32 = 0x1 | 0x2;
        let dir = ScratchDir::new("stress");
        let path = dir.0.join("rules.json");
        let (a, b) = (doc(50), doc(5000));
        write(&path, &a).unwrap();

        let done = AtomicBool::new(false);
        let reads = AtomicUsize::new(0);
        let bad = AtomicUsize::new(0);
        let io_errors = AtomicUsize::new(0);
        let mut stats = StressStats::default();
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut buf = Vec::new();
                while !done.load(Ordering::Acquire) {
                    let read = std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(FILE_SHARE_READ_WRITE)
                        .open(&path)
                        .and_then(|mut f| {
                            buf.clear();
                            std::io::Read::read_to_end(&mut f, &mut buf)
                        });
                    match read {
                        Ok(_) => {
                            reads.fetch_add(1, Ordering::Relaxed);
                            if serde_json::from_slice::<serde_json::Value>(&buf).is_err() {
                                bad.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            io_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            for i in 0..STRESS_WRITES {
                let retries = write(&path, if i % 2 == 0 { &b } else { &a }).unwrap();
                stats.rename_retries += u64::from(retries);
                if retries == LIVE_RENAME_TRIES {
                    stats.fallbacks += 1;
                }
            }
            done.store(true, Ordering::Release);
        });
        stats.reads = reads.load(Ordering::Relaxed);
        stats.bad_reads = bad.load(Ordering::Relaxed);
        stats.reader_io_errors = io_errors.load(Ordering::Relaxed);
        stats
    }

    #[test]
    fn write_json_live_never_yields_bad_read() {
        let stats = torn_read_stress(write_json_live);
        println!("live stress: {stats:?}");
        assert_eq!(stats.bad_reads, 0);
    }

    /// Holds the target open without FILE_SHARE_DELETE so the rename cannot succeed, forcing the
    /// retry loop and then the in-place fallback. Checks the content is correct and no .tmp is left.
    #[test]
    fn write_json_live_falls_back_when_rename_is_blocked() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = ScratchDir::new("fallback");
        let path = dir.0.join("rules.json");
        assert_eq!(write_json_live(&path, &doc(500)).unwrap(), 0);

        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&path)
            .unwrap();
        let want = doc(2);
        let failed = write_json_live(&path, &want).unwrap();
        println!("fallback: failed_rename_attempts={failed}");
        assert_eq!(failed, LIVE_RENAME_TRIES);
        drop(holder);

        assert_eq!(std::fs::read(&path).unwrap(), serde_json::to_vec(&want).unwrap());
        let leftovers = std::fs::read_dir(&dir.0)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
    }

    /// Times only the compile + two writes. `update_user_rules` additionally sleeps 150 ms and
    /// calls the clash `DELETE /connections` (2 s timeout) while holding the global inner lock;
    /// those are excluded here on purpose.
    #[test]
    fn live_update_build_and_write_cost() {
        let domains: Vec<DomainMatch> =
            (0..10_000).map(|i| DomainMatch::Suffix(format!("host{i}.example.com"))).collect();
        let split = SplitTunnel { domains, ..base_split() };
        let dir = ScratchDir::new("timing");
        let direct = dir.0.join("user-direct.json");
        let proxy = dir.0.join("user-proxy.json");

        let t0 = Instant::now();
        let (d, p) = build_user_rule_sets(&split).unwrap();
        write_json_live(&direct, &d).unwrap();
        write_json_live(&proxy, &p).unwrap();
        let took = t0.elapsed();

        println!("live_update_cost: build+write took={}ms", took.as_millis());
        assert!(took < Duration::from_millis(BUDGET_MS), "build+write took {took:?}");
    }

    /// About 10x the measured 42 ms on the dev machine.
    const BUDGET_MS: u64 = 420;
}
