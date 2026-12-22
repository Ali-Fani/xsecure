// SPDX-License-Identifier: GPL-2.0-or-later

//! SOCKS5 sidecar process supervision (Xray-core, Tor + lyrebird, Psiphon); see ADR 0002.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use xsecure_core::{
    Profile, Protocol, SidecarEndpoint, SidecarFiles, SidecarKind, build_awg_config, build_openconnect_config,
    build_psiphon_config, build_tor_config, build_xray_config, build_xray_hub_config, openconnect_stdin_secret,
};

use crate::supervisor::{EnginePins, Job, free_port, hex, spawn_in_job_with_stdin, strip_ansi};

const FILE_SHARE_READ: u32 = 0x0000_0001;
const MAX_SIDECAR_LINES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// Loopback TCP connect succeeds on the SOCKS port.
    TcpConnect,
    /// Tor log reports `"Bootstrapped 100%"` and loopback TCP connect succeeds.
    TorBootstrap,
    /// Psiphon ConsoleClient emits an active tunnel notice and loopback TCP connect succeeds.
    PsiphonTunnel,
}

pub struct SidecarSpec {
    pub label: &'static str,
    pub exe_path: PathBuf,
    pub args: Vec<OsString>,
    pub files: SidecarFiles,
    pub endpoint: SidecarEndpoint,
    pub binary_paths: Vec<PathBuf>,
    pub locks: Vec<File>,
    pub readiness: Readiness,
    pub timeout: Duration,
    pub stdin_secret: Option<Vec<u8>>,
}

pub trait Sidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String>;
    fn ready(&self) -> Readiness;
}

pub struct XraySidecar;
pub struct TorSidecar;
pub struct PsiphonSidecar;
pub struct AmneziaWgSidecar;
pub struct OpenConnectSidecar;

/// Open `exe` with read-only sharing (denying write/delete) and verify its SHA-256 without TOCTOU.
pub fn open_verified_exe_with(exe: &Path, want: &str, label: &str) -> Result<File, String> {
    let mut f = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(exe)
        .map_err(|e| format!("read {label}: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {label}: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hex(&hasher.finalize()) != want {
        return Err(format!("{label} does not match the pinned SHA-256; refusing to start"));
    }
    Ok(f)
}

fn tor_needs_lyrebird(profile: &Profile) -> bool {
    matches!(
        &profile.protocol,
        Protocol::Tor { bridges, transport }
            if !bridges.is_empty() || transport.as_deref().is_some_and(|t| !t.trim().is_empty())
    )
}

/// Returns the executable path(s) required by `kind` for `profile` (for WFP kill-switch and sing-box loop prevention).
pub fn sidecar_binary_paths(kind: SidecarKind, profile: &Profile, engine_dir: &Path) -> Vec<PathBuf> {
    match kind {
        SidecarKind::Xray => vec![engine_dir.join("xray.exe")],
        SidecarKind::Tor => {
            let mut paths = vec![engine_dir.join("tor.exe")];
            if tor_needs_lyrebird(profile) {
                paths.push(engine_dir.join("lyrebird.exe"));
            }
            paths
        }
        SidecarKind::Psiphon => vec![engine_dir.join("psiphon-tunnel-core.exe")],
        SidecarKind::AmneziaWg => vec![engine_dir.join("xsecure-awg.exe")],
        SidecarKind::OpenConnect => vec![engine_dir.join("openconnect.exe"), engine_dir.join("tunsocks.exe")],
    }
}

fn random_socks_creds() -> Result<(String, String), String> {
    let mut ub = [0u8; 16];
    let mut pb = [0u8; 16];
    getrandom::fill(&mut ub).map_err(|e| e.to_string())?;
    getrandom::fill(&mut pb).map_err(|e| e.to_string())?;
    Ok((hex(&ub), hex(&pb)))
}

impl Sidecar for XraySidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String> {
        let pins = EnginePins::embedded();
        let want = pins.get("xray", "exe_sha256").ok_or("xray exe_sha256 pin missing")?;
        let exe_path = engine_dir.join("xray.exe");
        let lock = open_verified_exe_with(&exe_path, want, "xray.exe")?;

        let port = free_port()?;
        let (username, password) = random_socks_creds()?;

        let files = build_xray_config(profile, port, &username, &password).map_err(|e| e.to_string())?;
        let cfg_path = sidecar_dir.join("xray.json");
        Ok(SidecarSpec {
            label: "xray",
            exe_path: exe_path.clone(),
            args: vec![OsString::from("run"), OsString::from("-c"), cfg_path.into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: Some(username), password: Some(password), udp: true },
            binary_paths: vec![exe_path],
            locks: vec![lock],
            readiness: self.ready(),
            timeout: Duration::from_secs(15),
            stdin_secret: None,
        })
    }

    fn ready(&self) -> Readiness {
        Readiness::TcpConnect
    }
}

impl Sidecar for TorSidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String> {
        let pins = EnginePins::embedded();
        let tor_want = pins.get("tor", "exe_sha256").ok_or("tor exe_sha256 pin missing")?;
        let tor_exe = engine_dir.join("tor.exe");
        let mut locks = vec![open_verified_exe_with(&tor_exe, tor_want, "tor.exe")?];
        let mut binary_paths = vec![tor_exe.clone()];

        let lyrebird_path = if tor_needs_lyrebird(profile) {
            let lb_want = pins.get("tor", "lyrebird_sha256").ok_or("tor lyrebird_sha256 pin missing")?;
            let lb_exe = engine_dir.join("lyrebird.exe");
            locks.push(open_verified_exe_with(&lb_exe, lb_want, "lyrebird.exe")?);
            let s = lb_exe.to_string_lossy().into_owned();
            binary_paths.push(lb_exe);
            Some(s)
        } else {
            None
        };

        let port = free_port()?;
        let data_dir = sidecar_dir.join("data");
        let files = build_tor_config(profile, port, &data_dir.to_string_lossy(), lyrebird_path.as_deref())
            .map_err(|e| e.to_string())?;
        let torrc_path = sidecar_dir.join("torrc");
        Ok(SidecarSpec {
            label: "tor",
            exe_path: tor_exe,
            args: vec![OsString::from("-f"), torrc_path.into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: None, password: None, udp: false },
            binary_paths,
            locks,
            readiness: self.ready(),
            timeout: Duration::from_secs(60),
            stdin_secret: None,
        })
    }

    fn ready(&self) -> Readiness {
        Readiness::TorBootstrap
    }
}

impl Sidecar for PsiphonSidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String> {
        let pins = EnginePins::embedded();
        let want = pins
            .get("psiphon-tunnel-core", "exe_sha256")
            .ok_or_else(|| "psiphon-tunnel-core binary is not bundled or pinned yet".to_string())?;
        let exe_path = engine_dir.join("psiphon-tunnel-core.exe");
        let lock = open_verified_exe_with(&exe_path, want, "psiphon-tunnel-core.exe")?;

        let port = free_port()?;
        let data_dir = sidecar_dir.join("data");
        let files = build_psiphon_config(profile, port, &data_dir.to_string_lossy()).map_err(|e| e.to_string())?;
        let cfg_path = sidecar_dir.join("psiphon.json");
        Ok(SidecarSpec {
            label: "psiphon",
            exe_path: exe_path.clone(),
            args: vec![OsString::from("-config"), cfg_path.into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: None, password: None, udp: false },
            binary_paths: vec![exe_path],
            locks: vec![lock],
            readiness: self.ready(),
            timeout: Duration::from_secs(60),
            stdin_secret: None,
        })
    }

    fn ready(&self) -> Readiness {
        Readiness::PsiphonTunnel
    }
}

impl Sidecar for AmneziaWgSidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String> {
        let pins = EnginePins::embedded();
        let want = pins
            .get("xsecure-awg", "exe_sha256")
            .ok_or_else(|| "xsecure-awg binary is not bundled or pinned yet".to_string())?;
        let exe_path = engine_dir.join("xsecure-awg.exe");
        let lock = open_verified_exe_with(&exe_path, want, "xsecure-awg.exe")?;

        let port = free_port()?;
        let (username, password) = random_socks_creds()?;
        let files = build_awg_config(profile, port, &username, &password).map_err(|e| e.to_string())?;
        let cfg_path = sidecar_dir.join("awg.json");
        Ok(SidecarSpec {
            label: "xsecure-awg",
            exe_path: exe_path.clone(),
            args: vec![OsString::from("-config"), cfg_path.into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: Some(username), password: Some(password), udp: true },
            binary_paths: vec![exe_path],
            locks: vec![lock],
            readiness: self.ready(),
            timeout: Duration::from_secs(15),
            stdin_secret: None,
        })
    }

    fn ready(&self) -> Readiness {
        Readiness::TcpConnect
    }
}

fn openconnect_endpoint(profile: &Profile) -> Result<String, String> {
    let server = profile.server.trim();
    if server.is_empty()
        || server.starts_with('-')
        || server.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\''))
    {
        return Err("invalid openconnect server".to_string());
    }
    if profile.port == 0 {
        return Err("invalid openconnect port".to_string());
    }
    Ok(if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{}", profile.port)
    } else {
        format!("{server}:{}", profile.port)
    })
}

fn openconnect_args(cfg_path: &Path, ts_exe: &Path, port: u16, endpoint: &str) -> Vec<OsString> {
    let script = format!("\"{}\" -D 127.0.0.1:{port}", ts_exe.to_string_lossy());
    vec![
        OsString::from("--config"),
        cfg_path.as_os_str().to_os_string(),
        OsString::from("--script-tun"),
        OsString::from("--script"),
        OsString::from(script),
        OsString::from(endpoint),
    ]
}

impl Sidecar for OpenConnectSidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String> {
        let pins = EnginePins::embedded();
        let (Some(oc_want), Some(ts_want)) =
            (pins.get("openconnect", "exe_sha256"), pins.get("openconnect", "tunsocks_sha256"))
        else {
            return Err("openconnect / tunsocks binaries are not bundled or pinned yet".to_string());
        };
        let oc_exe = engine_dir.join("openconnect.exe");
        let ts_exe = engine_dir.join("tunsocks.exe");
        let oc_lock = open_verified_exe_with(&oc_exe, oc_want, "openconnect.exe")?;
        let ts_lock = open_verified_exe_with(&ts_exe, ts_want, "tunsocks.exe")?;

        let port = free_port()?;
        let endpoint = openconnect_endpoint(profile)?;
        let files = build_openconnect_config(profile).map_err(|e| e.to_string())?;
        let stdin_secret = openconnect_stdin_secret(profile).map(|s| s.as_bytes().to_vec());
        let cfg_path = sidecar_dir.join("openconnect.conf");
        let args = openconnect_args(&cfg_path, &ts_exe, port, &endpoint);
        Ok(SidecarSpec {
            label: "openconnect",
            exe_path: oc_exe.clone(),
            args,
            files,
            endpoint: SidecarEndpoint { port, username: None, password: None, udp: false },
            binary_paths: vec![oc_exe, ts_exe],
            locks: vec![oc_lock, ts_lock],
            readiness: self.ready(),
            timeout: Duration::from_secs(30),
            stdin_secret,
        })
    }

    fn ready(&self) -> Readiness {
        Readiness::TcpConnect
    }
}

pub struct RunningSidecar {
    child: Mutex<Child>,
    _locks: Vec<File>,
    /// Held while a server test's Xray runs with the kill switch on.
    _permit: Option<crate::killswitch::ProbePermit>,
    endpoint: SidecarEndpoint,
    binary_paths: Vec<PathBuf>,
    lines: Arc<Mutex<VecDeque<String>>>,
    command: (PathBuf, Vec<OsString>, PathBuf),
    /// Per-profile SOCKS endpoints of a shared Xray process; empty for a single-profile sidecar.
    members: BTreeMap<String, SidecarEndpoint>,
}

fn launch_process(
    exe: &Path,
    args: &[OsString],
    dir: &Path,
    job: &Job,
    label: &str,
    stdin: Option<&[u8]>,
    lines: &Arc<Mutex<VecDeque<String>>>,
) -> Result<Child, String> {
    let mut cmd = Command::new(exe);
    cmd.args(args).current_dir(dir);
    let mut child = spawn_in_job_with_stdin(&mut cmd, job, label, stdin)?;
    if let Some(out) = child.stdout.take() {
        pump_sidecar(out, lines.clone());
    }
    if let Some(err) = child.stderr.take() {
        pump_sidecar(err, lines.clone());
    }
    Ok(child)
}

/// Whether Xray accepts `files` (`run -test`), e.g. it refuses VLESS without encryption to a public
/// address. The config is removed again: it holds credentials.
fn xray_accepts(exe: &Path, files: &SidecarFiles, dir: &Path, job: &Job) -> bool {
    let accepted = write_sidecar_files(dir, files).is_ok() && {
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let args = ["run", "-test", "-c", "xray.json"].map(OsString::from);
        launch_process(exe, &args, dir, job, "xray", None, &lines).ok().is_some_and(|mut child| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => return status.success(),
                    Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return false;
                    }
                }
            }
        })
    };
    let _ = std::fs::remove_dir_all(dir);
    accepted
}

fn pump_sidecar(src: impl Read + Send + 'static, lines: Arc<Mutex<VecDeque<String>>>) {
    std::thread::spawn(move || {
        for line in BufReader::new(src).lines().map_while(Result::ok) {
            let clean = strip_ansi(&line);
            if !clean.trim().is_empty() {
                crate::log::write_source(crate::log::Level::Info, "sidecar", format_args!("{clean}"));
            }
            let mut l = lines.lock().unwrap();
            if l.len() >= MAX_SIDECAR_LINES {
                l.pop_front();
            }
            l.push_back(clean);
        }
    });
}

fn tcp_connect_ok(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

fn psiphon_notice_ready(line: &str) -> bool {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line)
        && v.get("noticeType").and_then(|t| t.as_str()) == Some("Tunnels")
        && v.get("data").and_then(|d| d.get("count")).and_then(|c| c.as_u64()).is_some_and(|c| c > 0)
    {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    lower.contains("tunnel established")
}

fn is_ready(kind: Readiness, port: u16, lines: &Arc<Mutex<VecDeque<String>>>) -> bool {
    match kind {
        Readiness::TcpConnect => tcp_connect_ok(port),
        Readiness::TorBootstrap => {
            let bootstrapped = lines.lock().unwrap().iter().any(|l| l.contains("Bootstrapped 100%"));
            bootstrapped && tcp_connect_ok(port)
        }
        Readiness::PsiphonTunnel => {
            let tunneled = lines.lock().unwrap().iter().any(|l| psiphon_notice_ready(l));
            tunneled && tcp_connect_ok(port)
        }
    }
}

fn write_sidecar_files(sidecar_dir: &Path, files: &SidecarFiles) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(sidecar_dir);
    std::fs::create_dir_all(sidecar_dir.join("data")).map_err(|e| format!("create sidecar dir: {e}"))?;
    for (name, bytes) in &files.files {
        if name.is_empty() || name.contains(['/', '\\', '\0']) || name == ".." {
            return Err(format!("invalid sidecar filename: {name}"));
        }
        std::fs::write(sidecar_dir.join(name), bytes).map_err(|e| format!("write {name}: {e}"))?;
    }
    Ok(())
}

fn summarize_failure(raw: &str) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !(l.starts_with("Xray ") && l.contains("Xray, Penetrates Everything"))
                && !l.eq_ignore_ascii_case("A unified platform for anti-censorship.")
                && !l.contains("[Info] infra/conf/serial: Reading config:")
        })
        .collect();
    let errs: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("failed to start")
                || low.contains("error")
                || low.contains("fatal")
                || low.contains("panic")
        })
        .collect();
    let chosen: Vec<&str> = if !errs.is_empty() {
        errs
    } else if lines.len() > 4 {
        lines[lines.len() - 4..].to_vec()
    } else {
        lines
    };
    if chosen.is_empty() { raw.trim().to_string() } else { chosen.join("\n") }
}

impl RunningSidecar {
    pub(crate) fn start(
        profile: &Profile,
        kind: SidecarKind,
        engine_dir: &Path,
        run_dir: &Path,
        job: &Job,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        let sidecar_dir = run_dir.join("sidecar");
        let impl_box: Box<dyn Sidecar> = match kind {
            SidecarKind::Xray => Box::new(XraySidecar),
            SidecarKind::Tor => Box::new(TorSidecar),
            SidecarKind::Psiphon => Box::new(PsiphonSidecar),
            SidecarKind::AmneziaWg => Box::new(AmneziaWgSidecar),
            SidecarKind::OpenConnect => Box::new(OpenConnectSidecar),
        };
        let spec = impl_box.build_config(profile, engine_dir, &sidecar_dir)?;
        Self::launch(spec, sidecar_dir, BTreeMap::new(), job, cancel)
    }

    /// One Xray process serving every profile in `profiles` on its own port. Profiles whose config
    /// Xray refuses are left out; see [`RunningSidecar::members`].
    pub(crate) fn start_xray_hub(
        profiles: &[(&str, &Profile)],
        engine_dir: &Path,
        run_dir: &Path,
        job: &Job,
        cancel: &AtomicBool,
        // A server test rather than a connection: go around our TUN.
        probe: bool,
    ) -> Result<Self, String> {
        let pins = EnginePins::embedded();
        let want = pins.get("xray", "exe_sha256").ok_or("xray exe_sha256 pin missing")?;
        let exe_path = engine_dir.join("xray.exe");
        let lock = open_verified_exe_with(&exe_path, want, "xray.exe")?;
        let (username, password) = random_socks_creds()?;
        // Held together so the ports differ, then freed for Xray.
        let listeners = profiles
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

        let check_dir = run_dir.join("sidecar-check");
        let config = |members: &[(&Profile, u16)]| build_xray_hub_config(members, &username, &password);
        let mut members: Vec<(&str, &Profile, u16)> =
            profiles.iter().zip(ports).map(|(&(id, p), port)| (id, p, port)).collect();
        let all: Vec<(&Profile, u16)> = members.iter().map(|&(_, p, port)| (p, port)).collect();
        // One check for the usual case; one per profile only to find the refused ones.
        if !config(&all).is_ok_and(|files| xray_accepts(&exe_path, &files, &check_dir, job)) {
            members.retain(|&(id, p, port)| {
                let ok = !cancel.load(Ordering::SeqCst)
                    && config(&[(p, port)]).is_ok_and(|files| xray_accepts(&exe_path, &files, &check_dir, job));
                if !ok {
                    crate::log_warn!("xray rejected the config of server {id}; leaving it out");
                }
                ok
            });
        }
        let Some(&(_, _, first_port)) = members.first() else {
            return Err("xray rejected every server config".into());
        };
        let mut files = config(&members.iter().map(|&(_, p, port)| (p, port)).collect::<Vec<_>>())
            .map_err(|e| e.to_string())?;
        let mut permit = None;
        if probe {
            crate::bypass::pin_xray_files(&mut files)?;
            if crate::bypass::tunnel_up() && crate::killswitch::KillSwitch::is_enabled() {
                permit = crate::killswitch::KillSwitch::permit_temporarily(&exe_path, None).ok();
            }
        }
        let endpoint = |port| SidecarEndpoint {
            port,
            username: Some(username.clone()),
            password: Some(password.clone()),
            udp: true,
        };
        let endpoints = members.iter().map(|&(id, _, port)| (id.to_string(), endpoint(port))).collect();
        let sidecar_dir = run_dir.join("sidecar");
        let cfg_path = sidecar_dir.join("xray.json");
        let spec = SidecarSpec {
            label: "xray",
            exe_path: exe_path.clone(),
            args: vec![OsString::from("run"), OsString::from("-c"), cfg_path.into_os_string()],
            files,
            endpoint: endpoint(first_port),
            binary_paths: vec![exe_path],
            locks: vec![lock],
            readiness: Readiness::TcpConnect,
            timeout: Duration::from_secs(15),
            stdin_secret: None,
        };
        let mut running = Self::launch(spec, sidecar_dir, endpoints, job, cancel)?;
        running._permit = permit;
        Ok(running)
    }

    fn launch(
        spec: SidecarSpec,
        sidecar_dir: PathBuf,
        members: BTreeMap<String, SidecarEndpoint>,
        job: &Job,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        write_sidecar_files(&sidecar_dir, &spec.files)?;
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let stdin = spec.stdin_secret.as_deref();
        let child = launch_process(&spec.exe_path, &spec.args, &sidecar_dir, job, spec.label, stdin, &lines)?;

        let running = Self {
            child: Mutex::new(child),
            _locks: spec.locks,
            _permit: None,
            endpoint: spec.endpoint,
            binary_paths: spec.binary_paths,
            lines,
            command: (spec.exe_path, spec.args, sidecar_dir),
            members,
        };

        let deadline = Instant::now() + spec.timeout;
        loop {
            if cancel.load(Ordering::SeqCst) {
                running.stop();
                return Err("connection cancelled".into());
            }
            if let Ok(Some(status)) = running.try_wait() {
                std::thread::sleep(Duration::from_millis(50));
                let detail = summarize_failure(&running.output());
                return Err(format!("{} exited early ({status}):\n{detail}", spec.label));
            }
            if is_ready(spec.readiness, running.endpoint.port, &running.lines) {
                return Ok(running);
            }
            if Instant::now() > deadline {
                let detail = summarize_failure(&running.output());
                running.stop();
                return Err(format!(
                    "{} did not become ready within {}s:\n{detail}",
                    spec.label,
                    spec.timeout.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn members(&self) -> &BTreeMap<String, SidecarEndpoint> {
        &self.members
    }

    /// Starts an exited shared Xray again on the same ports, unless `stopped` is set.
    pub(crate) fn respawn(&self, job: &Job, stopped: &AtomicBool) -> Result<(), String> {
        let mut child = self.child.lock().unwrap();
        // Checked under the lock `stop()` takes, so a stop cannot interleave.
        if !stopped.load(Ordering::SeqCst) {
            let (exe, args, dir) = &self.command;
            *child = launch_process(exe, args, dir, job, "xray", None, &self.lines)?;
        }
        Ok(())
    }

    pub fn endpoint(&self) -> SidecarEndpoint {
        self.endpoint.clone()
    }

    pub fn binary_paths_strings(&self) -> Vec<String> {
        self.binary_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }

    pub fn try_wait(&self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.lock().unwrap().try_wait()
    }

    pub fn output(&self) -> String {
        self.lines.lock().unwrap().iter().cloned().collect::<Vec<_>>().join("\n")
    }

    pub fn stop(&self) {
        let mut c = self.child.lock().unwrap();
        let _ = c.kill();
        let _ = c.wait();
    }
}

impl Drop for RunningSidecar {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_include_xray_and_tor_and_lyrebird() {
        let pins = EnginePins::embedded();
        assert_eq!(pins.get("xray", "exe_sha256").map(str::len), Some(64));
        assert_eq!(pins.get("tor", "exe_sha256").map(str::len), Some(64));
        assert_eq!(pins.get("tor", "lyrebird_sha256").map(str::len), Some(64));
        assert_eq!(pins.get("xsecure-awg", "exe_sha256").map(str::len), Some(64));
        assert_eq!(pins.get("psiphon-tunnel-core", "exe_sha256").map(str::len), Some(64));
        assert!(pins.get("openconnect", "exe_sha256").is_none());
    }

    #[test]
    fn sidecar_binary_paths_for_tor_variants() {
        let dir = Path::new(r"C:\engines");
        let direct = xsecure_core::parse_link("tor://direct#t").unwrap();
        assert_eq!(sidecar_binary_paths(SidecarKind::Tor, &direct, dir), vec![dir.join("tor.exe")]);

        let bridged =
            xsecure_core::parse_link("tor://bridges?transport=obfs4&bridge=obfs4%201.2.3.4%3A443#t").unwrap();
        assert_eq!(
            sidecar_binary_paths(SidecarKind::Tor, &bridged, dir),
            vec![dir.join("tor.exe"), dir.join("lyrebird.exe")]
        );
    }

    #[test]
    fn missing_sidecar_binaries_fail_gracefully() {
        let tmp = std::env::temp_dir().join(format!("xsecure-sidecar-missing-{}", crate::store::new_id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let job = crate::supervisor::new_job().unwrap();
        let cancel = AtomicBool::new(false);

        let xray = xsecure_core::parse_link(
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=xhttp#x",
        )
        .unwrap();
        let err = RunningSidecar::start(&xray, SidecarKind::Xray, &tmp, &tmp, &job, &cancel)
            .err()
            .expect("missing xray.exe must fail");
        assert!(err.contains("xray.exe"), "{err}");

        let psiphon = xsecure_core::parse_link("psiphon://US#p").unwrap();
        let err = RunningSidecar::start(&psiphon, SidecarKind::Psiphon, &tmp, &tmp, &job, &cancel)
            .err()
            .expect("missing psiphon-tunnel-core.exe must fail");
        assert!(err.contains("psiphon-tunnel-core.exe"), "{err}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn psiphon_notice_parser_requires_nonzero_tunnels() {
        assert!(!psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":0}}"#));
        assert!(psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":1}}"#));
        assert!(psiphon_notice_ready("Tunnel established"));
    }

    #[test]
    fn sidecar_binary_paths_for_amneziawg_and_openconnect() {
        let dir = Path::new(r"C:\engines");
        let awg = xsecure_core::parse_link(
            "awg://bmV3c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY=@vpn.example.com:51820?pk=cGVlcnB1YmxpY2tleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2&addr=10.8.0.2/32&jc=4&jmin=40&jmax=70#AWG",
        )
        .unwrap();
        assert_eq!(sidecar_binary_paths(SidecarKind::AmneziaWg, &awg, dir), vec![dir.join("xsecure-awg.exe")]);

        let oc = xsecure_core::parse_link("openconnect://user:SECRET@vpn.example.com:443?protocol=gp#Corp").unwrap();
        assert_eq!(
            sidecar_binary_paths(SidecarKind::OpenConnect, &oc, dir),
            vec![dir.join("openconnect.exe"), dir.join("tunsocks.exe")]
        );
    }

    #[test]
    fn unpinned_m3a_sidecars_fail_without_launching() {
        let pins = EnginePins::embedded();
        assert_eq!(pins.get("xsecure-awg", "exe_sha256").map(str::len), Some(64));
        assert!(pins.get("openconnect", "exe_sha256").is_none());
        assert!(pins.get("openconnect", "tunsocks_sha256").is_none());

        let tmp = std::env::temp_dir().join(format!("xsecure-m3a-unpinned-{}", crate::store::new_id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let job = crate::supervisor::new_job().unwrap();
        let cancel = AtomicBool::new(false);

        let awg = xsecure_core::parse_link(
            "awg://bmV3c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY=@vpn.example.com:51820?pk=cGVlcnB1YmxpY2tleTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2&addr=10.8.0.2/32#AWG",
        )
        .unwrap();
        let err = RunningSidecar::start(&awg, SidecarKind::AmneziaWg, &tmp, &tmp, &job, &cancel)
            .err()
            .expect("missing xsecure-awg.exe must fail");
        assert!(err.contains("xsecure-awg.exe"), "{err}");

        let oc = xsecure_core::parse_link("openconnect://user:SECRET@vpn.example.com:443?protocol=gp#Corp").unwrap();
        let err = RunningSidecar::start(&oc, SidecarKind::OpenConnect, &tmp, &tmp, &job, &cancel)
            .err()
            .expect("unpinned openconnect must fail");
        assert!(err.contains("not bundled or pinned"), "{err}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn openconnect_args_and_config_never_contain_password() {
        let oc = xsecure_core::parse_link(
            "openconnect://alice:SUPER_SECRET_PW@vpn.example.com:443?protocol=gp&authgroup=staff#Corp",
        )
        .unwrap();
        let endpoint = openconnect_endpoint(&oc).unwrap();
        assert_eq!(endpoint, "vpn.example.com:443");

        let args = openconnect_args(
            Path::new(r"C:\run\sidecar\openconnect.conf"),
            Path::new(r"C:\engines\tunsocks.exe"),
            45678,
            &endpoint,
        );
        let joined: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(!joined.iter().any(|a| a.contains("SUPER_SECRET_PW")), "{joined:?}");
        assert!(joined.iter().any(|a| a.contains("tunsocks.exe") && a.contains("127.0.0.1:45678")));

        let files = build_openconnect_config(&oc).unwrap();
        let conf = String::from_utf8(files.files[0].1.clone()).unwrap();
        assert!(!conf.contains("SUPER_SECRET_PW"), "{conf}");
        assert!(conf.contains("passwd-on-stdin"), "{conf}");
        assert_eq!(openconnect_stdin_secret(&oc), Some("SUPER_SECRET_PW"));
    }

    #[test]
    fn summarize_failure_drops_xray_boilerplate() {
        let raw = "\
Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 windows/amd64)
A unified platform for anti-censorship.
2026/12/18 21:37:22 [Info] infra/conf/serial: Reading config: &{Name:C:\\ProgramData\\xsecure\\run\\sidecar\\xray.json Format:json}
Failed to start: main: failed to load config files: [C:\\ProgramData\\xsecure\\run\\sidecar\\xray.json] > infra/conf: failed to build outbound config with tag proxy > infra/conf: vless without TLS or other encryption is prohibited unless the server address is a private IP or domain";
        let sum = summarize_failure(raw);
        assert!(!sum.contains("Penetrates Everything"));
        assert!(!sum.contains("Reading config"));
        assert!(sum.contains("vless without TLS or other encryption is prohibited"));
    }
}
