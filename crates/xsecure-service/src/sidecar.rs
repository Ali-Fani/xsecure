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
    Profile, Protocol, SidecarEndpoint, SidecarFiles, SidecarKind, build_awg_config,
    build_psiphon_config, build_tor_config, build_xray_config,
};

use xsecure_core::sidecar::xray::build_xray_chain_hub_config;

use crate::supervisor::{EnginePins, Job, RunFolder, free_port, hex, spawn_in_job, strip_ansi};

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
}

pub trait Sidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String>;
    fn ready(&self) -> Readiness;
}

pub struct XraySidecar;
pub struct TorSidecar;
pub struct PsiphonSidecar;
pub struct AmneziaWgSidecar;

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

/// Psiphon network values, supplied by whoever builds or installs the app; never stored in the repo.
const PSIPHON_NETWORK_FILE: &str = "psiphon-network.json";

fn is_conjure_bridge(line: &str) -> bool {
    let mut words = line.split_whitespace();
    match words.next() {
        Some("Bridge" | "bridge") => words.next() == Some("conjure"),
        first => first == Some("conjure"),
    }
}

fn tor_needs_lyrebird(profile: &Profile) -> bool {
    matches!(
        &profile.protocol,
        Protocol::Tor { bridges, transport }
            if bridges.iter().any(|b| !is_conjure_bridge(b))
                || (bridges.is_empty() && transport.as_deref().is_some_and(|t| !t.trim().is_empty()))
    )
}

fn tor_needs_conjure(profile: &Profile) -> bool {
    matches!(&profile.protocol, Protocol::Tor { bridges, .. } if bridges.iter().any(|b| is_conjure_bridge(b)))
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
            if tor_needs_conjure(profile) {
                paths.push(engine_dir.join("conjure-client.exe"));
            }
            paths
        }
        SidecarKind::Psiphon => vec![engine_dir.join("psiphon-tunnel-core.exe")],
        SidecarKind::AmneziaWg => vec![engine_dir.join("xsecure-awg.exe")],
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

        let conjure_path = if tor_needs_conjure(profile) {
            let want = pins.get("tor", "conjure-client_sha256").ok_or("tor conjure-client_sha256 pin missing")?;
            let exe = engine_dir.join("conjure-client.exe");
            locks.push(open_verified_exe_with(&exe, want, "conjure-client.exe")?);
            let s = exe.to_string_lossy().into_owned();
            binary_paths.push(exe);
            Some(s)
        } else {
            None
        };

        let port = free_port()?;
        let data_dir = sidecar_dir.join("data");
        let files = build_tor_config(
            profile,
            port,
            &data_dir.to_string_lossy(),
            lyrebird_path.as_deref(),
            conjure_path.as_deref(),
        )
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

        let network = std::fs::read(engine_dir.join(PSIPHON_NETWORK_FILE)).map_err(|_| {
            format!("Psiphon is not set up: {PSIPHON_NETWORK_FILE} is missing from the engine folder")
        })?;

        let port = free_port()?;
        let data_dir = sidecar_dir.join("data");
        let files = build_psiphon_config(profile, port, &data_dir.to_string_lossy(), &network).map_err(|e| e.to_string())?;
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
    /// Holds the config with the credentials; removed as soon as the process is stopped.
    folder: Mutex<Option<RunFolder>>,
}

fn launch_process(
    exe: &Path,
    args: &[OsString],
    dir: &Path,
    job: &Job,
    label: &str,
    lines: &Arc<Mutex<VecDeque<String>>>,
) -> Result<Child, String> {
    let mut cmd = Command::new(exe);
    cmd.args(args).current_dir(dir);
    let mut child = spawn_in_job(&mut cmd, job, label)?;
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
        launch_process(exe, &args, dir, job, "xray", &lines).ok().is_some_and(|mut child| {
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
        let folder = RunFolder::create(run_dir, "sidecar")?;
        let impl_box: Box<dyn Sidecar> = match kind {
            SidecarKind::Xray => Box::new(XraySidecar),
            SidecarKind::Tor => Box::new(TorSidecar),
            SidecarKind::Psiphon => Box::new(PsiphonSidecar),
            SidecarKind::AmneziaWg => Box::new(AmneziaWgSidecar),
        };
        let spec = impl_box.build_config(profile, engine_dir, folder.path())?;
        Self::launch(spec, folder, BTreeMap::new(), job, cancel)
    }

    /// One Xray process serving every profile in `profiles` on its own port. Profiles whose config
    /// Xray refuses are left out; see [`RunningSidecar::members`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_xray_hub(
        profiles: &[(&str, &Profile, bool)],
        bridge: Option<&SidecarEndpoint>,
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

        let folder = RunFolder::create(run_dir, "sidecar")?;
        let check_dir = folder.path().join("check");
        let config = |members: &[(&Profile, u16, bool)]| build_xray_chain_hub_config(members, &username, &password, bridge);
        let mut members: Vec<(&str, &Profile, u16, bool)> =
            profiles.iter().zip(ports).map(|(&(id, p, chained), port)| (id, p, port, chained)).collect();
        let all: Vec<_> = members.iter().map(|&(_, p, port, chained)| (p, port, chained)).collect();
        // One check for the usual case; one per profile only to find the refused ones.
        if !config(&all).is_ok_and(|files| xray_accepts(&exe_path, &files, &check_dir, job)) {
            members.retain(|&(id, p, port, chained)| {
                let ok = !cancel.load(Ordering::SeqCst)
                    && config(&[(p, port, chained)]).is_ok_and(|files| xray_accepts(&exe_path, &files, &check_dir, job));
                if !ok {
                    crate::log_warn!("xray rejected the config of server {id}; leaving it out");
                }
                ok
            });
        }
        let Some(&(_, _, first_port, _)) = members.first() else {
            return Err("xray rejected every server config".into());
        };
        let mut files = config(&members.iter().map(|&(_, p, port, chained)| (p, port, chained)).collect::<Vec<_>>())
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
        let endpoints = members.iter().map(|&(id, _, port, _)| (id.to_string(), endpoint(port))).collect();
        let cfg_path = folder.path().join("xray.json");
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
        };
        let mut running = Self::launch(spec, folder, endpoints, job, cancel)?;
        running._permit = permit;
        Ok(running)
    }

    fn launch(
        spec: SidecarSpec,
        folder: RunFolder,
        members: BTreeMap<String, SidecarEndpoint>,
        job: &Job,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        let sidecar_dir = folder.path().to_path_buf();
        write_sidecar_files(&sidecar_dir, &spec.files)?;
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        let child = launch_process(&spec.exe_path, &spec.args, &sidecar_dir, job, spec.label, &lines)?;

        let running = Self {
            child: Mutex::new(child),
            _locks: spec.locks,
            _permit: None,
            endpoint: spec.endpoint,
            binary_paths: spec.binary_paths,
            lines,
            command: (spec.exe_path, spec.args, sidecar_dir),
            members,
            folder: Mutex::new(Some(folder)),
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
            *child = launch_process(exe, args, dir, job, "xray", &self.lines)?;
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
        drop(self.folder.lock().unwrap().take());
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

        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0, "a failed start leaves nothing");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Success, failure and cancel, with a stand-in helper so no engine is needed.
    #[test]
    fn every_way_a_sidecar_ends_removes_its_folder() {
        let run = std::env::temp_dir().join(format!("xsecure-sidecar-folder-{}", crate::store::new_id()));
        let job = crate::supervisor::new_job().unwrap();
        let ping = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\ping.exe");
        let start = |count: &str, port: u16, cancel: bool| {
            let spec = SidecarSpec {
                label: "test",
                exe_path: ping.clone(),
                args: ["-n", count, "127.0.0.1"].map(OsString::from).to_vec(),
                files: SidecarFiles { files: vec![("awg.json".into(), b"secret".to_vec())] },
                endpoint: SidecarEndpoint { port, username: None, password: None, udp: false },
                binary_paths: vec![],
                locks: vec![],
                readiness: Readiness::TcpConnect,
                timeout: Duration::from_millis(500),
            };
            let folder = RunFolder::create(&run, "sidecar").unwrap();
            RunningSidecar::launch(spec, folder, BTreeMap::new(), &job, &AtomicBool::new(cancel))
        };
        let count = || std::fs::read_dir(&run).unwrap().count();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().port();
        let wait = "30";

        let (first, second) = (start(wait, open, false).unwrap(), start(wait, open, false).unwrap());
        assert_eq!(count(), 2);
        drop(first);
        assert_eq!(count(), 1, "only the dropped sidecar's folder goes");
        second.stop();
        assert_eq!(count(), 0);
        let closed = free_port().unwrap();
        assert!(start("1", closed, false).is_err());
        assert_eq!(count(), 0, "exited early");
        assert!(start(wait, closed, false).is_err());
        assert_eq!(count(), 0, "never ready");
        assert!(start(wait, closed, true).is_err());
        assert_eq!(count(), 0, "cancelled");
        let _ = std::fs::remove_dir_all(&run);
    }

    #[test]
    fn psiphon_notice_parser_requires_nonzero_tunnels() {
        assert!(!psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":0}}"#));
        assert!(psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":1}}"#));
        assert!(psiphon_notice_ready("Tunnel established"));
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
