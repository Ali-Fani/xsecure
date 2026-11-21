// SPDX-License-Identifier: GPL-2.0-or-later

//! SOCKS5 sidecar process supervision (Xray-core, Tor + lyrebird, Psiphon); see ADR 0002.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use xsecure_core::{
    Profile, Protocol, SidecarEndpoint, SidecarFiles, SidecarKind, build_psiphon_config, build_tor_config,
    build_xray_config,
};

use crate::supervisor::{EnginePins, Job, free_port, hex, spawn_in_job, strip_ansi};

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
    }
}

impl Sidecar for XraySidecar {
    fn build_config(&self, profile: &Profile, engine_dir: &Path, sidecar_dir: &Path) -> Result<SidecarSpec, String> {
        let pins = EnginePins::embedded();
        let want = pins.get("xray", "exe_sha256").ok_or("xray exe_sha256 pin missing")?;
        let exe_path = engine_dir.join("xray.exe");
        let lock = open_verified_exe_with(&exe_path, want, "xray.exe")?;

        let port = free_port()?;
        let mut ub = [0u8; 16];
        let mut pb = [0u8; 16];
        getrandom::fill(&mut ub).map_err(|e| e.to_string())?;
        getrandom::fill(&mut pb).map_err(|e| e.to_string())?;
        let username = hex(&ub);
        let password = hex(&pb);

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
        })
    }

    fn ready(&self) -> Readiness {
        Readiness::PsiphonTunnel
    }
}

pub struct RunningSidecar {
    child: Mutex<Child>,
    _locks: Vec<File>,
    endpoint: SidecarEndpoint,
    binary_paths: Vec<PathBuf>,
    lines: Arc<Mutex<VecDeque<String>>>,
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
        };
        let spec = impl_box.build_config(profile, engine_dir, &sidecar_dir)?;
        write_sidecar_files(&sidecar_dir, &spec.files)?;

        let mut cmd = Command::new(&spec.exe_path);
        cmd.args(&spec.args).current_dir(&sidecar_dir);
        let mut child = spawn_in_job(&mut cmd, job, spec.label)?;
        let lines = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(out) = child.stdout.take() {
            pump_sidecar(out, lines.clone());
        }
        if let Some(err) = child.stderr.take() {
            pump_sidecar(err, lines.clone());
        }

        let running = Self {
            child: Mutex::new(child),
            _locks: spec.locks,
            endpoint: spec.endpoint,
            binary_paths: spec.binary_paths,
            lines,
        };

        let deadline = Instant::now() + spec.timeout;
        loop {
            if cancel.load(Ordering::SeqCst) {
                running.stop();
                return Err("connection cancelled".into());
            }
            if let Ok(Some(status)) = running.try_wait() {
                std::thread::sleep(Duration::from_millis(50));
                let detail = running.output();
                return Err(format!("{} exited early ({status}):\n{detail}", spec.label));
            }
            if is_ready(spec.readiness, running.endpoint.port, &running.lines) {
                return Ok(running);
            }
            if Instant::now() > deadline {
                let detail = running.output();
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
        assert!(pins.get("psiphon-tunnel-core", "exe_sha256").is_none());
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
            .expect("unpinned psiphon must fail");
        assert!(err.contains("not bundled or pinned"), "{err}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn psiphon_notice_parser_requires_nonzero_tunnels() {
        assert!(!psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":0}}"#));
        assert!(psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":1}}"#));
        assert!(psiphon_notice_ready("Tunnel established"));
    }
}
