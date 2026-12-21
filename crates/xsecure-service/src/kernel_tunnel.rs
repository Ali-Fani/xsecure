// SPDX-License-Identifier: GPL-2.0-or-later

//! Kernel tunnel controllers for OpenVPN and Windows RAS IKEv2 (ADR 0001, ADR 0005).
//!
//! Handles process supervision and loopback management interface for OpenVPN (`openvpn.exe`),
//! as well as Windows Remote Access Service (`rasapi32.dll`) phonebook and connection
//! lifecycle management for IKEv2 tunnels.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use xsecure_core::links::{OpenVpnBuildOptions, build_openvpn_config};
use xsecure_core::profile::{IkeV2AuthMethod, Profile, Protocol};
use xsecure_core::SplitTunnel;

use crate::routes::{RouteSession, apply_split_routes};
use crate::sidecar::open_verified_exe_with;
use crate::supervisor::{EnginePins, Job, RunSecretsGuard, new_job, remove_run_secrets, spawn_in_job, strip_ansi};
use crate::{log_info, log_warn};

fn pump_ovpn(src: impl Read + Send + 'static) {
    std::thread::spawn(move || {
        for line in BufReader::new(src).lines().map_while(Result::ok) {
            let clean = strip_ansi(&line);
            if !clean.trim().is_empty() {
                crate::log::write_source(crate::log::Level::Info, "openvpn", format_args!("{clean}"));
            }
        }
    });
}

/// Status of an active or stopped kernel tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelTunnelState {
    Disconnected,
    Connecting,
    Connected { ip: Option<String> },
    Failed(String),
}

/// Controller for OpenVPN kernel tunnels using `openvpn.exe`.
pub struct OpenVpnSession {
    child: Child,
    _job: Job,
    /// Held open with `FILE_SHARE_READ` while running when an `openvpn.exe` pin exists.
    _exe_lock: Option<File>,
    mgmt_port: u16,
    /// Random per-session management password (also written to `pass_path`).
    mgmt_pw: String,
    pass_path: PathBuf,
    config_path: PathBuf,
    run_dir: PathBuf,
    auth_path: Option<PathBuf>,
    route_session: Option<RouteSession>,
    /// What the split routes could not honour, for the connection warning.
    pub route_warning: Option<String>,
    #[allow(dead_code)]
    cancel: Arc<AtomicBool>,
}

/// Connects to the loopback management port and answers its password prompt.
fn mgmt_connect(port: u16, pw: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.write_all(format!("{pw}\n").as_bytes())?;
    Ok(stream)
}

impl OpenVpnSession {
    /// Launches `openvpn.exe` with a sanitized config and loopback management interface.
    pub fn start(
        profile: &Profile,
        split: &SplitTunnel,
        engine_dir: &Path,
        run_dir: &Path,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let exe = engine_dir.join("openvpn.exe");
        if !exe.exists() {
            return Err(format!(
                "openvpn.exe not found in {}; kernel tunnel requires OpenVPN binary",
                engine_dir.display()
            ));
        }

        remove_run_secrets(run_dir);
        let mut secrets = RunSecretsGuard { run_dir, armed: true };

        let exe_lock = match EnginePins::embedded().get("openvpn", "exe_sha256") {
            Some(want) => Some(open_verified_exe_with(&exe, want, "openvpn.exe")?),
            None => {
                log_warn!("openvpn.exe has no exe_sha256 pin in engines/versions.toml; running unverified");
                None
            }
        };

        let job = new_job()?;
        let mgmt_listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to bind OpenVPN management port: {e}"))?;
        let mgmt_port = mgmt_listener
            .local_addr()
            .map_err(|e| e.to_string())?
            .port();
        drop(mgmt_listener);

        let id = crate::store::new_id();
        let config_path = run_dir.join(format!("openvpn-{id}.ovpn"));
        let mut auth_path = None;

        let mgmt_pw = crate::store::new_id();
        let pass_path = run_dir.join(format!("openvpn-mgmt-{id}.pw"));
        fs::write(&pass_path, format!("{mgmt_pw}\n"))
            .map_err(|e| format!("failed to write OpenVPN management password file: {e}"))?;

        let (username, password) = match &profile.protocol {
            Protocol::OpenVpn { username, password, .. } => (username.clone(), password.clone()),
            _ => (None, None),
        };

        if username.is_some() || password.is_some() {
            let ap = run_dir.join(format!("openvpn-auth-{id}.txt"));
            let user_str = username.unwrap_or_default();
            let pass_str = password.unwrap_or_default();
            fs::write(&ap, format!("{user_str}\n{pass_str}\n"))
                .map_err(|e| format!("failed to write OpenVPN auth file: {e}"))?;
            auth_path = Some(ap);
        }

        let build_opts = OpenVpnBuildOptions {
            management_port: Some(mgmt_port),
            management_pass_file: Some(pass_path.to_string_lossy().into_owned()),
            auth_user_pass_file: auth_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            prefer_dco: true,
            windows_driver: None,
            route_noexec: split.mode != xsecure_core::SplitMode::Off,
            route_nopull: false,
        };

        let conf_content = build_openvpn_config(profile, &build_opts)
            .map_err(|e| format!("failed to build OpenVPN config: {e}"))?;
        fs::write(&config_path, conf_content)
            .map_err(|e| format!("failed to write OpenVPN config to {}: {e}", config_path.display()))?;

        let mut cmd = Command::new(&exe);
        cmd.arg("--config").arg(&config_path);
        cmd.current_dir(run_dir);

        let mut child = spawn_in_job(&mut cmd, &job, "openvpn")?;
        if let Some(out) = child.stdout.take() {
            pump_ovpn(out);
        }
        if let Some(err) = child.stderr.take() {
            pump_ovpn(err);
        }

        let mut session = Self {
            child,
            _job: job,
            _exe_lock: exe_lock,
            mgmt_port,
            mgmt_pw,
            pass_path,
            config_path,
            run_dir: run_dir.to_path_buf(),
            auth_path,
            route_session: None,
            route_warning: None,
            cancel: cancel.clone(),
        };

        // Connect to management interface and release hold
        match session.wait_and_release_hold(Duration::from_secs(5)) {
            Ok(()) => log_info!("OpenVPN management hold released on port {mgmt_port}"),
            Err(e) => {
                session.stop();
                return Err(format!("OpenVPN management interface startup failed: {e}"));
            }
        }

        // Wait for connection or exit
        let status = match session.wait_connected(Duration::from_secs(15)) {
            Ok(st) => st,
            Err(e) => {
                session.stop();
                return Err(e);
            }
        };
        log_info!("OpenVPN tunnel connected: {status:?}");

        // If split tunneling is active, apply route surgery
        if split.mode != xsecure_core::SplitMode::Off {
            let if_index = session.find_tun_if_index().unwrap_or(0);
            if if_index > 0 {
                let (routes, warn) = apply_split_routes(if_index, split)?;
                if let Some(w) = &warn {
                    log_warn!("split routes: {w}");
                }
                session.route_warning = warn;
                session.route_session = Some(routes);
            }
        }

        secrets.armed = false;
        Ok(session)
    }

    fn wait_and_release_hold(&mut self, timeout: Duration) -> Result<(), String> {
        let start = Instant::now();

        while start.elapsed() < timeout {
            if self.cancel.load(Ordering::SeqCst) {
                return Err("connection cancelled".into());
            }
            if let Ok(mut stream) = mgmt_connect(self.mgmt_port, &self.mgmt_pw, Duration::from_millis(200)) {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                // Read greeting until >HOLD:
                let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 || line.contains(">HOLD:Waiting for hold release") {
                        break;
                    }
                    line.clear();
                }
                stream
                    .write_all(b"hold release\n")
                    .map_err(|e| format!("failed to write hold release: {e}"))?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(format!("timed out waiting for management port {}", self.mgmt_port))
    }

    /// Queries the OpenVPN management interface for connection state.
    pub fn query_state(&self) -> Result<KernelTunnelState, String> {
        let mut stream = mgmt_connect(self.mgmt_port, &self.mgmt_pw, Duration::from_millis(500))
            .map_err(|e| format!("management connect error: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
        stream
            .write_all(b"state\n")
            .map_err(|e| format!("management write error: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 || line.starts_with("END") {
                break;
            }
            // Format: <timestamp>,<state>,<desc>,<local_ip>,<remote_ip>,...
            let parts: Vec<&str> = line.trim().split(',').collect();
            if parts.len() >= 2 {
                let st = parts[1];
                if st == "CONNECTED" {
                    let local_ip = parts.get(3).copied().filter(|s| !s.is_empty()).map(str::to_string);
                    return Ok(KernelTunnelState::Connected { ip: local_ip });
                } else if st == "WAIT" || st == "AUTH" || st == "GET_CONFIG" || st == "ASSIGN_IP" {
                    return Ok(KernelTunnelState::Connecting);
                } else if st == "EXITING" {
                    return Ok(KernelTunnelState::Disconnected);
                }
            }
            line.clear();
        }
        Ok(KernelTunnelState::Connecting)
    }

    fn wait_connected(&mut self, timeout: Duration) -> Result<KernelTunnelState, String> {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if self.cancel.load(Ordering::SeqCst) {
                return Err("connection cancelled".into());
            }
            if self.has_exited() {
                return Err("openvpn.exe exited before connecting".into());
            }
            if let Ok(st) = self.query_state() {
                match st {
                    KernelTunnelState::Connected { .. } => return Ok(st),
                    KernelTunnelState::Disconnected => {
                        return Err("OpenVPN disconnected during handshake".into());
                    }
                    KernelTunnelState::Failed(msg) => return Err(msg),
                    KernelTunnelState::Connecting => {}
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(format!("OpenVPN tunnel did not connect within {}s", timeout.as_secs()))
    }

    fn find_tun_if_index(&self) -> Option<u32> {
        crate::netif::luid_by_alias("OpenVPN")
            .or_else(crate::netif::tun_luid)
            .and_then(crate::netif::if_index_from_luid)
    }

    /// Non-blocking: true once the `openvpn.exe` child has exited on its own.
    pub fn has_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    pub fn stop(&mut self) {
        log_info!("stopping OpenVPN kernel tunnel");
        if let Some(mut routes) = self.route_session.take() {
            routes.rollback();
        }

        // Try gentle shutdown via management interface signal SIGTERM
        if let Ok(mut stream) = mgmt_connect(self.mgmt_port, &self.mgmt_pw, Duration::from_millis(200)) {
            let _ = stream.write_all(b"signal SIGTERM\n");
            let _ = stream.flush();
        }

        let _ = self.child.kill();
        let _ = self.child.wait();

        if let Some(ref auth) = self.auth_path {
            let _ = fs::remove_file(auth);
        }
        let _ = fs::remove_file(&self.pass_path);
        let _ = fs::remove_file(&self.config_path);
        remove_run_secrets(&self.run_dir);
    }
}

impl Drop for OpenVpnSession {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// Windows RAS IKEv2 Controller
// ---------------------------------------------------------------------------

#[allow(non_snake_case, dead_code)]
#[repr(C, packed(4))]
pub struct RASDIALPARAMSW {
    pub dwSize: u32,
    pub szEntryName: [u16; 257],
    pub szPhoneNumber: [u16; 129],
    pub szCallbackNumber: [u16; 129],
    pub szUserName: [u16; 257],
    pub szPassword: [u16; 257],
    pub szDomain: [u16; 16],
    pub dwSubEntry: u32,
    pub dwCallbackId: usize,
}

#[allow(non_snake_case, dead_code)]
#[repr(C, packed(4))]
pub struct RASCONNSTATUSW {
    pub dwSize: u32,
    pub rasconnstate: u32,
    pub dwError: u32,
    pub szDeviceType: [u16; 17],
    pub szDeviceName: [u16; 129],
    pub szPhoneNumber: [u16; 129],
}

#[allow(non_upper_case_globals, dead_code)]
pub const RASCS_Connected: u32 = 0x2000;
#[allow(non_upper_case_globals, dead_code)]
pub const RASCS_Disconnected: u32 = 0x2001;

#[cfg(windows)]
#[link(name = "rasapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RasDialW(
        lpRasDialExtensions: *const std::ffi::c_void,
        lpszPhonebook: *const u16,
        lpRasDialParams: *const RASDIALPARAMSW,
        dwNotifierType: u32,
        lpvNotifier: *const std::ffi::c_void,
        lphRasConn: *mut usize,
    ) -> u32;

    fn RasHangUpW(hrasconn: usize) -> u32;

    fn RasDeleteEntryW(
        lpszPhonebook: *const u16,
        lpszEntry: *const u16,
    ) -> u32;

    fn RasGetConnectStatusW(
        hrasconn: usize,
        lprasconnstatus: *mut RASCONNSTATUSW,
    ) -> u32;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn copy_to_wide_buf(dest: &mut [u16], src: &str) {
    if dest.is_empty() {
        return;
    }
    let max = dest.len() - 1;
    let mut written = 0;
    for (d, s) in dest[..max].iter_mut().zip(src.encode_utf16()) {
        *d = s;
        written += 1;
    }
    dest[written] = 0;
}

/// Controller for Windows RAS IKEv2 connections.
pub struct IkeV2Session {
    entry_name: String,
    pbk_path: PathBuf,
    hrasconn: usize,
    route_session: Option<RouteSession>,
    /// What the split routes could not honour, for the connection warning.
    pub route_warning: Option<String>,
    #[allow(dead_code)]
    cancel: Arc<AtomicBool>,
}

impl IkeV2Session {
    /// Configures a per-session phonebook in `run_dir` and dials the IKEv2 connection.
    pub fn start(
        profile: &Profile,
        split: &SplitTunnel,
        run_dir: &Path,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let (username, password, remote_id, auth_method) = match &profile.protocol {
            Protocol::IkeV2 { username, password, remote_id, auth_method, .. } => {
                (username.clone(), password.clone(), remote_id.clone(), *auth_method)
            }
            _ => return Err("expected IKEv2 profile".into()),
        };

        let id = crate::store::new_id();
        let entry_name = format!("xsecure-ikev2-{id}");
        let pbk_path = run_dir.join(format!("{entry_name}.pbk"));

        // Generate per-session .pbk INI phonebook
        let pbk_content = generate_ikev2_pbk(
            &entry_name,
            &profile.server,
            remote_id.as_deref(),
            auth_method,
            split.mode == xsecure_core::SplitMode::Off,
        )?;
        fs::write(&pbk_path, pbk_content)
            .map_err(|e| format!("failed to write IKEv2 phonebook {}: {e}", pbk_path.display()))?;

        let mut dial_params: RASDIALPARAMSW = unsafe { std::mem::zeroed() };
        dial_params.dwSize = std::mem::size_of::<RASDIALPARAMSW>() as u32;
        let mut entry_buf = [0u16; 257];
        let mut phone_buf = [0u16; 129];
        let mut user_buf = [0u16; 257];
        let mut pass_buf = [0u16; 257];
        copy_to_wide_buf(&mut entry_buf, &entry_name);
        copy_to_wide_buf(&mut phone_buf, &profile.server);
        if let Some(ref u) = username {
            copy_to_wide_buf(&mut user_buf, u);
        }
        if let Some(ref p) = password {
            copy_to_wide_buf(&mut pass_buf, p);
        }
        dial_params.szEntryName = entry_buf;
        dial_params.szPhoneNumber = phone_buf;
        dial_params.szUserName = user_buf;
        dial_params.szPassword = pass_buf;

        let pbk_wide = to_wide_null(&pbk_path.to_string_lossy());
        let mut hrasconn: usize = 0;

        #[cfg(windows)]
        let ret = unsafe {
            RasDialW(
                std::ptr::null(),
                pbk_wide.as_ptr(),
                &dial_params,
                0,
                std::ptr::null(),
                &mut hrasconn,
            )
        };
        #[cfg(not(windows))]
        let ret = 0u32;

        if ret != 0 {
            #[cfg(windows)]
            if hrasconn != 0 {
                unsafe { RasHangUpW(hrasconn) };
            }
            let _ = fs::remove_file(&pbk_path);
            return Err(format!("RasDial failed for IKEv2 connection: Windows error {ret}"));
        }

        let mut session = Self {
            entry_name,
            pbk_path,
            hrasconn,
            route_session: None,
            route_warning: None,
            cancel,
        };

        // If split tunneling is active, apply routes
        if split.mode != xsecure_core::SplitMode::Off {
            let if_index = session.find_ikev2_if_index().unwrap_or(0);
            if if_index > 0 {
                let (routes, warn) = apply_split_routes(if_index, split)?;
                if let Some(w) = &warn {
                    log_warn!("split routes: {w}");
                }
                session.route_warning = warn;
                session.route_session = Some(routes);
            }
        }

        Ok(session)
    }

    /// Queries the active connection status via `RasGetConnectStatusW`.
    pub fn query_status(&self) -> Result<KernelTunnelState, String> {
        #[cfg(windows)]
        unsafe {
            if self.hrasconn == 0 {
                return Ok(KernelTunnelState::Disconnected);
            }
            let mut status: RASCONNSTATUSW = std::mem::zeroed();
            status.dwSize = std::mem::size_of::<RASCONNSTATUSW>() as u32;
            let ret = RasGetConnectStatusW(self.hrasconn, &mut status);
            if ret != 0 {
                return Err(format!("RasGetConnectStatusW error {ret}"));
            }
            if status.rasconnstate == RASCS_Connected {
                Ok(KernelTunnelState::Connected { ip: None })
            } else if status.rasconnstate == RASCS_Disconnected {
                Ok(KernelTunnelState::Disconnected)
            } else {
                Ok(KernelTunnelState::Connecting)
            }
        }
        #[cfg(not(windows))]
        Ok(KernelTunnelState::Connected { ip: None })
    }

    fn find_ikev2_if_index(&self) -> Option<u32> {
        crate::netif::luid_by_alias(&self.entry_name)
            .or_else(|| crate::netif::luid_by_alias("WAN Miniport (IKEv2)"))
            .and_then(crate::netif::if_index_from_luid)
    }

    pub fn stop(&mut self) {
        log_info!("stopping IKEv2 kernel tunnel {}", self.entry_name);
        if let Some(mut routes) = self.route_session.take() {
            routes.rollback();
        }

        #[cfg(windows)]
        unsafe {
            if self.hrasconn != 0 {
                let _ = RasHangUpW(self.hrasconn);
                self.hrasconn = 0;
            }
            let pbk_wide = to_wide_null(&self.pbk_path.to_string_lossy());
            let entry_wide = to_wide_null(&self.entry_name);
            let _ = RasDeleteEntryW(pbk_wide.as_ptr(), entry_wide.as_ptr());
        }

        let _ = fs::remove_file(&self.pbk_path);
    }
}

impl Drop for IkeV2Session {
    fn drop(&mut self) {
        self.stop();
    }
}

fn ensure_single_line_pbk(s: &str, field: &str) -> Result<(), String> {
    if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(format!("invalid control characters in IKEv2 {field}"));
    }
    Ok(())
}

/// Generates the standard Windows RAS phonebook (`.pbk`) content for an IKEv2 connection.
pub fn generate_ikev2_pbk(
    entry_name: &str,
    server: &str,
    remote_id: Option<&str>,
    auth_method: IkeV2AuthMethod,
    default_gateway: bool,
) -> Result<String, String> {
    ensure_single_line_pbk(entry_name, "entry name")?;
    ensure_single_line_pbk(server, "server")?;
    if let Some(id) = remote_id {
        ensure_single_line_pbk(id, "remote_id")?;
    }
    let mut out = String::new();
    out.push_str(&format!("[{entry_name}]\n"));
    out.push_str("Encoding=1\n");
    out.push_str("PBVersion=1\n");
    out.push_str("Type=2\n");
    out.push_str("AutoLogon=0\n");
    out.push_str("DialParamsUID=1\n");
    out.push_str("MEDIA=rastapi\n");
    out.push_str("Port=VPN2-0\n");
    out.push_str("Device=WAN Miniport (IKEv2)\n");
    out.push_str("DEVICE=vpn\n");
    out.push_str(&format!("PhoneNumber={server}\n"));
    out.push_str("VpnStrategy=7\n"); // 7 = IKEv2 only
    out.push_str("DataEncryption=8\n"); // Require encryption

    if default_gateway {
        out.push_str("IpPrioritizeRemote=1\n");
        out.push_str("IpInterfaceMetric=1\n");
    } else {
        out.push_str("IpPrioritizeRemote=0\n");
    }

    match auth_method {
        IkeV2AuthMethod::EapMschapv2 => {
            out.push_str("AuthRestrictions=608\n"); // EAP
            out.push_str("AuthType=4\n");
        }
        IkeV2AuthMethod::Mschapv2 => {
            out.push_str("AuthRestrictions=544\n"); // MSCHAPv2
        }
        IkeV2AuthMethod::Psk => {
            out.push_str("AuthRestrictions=512\n");
        }
        IkeV2AuthMethod::Certificate => {
            out.push_str("AuthRestrictions=608\n");
        }
    }

    if let Some(id) = remote_id {
        out.push_str(&format!("NumCustomAuthKey=1\nCustomAuthKey={id}\n"));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xsecure_core::profile::OpenVpnProto;

    #[test]
    fn ikev2_pbk_format_valid() {
        let pbk = generate_ikev2_pbk("TestEntry", "vpn.example.com", Some("server.id"), IkeV2AuthMethod::EapMschapv2, true).unwrap();
        assert!(pbk.contains("[TestEntry]"));
        assert!(pbk.contains("PhoneNumber=vpn.example.com"));
        assert!(pbk.contains("VpnStrategy=7"));
        assert!(pbk.contains("IpPrioritizeRemote=1"));
        assert!(pbk.contains("CustomAuthKey=server.id"));
    }

    #[test]
    fn ikev2_pbk_split_disables_prioritize_remote() {
        let pbk = generate_ikev2_pbk("TestSplit", "vpn.example.com", None, IkeV2AuthMethod::Mschapv2, false).unwrap();
        assert!(pbk.contains("IpPrioritizeRemote=0"));
    }

    #[test]
    fn ikev2_pbk_rejects_ini_newline_injection() {
        assert!(generate_ikev2_pbk("ok", "vpn.example.com\nCustom=1", None, IkeV2AuthMethod::EapMschapv2, true).is_err());
        assert!(generate_ikev2_pbk("ok", "vpn.example.com", Some("id\r\n[Evil]"), IkeV2AuthMethod::EapMschapv2, true).is_err());
    }

    #[test]
    fn ras_structs_match_windows_pack4_sizes() {
        assert_eq!(std::mem::size_of::<RASCONNSTATUSW>(), 564);
        let expected_dial = if cfg!(target_pointer_width = "64") { 2108 } else { 2104 };
        assert_eq!(std::mem::size_of::<RASDIALPARAMSW>(), expected_dial);
    }

    #[test]
    fn missing_openvpn_binary_fails_gracefully() {
        let empty_dir = std::env::temp_dir().join(format!("xsecure-ovpn-test-{}", crate::store::new_id()));
        fs::create_dir_all(&empty_dir).unwrap();

        let profile = Profile {
            name: "test".to_string(),
            server: "1.2.3.4".to_string(),
            port: 1194,
            protocol: Protocol::OpenVpn {
                proto: OpenVpnProto::Udp,
                ovpn_config: "client\ndev tun\nremote 1.2.3.4 1194\n".to_string(),
                username: None,
                password: None,
                prefer_dco: true,
            },
        };

        let split = SplitTunnel {
            mode: xsecure_core::SplitMode::Off,
            apps: vec![],
            ips: vec![],
            domains: vec![],
            geoip: vec![],
            geosite: vec![],
            app_routes: vec![],
            rule_groups: Default::default(),
            groups: vec![],
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let res = OpenVpnSession::start(&profile, &split, &empty_dir, &empty_dir, cancel);
        let err = match res {
            Err(e) => e,
            Ok(_) => panic!("missing openvpn binary must return Err"),
        };
        assert!(err.contains("openvpn.exe not found"), "{err}");

        let _ = fs::remove_dir_all(&empty_dir);
    }
}
