// SPDX-License-Identifier: MIT

//! Hybrid daemon lifecycle management.
//!
//! Startup strategy:
//! 1. Probe the privileged service (`\\.\pipe\xsecure`) with SCM trust verification.
//! 2. If absent/stopped and `xsecure-service.exe` exists locally, spawn an unprivileged
//!    `--user-mode` child process bound to a Windows Job Object (`KILL_ON_JOB_CLOSE`)
//!    so the OS cleans it up even on hard UI crash.
//! 3. Support one-click UAC-elevated service install/start/stop/uninstall and safe
//!    in-memory IPC profile migration (never logged or written to disk unencrypted).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use xsecure_client::{
    DEFAULT_SERVICE_NAME, IpcClient, ServiceState, query_service_state, service_exe_candidates,
    user_pipe_path,
};
use xsecure_ipc::{Capabilities, ImportResult, ProfileDetail, ProfileSummary, RuntimeMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonMode {
    Disconnected,
    Privileged,
    UserMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    InstallOrStart,
    Start,
    Stop,
    Uninstall,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceActionResult {
    pub ok: bool,
    pub cancelled_by_user: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub connected: bool,
    pub mode: DaemonMode,
    pub service_state: String,
    pub service_version: Option<String>,
    pub runtime_mode: Option<RuntimeMode>,
    pub capabilities: Option<Capabilities>,
    pub error: Option<String>,
}

impl DaemonSnapshot {
    pub fn disconnected(error: Option<String>) -> Self {
        Self {
            connected: false,
            mode: DaemonMode::Disconnected,
            service_state: service_state_label(query_service_state(DEFAULT_SERVICE_NAME)).into(),
            service_version: None,
            runtime_mode: None,
            capabilities: None,
            error,
        }
    }

    pub fn from_client(client: &IpcClient, mode: DaemonMode) -> Self {
        let hello = client.hello();
        Self {
            connected: true,
            mode,
            service_state: service_state_label(query_service_state(DEFAULT_SERVICE_NAME)).into(),
            service_version: Some(hello.service_version.clone()),
            runtime_mode: Some(hello.runtime_mode),
            capabilities: Some(hello.capabilities.clone()),
            error: None,
        }
    }
}

pub fn service_state_label(state: ServiceState) -> &'static str {
    match state {
        ServiceState::NotInstalled => "not_installed",
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "start_pending",
        ServiceState::StopPending => "stop_pending",
        ServiceState::Running => "running",
        ServiceState::Unknown => "unknown",
    }
}

pub fn find_service_exe() -> Option<std::path::PathBuf> {
    service_exe_candidates().into_iter().next()
}

/// Active `--user-mode` child process owned by the desktop UI.
pub struct UserModeChild {
    child: Child,
    pub pipe_name: String,
    #[cfg(windows)]
    _job: Option<WinJob>,
}

impl UserModeChild {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn stop(mut self) {
        // Closing stdin triggers the service's EOF watchdog; terminate promptly if needed.
        let _ = self.child.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for UserModeChild {
    fn drop(&mut self) {
        let _ = self.child.stdin.take();
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(windows)]
struct WinJob(*mut core::ffi::c_void);

#[cfg(windows)]
impl WinJob {
    fn create_kill_on_close() -> Option<Self> {
        use std::mem::{size_of, zeroed};
        use std::ptr;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        // SAFETY: Anonymous job object with KILL_ON_JOB_CLOSE limit.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
            return None;
        }
        Some(Self(handle))
    }

    fn assign_process(&self, process_handle: std::os::windows::io::RawHandle) -> bool {
        // SAFETY: Both job handle and process handle are valid owned handles.
        unsafe {
            windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                self.0,
                process_handle.cast(),
            ) != 0
        }
    }
}

#[cfg(windows)]
impl Drop for WinJob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Job handle created by CreateJobObjectW; closing kills assigned child.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// Spawns `xsecure-service --user-mode --pipe <pipe>` bound to a kill-on-close Job Object.
pub fn spawn_user_mode() -> Result<UserModeChild, String> {
    let exe = find_service_exe()
        .ok_or_else(|| "xsecure-service executable was not found.".to_string())?;
    let pipe_name = user_pipe_path(std::process::id());

    let mut cmd = Command::new(&exe);
    cmd.args(["--user-mode", "--pipe", &pipe_name])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch user-mode service: {e}"))?;

    #[cfg(windows)]
    let job = {
        use std::os::windows::io::AsRawHandle;
        let j = WinJob::create_kill_on_close();
        if let Some(ref job_obj) = j
            && !job_obj.assign_process(child.as_raw_handle())
        {
            crate::log::warn("could not assign user-mode service to kill-on-close job object");
        }
        j
    };

    Ok(UserModeChild {
        child,
        pipe_name,
        #[cfg(windows)]
        _job: job,
    })
}

/// Tries connecting to the privileged daemon first; if unavailable, attempts
/// spawning and connecting to a Job-Object-bound `--user-mode` child process.
pub fn connect_hybrid() -> (Option<IpcClient>, Option<UserModeChild>, DaemonSnapshot) {
    match IpcClient::connect_default() {
        Ok(client) => {
            let snap = DaemonSnapshot::from_client(&client, DaemonMode::Privileged);
            return (Some(client), None, snap);
        }
        Err(err) => {
            crate::log::info(format!(
                "privileged service unavailable ({err}); trying user-mode fallback"
            ));
        }
    }

    match spawn_user_mode() {
        Ok(mut child) => {
            let pid = child.pid();
            let pipe = child.pipe_name.clone();
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if !child.is_alive() {
                    return (
                        None,
                        None,
                        DaemonSnapshot::disconnected(Some(
                            "User-mode service exited during startup.".into(),
                        )),
                    );
                }
                match IpcClient::connect_user_mode(&pipe, pid) {
                    Ok(client) => {
                        let snap = DaemonSnapshot::from_client(&client, DaemonMode::UserMode);
                        return (Some(client), Some(child), snap);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(80)),
                }
            }
            child.stop();
            (
                None,
                None,
                DaemonSnapshot::disconnected(Some(
                    "Timed out connecting to user-mode service.".into(),
                )),
            )
        }
        Err(err) => (None, None, DaemonSnapshot::disconnected(Some(err))),
    }
}

#[derive(Default)]
pub struct MigrationExports {
    pub links: Vec<String>,
    pub failed: usize,
    pub managed: usize,
}

/// Exports user-owned profiles into memory. The returned links contain credentials.
pub fn export_profiles_for_migration(
    client: &mut IpcClient,
) -> Result<MigrationExports, &'static str> {
    let profiles = client
        .list_profiles()
        .map_err(|_| "Could not read the user-mode server list.")?;
    let mut exported = MigrationExports::default();
    for p in profiles {
        if stays_managed(&p) {
            exported.managed += 1;
            continue;
        }
        let link = if p.protocol == "openvpn" {
            // Older user-mode daemons omit the OpenVPN configuration from profiles.export.
            let detail = client.call::<ProfileDetail>("profiles.get", json!({ "id": p.id }));
            match detail {
                Ok(detail) if detail.managed => {
                    exported.managed += 1;
                    continue;
                }
                Ok(detail) => openvpn_migration_link(&detail),
                Err(_) => None,
            }
        } else {
            client.export_profile(&p.id).ok().map(|result| result.link)
        };
        match link {
            Some(link) if !link.trim().is_empty() => exported.links.push(link),
            _ => exported.failed += 1,
        }
    }
    Ok(exported)
}

/// A subscription or a provider owns the server, so it is not copied to another service.
fn stays_managed(profile: &ProfileSummary) -> bool {
    profile.group.is_some() || profile.source.is_some()
}

fn openvpn_migration_link(detail: &ProfileDetail) -> Option<String> {
    detail.profile.pointer("/protocol/OpenVpn/ovpn_config")?.as_str()?;
    // Same hostless profile format as the core exporter. Older importers reject it.
    Some(format!(
        "openvpn:///{}",
        URL_SAFE_NO_PAD.encode(detail.profile.to_string())
    ))
}

/// Import in batches that fit the service's 4 MiB limit. Return counts without exposing links
/// or forwarding errors that might contain credentials.
pub fn import_migrated_profiles(
    links: &[String],
    mut import: impl FnMut(&str) -> Option<ImportResult>,
) -> (usize, usize) {
    const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;
    let mut added = 0;
    let mut failed = 0;
    let mut payload = String::new();
    let mut pending = 0;
    let mut flush = |payload: &str, count: usize| {
        if count == 0 {
            return;
        }
        match import(payload) {
            Some(res) => {
                added += res.added.len();
                let unaccounted = count.saturating_sub(res.added.len().saturating_add(res.duplicates));
                failed += unaccounted.max(usize::from(!res.errors.is_empty()));
            }
            None => failed += count,
        }
    };
    let mut oversized = 0;
    for link in links {
        if link.len() > MAX_IMPORT_BYTES {
            oversized += 1;
            continue;
        }
        if payload.len() + 1 + link.len() > MAX_IMPORT_BYTES {
            flush(&payload, pending);
            payload.clear();
            pending = 0;
        }
        if pending > 0 {
            payload.push('\n');
        }
        payload.push_str(link);
        pending += 1;
    }
    flush(&payload, pending);
    (added, failed + oversized)
}

/// Computes the elevated command-line arguments for a requested service action.
pub fn service_action_args(
    action: ServiceAction,
    state: ServiceState,
    has_exe: bool,
) -> Option<(&'static str, &'static str)> {
    match action {
        ServiceAction::InstallOrStart => match state {
            ServiceState::Running | ServiceState::StartPending => None,
            ServiceState::NotInstalled => {
                if has_exe {
                    Some(("service", "--install --start --auto"))
                } else {
                    None
                }
            }
            _ => {
                if has_exe {
                    Some(("service", "--start"))
                } else {
                    Some(("sc", "start xsecure"))
                }
            }
        },
        ServiceAction::Start => match state {
            ServiceState::Running | ServiceState::StartPending => None,
            _ => {
                if has_exe {
                    Some(("service", "--start"))
                } else {
                    Some(("sc", "start xsecure"))
                }
            }
        },
        ServiceAction::Stop => match state {
            ServiceState::Stopped | ServiceState::NotInstalled => None,
            _ => {
                if has_exe {
                    Some(("service", "--stop"))
                } else {
                    Some(("sc", "stop xsecure"))
                }
            }
        },
        ServiceAction::Uninstall => {
            if state == ServiceState::NotInstalled {
                None
            } else if has_exe {
                Some(("service", "--uninstall"))
            } else {
                Some(("sc", "delete xsecure"))
            }
        }
    }
}

#[cfg(windows)]
pub fn run_service_action(action: ServiceAction) -> ServiceActionResult {
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    let state = query_service_state(DEFAULT_SERVICE_NAME);
    let exe = find_service_exe();
    let Some((target, args)) = service_action_args(action, state, exe.is_some()) else {
        if action == ServiceAction::InstallOrStart
            && state == ServiceState::NotInstalled
            && exe.is_none()
        {
            return ServiceActionResult {
                ok: false,
                cancelled_by_user: false,
                error: Some("xsecure-service.exe was not found.".into()),
            };
        }
        return ServiceActionResult {
            ok: true,
            cancelled_by_user: false,
            error: None,
        };
    };

    let file = if target == "service" {
        exe.unwrap().to_string_lossy().into_owned()
    } else {
        "sc.exe".to_string()
    };

    let verb_w = to_wide("runas");
    let file_w = to_wide(&file);
    let args_w = to_wide(args);

    let mut sei: SHELLEXECUTEINFOW = unsafe { zeroed() };
    sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = file_w.as_ptr();
    sei.lpParameters = args_w.as_ptr();
    sei.nShow = SW_HIDE;

    // SAFETY: All UTF-16 buffers stay alive through ShellExecuteExW.
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            crate::log::info("elevated service action cancelled by user");
            return ServiceActionResult {
                ok: false,
                cancelled_by_user: true,
                error: Some("Elevation cancelled by user.".into()),
            };
        }
        return ServiceActionResult {
            ok: false,
            cancelled_by_user: false,
            error: Some(format!("ShellExecuteExW failed with error {code}")),
        };
    }

    let mut exit_code: u32 = 0;
    if !sei.hProcess.is_null() {
        // SAFETY: Valid process handle returned because SEE_MASK_NOCLOSEPROCESS was set.
        unsafe {
            WaitForSingleObject(sei.hProcess, INFINITE);
            GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
        }
    }

    if exit_code == 0 {
        crate::log::info(format!("elevated service action succeeded ({args})"));
        ServiceActionResult {
            ok: true,
            cancelled_by_user: false,
            error: None,
        }
    } else {
        crate::log::warn(format!("elevated service action ({args}) exited with {exit_code}"));
        ServiceActionResult {
            ok: false,
            cancelled_by_user: false,
            error: Some(format!("Service command ({args}) exited with code {exit_code}.")),
        }
    }
}

#[cfg(not(windows))]
pub fn run_service_action(_action: ServiceAction) -> ServiceActionResult {
    ServiceActionResult {
        ok: false,
        cancelled_by_user: false,
        error: Some("Elevated service management is not yet implemented on this platform.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_wraps_the_full_profile_from_an_older_daemon() {
        let detail = ProfileDetail {
            profile: json!({
                "name": "Work VPN",
                "server": "vpn.example.com",
                "port": 1194,
                "protocol": { "OpenVpn": {
                    "proto": "udp",
                    "ovpn_config": "client\nremote vpn.example.com\n<ca>\nca-material\n</ca>",
                    "username": "alice",
                    "password": "p&+%",
                    "prefer_dco": false,
                }},
            }),
            managed: false,
        };
        let link = openvpn_migration_link(&detail).unwrap();
        let payload = link.strip_prefix("openvpn:///").unwrap();
        let profile: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert_eq!(profile, detail.profile);
    }

    #[test]
    fn migration_counts_a_provider_server_as_managed() {
        let server = |extra: serde_json::Value| {
            let mut summary = json!({
                "id": "a", "name": "n", "server": "s", "port": 1, "protocol": "trojan"
            });
            summary.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<ProfileSummary>(summary).unwrap()
        };
        assert!(stays_managed(&server(json!({ "source": "warp" }))));
        assert!(stays_managed(&server(json!({ "group": "subscription" }))));
        assert!(!stays_managed(&server(json!({}))));
    }

    #[test]
    fn migration_counts_duplicates_and_reports_rejected_and_oversized_servers() {
        let links = ["a".repeat(4 * 1024 * 1024 + 1), "one".into(), "two".into(), "three".into()];
        assert_eq!(
            import_migrated_profiles(&links, |text| {
                assert_eq!(text, "one\ntwo\nthree");
                Some(ImportResult {
                    added: vec!["added-id".into()],
                    duplicates: 1,
                    errors: vec!["private error".into()],
                })
            }),
            (1, 2)
        );
        assert_eq!(import_migrated_profiles(&links, |_| None), (0, 4));
    }

    #[test]
    fn service_action_args_handle_state_matrix() {
        assert_eq!(
            service_action_args(ServiceAction::InstallOrStart, ServiceState::NotInstalled, true),
            Some(("service", "--install --start --auto"))
        );
        assert_eq!(
            service_action_args(ServiceAction::InstallOrStart, ServiceState::NotInstalled, false),
            None
        );
        assert_eq!(
            service_action_args(ServiceAction::InstallOrStart, ServiceState::Running, true),
            None
        );
        assert_eq!(
            service_action_args(ServiceAction::Start, ServiceState::Stopped, true),
            Some(("service", "--start"))
        );
        assert_eq!(
            service_action_args(ServiceAction::Start, ServiceState::Stopped, false),
            Some(("sc", "start xsecure"))
        );
        assert_eq!(
            service_action_args(ServiceAction::Stop, ServiceState::Running, true),
            Some(("service", "--stop"))
        );
        assert_eq!(
            service_action_args(ServiceAction::Stop, ServiceState::NotInstalled, true),
            None
        );
        assert_eq!(
            service_action_args(ServiceAction::Uninstall, ServiceState::Stopped, true),
            Some(("service", "--uninstall"))
        );
        assert_eq!(
            service_action_args(ServiceAction::Uninstall, ServiceState::NotInstalled, true),
            None
        );
    }

    #[test]
    fn service_state_labels_are_snake_case() {
        assert_eq!(service_state_label(ServiceState::NotInstalled), "not_installed");
        assert_eq!(service_state_label(ServiceState::StartPending), "start_pending");
        assert_eq!(service_state_label(ServiceState::Running), "running");
    }
}
