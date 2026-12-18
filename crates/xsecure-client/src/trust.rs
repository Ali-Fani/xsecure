// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Server identity verification for local IPC endpoints.
//!
//! Protects UI, CLI, and browser native-host against named-pipe squatting by
//! checking either the live Windows SCM `xsecure` service registration or an
//! expected `--user-mode` child PID.

use std::path::{Path, PathBuf};

use crate::ClientError;

pub const DEFAULT_SERVICE_NAME: &str = "xsecure";
#[cfg(windows)]
const SERVICE_EXE_NAME: &str = "xsecure-service.exe";
#[cfg(not(windows))]
const SERVICE_EXE_NAME: &str = "xsecure-service";

/// Trust policy enforced immediately after opening the local IPC transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerTrust {
    /// Do not verify the peer PID (intended for unit tests only).
    None,
    /// Require the peer PID to match the running Windows SCM service and its
    /// registered image path to resolve to one of [`service_exe_candidates`].
    WindowsScmService { service_name: String },
    /// Require the peer PID to match an exact child process ID (`--user-mode`).
    ExpectedPid(u32),
}

impl ServerTrust {
    pub fn default_privileged() -> Self {
        if cfg!(windows) {
            Self::WindowsScmService {
                service_name: DEFAULT_SERVICE_NAME.to_string(),
            }
        } else {
            Self::None
        }
    }
}

/// High-level SCM service state (matches legacy `WinServiceState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Unknown,
}

/// Parse the executable path from a Windows SCM `lpBinaryPathName` command line.
pub fn extract_service_exe_path(command_line: &str) -> Option<String> {
    let s = command_line.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let end_quote = rest.find('"')?;
        return (end_quote > 0).then(|| rest[..end_quote].to_string());
    }

    let lower = s.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(".exe") {
        let end = search_from + rel + 4;
        if end == s.len() || s[end..].starts_with(|c: char| c.is_whitespace()) {
            return Some(s[..end].to_string());
        }
        search_from = end;
    }

    match s.find(|c: char| c.is_whitespace()) {
        Some(ws) if ws > 0 => Some(s[..ws].to_string()),
        _ => Some(s.to_string()),
    }
}

fn normalize_path_key(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    #[cfg(windows)]
    {
        let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
        // Require absolute drive-letter or UNC path.
        let bytes = stripped.as_bytes();
        let is_drive = bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/');
        let is_unc = stripped.starts_with(r"\\");
        if !is_drive && !is_unc {
            return None;
        }
        let abs = std::fs::canonicalize(stripped).unwrap_or_else(|_| PathBuf::from(stripped));
        let abs_s = abs.to_str()?.strip_prefix(r"\\?\").unwrap_or(abs.to_str()?);
        Some(abs_s.replace('/', r"\").to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        if !path.is_absolute() {
            return None;
        }
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Some(abs.to_string_lossy().into_owned())
    }
}

/// True when `image_path` matches one of `candidates` after full-path normalization.
pub fn is_trusted_service_path(image_path: &Path, candidates: &[PathBuf]) -> bool {
    let Some(target) = normalize_path_key(image_path) else {
        return false;
    };
    candidates
        .iter()
        .filter_map(|c| normalize_path_key(c))
        .any(|c| c == target)
}

/// Existing `xsecure-service` binary candidates in priority order:
/// beside the current executable, (debug builds) newest under ancestor `target/{release,debug}`,
/// and `%ProgramFiles%\xsecure\xsecure-service.exe` on Windows.
pub fn service_exe_candidates() -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(4);
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside = dir.join(SERVICE_EXE_NAME);
            if beside.exists() {
                out.push(beside);
            }

            #[cfg(debug_assertions)]
            {
                let mut cur = Some(dir);
                while let Some(d) = cur {
                    let release = d.join("target").join("release").join(SERVICE_EXE_NAME);
                    let debug = d.join("target").join("debug").join(SERVICE_EXE_NAME);
                    let has_rel = release.exists();
                    let has_dbg = debug.exists();
                    match (has_rel, has_dbg) {
                        (true, true) => {
                            let rel_t = std::fs::metadata(&release).and_then(|m| m.modified()).ok();
                            let dbg_t = std::fs::metadata(&debug).and_then(|m| m.modified()).ok();
                            if rel_t >= dbg_t {
                                out.push(release);
                                out.push(debug);
                            } else {
                                out.push(debug);
                                out.push(release);
                            }
                            break;
                        }
                        (true, false) => {
                            out.push(release);
                            break;
                        }
                        (false, true) => {
                            out.push(debug);
                            break;
                        }
                        (false, false) => cur = d.parent(),
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            let installed = PathBuf::from(pf).join("xsecure").join(SERVICE_EXE_NAME);
            if installed.exists() {
                out.push(installed);
            }
        }
    }

    out
}

/// Verify a connected pipe server PID against `trust`.
pub fn verify_server_pid(pid: u32, trust: &ServerTrust) -> Result<(), ClientError> {
    match trust {
        ServerTrust::None => Ok(()),
        ServerTrust::ExpectedPid(expected) => {
            if pid != 0 && pid == *expected {
                Ok(())
            } else {
                Err(ClientError::UntrustedServer(format!(
                    "expected user-mode PID {expected}, pipe served by PID {pid}"
                )))
            }
        }
        ServerTrust::WindowsScmService { service_name } => {
            #[cfg(windows)]
            {
                let candidates = service_exe_candidates();
                if win::is_trusted_running_service_pid(pid, service_name, &candidates) {
                    Ok(())
                } else {
                    Err(ClientError::UntrustedServer(format!(
                        "pipe server PID {pid} does not match trusted SCM service '{service_name}'"
                    )))
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (pid, service_name);
                Err(ClientError::Unsupported(
                    "Windows SCM trust verification is only available on Windows",
                ))
            }
        }
    }
}

/// Query the live SCM state of `service_name` (always `Unknown` on non-Windows).
pub fn query_service_state(service_name: &str) -> ServiceState {
    #[cfg(windows)]
    {
        win::query_service_state(service_name)
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        ServiceState::Unknown
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
        QueryServiceConfigW, QueryServiceStatus, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP_PENDING,
        SERVICE_STOPPED,
    };

    use super::{ServiceState, extract_service_exe_path, is_trusted_service_path};

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Read a NUL-terminated UTF-16 string pointer returned inside `QUERY_SERVICE_CONFIGW`.
    /// # Safety
    /// `ptr` must either be null or point to a NUL-terminated UTF-16 slice inside a live buffer.
    unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: SCM guarantees NUL termination within the allocated config buffer.
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        Some(String::from_utf16_lossy(slice))
    }

    pub fn query_service_state(service_name: &str) -> ServiceState {
        // SAFETY: read-only SCM connection with non-elevated SC_MANAGER_CONNECT.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return ServiceState::Unknown;
        }
        let name = to_wide_nul(service_name);
        // SAFETY: `scm` is valid and `name` is NUL-terminated UTF-16.
        let svc = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc.is_null() {
            let err = unsafe { GetLastError() };
            unsafe { CloseServiceHandle(scm) };
            return if err == ERROR_SERVICE_DOES_NOT_EXIST {
                ServiceState::NotInstalled
            } else {
                ServiceState::Unknown
            };
        }

        let mut status = SERVICE_STATUS::default();
        // SAFETY: `svc` is valid and `status` is properly sized.
        let ok = unsafe { QueryServiceStatus(svc, &mut status) };
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok == 0 {
            return ServiceState::Unknown;
        }
        match status.dwCurrentState {
            SERVICE_STOPPED => ServiceState::Stopped,
            SERVICE_START_PENDING => ServiceState::StartPending,
            SERVICE_STOP_PENDING => ServiceState::StopPending,
            SERVICE_RUNNING => ServiceState::Running,
            _ => ServiceState::Unknown,
        }
    }

    pub fn is_trusted_running_service_pid(
        pid: u32,
        service_name: &str,
        candidates: &[PathBuf],
    ) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: read-only SCM connection with non-elevated query rights.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return false;
        }
        let name = to_wide_nul(service_name);
        // SAFETY: `scm` is valid and `name` is NUL-terminated UTF-16.
        let svc = unsafe {
            OpenServiceW(
                scm,
                name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        };
        if svc.is_null() {
            unsafe { CloseServiceHandle(scm) };
            return false;
        }

        let trusted = (|| {
            let mut ssp = SERVICE_STATUS_PROCESS::default();
            let mut needed = 0u32;
            // SAFETY: `svc` is valid and `ssp` matches `SERVICE_STATUS_PROCESS` size.
            let ok = unsafe {
                QueryServiceStatusEx(
                    svc,
                    SC_STATUS_PROCESS_INFO,
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                )
            };
            if ok == 0 {
                return false;
            }
            if !matches!(ssp.dwCurrentState, SERVICE_RUNNING | SERVICE_START_PENDING)
                || ssp.dwProcessId != pid
            {
                return false;
            }

            let mut bytes_needed = 0u32;
            // SAFETY: probing required buffer size with null output pointer per Win32 docs.
            unsafe {
                QueryServiceConfigW(svc, null_mut(), 0, &mut bytes_needed);
            }
            if bytes_needed == 0 || bytes_needed > 64 * 1024 {
                return false;
            }

            // Align buffer properly for QUERY_SERVICE_CONFIGW.
            let words = (bytes_needed as usize).div_ceil(std::mem::size_of::<u64>());
            let mut buf = vec![0u64; words];
            let cfg_ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            // SAFETY: `buf` is at least `bytes_needed` bytes and 8-byte aligned.
            let ok = unsafe { QueryServiceConfigW(svc, cfg_ptr, bytes_needed, &mut bytes_needed) };
            if ok == 0 {
                return false;
            }
            // SAFETY: `cfg_ptr` was populated by a successful `QueryServiceConfigW` call.
            let raw_path = unsafe { wide_ptr_to_string((*cfg_ptr).lpBinaryPathName) };
            let Some(exe_path) = raw_path.as_deref().and_then(extract_service_exe_path) else {
                return false;
            };
            is_trusted_service_path(Path::new(&exe_path), candidates)
        })();

        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        trusted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_exe_path_handles_quoted_and_unquoted_spaces() {
        assert_eq!(
            extract_service_exe_path(r#""C:\Program Files\xsecure\xsecure-service.exe" --service"#),
            Some(r"C:\Program Files\xsecure\xsecure-service.exe".to_string())
        );
        assert_eq!(
            extract_service_exe_path(r"C:\Program Files\xsecure\xsecure-service.exe --service"),
            Some(r"C:\Program Files\xsecure\xsecure-service.exe".to_string())
        );
        assert_eq!(
            extract_service_exe_path(r"C:\dir.exe\xsecure-service.exe --auto"),
            Some(r"C:\dir.exe\xsecure-service.exe".to_string())
        );
        assert_eq!(extract_service_exe_path("   "), None);
        assert_eq!(extract_service_exe_path(r#""C:\unterminated.exe"#), None);
    }

    #[cfg(windows)]
    #[test]
    fn trusted_service_path_normalizes_case_and_rejects_relative() {
        let candidates = vec![PathBuf::from(r"C:\Program Files\xsecure\xsecure-service.exe")];
        assert!(is_trusted_service_path(
            Path::new(r"c:\program files\xsecure\XSECURE-SERVICE.EXE"),
            &candidates
        ));
        assert!(is_trusted_service_path(
            Path::new(r"\\?\C:\Program Files\xsecure\xsecure-service.exe"),
            &candidates
        ));
        assert!(!is_trusted_service_path(
            Path::new(r"C:\Temp\xsecure-service.exe"),
            &candidates
        ));
        assert!(!is_trusted_service_path(
            Path::new(r"xsecure-service.exe"),
            &candidates
        ));
    }

    #[test]
    fn expected_pid_rejects_mismatch_and_zero() {
        assert!(verify_server_pid(1234, &ServerTrust::ExpectedPid(1234)).is_ok());
        assert!(verify_server_pid(5678, &ServerTrust::ExpectedPid(1234)).is_err());
        assert!(verify_server_pid(0, &ServerTrust::ExpectedPid(0)).is_err());
    }
}
