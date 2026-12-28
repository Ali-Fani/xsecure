// SPDX-License-Identifier: GPL-2.0-or-later

//! Windscribe and Mullvad kernel split-tunneling driver supervisor (ADR 0005, M3c).
//!
//! Provides SCM non-PnP driver lifecycle (`xsecure-st-wsc`), WFP callout agent communication
//! via IOCTL (`WINDSCRIBE_CALLOUT_DATA`), Mullvad fallback detection, and graceful degradation
//! when driver binaries are not staged.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use windows_service::service::{
    ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
#[cfg(windows)]
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SERVICE_DOES_NOT_EXIST, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
#[cfg(windows)]
use windows_sys::Win32::System::IO::DeviceIoControl;

use xsecure_core::{AppMatch, SplitMode};

use crate::log_info;

pub const WSC_SERVICE_NAME: &str = "xsecure-st-wsc";
pub const WSC_DISPLAY_NAME: &str = "xsecure Windscribe Split Tunnel Driver";
pub const WSC_SYS_FILENAME: &str = "WindscribeSplitTunnel.sys";
pub const WSC_DEVICE_PATH: &str = r"\\.\WindscribeSplitTunnel";

pub const MULLVAD_SERVICE_NAME: &str = "mullvad-split-tunnel";
pub const MULLVAD_SYS_FILENAME: &str = "mullvad-split-tunnel.sys";
pub const MULLVAD_DEVICE_PATH: &str = r"\\.\MullvadSplitTunnel";

/// Windscribe split tunneling mode constants for `WINDSCRIBE_CALLOUT_DATA`.
pub const WSC_MODE_OFF: u32 = 0;
pub const WSC_MODE_EXCLUDE: u32 = 1;
pub const WSC_MODE_INCLUDE: u32 = 2;

/// IOCTL codes for Windscribe split-tunnel driver.
pub const IOCTL_WSC_SET_CONFIG: u32 = 0x80002000;
pub const IOCTL_WSC_CLEAR_CONFIG: u32 = 0x80002004;
pub const IOCTL_WSC_GET_STATUS: u32 = 0x80002008;

/// Supported kernel split tunnel drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitDriverKind {
    Windscribe,
    Mullvad,
}

impl SplitDriverKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Windscribe => "windscribe",
            Self::Mullvad => "mullvad",
        }
    }
}

/// Status of kernel split-tunnel driver support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitDriverStatus {
    Running(SplitDriverKind),
    Installed(SplitDriverKind),
    Unavailable { reason: String },
}

/// Callout configuration payload sent to `WindscribeSplitTunnel.sys`.
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindscribeCalloutData {
    pub mode: u32,
    pub num_apps: u32,
    pub flags: u32,
}

impl WindscribeCalloutData {
    pub fn new(mode: SplitMode, num_apps: u32) -> Self {
        let m = match mode {
            SplitMode::Off => WSC_MODE_OFF,
            SplitMode::Exclude => WSC_MODE_EXCLUDE,
            SplitMode::Include => WSC_MODE_INCLUDE,
        };
        Self {
            mode: m,
            num_apps,
            flags: 0,
        }
    }

    pub fn to_bytes(&self) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&self.mode.to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.num_apps.to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.flags.to_ne_bytes());
        bytes
    }
}

/// Locates a driver `.sys` file in `engine_dir`, a `drivers` subfolder, or `%ProgramData%\xsecure\drivers\`.
pub fn find_driver_binary(engine_dir: &Path, filename: &str) -> Option<PathBuf> {
    let direct = engine_dir.join(filename);
    if direct.exists() {
        return Some(direct);
    }
    let sub = engine_dir.join("drivers").join(filename);
    if sub.exists() {
        return Some(sub);
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        let p = PathBuf::from(pd).join("xsecure").join("drivers").join(filename);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Detects available kernel split-tunnel drivers, falling back gracefully if binaries are absent.
pub fn detect_driver_status(engine_dir: &Path) -> SplitDriverStatus {
    #[cfg(windows)]
    {
        if let Ok(mgr) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
            // Check if Windscribe driver service is already installed/running
            if let Ok(svc) = mgr.open_service(WSC_SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
                if let Ok(st) = svc.query_status() {
                    if st.current_state == ServiceState::Running {
                        return SplitDriverStatus::Running(SplitDriverKind::Windscribe);
                    }
                    return SplitDriverStatus::Installed(SplitDriverKind::Windscribe);
                }
            }
            // Check if Mullvad driver service is installed/running
            if let Ok(svc) = mgr.open_service(MULLVAD_SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
                if let Ok(st) = svc.query_status() {
                    if st.current_state == ServiceState::Running {
                        return SplitDriverStatus::Running(SplitDriverKind::Mullvad);
                    }
                    return SplitDriverStatus::Installed(SplitDriverKind::Mullvad);
                }
            }
        }
    }

    staged_driver_status(engine_dir)
}

// Keep the on-disk fallback independent of services installed on the test host.
fn staged_driver_status(engine_dir: &Path) -> SplitDriverStatus {
    if find_driver_binary(engine_dir, WSC_SYS_FILENAME).is_some() {
        return SplitDriverStatus::Installed(SplitDriverKind::Windscribe);
    }
    if find_driver_binary(engine_dir, MULLVAD_SYS_FILENAME).is_some() {
        return SplitDriverStatus::Installed(SplitDriverKind::Mullvad);
    }

    SplitDriverStatus::Unavailable {
        reason: "Kernel split-tunnel driver binaries not staged (WindscribeSplitTunnel.sys / mullvad-split-tunnel.sys); falling back to routes/user-mode filters."
            .to_string(),
    }
}

/// Installs the Windscribe split-tunnel non-PnP driver as an SCM service.
#[cfg(windows)]
pub fn install_windscribe_service(sys_path: &Path) -> Result<(), String> {
    if !sys_path.exists() {
        return Err(format!("driver binary {} does not exist", sys_path.display()));
    }
    let mgr = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("OpenSCManager failed: {e}"))?;

    let info = ServiceInfo {
        name: OsString::from(WSC_SERVICE_NAME),
        display_name: OsString::from(WSC_DISPLAY_NAME),
        service_type: ServiceType::KERNEL_DRIVER,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: sys_path.to_path_buf(),
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    mgr.create_service(&info, ServiceAccess::all())
        .map_err(|e| format!("CreateService for {WSC_SERVICE_NAME} failed: {e}"))?;

    log_info!("installed {WSC_SERVICE_NAME} from {}", sys_path.display());
    Ok(())
}

#[cfg(not(windows))]
pub fn install_windscribe_service(_sys_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Starts the Windscribe split-tunnel driver service.
#[cfg(windows)]
pub fn start_windscribe_service() -> Result<(), String> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("OpenSCManager failed: {e}"))?;
    let svc = mgr
        .open_service(WSC_SERVICE_NAME, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("OpenService for {WSC_SERVICE_NAME} failed: {e}"))?;

    let st = svc.query_status().map_err(|e| e.to_string())?;
    if st.current_state == ServiceState::Running {
        return Ok(());
    }

    svc.start::<&str>(&[])
        .map_err(|e| format!("StartService for {WSC_SERVICE_NAME} failed: {e}"))?;
    log_info!("started {WSC_SERVICE_NAME}");
    Ok(())
}

#[cfg(not(windows))]
pub fn start_windscribe_service() -> Result<(), String> {
    Ok(())
}

/// Stops the Windscribe split-tunnel driver service.
#[cfg(windows)]
pub fn stop_windscribe_service() -> Result<(), String> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("OpenSCManager failed: {e}"))?;
    let svc = match mgr.open_service(WSC_SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            return Ok(());
        }
        Err(e) => return Err(format!("OpenService failed: {e}")),
    };

    let st = svc.query_status().map_err(|e| e.to_string())?;
    if st.current_state != ServiceState::Stopped {
        let _ = svc.stop();
        log_info!("stopped {WSC_SERVICE_NAME}");
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn stop_windscribe_service() -> Result<(), String> {
    Ok(())
}

/// Uninstalls the Windscribe split-tunnel driver service.
#[cfg(windows)]
pub fn uninstall_windscribe_service() -> Result<(), String> {
    let _ = stop_windscribe_service();
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("OpenSCManager failed: {e}"))?;
    let svc = match mgr.open_service(WSC_SERVICE_NAME, ServiceAccess::DELETE) {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            return Ok(());
        }
        Err(e) => return Err(format!("OpenService failed: {e}")),
    };

    svc.delete()
        .map_err(|e| format!("DeleteService for {WSC_SERVICE_NAME} failed: {e}"))?;
    log_info!("uninstalled {WSC_SERVICE_NAME}");
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall_windscribe_service() -> Result<(), String> {
    Ok(())
}

/// WFP Callout Agent that communicates with `WindscribeSplitTunnel.sys` via IOCTL.
pub struct WscCalloutAgent {
    #[cfg(windows)]
    handle: HANDLE,
}

impl WscCalloutAgent {
    /// Opens a handle to the Windscribe driver device.
    pub fn open() -> Result<Self, String> {
        #[cfg(windows)]
        {
            let wide_path: Vec<u16> = WSC_DEVICE_PATH.encode_utf16().chain(Some(0)).collect();
            let h = unsafe {
                CreateFileW(
                    wide_path.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(format!(
                    "failed to open Windscribe driver device {WSC_DEVICE_PATH}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { handle: h })
        }
        #[cfg(not(windows))]
        Ok(Self {})
    }

    /// Configures Include/Exclude app-ID filters on the driver callout.
    pub fn configure_split(&self, mode: SplitMode, apps: &[AppMatch]) -> Result<(), String> {
        let callout_data = WindscribeCalloutData::new(mode, apps.len() as u32);
        let mut buffer = callout_data.to_bytes().to_vec();

        // Append NUL-terminated wide string path for each application
        for app in apps {
            let app_str = match app {
                AppMatch::Path(p) => p.as_str(),
                AppMatch::Name(n) => n.as_str(),
            };
            let wide: Vec<u16> = app_str.encode_utf16().chain(Some(0)).collect();
            let byte_slice = unsafe {
                std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * std::mem::size_of::<u16>())
            };
            buffer.extend_from_slice(byte_slice);
        }

        #[cfg(windows)]
        unsafe {
            let mut bytes_ret = 0u32;
            let ret = DeviceIoControl(
                self.handle,
                IOCTL_WSC_SET_CONFIG,
                buffer.as_ptr() as *const _,
                buffer.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_ret,
                std::ptr::null_mut(),
            );
            if ret == 0 {
                return Err(format!(
                    "DeviceIoControl IOCTL_WSC_SET_CONFIG failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }

        log_info!(
            "configured Windscribe split tunnel callout (mode {:?}, {} apps)",
            mode,
            apps.len()
        );
        Ok(())
    }

    /// Clears active filters in the driver.
    pub fn clear(&self) -> Result<(), String> {
        #[cfg(windows)]
        unsafe {
            let mut bytes_ret = 0u32;
            let ret = DeviceIoControl(
                self.handle,
                IOCTL_WSC_CLEAR_CONFIG,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_ret,
                std::ptr::null_mut(),
            );
            if ret == 0 {
                return Err(format!(
                    "DeviceIoControl IOCTL_WSC_CLEAR_CONFIG failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for WscCalloutAgent {
    fn drop(&mut self) {
        if self.handle != INVALID_HANDLE_VALUE {
            let _ = self.clear();
            unsafe { CloseHandle(self.handle) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn callout_data_serialization_and_mode_flags() {
        let off = WindscribeCalloutData::new(SplitMode::Off, 0);
        assert_eq!(off.mode, WSC_MODE_OFF);
        let bytes_off = off.to_bytes();
        assert_eq!(u32::from_ne_bytes(bytes_off[0..4].try_into().unwrap()), WSC_MODE_OFF);

        let inc = WindscribeCalloutData::new(SplitMode::Include, 5);
        assert_eq!(inc.mode, WSC_MODE_INCLUDE);
        assert_eq!(inc.num_apps, 5);
        let bytes_inc = inc.to_bytes();
        assert_eq!(u32::from_ne_bytes(bytes_inc[0..4].try_into().unwrap()), WSC_MODE_INCLUDE);
        assert_eq!(u32::from_ne_bytes(bytes_inc[4..8].try_into().unwrap()), 5);

        let exc = WindscribeCalloutData::new(SplitMode::Exclude, 2);
        assert_eq!(exc.mode, WSC_MODE_EXCLUDE);
        assert_eq!(exc.num_apps, 2);
    }

    #[test]
    fn driver_service_config_and_device_name() {
        assert_eq!(WSC_SERVICE_NAME, "xsecure-st-wsc");
        assert_eq!(WSC_SYS_FILENAME, "WindscribeSplitTunnel.sys");
        assert_eq!(WSC_DEVICE_PATH, r"\\.\WindscribeSplitTunnel");
        assert_eq!(MULLVAD_SERVICE_NAME, "mullvad-split-tunnel");
        assert_eq!(MULLVAD_SYS_FILENAME, "mullvad-split-tunnel.sys");
    }

    #[test]
    fn status_when_driver_absent_is_unavailable_and_graceful() {
        let tmp = std::env::temp_dir().join(format!("xsecure-driver-test-{}", crate::store::new_id()));
        fs::create_dir_all(&tmp).unwrap();

        let st = staged_driver_status(&tmp);
        match st {
            SplitDriverStatus::Unavailable { ref reason } => {
                assert!(reason.contains("Kernel split-tunnel driver binaries not staged"));
                assert!(reason.contains("falling back"));
            }
            other => panic!("expected Unavailable status for empty dir, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mullvad_fallback_detection_status() {
        let tmp = std::env::temp_dir().join(format!("xsecure-driver-mullvad-{}", crate::store::new_id()));
        fs::create_dir_all(&tmp).unwrap();

        let fake_sys = tmp.join(MULLVAD_SYS_FILENAME);
        fs::write(&fake_sys, b"fake-driver-content").unwrap();

        let st = staged_driver_status(&tmp);
        assert_eq!(st, SplitDriverStatus::Installed(SplitDriverKind::Mullvad));

        let _ = fs::remove_dir_all(&tmp);
    }
}
