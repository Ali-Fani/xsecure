// SPDX-License-Identifier: GPL-2.0-or-later

//! Windows Service Control Manager (SCM) lifecycle CLI (`--install`, `--start`, `--stop`,
//! `--uninstall`, `--status`) for `xsecure-service`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;

const SERVICE_NAME: &str = "xsecure";
const SERVICE_DISPLAY_NAME: &str = "xsecure VPN Service";
const SERVICE_DESCRIPTION: &str = "Privileged proxy/VPN service for xsecure";
const NATIVE_HOST_NAME: &str = "com.xsecure.native";
const CHROME_EXTENSION_ID: &str = "oinemcpmkkflojighiaoanmgghbfnkma";
const FIREFOX_EXTENSION_ID: &str = "xsecure@xsecure.local";
const STATE_WAIT_TIMEOUT: Duration = Duration::from_secs(20);
const STATE_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Install(InstallOpts),
    Start,
    Stop,
    Uninstall(UninstallOpts),
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstallOpts {
    pub start: bool,
    pub auto: bool,
    pub engine_dir: Option<PathBuf>,
    pub install_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UninstallOpts {
    pub install_dir: Option<PathBuf>,
}

/// Parses SCM lifecycle CLI arguments (`--install`, `--start`, `--stop`, `--uninstall`, `--status`).
pub fn parse_command(args: &[String]) -> Result<Command, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err("missing command".into());
    };
    match cmd.as_str() {
        "--install" => parse_install(rest).map(Command::Install),
        "--start" => {
            if let Some(extra) = rest.first() {
                return Err(format!("unexpected argument for --start: {extra}"));
            }
            Ok(Command::Start)
        }
        "--stop" => {
            if let Some(extra) = rest.first() {
                return Err(format!("unexpected argument for --stop: {extra}"));
            }
            Ok(Command::Stop)
        }
        "--uninstall" => parse_uninstall(rest).map(Command::Uninstall),
        "--status" => {
            if let Some(extra) = rest.first() {
                return Err(format!("unexpected argument for --status: {extra}"));
            }
            Ok(Command::Status)
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn parse_install(args: &[String]) -> Result<InstallOpts, String> {
    let mut opts = InstallOpts::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--start" => opts.start = true,
            "--auto" => opts.auto = true,
            "--engine-dir" => {
                let val = it.next().ok_or_else(|| "missing value for --engine-dir".to_string())?;
                opts.engine_dir = Some(PathBuf::from(val));
            }
            "--install-dir" => {
                let val = it.next().ok_or_else(|| "missing value for --install-dir".to_string())?;
                opts.install_dir = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown argument for --install: {other}")),
        }
    }
    Ok(opts)
}

fn parse_uninstall(args: &[String]) -> Result<UninstallOpts, String> {
    let mut opts = UninstallOpts::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--install-dir" => {
                let val = it.next().ok_or_else(|| "missing value for --install-dir".to_string())?;
                opts.install_dir = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown argument for --uninstall: {other}")),
        }
    }
    Ok(opts)
}

/// Executes a parsed SCM lifecycle command.
pub fn run(cmd: Command) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        Command::Install(opts) => install(opts),
        Command::Start => start(),
        Command::Stop => stop(),
        Command::Uninstall(opts) => uninstall(opts),
        Command::Status => status(),
    }
}

/// Returns the default installation directory (`%ProgramFiles%\xsecure`).
pub fn default_install_dir() -> io::Result<PathBuf> {
    let pf = std::env::var_os("ProgramFiles")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "ProgramFiles environment variable is not set"))?;
    Ok(PathBuf::from(pf).join("xsecure"))
}

/// Resolves the source directory containing `sing-box.exe`.
///
/// Order:
/// 1. Explicit `--engine-dir` (must contain `sing-box.exe`).
/// 2. `<current_exe_dir>\engines` if it contains `sing-box.exe`.
/// 3. Ancestor directories of `current_exe` containing `engines\bin\sing-box.exe`.
pub fn find_engine_dir(explicit: Option<&Path>, current_exe: &Path) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if dir.join("sing-box.exe").is_file() {
            return Ok(dir.to_path_buf());
        }
        return Err(format!("engine directory {} does not contain sing-box.exe", dir.display()));
    }

    if let Some(exe_dir) = current_exe.parent() {
        let bundled = exe_dir.join("engines");
        if bundled.join("sing-box.exe").is_file() {
            return Ok(bundled);
        }
        for ancestor in exe_dir.ancestors() {
            let candidate = ancestor.join("engines").join("bin");
            if candidate.join("sing-box.exe").is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(
        "could not locate sing-box.exe (checked <exe_dir>\\engines and ancestor engines\\bin; pass --engine-dir <path>)"
            .into(),
    )
}

/// Locates `xsecure-native-host.exe` next to `current_exe` or in an ancestor `target\{release,debug}` directory.
pub fn find_native_host_exe(current_exe: &Path) -> Option<PathBuf> {
    let exe_dir = current_exe.parent()?;
    let sibling = exe_dir.join("xsecure-native-host.exe");
    if sibling.is_file() {
        return Some(sibling);
    }

    for ancestor in exe_dir.ancestors() {
        let release = ancestor.join("target").join("release").join("xsecure-native-host.exe");
        let debug = ancestor.join("target").join("debug").join("xsecure-native-host.exe");
        match (release.is_file(), debug.is_file()) {
            (true, true) => {
                let rel_t = fs::metadata(&release).and_then(|m| m.modified()).ok();
                let dbg_t = fs::metadata(&debug).and_then(|m| m.modified()).ok();
                return match (rel_t, dbg_t) {
                    (Some(r), Some(d)) if d > r => Some(debug),
                    _ => Some(release),
                };
            }
            (true, false) => return Some(release),
            (false, true) => return Some(debug),
            (false, false) => {}
        }
    }

    None
}

/// Writes the Chromium and Firefox native messaging host manifests into `install_dir`.
pub fn write_native_host_manifests(install_dir: &Path, host_exe: &Path) -> io::Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(install_dir)?;
    let host_path = host_exe.to_string_lossy().into_owned();

    let chromium_manifest = install_dir.join(format!("{NATIVE_HOST_NAME}.chromium.json"));
    let chromium_json = serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "xsecure native messaging host",
        "path": host_path,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{CHROME_EXTENSION_ID}/")],
    }))
    .map_err(io::Error::other)?;
    fs::write(&chromium_manifest, chromium_json)?;

    let firefox_manifest = install_dir.join(format!("{NATIVE_HOST_NAME}.firefox.json"));
    let firefox_json = serde_json::to_string_pretty(&serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "xsecure native messaging host",
        "path": host_path,
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    }))
    .map_err(io::Error::other)?;
    fs::write(&firefox_manifest, firefox_json)?;

    Ok((chromium_manifest, firefox_manifest))
}

#[cfg(windows)]
mod native_host_reg {
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;

    use super::NATIVE_HOST_NAME;

    type Hkey = *mut c_void;
    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002_usize as Hkey;
    const KEY_WRITE: u32 = 0x0002_0006;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            hkey: Hkey,
            sub_key: *const u16,
            reserved: u32,
            class: *mut u16,
            options: u32,
            sam_desired: u32,
            security_attributes: *const c_void,
            phk_result: *mut Hkey,
            disposition: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hkey: Hkey,
            value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegDeleteKeyW(hkey: Hkey, sub_key: *const u16) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_default_sz(subkey: &str, value: &Path) -> io::Result<()> {
        let wide_subkey = to_wide(subkey);
        let wide_val = to_wide(&value.to_string_lossy());
        let mut hkey: Hkey = std::ptr::null_mut();
        // SAFETY: wide_subkey is null-terminated UTF-16; hkey receives the opened/created handle.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide_subkey.as_ptr(),
                0,
                std::ptr::null_mut(),
                0,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let cb_data = (wide_val.len() * 2) as u32;
        // SAFETY: hkey is a valid registry key handle and wide_val is null-terminated UTF-16.
        let set_rc = unsafe {
            let res = RegSetValueExW(
                hkey,
                std::ptr::null(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast::<u8>(),
                cb_data,
            );
            RegCloseKey(hkey);
            res
        };
        if set_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(set_rc));
        }
        Ok(())
    }

    pub fn register_hklm(chromium_manifest: &Path, firefox_manifest: &Path) -> io::Result<()> {
        let entries = [
            (format!(r"SOFTWARE\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}"), chromium_manifest),
            (format!(r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}"), chromium_manifest),
            (format!(r"SOFTWARE\Mozilla\NativeMessagingHosts\{NATIVE_HOST_NAME}"), firefox_manifest),
        ];
        for (subkey, manifest) in entries {
            set_default_sz(&subkey, manifest)?;
        }
        Ok(())
    }

    pub fn unregister_hklm() -> io::Result<()> {
        let subkeys = [
            format!(r"SOFTWARE\Google\Chrome\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            format!(r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
            format!(r"SOFTWARE\Mozilla\NativeMessagingHosts\{NATIVE_HOST_NAME}"),
        ];
        for subkey in subkeys {
            let wide = to_wide(&subkey);
            // SAFETY: wide is null-terminated UTF-16.
            let rc = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide.as_ptr()) };
            if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                return Err(io::Error::from_raw_os_error(rc));
            }
        }
        Ok(())
    }
}

fn install_native_host(current_exe: &Path, install_dir: &Path) {
    let Some(src_host) = find_native_host_exe(current_exe) else {
        eprintln!("warning: xsecure-native-host.exe not found; skipping browser native messaging registration");
        return;
    };
    let dest_host = install_dir.join("xsecure-native-host.exe");
    if !same_path(&src_host, &dest_host)
        && let Err(e) = fs::copy(&src_host, &dest_host)
    {
        eprintln!("warning: failed to copy {}: {e}", dest_host.display());
        return;
    }
    let (chromium_manifest, firefox_manifest) = match write_native_host_manifests(install_dir, &dest_host) {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("warning: failed to write native messaging manifests: {e}");
            return;
        }
    };
    #[cfg(windows)]
    if let Err(e) = native_host_reg::register_hklm(&chromium_manifest, &firefox_manifest) {
        eprintln!("warning: failed to register native messaging host in HKLM: {e}");
    } else {
        println!(
            "registered browser native messaging host '{NATIVE_HOST_NAME}' -> {}",
            dest_host.display()
        );
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn is_not_installed(err: &windows_service::Error) -> bool {
    matches!(
        err,
        windows_service::Error::Winapi(io_err)
            if io_err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32)
    )
}

fn state_token(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "start_pending",
        ServiceState::StopPending => "stop_pending",
        ServiceState::Running => "running",
        ServiceState::ContinuePending | ServiceState::PausePending | ServiceState::Paused => "unknown",
    }
}

fn wait_for_state(service: &Service, want: ServiceState, timeout: Duration) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        let st = service.query_status()?.current_state;
        if st == want {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "service '{SERVICE_NAME}' did not reach {} within {}s (current state: {})",
                state_token(want),
                timeout.as_secs(),
                state_token(st)
            )
            .into());
        }
        thread::sleep(STATE_POLL_INTERVAL);
    }
}

fn stop_if_running(service: &Service) -> Result<(), Box<dyn std::error::Error>> {
    let st = service.query_status()?.current_state;
    match st {
        ServiceState::Stopped => Ok(()),
        ServiceState::StopPending => wait_for_state(service, ServiceState::Stopped, STATE_WAIT_TIMEOUT),
        ServiceState::Running | ServiceState::Paused => {
            service.stop()?;
            wait_for_state(service, ServiceState::Stopped, STATE_WAIT_TIMEOUT)
        }
        ServiceState::StartPending => {
            wait_for_state(service, ServiceState::Running, STATE_WAIT_TIMEOUT)?;
            service.stop()?;
            wait_for_state(service, ServiceState::Stopped, STATE_WAIT_TIMEOUT)
        }
        other => Err(format!("cannot stop service in state {}", state_token(other)).into()),
    }
}

fn copy_engines(src_dir: &Path, dest_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dest_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("exe")
            && !ext.eq_ignore_ascii_case("sha256")
            && !ext.eq_ignore_ascii_case("dll")
        {
            continue;
        }
        let dest = dest_dir.join(entry.file_name());
        if !same_path(&path, &dest) {
            fs::copy(&path, &dest)?;
        }
    }
    if !dest_dir.join("sing-box.exe").is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("sing-box.exe is missing in {}", dest_dir.display()),
        ));
    }
    Ok(())
}

fn install(opts: InstallOpts) -> Result<(), Box<dyn std::error::Error>> {
    let current_exe = std::env::current_exe()?;
    let engine_src = find_engine_dir(opts.engine_dir.as_deref(), &current_exe)?;
    let install_dir = match opts.install_dir {
        Some(d) => d,
        None => default_install_dir()?,
    };
    let dest_exe = install_dir.join("xsecure-service.exe");
    let dest_engines = install_dir.join("engines");

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    let existing = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
    ) {
        Ok(svc) => {
            stop_if_running(&svc)?;
            Some(svc)
        }
        Err(e) if is_not_installed(&e) => None,
        Err(e) => return Err(e.into()),
    };

    fs::create_dir_all(&dest_engines)?;
    if !same_path(&current_exe, &dest_exe) {
        fs::copy(&current_exe, &dest_exe)?;
    }
    copy_engines(&engine_src, &dest_engines)?;

    let start_type = if opts.auto {
        ServiceStartType::AutoStart
    } else {
        ServiceStartType::OnDemand
    };
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type,
        error_control: ServiceErrorControl::Normal,
        executable_path: dest_exe.clone(),
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    let service = match existing {
        Some(svc) => {
            svc.change_config(&info)?;
            svc
        }
        None => manager.create_service(
            &info,
            ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
        )?,
    };

    service.set_description(SERVICE_DESCRIPTION)?;
    if opts.auto {
        service.set_delayed_auto_start(true)?;
    }

    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(15),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
        ]),
    };
    service.update_failure_actions(failure_actions)?;

    println!("installed service '{SERVICE_NAME}' at {}", dest_exe.display());
    install_native_host(&current_exe, &install_dir);

    if opts.start {
        service.start::<&OsStr>(&[])?;
        wait_for_state(&service, ServiceState::Running, STATE_WAIT_TIMEOUT)?;
        println!("started service '{SERVICE_NAME}'");
    }

    Ok(())
}

fn start() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
    let st = service.query_status()?.current_state;
    match st {
        ServiceState::Running => return Ok(()),
        ServiceState::StartPending => {
            return wait_for_state(&service, ServiceState::Running, STATE_WAIT_TIMEOUT);
        }
        ServiceState::StopPending => {
            wait_for_state(&service, ServiceState::Stopped, STATE_WAIT_TIMEOUT)?;
        }
        ServiceState::Stopped | ServiceState::Paused => {}
        other => {
            return Err(format!("cannot start service in state {}", state_token(other)).into());
        }
    }
    service.start::<&OsStr>(&[])?;
    wait_for_state(&service, ServiceState::Running, STATE_WAIT_TIMEOUT)?;
    Ok(())
}

fn stop() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)?;
    stop_if_running(&service)
}

fn uninstall(opts: UninstallOpts) -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(service) => {
            stop_if_running(&service)?;
            service.delete()?;
            println!("deleted service '{SERVICE_NAME}'");
        }
        Err(e) if is_not_installed(&e) => {
            println!("service '{SERVICE_NAME}' is not installed");
        }
        Err(e) => return Err(e.into()),
    }

    #[cfg(windows)]
    if let Err(e) = native_host_reg::unregister_hklm() {
        eprintln!("warning: failed to unregister native messaging host from HKLM: {e}");
    }

    // Never leave persistent WFP kill-switch filters active after uninstalling the service.
    match crate::killswitch::KillSwitch::cleanup_stale() {
        Ok(()) => println!("cleaned up kill switch filters"),
        Err(e) => eprintln!("warning: kill switch cleanup during uninstall failed: {e}"),
    }

    let target_dir = match opts.install_dir {
        Some(d) => Some(d),
        None => default_install_dir().ok(),
    };
    if let Some(dir) = target_dir {
        let exe_path = dir.join("xsecure-service.exe");
        let is_self = std::env::current_exe().ok().is_some_and(|cur| same_path(&cur, &exe_path));
        if is_self {
            println!(
                "unregistered service '{SERVICE_NAME}'; leaving {} and engines in place because uninstall was run from the install directory",
                exe_path.display()
            );
        } else {
            for file_name in [
                "xsecure-service.exe",
                "xsecure-native-host.exe",
                "com.xsecure.native.chromium.json",
                "com.xsecure.native.firefox.json",
            ] {
                let path = dir.join(file_name);
                if path.exists()
                    && let Err(e) = fs::remove_file(&path)
                {
                    eprintln!("warning: could not remove {}: {e}", path.display());
                }
            }
            let engines_dir = dir.join("engines");
            if engines_dir.exists()
                && let Err(e) = fs::remove_dir_all(&engines_dir)
            {
                eprintln!("warning: could not remove {}: {e}", engines_dir.display());
            }
            let _ = fs::remove_dir(&dir);
        }
    }

    Ok(())
}

fn status() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(service) => {
            let st = service.query_status()?.current_state;
            println!("{}", state_token(st));
            Ok(())
        }
        Err(e) if is_not_installed(&e) => {
            println!("not_installed");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("xsecure-svc-ctl-{label}-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parse_install_defaults() {
        assert_eq!(parse_command(&s(&["--install"])), Ok(Command::Install(InstallOpts::default())));
    }

    #[test]
    fn parse_install_all_flags() {
        assert_eq!(
            parse_command(&s(&[
                "--install",
                "--start",
                "--auto",
                "--engine-dir",
                r"C:\engines",
                "--install-dir",
                r"C:\Program Files\xsecure",
            ])),
            Ok(Command::Install(InstallOpts {
                start: true,
                auto: true,
                engine_dir: Some(PathBuf::from(r"C:\engines")),
                install_dir: Some(PathBuf::from(r"C:\Program Files\xsecure")),
            }))
        );
    }

    #[test]
    fn parse_install_errors() {
        assert!(parse_command(&s(&["--install", "--engine-dir"])).is_err());
        assert!(parse_command(&s(&["--install", "--install-dir"])).is_err());
        assert!(parse_command(&s(&["--install", "--unknown"])).is_err());
    }

    #[test]
    fn parse_start_stop_status() {
        assert_eq!(parse_command(&s(&["--start"])), Ok(Command::Start));
        assert_eq!(parse_command(&s(&["--stop"])), Ok(Command::Stop));
        assert_eq!(parse_command(&s(&["--status"])), Ok(Command::Status));
        assert!(parse_command(&s(&["--start", "extra"])).is_err());
        assert!(parse_command(&s(&["--stop", "extra"])).is_err());
        assert!(parse_command(&s(&["--status", "extra"])).is_err());
    }

    #[test]
    fn parse_uninstall() {
        assert_eq!(
            parse_command(&s(&["--uninstall"])),
            Ok(Command::Uninstall(UninstallOpts { install_dir: None }))
        );
        assert_eq!(
            parse_command(&s(&["--uninstall", "--install-dir", r"D:\custom"])),
            Ok(Command::Uninstall(UninstallOpts { install_dir: Some(PathBuf::from(r"D:\custom")) }))
        );
        assert!(parse_command(&s(&["--uninstall", "--install-dir"])).is_err());
        assert!(parse_command(&s(&["--uninstall", "--start"])).is_err());
    }

    #[test]
    fn parse_empty_and_unknown() {
        assert!(parse_command(&[]).is_err());
        assert!(parse_command(&s(&["--bogus"])).is_err());
    }

    #[test]
    fn find_engine_dir_explicit_hit_and_miss() {
        let tmp = TempDir::new("explicit");
        let eng = tmp.path().join("custom");
        fs::create_dir_all(&eng).unwrap();
        let fake_exe = tmp.path().join("xsecure-service.exe");

        assert!(find_engine_dir(Some(&eng), &fake_exe).is_err());

        fs::write(eng.join("sing-box.exe"), b"").unwrap();
        assert_eq!(find_engine_dir(Some(&eng), &fake_exe).unwrap(), eng);
    }

    #[test]
    fn find_engine_dir_bundled_sibling() {
        let tmp = TempDir::new("bundled");
        let app_dir = tmp.path().join("app");
        let eng_dir = app_dir.join("engines");
        fs::create_dir_all(&eng_dir).unwrap();
        fs::write(eng_dir.join("sing-box.exe"), b"").unwrap();

        let exe = app_dir.join("xsecure-service.exe");
        assert_eq!(find_engine_dir(None, &exe).unwrap(), eng_dir);
    }

    #[test]
    fn find_engine_dir_ancestor_repo_bin() {
        let tmp = TempDir::new("ancestor");
        let exe_dir = tmp.path().join("target").join("debug");
        let bin_dir = tmp.path().join("engines").join("bin");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("sing-box.exe"), b"").unwrap();

        let exe = exe_dir.join("xsecure-service.exe");
        assert_eq!(find_engine_dir(None, &exe).unwrap(), bin_dir);
    }

    #[test]
    fn find_engine_dir_missing() {
        let tmp = TempDir::new("missing");
        let exe = tmp.path().join("xsecure-service.exe");
        assert!(find_engine_dir(None, &exe).is_err());
    }

    #[test]
    fn state_tokens_match_contract() {
        assert_eq!(state_token(ServiceState::Stopped), "stopped");
        assert_eq!(state_token(ServiceState::StartPending), "start_pending");
        assert_eq!(state_token(ServiceState::StopPending), "stop_pending");
        assert_eq!(state_token(ServiceState::Running), "running");
        assert_eq!(state_token(ServiceState::Paused), "unknown");
        assert_eq!(state_token(ServiceState::PausePending), "unknown");
        assert_eq!(state_token(ServiceState::ContinuePending), "unknown");
    }

    #[test]
    fn find_native_host_exe_sibling_and_ancestor() {
        let tmp = TempDir::new("native-host");
        let svc_dir = tmp.path().join("bin");
        fs::create_dir_all(&svc_dir).unwrap();
        let svc_exe = svc_dir.join("xsecure-service.exe");
        assert_eq!(find_native_host_exe(&svc_exe), None);

        let ancestor_dbg = tmp.path().join("target").join("debug");
        fs::create_dir_all(&ancestor_dbg).unwrap();
        let dbg_host = ancestor_dbg.join("xsecure-native-host.exe");
        fs::write(&dbg_host, b"").unwrap();
        assert_eq!(find_native_host_exe(&svc_exe), Some(dbg_host));

        let sibling_host = svc_dir.join("xsecure-native-host.exe");
        fs::write(&sibling_host, b"").unwrap();
        assert_eq!(find_native_host_exe(&svc_exe), Some(sibling_host));
    }

    #[test]
    fn write_native_host_manifests_valid_json() {
        let tmp = TempDir::new("manifests");
        let host_exe = tmp.path().join("xsecure-native-host.exe");
        let (chromium_path, firefox_path) = write_native_host_manifests(tmp.path(), &host_exe).unwrap();

        let chromium: serde_json::Value = serde_json::from_str(&fs::read_to_string(&chromium_path).unwrap()).unwrap();
        assert_eq!(chromium["name"], NATIVE_HOST_NAME);
        assert_eq!(chromium["type"], "stdio");
        assert_eq!(chromium["path"], host_exe.to_string_lossy().as_ref());
        assert_eq!(
            chromium["allowed_origins"][0],
            format!("chrome-extension://{CHROME_EXTENSION_ID}/")
        );

        let firefox: serde_json::Value = serde_json::from_str(&fs::read_to_string(&firefox_path).unwrap()).unwrap();
        assert_eq!(firefox["name"], NATIVE_HOST_NAME);
        assert_eq!(firefox["type"], "stdio");
        assert_eq!(firefox["allowed_extensions"][0], FIREFOX_EXTENSION_ID);
    }
}
