// SPDX-License-Identifier: GPL-2.0-or-later

//! xsecure service host.
//!
//! * Service mode (no arguments, started by the SCM): engine dir = `<dir of this exe>\engines`,
//!   state dir = `%ProgramData%\xsecure` (hardened by `Store::open_default`), log dir =
//!   `%ProgramData%\xsecure\logs`.
//! * `xsecure-service --console [--engine-dir <path>] [--state-dir <path>] [--log-dir <path>]`:
//!   the same server in the foreground for development, logging to `<state dir>\logs` and mirroring
//!   every line to stderr. Ctrl+C stops it cleanly and kills sing-box.
//!
//! Logs: see [`xsecure_service::log`]. `XSECURE_LOG=debug|info|warn|error` raises/lowers detail.
//!
//! Register for testing (elevated prompt):
//!   `sc.exe create xsecure binPath= "<path>\xsecure-service.exe" start= demand`
//!   `sc.exe start xsecure` / `sc.exe stop xsecure` / `sc.exe delete xsecure`
//! The service runs as LocalSystem by default.
//!
//! Recovery: `xsecure-service --cleanup-killswitch` (elevated) removes every kill-switch filter,
//! whether or not the service is running. The kill switch is persistent on purpose (fail-closed
//! after a crash), so a dev who crashed it offline needs this command.

#[cfg(windows)]
fn main() {
    win::main();
}

#[cfg(not(windows))]
fn main() {
    println!("xsecure-service {} (service host is Windows-only for now)", env!("CARGO_PKG_VERSION"));
}

#[cfg(windows)]
mod win {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use xsecure_service::ipc_server::{Config, DEFAULT_PIPE, Server, ServerHandle};
    use xsecure_service::platform::{host, killswitch, secrets, transport};
    use xsecure_service::service_ctl;
    use xsecure_service::store::Store;
    use xsecure_service::{log, log_error, log_info, log_warn};

    const NAME: &str = "xsecure";
    const USAGE: &str = "usage: xsecure-service [--version | -V | --console [--engine-dir <path>] [--state-dir <path>] [--log-dir <path>] | --user-mode [--pipe <name>] [--state-dir <path>] [--engine-dir <path>] [--log-dir <path>] [--parent-pid <pid>] | --install [--start] [--auto] [--engine-dir <path>] [--install-dir <path>] | --start | --stop | --uninstall [--install-dir <path>] | --status | --cleanup-killswitch | --killswitch-status]";

    define_windows_service!(ffi_service_main, service_main);

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.is_empty() {
            // Started by the SCM; fails immediately when run from a normal console.
            if let Err(e) = service_dispatcher::start(NAME, ffi_service_main) {
                eprintln!("not started by the service manager ({e}); use --console for development");
                std::process::exit(1);
            }
        } else if args == ["--version"] || args == ["-V"] {
            println!("xsecure-service {}", env!("CARGO_PKG_VERSION"));
        } else if args[0] == "--console" {
            std::process::exit(match console(&args[1..]) {
                Ok(()) => 0,
                Err(e) => {
                    log_error!("console mode failed: {e}");
                    1
                }
            });
        } else if args[0] == "--user-mode" {
            std::process::exit(match user_mode(&args[1..]) {
                Ok(()) => 0,
                Err(e) => {
                    log_error!("user mode failed: {e}");
                    eprintln!("error: {e}");
                    1
                }
            });
        } else if args == ["--cleanup-killswitch"] {
            std::process::exit(match cleanup_killswitch() {
                Ok(()) => 0,
                Err(e) => {
                    log_error!("kill switch cleanup failed: {e} (this needs an elevated Administrator prompt)");
                    1
                }
            });
        } else if args == ["--killswitch-status"] {
            std::process::exit(match killswitch::describe() {
                Ok(lines) => {
                    lines.iter().for_each(|l| println!("{l}"));
                    0
                }
                Err(e) => {
                    eprintln!("error: {e} (this needs an elevated Administrator prompt)");
                    1
                }
            });
        } else {
            match service_ctl::parse_command(&args) {
                Ok(cmd) => std::process::exit(match service_ctl::run(cmd) {
                    Ok(()) => 0,
                    Err(e) => {
                        log::init(&log::default_dir(), false);
                        log_error!("service command {args:?} failed: {e}");
                        eprintln!("error: {e}");
                        1
                    }
                }),
                Err(e) => {
                    eprintln!("error: {e}");
                    eprintln!("{USAGE}");
                    std::process::exit(2);
                }
            }
        }
    }

    fn cleanup_killswitch() -> std::io::Result<()> {
        // Logged too: this is the recovery path after a crash, so it belongs in the same file the
        // crash did not get to write.
        log::init(&log::default_dir(), true);
        let before = killswitch::filter_count()?;
        log_info!("kill switch cleanup: {before} filter(s) before");
        killswitch::cleanup_stale()?;
        let after = killswitch::filter_count();
        log_info!("kill switch cleanup: {after:?} filter(s) after");
        println!("kill switch filters before: {before}");
        println!("kill switch filters after: {}", after?);
        Ok(())
    }

    /// Startup policy: with the setting off, drop filters left by a previous run; with it on,
    /// leave them alone. A crash then keeps the machine blocked (fail-closed) until the service
    /// is up again and the user connects, or runs `--cleanup-killswitch`.
    fn startup_killswitch(store: &Store) {
        // A run that did not shut down cleanly leaves its IKEv2 entry in Windows' VPN list.
        xsecure_service::kernel_tunnel::remove_entry();
        if store.settings().kill_switch {
            log_info!("startup: kill switch is on, leaving any existing filters in place");
            return;
        }
        match killswitch::cleanup_stale() {
            Ok(()) => log_info!("startup: kill switch is off, stale filters removed"),
            Err(e) => {
                log_warn!("startup: kill switch cleanup failed: {e}");
            }
        }
    }

    fn exe_engine_dir() -> std::io::Result<PathBuf> {
        host::exe_engine_dir()
    }

    static CONSOLE_STOP: OnceLock<ServerHandle> = OnceLock::new();

    unsafe extern "system" fn on_ctrl(_kind: u32) -> i32 {
        log_info!("console control event received, stopping");
        if let Some(h) = CONSOLE_STOP.get() {
            h.stop();
        }
        1 // handled: do not terminate abruptly, let run() return and drop the engine
    }

    fn console(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
        let (mut engine_dir, mut state_dir, mut log_dir) = (None, None, None);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let v = it.next().ok_or("missing value")?;
            match a.as_str() {
                "--engine-dir" => engine_dir = Some(PathBuf::from(v)),
                "--state-dir" => state_dir = Some(PathBuf::from(v)),
                "--log-dir" => log_dir = Some(PathBuf::from(v)),
                _ => return Err(format!("unknown argument {a}").into()),
            }
        }
        let engine_dir = match engine_dir {
            Some(d) => d,
            None => exe_engine_dir()?,
        };
        let store = match state_dir {
            Some(d) => Store::open(d)?,
            None => Store::open_default()?,
        };
        let log_dir = log_dir.unwrap_or_else(|| store.dir().join("logs"));
        log::init(&log_dir, true);
        log_info!("xsecure-service {} starting in console mode", env!("CARGO_PKG_VERSION"));
        log_info!("engine dir: {}", engine_dir.display());
        log_info!("state dir: {}", store.dir().display());
        log_info!("log dir: {}", log_dir.display());
        startup_killswitch(&store);
        let server = match Server::new(store, Config::privileged(DEFAULT_PIPE.into(), true, engine_dir.clone())) {
            Ok(s) => s,
            Err(e) => {
                log_error!("cannot create the service pipe {DEFAULT_PIPE}: {e}");
                return Err(e.into());
            }
        };
        let _ = CONSOLE_STOP.set(server.handle());
        // SAFETY: on_ctrl matches PHANDLER_ROUTINE.
        unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
        println!("xsecure-service listening on {DEFAULT_PIPE} (Ctrl+C to stop)");
        log_info!("listening on {DEFAULT_PIPE}");
        server.run()?;
        log_info!("server loop returned, engine stopping");
        println!("stopped");
        Ok(())
    }

    fn user_mode(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
        let (mut pipe, mut state_dir, mut engine_dir, mut log_dir, mut parent_pid) =
            (None, None, None, None, None);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let v = it.next().ok_or("missing value")?;
            match a.as_str() {
                "--pipe" => pipe = Some(v.to_string()),
                "--state-dir" => state_dir = Some(PathBuf::from(v)),
                "--engine-dir" => engine_dir = Some(PathBuf::from(v)),
                "--log-dir" => log_dir = Some(PathBuf::from(v)),
                "--parent-pid" => {
                    let pid: u32 = v.parse().map_err(|_| format!("invalid --parent-pid: {v}"))?;
                    if pid == 0 {
                        return Err("invalid --parent-pid: 0".into());
                    }
                    parent_pid = Some(pid);
                }
                _ => return Err(format!("unknown argument {a}").into()),
            }
        }
        let pipe_name = pipe.unwrap_or_else(|| host::default_user_pipe(parent_pid));
        transport::validate_pipe_name(&pipe_name)?;
        let engine_dir = match engine_dir {
            Some(d) => d,
            None => exe_engine_dir()?,
        };
        let state_dir = match state_dir {
            Some(d) => d,
            None => secrets::default_user_state_dir()?,
        };
        let store = Store::open_user(state_dir)?;
        let log_dir = log_dir.unwrap_or_else(|| store.dir().join("logs"));
        log::init(&log_dir, false);
        log_info!("xsecure-service {} starting in user mode (System Proxy only)", env!("CARGO_PKG_VERSION"));
        log_info!("pipe: {pipe_name}");
        log_info!("engine dir: {}", engine_dir.display());
        log_info!("state dir: {}", store.dir().display());
        if let Some(pid) = parent_pid {
            log_info!("parent watchdog armed for pid {pid}");
        }
        let server = Server::new(store, Config::user_mode(pipe_name.clone(), engine_dir))?;
        let handle = server.handle();
        let _ = CONSOLE_STOP.set(handle.clone());
        // SAFETY: on_ctrl matches PHANDLER_ROUTINE.
        unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
        let stop_handle = handle.clone();
        host::spawn_parent_watchdog(parent_pid, true, move || {
            log_info!("parent process exited or stdin closed; stopping user-mode service");
            stop_handle.stop();
        });
        log_info!("user-mode server listening on {pipe_name}");
        server.run()?;
        log_info!("user-mode server stopped cleanly");
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            log_error!("service failed: {e}");
        }
    }

    fn run_service() -> Result<(), Box<dyn std::error::Error>> {
        let slot: Arc<OnceLock<ServerHandle>> = Arc::new(OnceLock::new());
        let early_stop = Arc::new(AtomicBool::new(false));
        let slot2 = slot.clone();
        let early_stop2 = early_stop.clone();
        let status = service_control_handler::register(NAME, move |ctl| match ctl {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                log_info!("SCM stop request");
                early_stop2.store(true, Ordering::SeqCst);
                if let Some(h) = slot2.get() {
                    h.stop();
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let set = |state, accepted, code: u32| {
            let _ = status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accepted,
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            });
        };
        set(ServiceState::StartPending, ServiceControlAccept::empty(), 0);
        let started = (|| -> Result<Server, Box<dyn std::error::Error>> {
            // Harden/open %ProgramData%\xsecure BEFORE initializing the file logger so `logs\`
            // inherits the protected SYSTEM + Administrators DACL and no open log handle blocks
            // wiping an untrusted pre-created directory.
            let store = Store::open_default()?;
            log::init(&store.dir().join("logs"), false);
            log_info!("xsecure-service {} starting as a Windows service", env!("CARGO_PKG_VERSION"));
            log_info!("state dir: {}", store.dir().display());
            startup_killswitch(&store);
            let engine_dir = exe_engine_dir()?;
            log_info!("engine dir: {}", engine_dir.display());
            Ok(Server::new(store, Config::privileged(DEFAULT_PIPE.into(), false, engine_dir))?)
        })();
        let server = match started {
            Ok(s) => s,
            Err(e) => {
                log_error!("service startup failed: {e}");
                set(ServiceState::Stopped, ServiceControlAccept::empty(), 1);
                return Err(e);
            }
        };
        let handle = server.handle();
        let _ = slot.set(handle.clone());
        if early_stop.load(Ordering::SeqCst) {
            log_info!("SCM stop received during startup; shutting down before accept loop");
            handle.stop();
        }
        set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0);
        log_info!("service is running");
        let r = server.run();
        log_info!("service loop returned ({:?}), reporting stopped", r.as_ref().err());
        set(ServiceState::Stopped, ServiceControlAccept::empty(), u32::from(r.is_err()));
        Ok(r?)
    }
}
