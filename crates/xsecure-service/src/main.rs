// SPDX-License-Identifier: GPL-2.0-or-later

//! xsecure service host.
//!
//! * Service mode (no arguments, started by the SCM): engine dir = `<dir of this exe>\engines`,
//!   state dir = `%ProgramData%\xsecure` (hardened by `Store::open_default`).
//! * `xsecure-service --console [--engine-dir <path>] [--state-dir <path>]`: the same server in
//!   the foreground for development. Ctrl+C stops it cleanly and kills sing-box.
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
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use xsecure_service::killswitch::KillSwitch;
    use xsecure_service::ipc_server::{Config, DEFAULT_PIPE, Server, ServerHandle};
    use xsecure_service::store::Store;

    const NAME: &str = "xsecure";

    define_windows_service!(ffi_service_main, service_main);

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.is_empty() {
            // Started by the SCM; fails immediately when run from a normal console.
            if let Err(e) = service_dispatcher::start(NAME, ffi_service_main) {
                eprintln!("not started by the service manager ({e}); use --console for development");
                std::process::exit(1);
            }
        } else if args[0] == "--console" {
            std::process::exit(match console(&args[1..]) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            });
        } else if args == ["--cleanup-killswitch"] {
            std::process::exit(match cleanup_killswitch() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e} (this needs an elevated Administrator prompt)");
                    1
                }
            });
        } else if args == ["--killswitch-status"] {
            std::process::exit(match KillSwitch::describe() {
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
            eprintln!("usage: xsecure-service --console [--engine-dir <path>] [--state-dir <path>] | --cleanup-killswitch | --killswitch-status");
            std::process::exit(2);
        }
    }

    fn cleanup_killswitch() -> std::io::Result<()> {
        println!("kill switch filters before: {}", KillSwitch::filter_count()?);
        KillSwitch::cleanup_stale()?;
        println!("kill switch filters after: {}", KillSwitch::filter_count()?);
        Ok(())
    }

    /// Startup policy: with the setting off, drop filters left by a previous run; with it on,
    /// leave them alone. A crash then keeps the machine blocked (fail-closed) until the service
    /// is up again and the user connects, or runs `--cleanup-killswitch`.
    fn startup_killswitch(store: &Store) {
        if !store.settings().kill_switch
            && let Err(e) = KillSwitch::cleanup_stale()
        {
            eprintln!("kill switch cleanup failed: {e}");
        }
    }

    fn exe_engine_dir() -> std::io::Result<PathBuf> {
        let exe = std::env::current_exe()?;
        Ok(exe.parent().map(|p| p.join("engines")).unwrap_or_default())
    }

    static CONSOLE_STOP: OnceLock<ServerHandle> = OnceLock::new();

    unsafe extern "system" fn on_ctrl(_kind: u32) -> i32 {
        if let Some(h) = CONSOLE_STOP.get() {
            h.stop();
        }
        1 // handled: do not terminate abruptly, let run() return and drop the engine
    }

    fn console(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
        let (mut engine_dir, mut state_dir) = (None, None);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let v = it.next().ok_or("missing value")?;
            match a.as_str() {
                "--engine-dir" => engine_dir = Some(PathBuf::from(v)),
                "--state-dir" => state_dir = Some(PathBuf::from(v)),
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
        startup_killswitch(&store);
        let server = Server::new(store, Config { pipe_name: DEFAULT_PIPE.into(), dev_owner_access: true, engine_dir })?;
        let _ = CONSOLE_STOP.set(server.handle());
        // SAFETY: on_ctrl matches PHANDLER_ROUTINE.
        unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
        println!("xsecure-service listening on {DEFAULT_PIPE} (Ctrl+C to stop)");
        server.run()?;
        println!("stopped");
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            eprintln!("service failed: {e}");
        }
    }

    fn run_service() -> Result<(), Box<dyn std::error::Error>> {
        let slot: Arc<OnceLock<ServerHandle>> = Arc::new(OnceLock::new());
        let slot2 = slot.clone();
        let status = service_control_handler::register(NAME, move |ctl| match ctl {
            ServiceControl::Stop | ServiceControl::Shutdown => {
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
            let store = Store::open_default()?;
            startup_killswitch(&store);
            Ok(Server::new(store, Config { pipe_name: DEFAULT_PIPE.into(), dev_owner_access: false, engine_dir: exe_engine_dir()? })?)
        })();
        let server = match started {
            Ok(s) => s,
            Err(e) => {
                set(ServiceState::Stopped, ServiceControlAccept::empty(), 1);
                return Err(e);
            }
        };
        let _ = slot.set(server.handle());
        set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0);
        let r = server.run();
        set(ServiceState::Stopped, ServiceControlAccept::empty(), u32::from(r.is_err()));
        Ok(r?)
    }
}
