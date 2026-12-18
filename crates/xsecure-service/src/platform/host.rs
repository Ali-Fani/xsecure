// SPDX-License-Identifier: GPL-2.0-or-later

//! Service host lifecycle helpers (engine dir resolution, parent-PID/stdin-EOF watchdog).

use std::io;
use std::path::PathBuf;

/// Returns `<dir of this exe>/engines`.
pub fn exe_engine_dir() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.parent().map(|p| p.join("engines")).unwrap_or_default())
}

/// Default per-user IPC endpoint path for `--user-mode`.
pub fn default_user_pipe(parent_pid: Option<u32>) -> String {
    let id = parent_pid.unwrap_or_else(std::process::id);
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\xsecure-user-{id}")
    }
    #[cfg(not(windows))]
    {
        format!("/tmp/xsecure-user-{id}.sock")
    }
}

#[cfg(windows)]
mod imp {
    use std::io::Read;
    use std::sync::Arc;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
    use windows_sys::Win32::System::Threading::{
        INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    /// Returns true if stdin is connected to an anonymous/named pipe (not NUL or a console).
    pub fn is_stdin_pipe() -> bool {
        // SAFETY: querying the standard input handle type has no side effects.
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            !h.is_null() && h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_PIPE
        }
    }

    /// Spawns watchdog threads for `--user-mode` so engines exit cleanly if the parent UI crashes
    /// or closes its stdin pipe.
    ///
    /// * If `parent_pid` is `Some(pid)`: opens the process with `SYNCHRONIZE` and waits on it.
    ///   If the process is already gone (`OpenProcess` fails), `on_exit` is called immediately.
    /// * If `watch_stdin` is true AND stdin is a pipe (`FILE_TYPE_PIPE`): reads until EOF/error
    ///   and calls `on_exit`.
    pub fn spawn_parent_watchdog(
        parent_pid: Option<u32>,
        watch_stdin: bool,
        on_exit: impl Fn() + Send + Sync + 'static,
    ) {
        let cb = Arc::new(on_exit);
        if let Some(pid) = parent_pid {
            // SAFETY: PROCESS_SYNCHRONIZE is the minimal right required to wait for process termination.
            let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            if handle.is_null() {
                cb();
                return;
            }
            let h_val = handle as usize;
            let cb_pid = Arc::clone(&cb);
            std::thread::Builder::new()
                .name("xsecure-parent-pid-watchdog".into())
                .spawn(move || {
                    // SAFETY: valid SYNCHRONIZE handle owned by this thread until CloseHandle.
                    unsafe {
                        let _ = WaitForSingleObject(h_val as _, INFINITE);
                        CloseHandle(h_val as _);
                    }
                    cb_pid();
                })
                .ok();
        }
        if watch_stdin && is_stdin_pipe() {
            let cb_in = Arc::clone(&cb);
            std::thread::Builder::new()
                .name("xsecure-stdin-eof-watchdog".into())
                .spawn(move || {
                    let mut stdin = std::io::stdin().lock();
                    let mut buf = [0u8; 64];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) | Err(_) => {
                                cb_in();
                                break;
                            }
                            Ok(_) => {}
                        }
                    }
                })
                .ok();
        }
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
pub fn is_stdin_pipe() -> bool {
    false
}

#[cfg(not(windows))]
pub fn spawn_parent_watchdog(
    _parent_pid: Option<u32>,
    _watch_stdin: bool,
    _on_exit: impl Fn() + Send + Sync + 'static,
) {
}
