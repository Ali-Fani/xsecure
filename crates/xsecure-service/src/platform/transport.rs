// SPDX-License-Identifier: GPL-2.0-or-later

//! Local IPC transport abstraction (Windows Named Pipes; Unix domain socket stubs).

#[cfg(not(windows))]
use std::io;

#[cfg(windows)]
mod imp {
    use std::io;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::winsec::Sd;

    /// SYSTEM, Administrators: full. Interactive users: 0x12018B = FILE_READ_DATA 0x1 |
    /// FILE_WRITE_DATA 0x2 | FILE_WRITE_ATTRIBUTES 0x100 (std open needs it) | FILE_READ_EA 0x8 |
    /// FILE_READ_ATTRIBUTES 0x80 | READ_CONTROL 0x20000 | SYNCHRONIZE 0x100000, i.e. no
    /// FILE_APPEND_DATA (= FILE_CREATE_PIPE_INSTANCE), so they cannot add instances of our pipe name.
    /// Clients must therefore open with exactly FILE_READ_DATA | FILE_WRITE_DATA, not GENERIC_*.
    pub const PRIVILEGED_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)";

    /// Returns the SDDL string for the privileged service pipe.
    /// `dev_owner_access` is for dev/tests running unelevated so the owner can add instances.
    pub fn privileged_pipe_sddl(dev_owner_access: bool) -> String {
        if dev_owner_access {
            format!("{PRIVILEGED_PIPE_SDDL}(A;;GA;;;OW)")
        } else {
            PRIVILEGED_PIPE_SDDL.to_string()
        }
    }

    /// Returns the SID string (e.g. `S-1-5-21-...`) of the current process's user token.
    pub fn current_user_sid_string() -> io::Result<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: current process pseudo-handle is always valid; token is closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut needed: u32 = 0;
        // SAFETY: query required buffer size.
        unsafe {
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            let err = io::Error::last_os_error();
            unsafe { CloseHandle(token) };
            return Err(err);
        }
        let mut buf = vec![0u8; needed as usize];
        // SAFETY: buf is sized to `needed` bytes and aligned enough for TOKEN_USER query.
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut _, needed, &mut needed)
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: buffer holds a valid TOKEN_USER structure returned by GetTokenInformation.
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut sid_ptr: *mut u16 = null_mut();
        // SAFETY: user.User.Sid points into `buf` which stays alive; sid_ptr is freed via LocalFree.
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: ConvertSidToStringSidW guarantees NUL-terminated UTF-16 output.
        let sid = unsafe {
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
            LocalFree(sid_ptr as _);
            s
        };
        Ok(sid)
    }

    /// Returns a protected SDDL granting access ONLY to SYSTEM and the current user SID.
    /// Rejects all other users (including other interactive users).
    pub fn user_mode_pipe_sddl() -> io::Result<String> {
        let sid = current_user_sid_string()?;
        Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))
    }

    /// Creates one instance of a Windows Named Pipe with the supplied security descriptor.
    pub fn create_pipe_instance(name: &str, first: bool, sd: &Sd) -> io::Result<HANDLE> {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first {
            // Fails with ACCESS_DENIED if any instance of the name already exists (anti-squatting).
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: wide is NUL-terminated; sa points at a live descriptor.
        let h = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(h)
        }
    }

    /// Validates a user-mode pipe endpoint name starts with `\\.\pipe\`.
    pub fn validate_pipe_name(name: &str) -> io::Result<()> {
        if !name.starts_with(r"\\.\pipe\")
            || name.len() <= r"\\.\pipe\".len()
            || name.chars().any(char::is_control)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pipe name"));
        }
        Ok(())
    }

    // Keep unused import warning clean when checking helper signatures.
    #[allow(dead_code)]
    fn _unused_null() {
        let _: *const u8 = null();
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
pub const DEFAULT_SOCKET: &str = "/run/xsecure/xsecure.sock";

#[cfg(not(windows))]
pub fn user_mode_pipe_sddl() -> io::Result<String> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "named pipes are Windows-only"))
}

#[cfg(not(windows))]
pub fn validate_pipe_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid socket path"));
    }
    Ok(())
}
