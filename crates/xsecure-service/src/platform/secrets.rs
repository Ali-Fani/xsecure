// SPDX-License-Identifier: GPL-2.0-or-later

//! Secret protection and state directory hardening (DPAPI on Windows; Unix stubs).

#[cfg(not(windows))]
use std::io;
#[cfg(not(windows))]
use std::path::{Path, PathBuf};

/// Encryption scope for persisted service state (`state.bin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataScope {
    /// Machine-scope DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`), used by the LocalSystem service.
    #[default]
    Machine,
    /// User-scope DPAPI (without `CRYPTPROTECT_LOCAL_MACHINE`), used by `--user-mode`.
    User,
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
        CryptUnprotectData,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };

    use super::DataScope;
    use crate::platform::transport::current_user_sid_string;
    use crate::winsec::Sd;

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
    }

    fn take(ok: i32, out: CRYPT_INTEGER_BLOB) -> io::Result<Vec<u8>> {
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success pbData points to cbData bytes allocated by the API; freed here.
        unsafe {
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData as _);
            Ok(v)
        }
    }

    pub fn protect(data: &[u8], scope: DataScope) -> io::Result<Vec<u8>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        let flags = match scope {
            DataScope::Machine => CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            DataScope::User => CRYPTPROTECT_UI_FORBIDDEN,
        };
        // SAFETY: input outlives the call.
        let ok = unsafe {
            CryptProtectData(&input, null(), null(), null(), null(), flags, &mut out)
        };
        take(ok, out)
    }

    pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        // SAFETY: input outlives the call; CryptUnprotectData handles both machine and user scope.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        take(ok, out)
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: valid handle owned by this guard.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Creates/hardens `dir` for the requested scope.
    /// * `Machine`: owner = Administrators, DACL = SYSTEM + Administrators (delegates to `store::dpapi::secure_dir`).
    /// * `User`: plain directory check (no reparse point) + protected DACL = SYSTEM + current user SID.
    pub fn secure_state_dir(dir: &Path, scope: DataScope) -> io::Result<()> {
        match scope {
            DataScope::Machine => crate::store::dpapi::secure_dir(dir),
            DataScope::User => secure_user_dir(dir),
        }
    }

    fn secure_user_dir(dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: wide is NUL-terminated.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let h = Handle(h);
        // SAFETY: zeroed POD out-parameter; handle valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "user state directory is not a plain directory",
            ));
        }

        let sid = current_user_sid_string()?;
        let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})");
        let want = Sd::from_sddl(&sddl)?;
        let (mut dacl, mut present, mut defaulted): (*mut ACL, i32, i32) = (null_mut(), 0, 0);
        // SAFETY: want.0 is a valid descriptor that outlives the DACL pointer.
        let ok = unsafe {
            GetSecurityDescriptorDacl(want.0, &mut present, &mut dacl, &mut defaulted) != 0
        };
        if !ok || present == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: handle has WRITE_DAC; dacl points into `want`.
        let rc = unsafe {
            SetSecurityInfo(
                h.0,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(())
    }

    pub fn default_user_state_dir() -> io::Result<PathBuf> {
        let base = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "LOCALAPPDATA not set"))?;
        Ok(PathBuf::from(base).join("xsecure").join("user-state"))
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
pub fn protect(data: &[u8], _scope: DataScope) -> io::Result<Vec<u8>> {
    Ok(data.to_vec())
}

#[cfg(not(windows))]
pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
    Ok(data.to_vec())
}

#[cfg(not(windows))]
pub fn secure_state_dir(dir: &Path, _scope: DataScope) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(not(windows))]
pub fn default_user_state_dir() -> io::Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state").into_os_string()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HOME not set"))?;
    Ok(PathBuf::from(base).join("xsecure").join("user-state"))
}
