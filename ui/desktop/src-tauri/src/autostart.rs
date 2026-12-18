// SPDX-License-Identifier: MIT

//! Launch-at-sign-in toggle (minimized to tray).

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE_NAME: &str = "xsecure";

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn is_enabled() -> bool {
        let key_w = to_wide(RUN_KEY);
        let val_w = to_wide(VALUE_NAME);
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: key_w is NUL-terminated; hkey receives a handle on ERROR_SUCCESS.
        let opened = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if opened != ERROR_SUCCESS {
            return false;
        }
        let mut ty: u32 = 0;
        let mut size: u32 = 0;
        // SAFETY: querying value type and byte length only.
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                ptr::null_mut(),
                &mut ty,
                ptr::null_mut(),
                &mut size,
            )
        };
        // SAFETY: hkey was opened above.
        unsafe { RegCloseKey(hkey) };
        status == ERROR_SUCCESS && ty == REG_SZ && size > 2
    }

    pub fn set_enabled(enabled: bool) -> Result<(), String> {
        let key_w = to_wide(RUN_KEY);
        let val_w = to_wide(VALUE_NAME);
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: key_w is NUL-terminated; opens or creates HKCU Run key.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                key_w.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_SET_VALUE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW failed with code {status}"));
        }

        let res = if enabled {
            match std::env::current_exe() {
                Ok(exe) => {
                    let cmd = format!("\"{}\" --minimized", exe.display());
                    let cmd_w = to_wide(&cmd);
                    let len = (cmd_w.len() * std::mem::size_of::<u16>()) as u32;
                    // SAFETY: val_w and cmd_w are NUL-terminated UTF-16 buffers.
                    let st = unsafe {
                        RegSetValueExW(
                            hkey,
                            val_w.as_ptr(),
                            0,
                            REG_SZ,
                            cmd_w.as_ptr().cast::<u8>(),
                            len,
                        )
                    };
                    if st == ERROR_SUCCESS {
                        Ok(())
                    } else {
                        Err(format!("RegSetValueExW failed with code {st}"))
                    }
                }
                Err(e) => Err(format!("cannot determine executable path: {e}")),
            }
        } else {
            // SAFETY: val_w is NUL-terminated; missing value is not an error.
            let _ = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
            Ok(())
        };

        // SAFETY: hkey was created/opened above.
        unsafe { RegCloseKey(hkey) };
        res
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn is_enabled() -> bool {
        false
    }

    pub fn set_enabled(_enabled: bool) -> Result<(), String> {
        Err("autostart is not yet implemented on this platform".to_string())
    }
}

pub fn is_enabled() -> bool {
    imp::is_enabled()
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    imp::set_enabled(enabled)
}
