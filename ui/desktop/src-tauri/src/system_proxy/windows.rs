// SPDX-License-Identifier: MIT

//! Windows HKCU WinInet system-proxy backend.

use super::ProxyBackup;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

const INTERNET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

struct RegKey(HKEY);

impl RegKey {
    fn open_rw(subkey: &str) -> Result<Self, String> {
        let wide = to_wide(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: wide is NUL-terminated; hkey receives a valid handle on ERROR_SUCCESS.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                KEY_READ | KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegOpenKeyExW failed with code {status}"));
        }
        Ok(Self(hkey))
    }

    fn get_dword(&self, name: &str) -> Option<u32> {
        let wide = to_wide(name);
        let mut ty: u32 = 0;
        let mut value: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: value has size `size`, wide is NUL-terminated.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                wide.as_ptr(),
                ptr::null_mut(),
                &mut ty,
                (&mut value as *mut u32).cast::<u8>(),
                &mut size,
            )
        };
        if status == ERROR_SUCCESS && ty == REG_DWORD {
            Some(value)
        } else {
            None
        }
    }

    fn get_string(&self, name: &str) -> Option<String> {
        let wide = to_wide(name);
        let mut ty: u32 = 0;
        let mut size: u32 = 0;
        // SAFETY: probing required byte length with null data pointer.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                wide.as_ptr(),
                ptr::null_mut(),
                &mut ty,
                ptr::null_mut(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS || ty != REG_SZ || size == 0 {
            return None;
        }
        let u16_len = (size as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        // SAFETY: buf holds at least `size` bytes.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                wide.as_ptr(),
                ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr().cast::<u8>(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS || ty != REG_SZ {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }

    fn set_dword(&self, name: &str, value: u32) -> Result<(), String> {
        let wide = to_wide(name);
        // SAFETY: value lives for the duration of the call; size matches u32.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                wide.as_ptr(),
                0,
                REG_DWORD,
                (&value as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW({name}) failed with code {status}"));
        }
        Ok(())
    }

    fn set_string(&self, name: &str, value: &str) -> Result<(), String> {
        let wide_name = to_wide(name);
        let wide_val = to_wide(value);
        let byte_len = (wide_val.len() * std::mem::size_of::<u16>()) as u32;
        // SAFETY: wide_name and wide_val are NUL-terminated UTF-16 buffers.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                wide_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW({name}) failed with code {status}"));
        }
        Ok(())
    }

    fn delete_value(&self, name: &str) {
        let wide = to_wide(name);
        // SAFETY: wide is NUL-terminated; missing value errors are harmless.
        let _ = unsafe { RegDeleteValueW(self.0, wide.as_ptr()) };
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle acquired from RegOpenKeyExW and closed once here.
            unsafe { RegCloseKey(self.0) };
        }
    }
}

fn notify_wininet() {
    // SAFETY: Broadcasts settings refresh to WinInet with null handle and empty buffer.
    unsafe {
        let _ = InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, ptr::null_mut(), 0);
        let _ = InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0);
    }
}

pub fn apply(port: u16, bypass: &str, backup_path: &Path) -> Result<(), String> {
    let key = RegKey::open_rw(INTERNET_SETTINGS_KEY)?;

    // Save the user's original configuration once before mutating registry values.
    let existing = match ProxyBackup::load_from(backup_path) {
        Ok(b) => b,
        Err(err) => {
            crate::log::warn(format!("corrupt proxy-backup.json during apply ({err}); replacing"));
            let _ = fs::remove_file(backup_path);
            None
        }
    };

    if existing.as_ref().is_none_or(|b| !b.pac_saved) {
        let mut backup = existing.unwrap_or_else(|| ProxyBackup {
            proxy_enable: key.get_dword("ProxyEnable").unwrap_or(0),
            proxy_server: key.get_string("ProxyServer"),
            proxy_override: key.get_string("ProxyOverride"),
            pac_saved: false,
            auto_config_url: None,
            auto_detect: None,
        });
        backup.pac_saved = true;
        backup.auto_config_url = key.get_string("AutoConfigURL");
        backup.auto_detect = key.get_dword("AutoDetect");
        backup
            .save_to(backup_path)
            .map_err(|e| format!("failed to write proxy backup: {e}"))?;
    }

    let addr = format!("127.0.0.1:{port}");
    key.set_dword("ProxyEnable", 1)?;
    key.set_string("ProxyServer", &addr)?;
    key.set_string("ProxyOverride", bypass)?;
    // Disable PAC / auto-detect so browsers reliably use the loopback proxy.
    key.set_dword("AutoDetect", 0)?;
    key.delete_value("AutoConfigURL");
    notify_wininet();
    Ok(())
}

pub fn restore(backup_path: &Path) -> Result<bool, String> {
    if !backup_path.exists() {
        return Ok(false);
    }

    let backup = match ProxyBackup::load_from(backup_path) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(false),
        Err(err) => {
            crate::log::warn(format!(
                "corrupt proxy-backup.json during restore ({err}); clearing loopback proxy if set"
            ));
            if let Ok(key) = RegKey::open_rw(INTERNET_SETTINGS_KEY)
                && key
                    .get_string("ProxyServer")
                    .is_some_and(|s| s.starts_with("127.0.0.1:"))
            {
                let _ = key.set_dword("ProxyEnable", 0);
                notify_wininet();
            }
            let _ = fs::remove_file(backup_path);
            return Ok(true);
        }
    };

    let key = RegKey::open_rw(INTERNET_SETTINGS_KEY)?;
    key.set_dword("ProxyEnable", backup.proxy_enable)?;
    match backup.proxy_server.as_deref() {
        Some(v) => key.set_string("ProxyServer", v)?,
        None => key.delete_value("ProxyServer"),
    }
    match backup.proxy_override.as_deref() {
        Some(v) => key.set_string("ProxyOverride", v)?,
        None => key.delete_value("ProxyOverride"),
    }
    if backup.pac_saved {
        match backup.auto_config_url.as_deref() {
            Some(v) => key.set_string("AutoConfigURL", v)?,
            None => key.delete_value("AutoConfigURL"),
        }
        match backup.auto_detect {
            Some(v) => key.set_dword("AutoDetect", v)?,
            None => key.delete_value("AutoDetect"),
        }
    }
    notify_wininet();
    let _ = fs::remove_file(backup_path);
    Ok(true)
}
