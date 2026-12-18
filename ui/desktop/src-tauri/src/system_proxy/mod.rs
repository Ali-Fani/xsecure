// SPDX-License-Identifier: MIT

//! Cross-platform OS system-proxy management with crash-safe backup & restore.
//!
//! Because the privileged service runs outside the interactive user session on
//! Windows (`LocalSystem`), HKCU WinInet proxy settings are managed here by the
//! unprivileged desktop UI process.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};

#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

static APPLIED_PORT: AtomicU16 = AtomicU16::new(0);

/// Crash-safe snapshot of the user's original proxy configuration.
///
/// Field aliases keep recovery compatible with backups written by the legacy
/// WinUI 3 client (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, `PacSaved`,
/// `AutoConfigUrl`, `AutoDetect`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProxyBackup {
    #[serde(alias = "ProxyEnable", default)]
    pub proxy_enable: u32,
    #[serde(alias = "ProxyServer", default)]
    pub proxy_server: Option<String>,
    #[serde(alias = "ProxyOverride", default)]
    pub proxy_override: Option<String>,
    #[serde(alias = "PacSaved", default)]
    pub pac_saved: bool,
    #[serde(alias = "AutoConfigUrl", default)]
    pub auto_config_url: Option<String>,
    #[serde(alias = "AutoDetect", default)]
    pub auto_detect: Option<u32>,
}

impl ProxyBackup {
    pub fn load_from(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path).map_err(|e| format!("read backup failed: {e}"))?;
        let parsed = serde_json::from_str::<Self>(&raw)
            .map_err(|e| format!("parse backup failed: {e}"))?;
        Ok(Some(parsed))
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes)?;
        if let Err(err) = fs::rename(&tmp, path) {
            #[cfg(windows)]
            {
                if path.exists() {
                    let _ = fs::remove_file(path);
                }
                fs::rename(&tmp, path).map_err(|_| err)?;
            }
            #[cfg(not(windows))]
            {
                return Err(err);
            }
        }
        Ok(())
    }
}

pub fn backup_path() -> PathBuf {
    crate::ui_settings::data_dir().join("proxy-backup.json")
}

pub fn applied_port() -> u16 {
    APPLIED_PORT.load(Ordering::SeqCst)
}

/// Recovers stale proxy settings if a previous UI run crashed while active.
pub fn recover_if_stale(service_running_system_proxy: bool) {
    if !service_running_system_proxy && backup_path().exists() {
        restore();
    }
}

/// Applies the loopback HTTP/SOCKS system proxy for `port` unless already applied.
pub fn apply(port: u16, bypass: &str, force: bool) -> Result<(), String> {
    if port == 0 {
        return Err("proxy port must be non-zero".to_string());
    }
    if !force && APPLIED_PORT.load(Ordering::SeqCst) == port {
        return Ok(());
    }
    let clean_bypass = if bypass.trim().is_empty() {
        crate::ui_settings::DEFAULT_PROXY_BYPASS
    } else {
        bypass.trim()
    };

    #[cfg(windows)]
    windows::apply(port, clean_bypass, &backup_path())?;
    #[cfg(target_os = "linux")]
    linux::apply(port, clean_bypass, &backup_path())?;
    #[cfg(target_os = "macos")]
    macos::apply(port, clean_bypass, &backup_path())?;

    APPLIED_PORT.store(port, Ordering::SeqCst);
    crate::log::info(format!("system proxy enabled at 127.0.0.1:{port}"));
    Ok(())
}

/// Restores the user's original proxy configuration. Idempotent and non-panicking.
pub fn restore() {
    #[cfg(windows)]
    let result = windows::restore(&backup_path());
    #[cfg(target_os = "linux")]
    let result = linux::restore(&backup_path());
    #[cfg(target_os = "macos")]
    let result = macos::restore(&backup_path());

    match result {
        Ok(true) => crate::log::info("system proxy restored"),
        Ok(false) => {}
        Err(err) => crate::log::warn(format!("failed to restore system proxy: {err}")),
    }
    APPLIED_PORT.store(0, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_reads_legacy_pascal_case_json() {
        let legacy = r#"{
            "ProxyEnable": 1,
            "ProxyServer": "10.0.0.1:8080",
            "ProxyOverride": "<local>",
            "PacSaved": true,
            "AutoConfigUrl": "http://corp.local/pac",
            "AutoDetect": 0
        }"#;
        let parsed: ProxyBackup = serde_json::from_str(legacy).expect("parse legacy backup");
        assert_eq!(parsed.proxy_enable, 1);
        assert_eq!(parsed.proxy_server.as_deref(), Some("10.0.0.1:8080"));
        assert_eq!(parsed.proxy_override.as_deref(), Some("<local>"));
        assert!(parsed.pac_saved);
        assert_eq!(parsed.auto_config_url.as_deref(), Some("http://corp.local/pac"));
        assert_eq!(parsed.auto_detect, Some(0));
    }

    #[test]
    fn backup_round_trips_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "xsecure-proxy-backup-test-{}",
            std::process::id()
        ));
        let path = dir.join("proxy-backup.json");
        let original = ProxyBackup {
            proxy_enable: 0,
            proxy_server: Some("127.0.0.1:8888".into()),
            proxy_override: Some("localhost;<local>".into()),
            pac_saved: true,
            auto_config_url: None,
            auto_detect: Some(1),
        };
        original.save_to(&path).expect("save backup");
        let loaded = ProxyBackup::load_from(&path).expect("load ok").expect("some");
        assert_eq!(loaded, original);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_backup_returns_error() {
        let dir = std::env::temp_dir().join(format!(
            "xsecure-proxy-corrupt-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("proxy-backup.json");
        fs::write(&path, "{not valid json").unwrap();
        assert!(ProxyBackup::load_from(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
