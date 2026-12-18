// SPDX-License-Identifier: MIT

//! UI-only preferences persisted in `%LOCALAPPDATA%\xsecure\ui-settings.json`
//! (or platform equivalent). Never stores VPN credentials or subscription URLs.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const DEFAULT_PROXY_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Beta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    pub language: String,
    pub theme: String,
    pub minimize_to_tray: bool,
    pub autostart: bool,
    #[serde(alias = "notifications_enabled")]
    pub notifications: bool,
    #[serde(alias = "auto_set_system_proxy")]
    pub auto_system_proxy: bool,
    #[serde(alias = "system_proxy_bypass")]
    pub proxy_bypass: String,
    /// Opt-in automatic crash and error reporting (scrubbed before transmission).
    pub sentry_enabled: bool,
    pub auto_check_updates: bool,
    /// `"stable"` (default) or opt-in `"beta"`.
    pub update_channel: UpdateChannel,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            language: "en".to_string(),
            theme: "system".to_string(),
            minimize_to_tray: true,
            autostart: false,
            notifications: true,
            auto_system_proxy: true,
            proxy_bypass: DEFAULT_PROXY_BYPASS.to_string(),
            sentry_enabled: false,
            auto_check_updates: true,
            update_channel: UpdateChannel::Stable,
        }
    }
}

impl UiSettings {
    pub fn normalized(mut self) -> Self {
        self.language = if self.language.eq_ignore_ascii_case("fa") {
            "fa".to_string()
        } else {
            "en".to_string()
        };
        if self.proxy_bypass.trim().is_empty() {
            self.proxy_bypass = DEFAULT_PROXY_BYPASS.to_string();
        } else {
            self.proxy_bypass = self.proxy_bypass.trim().to_string();
        }
        let theme = self.theme.trim().to_ascii_lowercase();
        self.theme = match theme.as_str() {
            "light" | "dark" => theme,
            _ => "system".to_string(),
        };
        self
    }

    pub fn is_rtl(&self) -> bool {
        self.language == "fa"
    }

    pub fn load_from(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str::<Self>(&raw)
                .map(Self::normalized)
                .unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(&self.clone().normalized())
            .map_err(io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes)?;
        // Atomic replace on Unix; on Windows replace existing file safely.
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

/// Returns the per-user xsecure UI data directory.
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("xsecure");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("xsecure");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("xsecure");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config").join("xsecure");
        }
    }
    std::env::temp_dir().join("xsecure")
}

pub fn settings_path() -> PathBuf {
    data_dir().join("ui-settings.json")
}

fn store() -> &'static Mutex<UiSettings> {
    static STORE: OnceLock<Mutex<UiSettings>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(UiSettings::load_from(&settings_path())))
}

pub fn get() -> UiSettings {
    store().lock().map(|g| g.clone()).unwrap_or_default()
}

pub fn set(next: UiSettings) -> io::Result<UiSettings> {
    let clean = next.normalized();
    clean.save_to(&settings_path())?;
    if let Ok(mut guard) = store().lock() {
        *guard = clean.clone();
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_sanitizes_invalid_fields() {
        let s = UiSettings {
            language: "de".into(),
            theme: "MIDNIGHT".into(),
            proxy_bypass: "   ".into(),
            ..Default::default()
        }
        .normalized();
        assert_eq!(s.language, "en");
        assert_eq!(s.theme, "system");
        assert_eq!(s.proxy_bypass, DEFAULT_PROXY_BYPASS);
        assert!(!s.is_rtl());

        let fa = UiSettings {
            language: "FA".into(),
            theme: "Dark".into(),
            ..Default::default()
        }
        .normalized();
        assert_eq!(fa.language, "fa");
        assert_eq!(fa.theme, "dark");
        assert!(fa.is_rtl());
    }

    #[test]
    fn round_trip_save_and_load_with_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "xsecure-ui-settings-test-{}",
            std::process::id()
        ));
        let path = dir.join("ui-settings.json");
        let original = UiSettings {
            language: "fa".into(),
            theme: "dark".into(),
            update_channel: UpdateChannel::Beta,
            auto_check_updates: false,
            sentry_enabled: true,
            ..Default::default()
        };
        original.save_to(&path).expect("save settings");
        let loaded = UiSettings::load_from(&path);
        assert_eq!(loaded, original);

        // Older v0.1.9 JSON without updater fields deserializes cleanly with defaults.
        fs::write(&path, r#"{"language":"fa","minimize_to_tray":false}"#).unwrap();
        let legacy = UiSettings::load_from(&path);
        assert_eq!(legacy.language, "fa");
        assert!(!legacy.minimize_to_tray);
        assert_eq!(legacy.update_channel, UpdateChannel::Stable);
        assert!(legacy.auto_check_updates);

        let _ = fs::remove_dir_all(&dir);
    }
}
