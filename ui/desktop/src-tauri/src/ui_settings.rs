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
    /// True once the user picked a channel with the toggle. Until then a
    /// pre-release build follows Beta (see [`resolve_update_channel`]).
    pub update_channel_chosen: bool,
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
            update_channel_chosen: false,
        }
    }
}

/// The channel that applies to a build of `version`, given the stored value.
/// An explicit choice always wins; otherwise pre-release builds use Beta and
/// stable builds keep what is stored.
pub fn resolve_update_channel(stored: UpdateChannel, chosen: bool, version: &str) -> UpdateChannel {
    let is_prerelease = version.split('+').next().is_some_and(|v| v.contains('-'));
    if !chosen && is_prerelease {
        UpdateChannel::Beta
    } else {
        stored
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

    /// Copy with the channel resolved for a build of `version`.
    pub fn resolved_for(mut self, version: &str) -> Self {
        self.update_channel =
            resolve_update_channel(self.update_channel, self.update_channel_chosen, version);
        self
    }

    /// Without an explicit choice an incoming channel is only the resolved
    /// value echoed back, so keep what was stored.
    pub fn keeping_unchosen_channel(mut self, stored: &Self) -> Self {
        if !self.update_channel_chosen {
            self.update_channel = stored.update_channel;
            self.update_channel_chosen = stored.update_channel_chosen;
        }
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

/// Version of this build; `bump-version.ps1 -Check` keeps it equal to
/// `tauri.conf.json`.
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Current settings, with the update channel resolved for this build.
pub fn get() -> UiSettings {
    store()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
        .resolved_for(APP_VERSION)
}

pub fn set(next: UiSettings) -> io::Result<UiSettings> {
    let mut guard = store().lock().unwrap_or_else(|e| e.into_inner());
    let clean = next.keeping_unchosen_channel(&guard).normalized();
    clean.save_to(&settings_path())?;
    *guard = clean.clone();
    Ok(clean.resolved_for(APP_VERSION))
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
    fn update_channel_resolution() {
        use UpdateChannel::{Beta, Stable};
        const ALPHA: &str = "0.2.0-alpha.2";
        const STABLE: &str = "0.2.0";
        // Alpha build, never chosen (legacy files always hold "stable").
        assert_eq!(resolve_update_channel(Stable, false, ALPHA), Beta);
        // Alpha build, explicit Stable.
        assert_eq!(resolve_update_channel(Stable, true, ALPHA), Stable);
        // Stable build, never chosen; build metadata is not a pre-release.
        assert_eq!(resolve_update_channel(Stable, false, STABLE), Stable);
        assert_eq!(resolve_update_channel(Stable, false, "0.2.0+build-7"), Stable);
        // Stable build keeps a legacy Beta opt-in.
        assert_eq!(resolve_update_channel(Beta, false, STABLE), Beta);
    }

    #[test]
    fn unchosen_channel_is_not_persisted_by_unrelated_saves() {
        let stored = UiSettings::default();
        let mut incoming = stored.clone().resolved_for("0.2.0-alpha.2");
        assert_eq!(incoming.update_channel, UpdateChannel::Beta);
        incoming.theme = "dark".into();
        let saved = incoming.keeping_unchosen_channel(&stored);
        assert_eq!(saved.theme, "dark");
        assert_eq!(saved.update_channel, UpdateChannel::Stable);
        assert!(!saved.update_channel_chosen);
    }

    #[test]
    fn explicit_channel_choice_round_trips() {
        let dir = std::env::temp_dir().join(format!(
            "xsecure-ui-channel-test-{}",
            std::process::id()
        ));
        let path = dir.join("ui-settings.json");
        let chosen = UiSettings {
            update_channel_chosen: true,
            ..Default::default()
        }
        .keeping_unchosen_channel(&UiSettings::default());
        chosen.save_to(&path).expect("save settings");
        let loaded = UiSettings::load_from(&path).resolved_for("0.2.0-alpha.2");
        assert!(loaded.update_channel_chosen);
        assert_eq!(loaded.update_channel, UpdateChannel::Stable);

        fs::write(&path, r#"{"update_channel":"beta"}"#).unwrap();
        let legacy = UiSettings::load_from(&path);
        assert!(!legacy.update_channel_chosen);
        assert_eq!(legacy.resolved_for("0.2.0").update_channel, UpdateChannel::Beta);

        let _ = fs::remove_dir_all(&dir);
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
