// SPDX-License-Identifier: MIT

//! Signed auto-updater wrapper around `tauri-plugin-updater`.
//!
//! Supports Stable (default) and opt-in Beta/Pre-release channels, routes
//! update checks/downloads through the active local proxy when connected, and
//! detects portable installs so a per-machine MSI is never launched accidentally.

use crate::ui_settings::UpdateChannel;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::path::Path;
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::UpdaterExt;
use url::Url;

pub const STABLE_ENDPOINT: &str =
    "https://github.com/Ali-Fani/xsecure/releases/latest/download/latest.json";
pub const BETA_ENDPOINT: &str =
    "https://github.com/Ali-Fani/xsecure/releases/download/beta-channel/latest-beta.json";
pub const RELEASES_PAGE_URL: &str = "https://github.com/Ali-Fani/xsecure/releases";
const PLACEHOLDER_PUBKEY: &str = "PLACEHOLDER_TAURI_SIGNING_PUBLIC_KEY";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallMode {
    Msi,
    Portable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub available: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub channel: UpdateChannel,
    pub is_portable: bool,
    pub install_mode: InstallMode,
    pub pub_date: Option<String>,
    pub notes: Option<String>,
    pub download_url: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
    pub done: bool,
}

pub fn endpoint_for_channel(channel: UpdateChannel) -> &'static str {
    match channel {
        UpdateChannel::Stable => STABLE_ENDPOINT,
        UpdateChannel::Beta => BETA_ENDPOINT,
    }
}

/// Detects whether the current executable lives in a portable archive folder
/// versus a per-machine MSI installation.
pub fn detect_install_mode(exe_path: &Path) -> InstallMode {
    if let Some(dir) = exe_path.parent()
        && dir.join("xsecure.portable").exists()
    {
        return InstallMode::Portable;
    }

    #[cfg(windows)]
    {
        let normalized = exe_path.to_string_lossy().to_ascii_lowercase();
        if let Ok(pf) = std::env::var("PROGRAMFILES") {
            let pf_norm = pf.to_ascii_lowercase();
            if normalized.starts_with(&pf_norm) {
                return InstallMode::Msi;
            }
        }
        if let Ok(pfx86) = std::env::var("ProgramFiles(x86)") {
            let pfx86_norm = pfx86.to_ascii_lowercase();
            if normalized.starts_with(&pfx86_norm) {
                return InstallMode::Msi;
            }
        }
        // Standard per-machine fallback when installed under any Program Files path.
        if normalized.contains(r"\program files\xsecure\") {
            return InstallMode::Msi;
        }
        InstallMode::Portable
    }

    #[cfg(not(windows))]
    {
        let _ = exe_path;
        InstallMode::Portable
    }
}

pub fn current_install_mode() -> InstallMode {
    std::env::current_exe()
        .map(|p| detect_install_mode(&p))
        .unwrap_or(InstallMode::Portable)
}

/// Compares two SemVer strings (`v0.2.0-beta.1` < `0.2.0-beta.2` < `0.2.0`).
pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    let pa = parse_semver(a)?;
    let pb = parse_semver(b)?;
    let core_ord = pa.0.cmp(&pb.0);
    if core_ord != Ordering::Equal {
        return Some(core_ord);
    }
    Some(match (&pa.1, &pb.1) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pre_a), Some(pre_b)) => compare_prerelease(pre_a, pre_b),
    })
}

fn parse_semver(raw: &str) -> Option<([u64; 3], Option<Vec<String>>)> {
    let s = raw.trim().strip_prefix('v').or_else(|| raw.trim().strip_prefix('V')).unwrap_or(raw.trim());
    let no_build = s.split('+').next()?;
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p.split('.').map(ToString::to_string).collect())),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(([major, minor, patch], pre))
}

fn compare_prerelease(a: &[String], b: &[String]) -> Ordering {
    for (ia, ib) in a.iter().zip(b.iter()) {
        let ord = match (ia.parse::<u64>(), ib.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => ia.cmp(ib),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn has_configured_pubkey(app: &AppHandle) -> bool {
    app.config()
        .plugins
        .0
        .get("updater")
        .and_then(|v| v.get("pubkey"))
        .and_then(|v| v.as_str())
        .is_some_and(|k| !k.trim().is_empty() && k.trim() != PLACEHOLDER_PUBKEY)
}

fn build_updater(
    app: &AppHandle,
    channel: UpdateChannel,
    proxy_port: Option<u16>,
) -> Result<tauri_plugin_updater::Updater, String> {
    let endpoint = Url::parse(endpoint_for_channel(channel))
        .map_err(|e| format!("invalid updater endpoint: {e}"))?;
    let mut builder = app
        .updater_builder()
        .endpoints(vec![endpoint])
        .map_err(|e| format!("updater endpoint config failed: {e}"))?;
    if let Some(port) = proxy_port
        && port > 0
        && let Ok(proxy_url) = Url::parse(&format!("http://127.0.0.1:{port}"))
    {
        builder = builder.proxy(proxy_url);
    }
    builder
        .build()
        .map_err(|e| format!("failed to initialize updater: {e}"))
}

pub async fn check_for_updates(
    app: &AppHandle,
    channel: Option<UpdateChannel>,
    proxy_port: Option<u16>,
) -> UpdateInfo {
    let chosen_channel = channel.unwrap_or_else(|| crate::ui_settings::get().update_channel);
    let current_version = app.package_info().version.to_string();
    let install_mode = current_install_mode();

    if !has_configured_pubkey(app) {
        return UpdateInfo {
            available: false,
            current_version,
            latest_version: None,
            channel: chosen_channel,
            is_portable: install_mode == InstallMode::Portable,
            install_mode,
            pub_date: None,
            notes: None,
            download_url: Some(RELEASES_PAGE_URL.to_string()),
            error: Some("Update signing public key is not configured in this build.".into()),
        };
    }

    let updater = match build_updater(app, chosen_channel, proxy_port) {
        Ok(u) => u,
        Err(err) => {
            return UpdateInfo {
                available: false,
                current_version,
                latest_version: None,
                channel: chosen_channel,
                is_portable: install_mode == InstallMode::Portable,
                install_mode,
                pub_date: None,
                notes: None,
                download_url: Some(RELEASES_PAGE_URL.to_string()),
                error: Some(err),
            };
        }
    };

    match updater.check().await {
        Ok(Some(update)) => {
            let is_newer = compare_semver(&update.version, &current_version)
                .is_none_or(|ord| ord == Ordering::Greater);
            UpdateInfo {
                available: is_newer,
                current_version,
                latest_version: Some(update.version),
                channel: chosen_channel,
                is_portable: install_mode == InstallMode::Portable,
                install_mode,
                pub_date: update.date.map(|d| d.to_string()),
                notes: update.body,
                download_url: Some(update.download_url.to_string()),
                error: None,
            }
        }
        Ok(None) => UpdateInfo {
            available: false,
            current_version,
            latest_version: None,
            channel: chosen_channel,
            is_portable: install_mode == InstallMode::Portable,
            install_mode,
            pub_date: None,
            notes: None,
            download_url: None,
            error: None,
        },
        Err(err) => UpdateInfo {
            available: false,
            current_version,
            latest_version: None,
            channel: chosen_channel,
            is_portable: install_mode == InstallMode::Portable,
            install_mode,
            pub_date: None,
            notes: None,
            download_url: Some(RELEASES_PAGE_URL.to_string()),
            error: Some(err.to_string()),
        },
    }
}

pub async fn download_and_install(
    app: &AppHandle,
    channel: Option<UpdateChannel>,
    proxy_port: Option<u16>,
    vpn_active: bool,
) -> Result<String, String> {
    if vpn_active {
        return Err("Disconnect the active VPN session before installing an update.".into());
    }
    if current_install_mode() == InstallMode::Portable {
        return Err(
            "Portable installation detected. Download the new portable archive from GitHub Releases instead of running the MSI installer."
                .into(),
        );
    }
    if !has_configured_pubkey(app) {
        return Err("Update signing public key is not configured in this build.".into());
    }

    let chosen_channel = channel.unwrap_or_else(|| crate::ui_settings::get().update_channel);
    let updater = build_updater(app, chosen_channel, proxy_port)?;
    let update = updater
        .check()
        .await
        .map_err(|e| format!("update check failed: {e}"))?
        .ok_or_else(|| "No update available.".to_string())?;

    let app_handle = app.clone();
    let app_done = app.clone();
    let mut downloaded: u64 = 0;
    let version = update.version.clone();

    update
        .download_and_install(
            move |chunk_len, content_len| {
                downloaded += chunk_len as u64;
                let _ = app_handle.emit(
                    "xsecure://update-progress",
                    UpdateProgress {
                        downloaded,
                        total: content_len,
                        done: false,
                    },
                );
            },
            move || {
                let _ = app_done.emit(
                    "xsecure://update-progress",
                    UpdateProgress {
                        downloaded: 0,
                        total: None,
                        done: true,
                    },
                );
            },
        )
        .await
        .map_err(|e| format!("update download/install failed: {e}"))?;

    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_match_stable_and_beta_channels() {
        assert_eq!(endpoint_for_channel(UpdateChannel::Stable), STABLE_ENDPOINT);
        assert_eq!(endpoint_for_channel(UpdateChannel::Beta), BETA_ENDPOINT);
        assert!(BETA_ENDPOINT.contains("beta-channel/latest-beta.json"));
    }

    #[test]
    fn semver_comparison_handles_prereleases() {
        assert_eq!(compare_semver("0.2.0-beta.1", "0.2.0-beta.2"), Some(Ordering::Less));
        assert_eq!(compare_semver("0.2.0-beta.2", "0.2.0"), Some(Ordering::Less));
        assert_eq!(compare_semver("v0.2.0", "0.2.0"), Some(Ordering::Equal));
        assert_eq!(compare_semver("0.2.1", "0.2.0"), Some(Ordering::Greater));
        assert_eq!(compare_semver("0.2.0-alpha.1", "0.2.0-beta.1"), Some(Ordering::Less));
        assert_eq!(compare_semver("bad", "0.2.0"), None);
    }

    #[test]
    fn detect_install_mode_respects_portable_marker() {
        let dir = std::env::temp_dir().join(format!(
            "xsecure-install-mode-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("xsecure-ui.exe");
        std::fs::write(dir.join("xsecure.portable"), b"").unwrap();
        assert_eq!(detect_install_mode(&exe), InstallMode::Portable);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
