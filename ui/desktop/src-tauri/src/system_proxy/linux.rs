// SPDX-License-Identifier: MIT

//! Linux system-proxy stub (GNOME/KDE integration planned in Phase 5).

use std::path::Path;

pub fn apply(_port: u16, _bypass: &str, _backup_path: &Path) -> Result<(), String> {
    Err("automatic Linux system proxy configuration is not yet implemented".to_string())
}

pub fn restore(_backup_path: &Path) -> Result<bool, String> {
    Ok(false)
}
