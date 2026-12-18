// SPDX-License-Identifier: MIT

//! Lightweight in-memory ring buffer for UI-side log entries.
//!
//! Entries are kept bounded so diagnostics attached to manual bug reports always
//! stay fast and predictable. Secrets must never be logged here.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ENTRIES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiLogEntry {
    pub ts: String,
    pub level: String,
    pub source: String,
    pub message: String,
}

impl UiLogEntry {
    pub fn formatted(&self) -> String {
        format!("{} [{}] [{}] {}", self.ts, self.level, self.source, self.message)
    }
}

fn buffer() -> &'static Mutex<VecDeque<UiLogEntry>> {
    static BUF: OnceLock<Mutex<VecDeque<UiLogEntry>>> = OnceLock::new();
    BUF.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_ENTRIES)))
}

fn utc_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_iso8601(secs)
}

/// Formats a Unix timestamp (seconds) as `YYYY-MM-DDTHH:MM:SSZ` without external crates.
pub fn format_unix_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (public domain / standard calendar math).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn record(level: &str, source: &str, message: impl Into<String>) {
    let msg = message.into();
    let entry = UiLogEntry {
        ts: utc_timestamp(),
        level: level.to_ascii_uppercase(),
        source: source.to_string(),
        message: msg.clone(),
    };
    if let Ok(mut guard) = buffer().lock() {
        if guard.len() >= MAX_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(entry);
    }
    crate::sentry::add_breadcrumb(source, level, &msg);
}

pub fn info(message: impl Into<String>) {
    record("INFO", "ui", message);
}

pub fn warn(message: impl Into<String>) {
    record("WARN", "ui", message);
}

#[allow(dead_code)]
pub fn error(message: impl Into<String>) {
    let msg = message.into();
    record("ERROR", "ui", &msg);
    crate::sentry::capture_auto_message("ui", "error", &msg);
}

pub fn recent(limit: usize) -> Vec<UiLogEntry> {
    let Ok(guard) = buffer().lock() else {
        return Vec::new();
    };
    let take = limit.min(guard.len());
    guard.iter().skip(guard.len() - take).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_epoch_formats_correctly() {
        assert_eq!(format_unix_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
        // Leap day check.
        assert_eq!(format_unix_iso8601(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn record_and_recent_preserve_order() {
        let before = recent(MAX_ENTRIES).len();
        info("alpha");
        warn("beta");
        let tail = recent(2);
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].message, "alpha");
        assert_eq!(tail[0].level, "INFO");
        assert_eq!(tail[1].message, "beta");
        assert_eq!(tail[1].level, "WARN");
        assert!(recent(MAX_ENTRIES).len() >= before.min(MAX_ENTRIES - 2));
    }
}
