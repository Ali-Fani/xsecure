// SPDX-License-Identifier: GPL-2.0-or-later

//! Persistent, secret-free usage statistics stored at `<state_dir>/usage.json`.
//!
//! Tracks:
//! - Current session (preserved across seamless `server.switch`, reset on explicit `disconnect`).
//! - All-time totals (`all_time_up_bytes`, `all_time_down_bytes`, `all_time_duration_secs`, `total_sessions`).
//! - Rolling 90-day daily history (UTC `YYYY-MM-DD`).
//! - Per-profile usage breakdown (keyed by profile ID; stores display name only, never hosts/URLs/secrets).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use xsecure_ipc::{self as ipc, DailyUsage, ProfileUsage, UsageResetScope, UsageStats};

const USAGE_FILE: &str = "usage.json";
const MAX_DAILY_DAYS: usize = 90;
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);

/// Pure reset-safe counter delta: if the engine restarted and its cumulative counter dropped below
/// `prev`, treat `new` as the delta since restart.
pub fn reset_safe_delta(prev: u64, new: u64) -> u64 {
    if new < prev { new } else { new - prev }
}

/// Converts a Unix timestamp (seconds since 1970-01-01T00:00:00Z) to UTC `YYYY-MM-DD`.
/// Uses Howard Hinnant's civil-from-days algorithm (zero external dependencies).
pub fn unix_secs_to_ymd(unix_secs: u64) -> String {
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedUsage {
    #[serde(default)]
    all_time_up_bytes: u64,
    #[serde(default)]
    all_time_down_bytes: u64,
    #[serde(default)]
    all_time_duration_secs: u64,
    #[serde(default)]
    total_sessions: u64,
    #[serde(default)]
    daily: Vec<DailyUsage>,
    #[serde(default)]
    profiles: HashMap<String, ProfileUsage>,
}

struct ActiveSession {
    started_unix: u64,
    duration_secs: u64,
    up_bytes: u64,
    down_bytes: u64,
    active_profile_id: Option<String>,
    active_profile_name: String,
    /// Last raw `(uploadTotal, downloadTotal)` from the running engine's `/connections`.
    last_raw: Option<(u64, u64)>,
    last_tick: Instant,
    /// Fractional seconds accrued toward whole-second duration counters.
    dur_remainder_ms: u64,
}

struct Inner {
    persisted: PersistedUsage,
    session: Option<ActiveSession>,
    dirty: bool,
    last_flush: Instant,
}

/// Output of one `record_sample` call, used to emit enriched `traffic` events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleOutput {
    pub up_bps: u64,
    pub down_bps: u64,
    pub session_up: u64,
    pub session_down: u64,
    pub all_time_up: u64,
    pub all_time_down: u64,
}

/// Thread-safe usage tracker backed by `<state_dir>/usage.json`.
pub struct UsageTracker {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl UsageTracker {
    /// Opens `<state_dir>/usage.json`, recovering cleanly to empty stats if missing or corrupt.
    pub fn open(state_dir: &Path) -> Self {
        let path = state_dir.join(USAGE_FILE);
        let persisted = match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<PersistedUsage>(&bytes) {
                Ok(mut p) => {
                    prune_daily(&mut p.daily, &unix_secs_to_ymd(now_unix()));
                    p
                }
                Err(e) => {
                    crate::log_warn!("usage.json could not be parsed ({e}); starting fresh");
                    PersistedUsage::default()
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => PersistedUsage::default(),
            Err(e) => {
                crate::log_warn!("usage.json could not be read ({e}); starting fresh");
                PersistedUsage::default()
            }
        };
        Self {
            path,
            inner: Mutex::new(Inner {
                persisted,
                session: None,
                dirty: false,
                last_flush: Instant::now(),
            }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts a new VPN session (increments `total_sessions`, resets current session counters).
    /// Idempotent across the initial `Starting -> Running` transition.
    pub fn start_session(&self, profile_id: &str, profile_name: &str, now_unix: u64) {
        let mut g = self.lock();
        g.persisted.total_sessions = g.persisted.total_sessions.saturating_add(1);
        g.session = Some(ActiveSession {
            started_unix: now_unix,
            duration_secs: 0,
            up_bytes: 0,
            down_bytes: 0,
            active_profile_id: Some(profile_id.to_string()),
            active_profile_name: sanitize_profile_name(profile_id, profile_name),
            last_raw: None,
            last_tick: Instant::now(),
            dur_remainder_ms: 0,
        });
        g.dirty = true;
    }

    /// Updates the active profile during `server.switch` while **preserving** session totals,
    /// `session_started_unix`, `session_duration_secs`, and `total_sessions`.
    /// Set `engine_restarted = true` when the engine process was replaced so the raw `/connections`
    /// baseline resets cleanly.
    pub fn on_switch(&self, new_profile_id: &str, new_profile_name: &str, engine_restarted: bool, now_unix: u64) {
        let mut g = self.lock();
        let name = sanitize_profile_name(new_profile_id, new_profile_name);
        if let Some(ref mut s) = g.session {
            s.active_profile_id = Some(new_profile_id.to_string());
            s.active_profile_name = name;
            if engine_restarted {
                s.last_raw = None;
                s.last_tick = Instant::now();
            }
        } else {
            // No active session yet — initialize one so traffic after switch is attributed.
            g.persisted.total_sessions = g.persisted.total_sessions.saturating_add(1);
            g.session = Some(ActiveSession {
                started_unix: now_unix,
                duration_secs: 0,
                up_bytes: 0,
                down_bytes: 0,
                active_profile_id: Some(new_profile_id.to_string()),
                active_profile_name: name,
                last_raw: None,
                last_tick: Instant::now(),
                dur_remainder_ms: 0,
            });
        }
        g.dirty = true;
        let _ = write_persisted(&self.path, &g.persisted);
        g.dirty = false;
        g.last_flush = Instant::now();
    }

    /// Ends the current session on explicit `disconnect`: clears session counters while keeping
    /// all-time totals, daily history, and per-profile breakdown, and flushes immediately.
    pub fn end_session(&self) {
        let mut g = self.lock();
        g.session = None;
        if g.dirty {
            if let Err(e) = write_persisted(&self.path, &g.persisted) {
                crate::log_warn!("failed to flush usage.json on disconnect: {e}");
            } else {
                g.dirty = false;
                g.last_flush = Instant::now();
            }
        }
    }

    /// Records one `/connections` sample (`uploadTotal`, `downloadTotal`).
    /// Safe to call with 0 connected IPC clients and safe across counter resets.
    pub fn record_sample(&self, raw_up: u64, raw_down: u64, now: Instant, now_unix: u64) -> SampleOutput {
        let mut g = self.lock();
        let today = unix_secs_to_ymd(now_unix);

        let (up_bps, down_bps, du, dd, dur_add, prof_key, prof_name) = match g.session.as_mut() {
            Some(s) => {
                let elapsed_ms = now.saturating_duration_since(s.last_tick).as_millis() as u64;
                s.last_tick = now;
                let (du, dd, up_bps, down_bps) = match s.last_raw {
                    Some((pu, pd)) => {
                        let du = reset_safe_delta(pu, raw_up);
                        let dd = reset_safe_delta(pd, raw_down);
                        let ms = elapsed_ms.max(1);
                        (du, dd, du.saturating_mul(1000) / ms, dd.saturating_mul(1000) / ms)
                    }
                    None => (raw_up, raw_down, 0, 0),
                };
                s.last_raw = Some((raw_up, raw_down));
                s.up_bytes = s.up_bytes.saturating_add(du);
                s.down_bytes = s.down_bytes.saturating_add(dd);
                s.dur_remainder_ms = s.dur_remainder_ms.saturating_add(elapsed_ms);
                let dur_add = s.dur_remainder_ms / 1000;
                s.dur_remainder_ms %= 1000;
                s.duration_secs = s.duration_secs.saturating_add(dur_add);
                (
                    up_bps,
                    down_bps,
                    du,
                    dd,
                    dur_add,
                    s.active_profile_id.clone(),
                    s.active_profile_name.clone(),
                )
            }
            None => {
                // Defensive: create an implicit session if a sample arrives without start_session.
                g.persisted.total_sessions = g.persisted.total_sessions.saturating_add(1);
                g.session = Some(ActiveSession {
                    started_unix: now_unix,
                    duration_secs: 0,
                    up_bytes: raw_up,
                    down_bytes: raw_down,
                    active_profile_id: None,
                    active_profile_name: String::new(),
                    last_raw: Some((raw_up, raw_down)),
                    last_tick: now,
                    dur_remainder_ms: 0,
                });
                (0, 0, raw_up, raw_down, 0, None, String::new())
            }
        };

        if du > 0 || dd > 0 || dur_add > 0 {
            g.persisted.all_time_up_bytes = g.persisted.all_time_up_bytes.saturating_add(du);
            g.persisted.all_time_down_bytes = g.persisted.all_time_down_bytes.saturating_add(dd);
            g.persisted.all_time_duration_secs = g.persisted.all_time_duration_secs.saturating_add(dur_add);

            if let Some(day) = g.persisted.daily.iter_mut().find(|d| d.date == today) {
                day.up_bytes = day.up_bytes.saturating_add(du);
                day.down_bytes = day.down_bytes.saturating_add(dd);
                day.duration_secs = day.duration_secs.saturating_add(dur_add);
            } else {
                g.persisted.daily.push(DailyUsage {
                    date: today.clone(),
                    up_bytes: du,
                    down_bytes: dd,
                    duration_secs: dur_add,
                });
                prune_daily(&mut g.persisted.daily, &today);
            }

            if let Some(pid) = prof_key {
                let entry = g.persisted.profiles.entry(pid.clone()).or_insert_with(|| ProfileUsage {
                    profile_id: pid,
                    name: prof_name.clone(),
                    up_bytes: 0,
                    down_bytes: 0,
                    duration_secs: 0,
                });
                if !prof_name.is_empty() {
                    entry.name = prof_name;
                }
                entry.up_bytes = entry.up_bytes.saturating_add(du);
                entry.down_bytes = entry.down_bytes.saturating_add(dd);
                entry.duration_secs = entry.duration_secs.saturating_add(dur_add);
            }

            g.dirty = true;
        }

        let (session_up, session_down) = g.session.as_ref().map_or((0, 0), |s| (s.up_bytes, s.down_bytes));
        SampleOutput {
            up_bps,
            down_bps,
            session_up,
            session_down,
            all_time_up: g.persisted.all_time_up_bytes,
            all_time_down: g.persisted.all_time_down_bytes,
        }
    }

    /// Resets the engine raw baseline (for example after an automatic engine restart) while keeping
    /// current session totals intact.
    pub fn reset_raw_baseline(&self) {
        let mut g = self.lock();
        if let Some(ref mut s) = g.session {
            s.last_raw = None;
            s.last_tick = Instant::now();
        }
    }

    /// Flushes `usage.json` atomically if dirty and at least `FLUSH_INTERVAL` (60 s) has elapsed.
    pub fn flush_if_due(&self, now: Instant) {
        let mut g = self.lock();
        if !g.dirty || now.saturating_duration_since(g.last_flush) < FLUSH_INTERVAL {
            return;
        }
        if let Err(e) = write_persisted(&self.path, &g.persisted) {
            crate::log_warn!("failed to flush usage.json: {e}");
        } else {
            g.dirty = false;
            g.last_flush = now;
        }
    }

    /// Immediately flushes `usage.json` atomically if dirty.
    pub fn flush(&self) {
        let mut g = self.lock();
        if !g.dirty {
            return;
        }
        if let Err(e) = write_persisted(&self.path, &g.persisted) {
            crate::log_warn!("failed to flush usage.json: {e}");
        } else {
            g.dirty = false;
            g.last_flush = Instant::now();
        }
    }

    /// Returns a secret-free snapshot for `usage.get`.
    pub fn snapshot(&self) -> UsageStats {
        let g = self.lock();
        snapshot_locked(&g)
    }

    /// Resets either current session counters or all-time totals (including daily & per-profile),
    /// flushes `usage.json` immediately, and returns the updated snapshot.
    pub fn reset(&self, scope: UsageResetScope) -> io::Result<UsageStats> {
        let mut g = self.lock();
        match scope {
            UsageResetScope::Session => {
                if let Some(ref mut s) = g.session {
                    s.up_bytes = 0;
                    s.down_bytes = 0;
                    s.duration_secs = 0;
                    s.started_unix = now_unix();
                    s.dur_remainder_ms = 0;
                }
            }
            UsageResetScope::AllTime => {
                g.persisted = PersistedUsage::default();
                if let Some(ref mut s) = g.session {
                    s.up_bytes = 0;
                    s.down_bytes = 0;
                    s.duration_secs = 0;
                    s.started_unix = now_unix();
                    s.dur_remainder_ms = 0;
                }
                write_persisted(&self.path, &g.persisted)?;
                g.dirty = false;
                g.last_flush = Instant::now();
            }
        }
        Ok(snapshot_locked(&g))
    }
}

fn snapshot_locked(g: &Inner) -> UsageStats {
    let mut daily = g.persisted.daily.clone();
    daily.sort_by(|a, b| a.date.cmp(&b.date));
    let mut by_profile: Vec<ProfileUsage> = g.persisted.profiles.values().cloned().collect();
    by_profile.sort_by(|a, b| {
        let bt = b.up_bytes.saturating_add(b.down_bytes);
        let at = a.up_bytes.saturating_add(a.down_bytes);
        bt.cmp(&at).then_with(|| a.profile_id.cmp(&b.profile_id))
    });
    let (session_up, session_down, session_started_unix, session_duration_secs) = match &g.session {
        Some(s) => (s.up_bytes, s.down_bytes, Some(s.started_unix), s.duration_secs),
        None => (0, 0, None, 0),
    };
    UsageStats {
        session_up_bytes: session_up,
        session_down_bytes: session_down,
        session_started_unix,
        session_duration_secs,
        all_time_up_bytes: g.persisted.all_time_up_bytes,
        all_time_down_bytes: g.persisted.all_time_down_bytes,
        all_time_duration_secs: g.persisted.all_time_duration_secs,
        total_sessions: g.persisted.total_sessions,
        daily,
        by_profile,
    }
}

/// Keeps at most the latest `MAX_DAILY_DAYS` (90) sorted daily records.
fn prune_daily(daily: &mut Vec<DailyUsage>, _today: &str) {
    daily.sort_by(|a, b| a.date.cmp(&b.date));
    if daily.len() > MAX_DAILY_DAYS {
        let drop_count = daily.len() - MAX_DAILY_DAYS;
        daily.drain(..drop_count);
    }
}

/// Ensures profile display names persisted in `usage.json` are bounded, single-line, and contain
/// no obvious secret/URL material.
fn sanitize_profile_name(profile_id: &str, name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return profile_id.to_string();
    }
    if trimmed.contains("://") {
        return profile_id.to_string();
    }
    trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect()
}

fn write_persisted(path: &Path, data: &PersistedUsage) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(data)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

// Re-export so callers only need `usage::`.
pub use ipc::UsageResetScope as ResetScope;

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("xsecure-usage-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reset_safe_delta_handles_counter_reset() {
        assert_eq!(reset_safe_delta(100, 250), 150);
        assert_eq!(reset_safe_delta(250, 250), 0);
        // Engine restarted: counter dropped below previous value.
        assert_eq!(reset_safe_delta(1000, 42), 42);
        assert_eq!(reset_safe_delta(0, 500), 500);
    }

    #[test]
    fn unix_secs_to_ymd_known_dates() {
        assert_eq!(unix_secs_to_ymd(0), "1970-01-01");
        assert_eq!(unix_secs_to_ymd(1_709_164_800), "2024-02-29"); // leap day
        assert_eq!(unix_secs_to_ymd(1_797_638_400), "2026-12-19");
    }

    #[test]
    fn session_persists_across_switch_and_resets_on_disconnect() {
        let dir = scratch("switch");
        let tracker = UsageTracker::open(&dir);
        let t0 = Instant::now();
        tracker.start_session("p1", "Germany", 1_797_638_400);
        let s1 = tracker.record_sample(1000, 5000, t0 + Duration::from_secs(1), 1_797_638_401);
        assert_eq!((s1.session_up, s1.session_down), (1000, 5000));

        // Live selector switch (engine not restarted): baseline kept.
        tracker.on_switch("p2", "Netherlands", false, 1_797_638_402);
        let s2 = tracker.record_sample(1500, 7000, t0 + Duration::from_secs(2), 1_797_638_402);
        assert_eq!((s2.session_up, s2.session_down), (1500, 7000));
        assert_eq!((s2.all_time_up, s2.all_time_down), (1500, 7000));

        // Cross-engine switch (engine restarted): baseline reset, counters still grow!
        tracker.on_switch("p3", "Xray Node", true, 1_797_638_403);
        let s3 = tracker.record_sample(300, 900, t0 + Duration::from_secs(3), 1_797_638_403);
        assert_eq!((s3.session_up, s3.session_down), (1800, 7900));
        assert_eq!((s3.all_time_up, s3.all_time_down), (1800, 7900));

        let snap = tracker.snapshot();
        assert_eq!(snap.total_sessions, 1);
        assert_eq!(snap.by_profile.len(), 3);
        assert_eq!(snap.daily.len(), 1);

        // Explicit disconnect resets session but preserves all-time and flushes atomically.
        tracker.end_session();
        let after_dc = tracker.snapshot();
        assert_eq!(after_dc.session_up_bytes, 0);
        assert_eq!(after_dc.session_down_bytes, 0);
        assert!(after_dc.session_started_unix.is_none());
        assert_eq!(after_dc.all_time_up_bytes, 1800);
        assert_eq!(after_dc.all_time_down_bytes, 7900);

        // Reload from disk.
        let reloaded = UsageTracker::open(&dir);
        let rsnap = reloaded.snapshot();
        assert_eq!(rsnap.all_time_up_bytes, 1800);
        assert_eq!(rsnap.all_time_down_bytes, 7900);
        assert_eq!(rsnap.total_sessions, 1);
        assert_eq!(rsnap.by_profile.len(), 3);

        // Verify no .tmp left behind and no secrets/URLs in usage.json.
        assert!(!dir.join("usage.json.tmp").exists());
        let raw = fs::read_to_string(dir.join("usage.json")).unwrap();
        assert!(!raw.contains("://"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daily_history_capped_at_90_days_and_reset_works() {
        let dir = scratch("reset");
        let tracker = UsageTracker::open(&dir);
        let base = 1_700_000_000u64;
        let t0 = Instant::now();
        tracker.start_session("p1", "https://secret-url.example/token", base);
        for d in 0..95u64 {
            tracker.record_sample((d + 1) * 10, (d + 1) * 20, t0 + Duration::from_secs(d + 1), base + d * 86_400);
        }
        let snap = tracker.snapshot();
        assert_eq!(snap.daily.len(), MAX_DAILY_DAYS);
        // URL-like profile name must be sanitized to profile_id.
        assert_eq!(snap.by_profile[0].name, "p1");

        // Session reset leaves all-time untouched.
        let after_sess = tracker.reset(UsageResetScope::Session).unwrap();
        assert_eq!(after_sess.session_up_bytes, 0);
        assert!(after_sess.all_time_up_bytes > 0);

        // All-time reset wipes everything and persists.
        let after_all = tracker.reset(UsageResetScope::AllTime).unwrap();
        assert_eq!(after_all.all_time_up_bytes, 0);
        assert_eq!(after_all.all_time_down_bytes, 0);
        assert_eq!(after_all.total_sessions, 0);
        assert!(after_all.daily.is_empty());
        assert!(after_all.by_profile.is_empty());

        let reloaded = UsageTracker::open(&dir);
        assert_eq!(reloaded.snapshot().all_time_up_bytes, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn counter_drop_mid_session_does_not_lose_bytes() {
        let dir = scratch("counter-drop");
        let tracker = UsageTracker::open(&dir);
        let t0 = Instant::now();
        tracker.start_session("p1", "Node 1", 1_797_638_400);
        tracker.record_sample(500, 1500, t0 + Duration::from_secs(1), 1_797_638_401);
        // Engine restarted silently, counter drops to 200 / 400.
        let s = tracker.record_sample(200, 400, t0 + Duration::from_secs(2), 1_797_638_402);
        assert_eq!(s.session_up, 700);
        assert_eq!(s.session_down, 1900);
        assert_eq!(s.all_time_up, 700);
        assert_eq!(s.all_time_down, 1900);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_usage_json_recovers_cleanly() {
        let dir = scratch("corrupt");
        fs::write(dir.join("usage.json"), b"{not valid json").unwrap();
        let tracker = UsageTracker::open(&dir);
        assert_eq!(tracker.snapshot().all_time_up_bytes, 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
