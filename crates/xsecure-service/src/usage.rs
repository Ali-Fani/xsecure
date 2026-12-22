// SPDX-License-Identifier: GPL-2.0-or-later

//! Persistent, secret-free usage statistics stored at `<state_dir>/usage.json`.
//!
//! Applications are identified by executable file name only: no paths (they can contain the
//! Windows user name), hosts or URLs are ever stored.
//!
//! Tracks:
//! - Current session (preserved across seamless `server.switch`, reset on explicit `disconnect`).
//! - All-time totals (`all_time_up_bytes`, `all_time_down_bytes`, `all_time_duration_secs`, `total_sessions`).
//! - Rolling 90-day daily history (UTC `YYYY-MM-DD`).
//! - Per-profile usage breakdown (keyed by profile ID; stores display name only, never hosts/URLs/secrets).
//!   Counts tunnel bytes only.
//! - Tunnel/direct split, per application: session, all-time and 30 days. Bytes whose connection was
//!   never sampled are unidentified: in the up/down totals but in neither path.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use xsecure_ipc::{
    self as ipc, AppUsage, ConnectionInfo, DailyUsage, PathBytes, ProfileUsage, UsageResetScope, UsageStats,
};

use crate::clash::{app_key, same_exe};

const USAGE_FILE: &str = "usage.json";
const MAX_DAILY_DAYS: usize = 90;
const MAX_APP_DAYS: usize = 30;
const MAX_APPS: usize = 200;
const MAX_APPS_PER_DAY: usize = 40;
/// Bucket for applications over the caps (`*` cannot occur in a Windows file name).
const OTHER_APPS: &str = "*other*";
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
    #[serde(default)]
    all_time_paths: PathBytes,
    #[serde(default)]
    apps: AppMap,
    #[serde(default)]
    app_daily: Vec<AppDay>,
}

type AppMap = BTreeMap<String, PathBytes>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AppDay {
    date: String,
    #[serde(default)]
    apps: AppMap,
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
    /// Last `(upload, download)` of each open connection, keyed by connection id.
    conns: HashMap<String, (u64, u64)>,
    paths: PathBytes,
    apps: AppMap,
    /// Display names of profiles seen this session, so a server keeps its name after a switch.
    names: HashMap<String, String>,
}

impl ActiveSession {
    fn new(profile: Option<(&str, &str)>, started_unix: u64, now: Instant) -> Self {
        let mut s = Self {
            started_unix,
            duration_secs: 0,
            up_bytes: 0,
            down_bytes: 0,
            active_profile_id: None,
            active_profile_name: String::new(),
            last_raw: None,
            last_tick: now,
            dur_remainder_ms: 0,
            conns: HashMap::new(),
            paths: PathBytes::default(),
            apps: AppMap::new(),
            names: HashMap::new(),
        };
        if let Some((id, name)) = profile {
            s.set_profile(id, name);
        }
        s
    }

    fn set_profile(&mut self, id: &str, name: &str) {
        let name = sanitize_profile_name(id, name);
        self.names.insert(id.to_string(), name.clone());
        self.active_profile_id = Some(id.to_string());
        self.active_profile_name = name;
    }

    /// Forgets the engine counters: the next sample counts the new engine's totals in full.
    fn reset_baseline(&mut self) {
        self.last_raw = None;
        self.last_tick = Instant::now();
        self.conns.clear();
    }

    fn reset_counters(&mut self) {
        self.up_bytes = 0;
        self.down_bytes = 0;
        self.duration_secs = 0;
        self.started_unix = now_unix();
        self.dur_remainder_ms = 0;
        self.paths = PathBytes::default();
        self.apps.clear();
    }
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
                    prune_daily(&mut p.daily);
                    prune_app_days(&mut p.app_daily);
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
        g.session = Some(ActiveSession::new(Some((profile_id, profile_name)), now_unix, Instant::now()));
        g.dirty = true;
    }

    /// Updates the active profile during `server.switch` while **preserving** session totals,
    /// `session_started_unix`, `session_duration_secs`, and `total_sessions`.
    /// Set `engine_restarted = true` when the engine process was replaced so the raw `/connections`
    /// baseline resets cleanly.
    pub fn on_switch(&self, new_profile_id: &str, new_profile_name: &str, engine_restarted: bool, now_unix: u64) {
        let mut g = self.lock();
        if let Some(ref mut s) = g.session {
            s.set_profile(new_profile_id, new_profile_name);
            if engine_restarted {
                s.reset_baseline();
            }
        } else {
            // No active session yet — initialize one so traffic after switch is attributed.
            g.persisted.total_sessions = g.persisted.total_sessions.saturating_add(1);
            let profile = Some((new_profile_id, new_profile_name));
            g.session = Some(ActiveSession::new(profile, now_unix, Instant::now()));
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

    /// Profile ids tagged `p-{id}` in `conns` whose display name this session does not know yet.
    pub fn unknown_profile_ids(&self, conns: &[ConnectionInfo]) -> BTreeSet<String> {
        let g = self.lock();
        let Some(s) = &g.session else { return BTreeSet::new() };
        conns
            .iter()
            .filter_map(|c| tagged_profile(&c.chains))
            .filter(|id| !s.names.contains_key(*id))
            .map(String::from)
            .collect()
    }

    /// Remembers the display name of a profile for the rest of the session.
    pub fn remember_profile_name(&self, profile_id: &str, name: &str) {
        if let Some(s) = self.lock().session.as_mut() {
            s.names.insert(profile_id.to_string(), sanitize_profile_name(profile_id, name));
        }
    }

    /// Records one `/connections` sample (`uploadTotal`, `downloadTotal` and the open connections).
    /// Connections of the `sidecar_bins` processes are left out of every figure: their upstream
    /// traffic is a second, direct copy of bytes already counted on their way into the tunnel.
    /// Safe to call with 0 connected IPC clients and safe across counter resets.
    pub fn record_sample(
        &self,
        raw_up: u64,
        raw_down: u64,
        conns: &[ConnectionInfo],
        sidecar_bins: &[PathBuf],
        now: Instant,
        now_unix: u64,
    ) -> SampleOutput {
        let mut g = self.lock();
        let Inner { persisted, session, dirty, .. } = &mut *g;
        let today = unix_secs_to_ymd(now_unix);
        let s = session.get_or_insert_with(|| {
            // Defensive: create an implicit session if a sample arrives without start_session.
            persisted.total_sessions = persisted.total_sessions.saturating_add(1);
            ActiveSession::new(None, now_unix, now)
        });

        let elapsed_ms = now.saturating_duration_since(s.last_tick).as_millis() as u64;
        s.last_tick = now;
        let (mut du, mut dd, has_baseline) = match s.last_raw {
            Some((pu, pd)) => (reset_safe_delta(pu, raw_up), reset_safe_delta(pd, raw_down), true),
            None => (raw_up, raw_down, false),
        };
        s.last_raw = Some((raw_up, raw_down));

        // Per-connection growth since the previous sample. Closed connections drop out of the map.
        let mut open = HashMap::with_capacity(conns.len());
        let mut grown = Vec::new();
        for c in conns.iter().filter(|c| !c.id.is_empty()) {
            let (pu, pd) = s.conns.get(&c.id).copied().unwrap_or_default();
            open.insert(c.id.clone(), (c.upload, c.download));
            let (up, down) = (reset_safe_delta(pu, c.upload), reset_safe_delta(pd, c.download));
            if sidecar_bins.iter().any(|b| same_exe(&c.process, b)) {
                du = du.saturating_sub(up);
                dd = dd.saturating_sub(down);
            } else if (up > 0 || down > 0) && !c.chains.is_empty() {
                grown.push((c, up, down));
            }
        }
        s.conns = open;

        let ms = elapsed_ms.max(1);
        let (up_bps, down_bps) = if has_baseline {
            (du.saturating_mul(1000) / ms, dd.saturating_mul(1000) / ms)
        } else {
            (0, 0)
        };
        s.up_bytes = s.up_bytes.saturating_add(du);
        s.down_bytes = s.down_bytes.saturating_add(dd);
        s.dur_remainder_ms = s.dur_remainder_ms.saturating_add(elapsed_ms);
        let dur_add = s.dur_remainder_ms / 1000;
        s.dur_remainder_ms %= 1000;
        s.duration_secs = s.duration_secs.saturating_add(dur_add);

        // Split what is attributable into apps, paths and servers, never exceeding the totals.
        let (mut up_left, mut down_left) = (du, dd);
        let mut paths = PathBytes::default();
        let mut apps = AppMap::new();
        let mut servers: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for (c, up, down) in grown {
            let (up, down) = (up.min(up_left), down.min(down_left));
            if up == 0 && down == 0 {
                continue;
            }
            up_left -= up;
            down_left -= down;
            let bytes = if c.chains.iter().any(|t| t == "direct") {
                PathBytes { direct_up: up, direct_down: down, ..Default::default() }
            } else {
                if let Some(id) = tagged_profile(&c.chains).or(s.active_profile_id.as_deref()) {
                    let server = servers.entry(id.to_string()).or_default();
                    server.0 = server.0.saturating_add(up);
                    server.1 = server.1.saturating_add(down);
                }
                PathBytes { tunnel_up: up, tunnel_down: down, ..Default::default() }
            };
            add_paths(&mut paths, &bytes);
            add_paths(apps.entry(app_key(&c.process)).or_default(), &bytes);
        }

        if du > 0 || dd > 0 || dur_add > 0 {
            persisted.all_time_up_bytes = persisted.all_time_up_bytes.saturating_add(du);
            persisted.all_time_down_bytes = persisted.all_time_down_bytes.saturating_add(dd);
            persisted.all_time_duration_secs = persisted.all_time_duration_secs.saturating_add(dur_add);

            if !persisted.daily.iter().any(|d| d.date == today) {
                persisted.daily.push(DailyUsage { date: today.clone(), ..Default::default() });
                prune_daily(&mut persisted.daily);
            }
            if let Some(day) = persisted.daily.iter_mut().find(|d| d.date == today) {
                day.up_bytes = day.up_bytes.saturating_add(du);
                day.down_bytes = day.down_bytes.saturating_add(dd);
                day.duration_secs = day.duration_secs.saturating_add(dur_add);
                add_paths(&mut day.paths, &paths);
            }

            add_paths(&mut s.paths, &paths);
            add_paths(&mut persisted.all_time_paths, &paths);
            if !apps.is_empty() {
                add_apps(&mut s.apps, &apps, MAX_APPS);
                add_apps(&mut persisted.apps, &apps, MAX_APPS);
                if !persisted.app_daily.iter().any(|d| d.date == today) {
                    let oldest = window_start(now_unix, MAX_APP_DAYS);
                    persisted.app_daily.retain(|d| d.date >= oldest);
                    persisted.app_daily.push(AppDay { date: today.clone(), apps: AppMap::new() });
                    prune_app_days(&mut persisted.app_daily);
                }
                if let Some(day) = persisted.app_daily.iter_mut().find(|d| d.date == today) {
                    add_apps(&mut day.apps, &apps, MAX_APPS_PER_DAY);
                }
            }

            // Duration belongs to the active profile, bytes to the server that carried them.
            if let Some(id) = &s.active_profile_id
                && dur_add > 0
            {
                let entry = profile_entry(&mut persisted.profiles, id, &s.names);
                entry.duration_secs = entry.duration_secs.saturating_add(dur_add);
            }
            for (id, (up, down)) in servers {
                let entry = profile_entry(&mut persisted.profiles, &id, &s.names);
                entry.up_bytes = entry.up_bytes.saturating_add(up);
                entry.down_bytes = entry.down_bytes.saturating_add(down);
            }

            *dirty = true;
        }

        SampleOutput {
            up_bps,
            down_bps,
            session_up: s.up_bytes,
            session_down: s.down_bytes,
            all_time_up: persisted.all_time_up_bytes,
            all_time_down: persisted.all_time_down_bytes,
        }
    }

    /// Resets the engine raw baseline (for example after an automatic engine restart) while keeping
    /// current session totals intact.
    pub fn reset_raw_baseline(&self) {
        let mut g = self.lock();
        if let Some(ref mut s) = g.session {
            s.reset_baseline();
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
        self.snapshot_at(now_unix())
    }

    /// [`Self::snapshot`] with the date the 7 and 30 day windows end on.
    pub fn snapshot_at(&self, now_unix: u64) -> UsageStats {
        snapshot_locked(&self.lock(), now_unix)
    }

    /// Resets either current session counters or all-time totals (including daily & per-profile),
    /// flushes `usage.json` immediately, and returns the updated snapshot.
    pub fn reset(&self, scope: UsageResetScope) -> io::Result<UsageStats> {
        let mut g = self.lock();
        match scope {
            UsageResetScope::Session => {
                if let Some(ref mut s) = g.session {
                    s.reset_counters();
                }
            }
            // The engine and connection baselines survive, so nothing already counted comes back.
            UsageResetScope::AllTime => {
                g.persisted = PersistedUsage::default();
                if let Some(ref mut s) = g.session {
                    s.reset_counters();
                }
                write_persisted(&self.path, &g.persisted)?;
                g.dirty = false;
                g.last_flush = Instant::now();
            }
        }
        Ok(snapshot_locked(&g, now_unix()))
    }
}

fn snapshot_locked(g: &Inner, now_unix: u64) -> UsageStats {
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
        session_paths: g.session.as_ref().map(|s| s.paths).unwrap_or_default(),
        all_time_paths: g.persisted.all_time_paths,
        by_app: by_app(g, now_unix),
    }
}

/// One row per application with an all-time total, largest first. Session and window bytes of
/// applications already folded away there are shown under [`OTHER_APPS`] too.
fn by_app(g: &Inner, now_unix: u64) -> Vec<AppUsage> {
    let today = unix_secs_to_ymd(now_unix);
    let (week, month) = (window_start(now_unix, 7), window_start(now_unix, MAX_APP_DAYS));
    let mut rows: BTreeMap<&str, AppUsage> = g
        .persisted
        .apps
        .iter()
        .map(|(app, b)| (app.as_str(), AppUsage { app: app.clone(), all_time: *b, ..Default::default() }))
        .collect();
    let mut add = |app: &str, f: &dyn Fn(&mut AppUsage)| {
        let key = match g.persisted.apps.get_key_value(app) {
            Some((k, _)) => k.as_str(),
            None => OTHER_APPS,
        };
        f(rows.entry(key).or_insert_with(|| AppUsage { app: key.to_string(), ..Default::default() }));
    };
    if let Some(s) = &g.session {
        for (app, b) in &s.apps {
            add(app, &|row| add_paths(&mut row.session, b));
        }
    }
    for day in g.persisted.app_daily.iter().filter(|d| d.date >= month && d.date <= today) {
        for (app, b) in &day.apps {
            add(app, &|row| {
                add_paths(&mut row.last_30d, b);
                if day.date >= week {
                    add_paths(&mut row.last_7d, b);
                }
            });
        }
    }
    let mut rows: Vec<AppUsage> = rows.into_values().collect();
    rows.sort_by(|a, b| {
        total(&b.all_time)
            .cmp(&total(&a.all_time))
            .then_with(|| total(&b.last_30d).cmp(&total(&a.last_30d)))
            .then_with(|| a.app.cmp(&b.app))
    });
    rows
}

/// First date of the `days`-day window ending on the day of `now_unix`.
fn window_start(now_unix: u64, days: usize) -> String {
    unix_secs_to_ymd(now_unix.saturating_sub((days as u64 - 1) * 86_400))
}

fn add_paths(into: &mut PathBytes, b: &PathBytes) {
    into.tunnel_up = into.tunnel_up.saturating_add(b.tunnel_up);
    into.tunnel_down = into.tunnel_down.saturating_add(b.tunnel_down);
    into.direct_up = into.direct_up.saturating_add(b.direct_up);
    into.direct_down = into.direct_down.saturating_add(b.direct_down);
}

fn total(b: &PathBytes) -> u64 {
    [b.tunnel_down, b.direct_up, b.direct_down].into_iter().fold(b.tunnel_up, u64::saturating_add)
}

/// Adds `from` into `into`, then folds the smallest applications into [`OTHER_APPS`] until at most
/// `max` named ones remain.
fn add_apps(into: &mut AppMap, from: &AppMap, max: usize) {
    for (app, b) in from {
        add_paths(into.entry(app.clone()).or_default(), b);
    }
    while into.len() - usize::from(into.contains_key(OTHER_APPS)) > max {
        let smallest = into
            .iter()
            .filter(|(app, _)| app.as_str() != OTHER_APPS)
            .min_by_key(|(_, b)| total(b))
            .map(|(app, _)| app.clone());
        let Some(b) = smallest.and_then(|app| into.remove(&app)) else { break };
        add_paths(into.entry(OTHER_APPS.to_string()).or_default(), &b);
    }
}

/// The server a connection went through, from its `p-{id}` selector member tag.
fn tagged_profile(chains: &[String]) -> Option<&str> {
    chains.iter().find_map(|t| t.strip_prefix("p-"))
}

/// The persisted row of profile `id`, renamed when this session knows its display name.
fn profile_entry<'a>(
    profiles: &'a mut HashMap<String, ProfileUsage>,
    id: &str,
    names: &HashMap<String, String>,
) -> &'a mut ProfileUsage {
    let entry = profiles.entry(id.to_string()).or_insert_with(|| ProfileUsage {
        profile_id: id.to_string(),
        name: id.to_string(),
        up_bytes: 0,
        down_bytes: 0,
        duration_secs: 0,
    });
    if let Some(name) = names.get(id) {
        entry.name.clone_from(name);
    }
    entry
}

/// Keeps at most the latest `MAX_DAILY_DAYS` (90) sorted daily records.
fn prune_daily(daily: &mut Vec<DailyUsage>) {
    daily.sort_by(|a, b| a.date.cmp(&b.date));
    if daily.len() > MAX_DAILY_DAYS {
        let drop_count = daily.len() - MAX_DAILY_DAYS;
        daily.drain(..drop_count);
    }
}

/// Keeps at most the latest `MAX_APP_DAYS` (30) sorted per-application days.
fn prune_app_days(days: &mut Vec<AppDay>) {
    days.sort_by(|a, b| a.date.cmp(&b.date));
    if days.len() > MAX_APP_DAYS {
        days.drain(..days.len() - MAX_APP_DAYS);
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
    let bytes = serde_json::to_vec(data)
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
        let s1 = tracker.record_sample(1000, 5000, &[conn("c1", "app.exe", &["p-p1"], 1000, 5000)], &[], t0 + Duration::from_secs(1), 1_797_638_401);
        assert_eq!((s1.session_up, s1.session_down), (1000, 5000));

        // Live selector switch (engine not restarted): baseline kept.
        tracker.on_switch("p2", "Netherlands", false, 1_797_638_402);
        let s2 = tracker.record_sample(1500, 7000, &[conn("c2", "app.exe", &["p-p2"], 500, 2000)], &[], t0 + Duration::from_secs(2), 1_797_638_402);
        assert_eq!((s2.session_up, s2.session_down), (1500, 7000));
        assert_eq!((s2.all_time_up, s2.all_time_down), (1500, 7000));

        // Cross-engine switch (engine restarted): baseline reset, counters still grow!
        tracker.on_switch("p3", "Xray Node", true, 1_797_638_403);
        let s3 = tracker.record_sample(300, 900, &[conn("c3", "app.exe", &["p-p3"], 300, 900)], &[], t0 + Duration::from_secs(3), 1_797_638_403);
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
            tracker.record_sample((d + 1) * 10, (d + 1) * 20, &[], &[], t0 + Duration::from_secs(d + 1), base + d * 86_400);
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
        tracker.record_sample(500, 1500, &[], &[], t0 + Duration::from_secs(1), 1_797_638_401);
        // Engine restarted silently, counter drops to 200 / 400.
        let s = tracker.record_sample(200, 400, &[], &[], t0 + Duration::from_secs(2), 1_797_638_402);
        assert_eq!(s.session_up, 700);
        assert_eq!(s.session_down, 1900);
        assert_eq!(s.all_time_up, 700);
        assert_eq!(s.all_time_down, 1900);
        let _ = fs::remove_dir_all(&dir);
    }

    const DAY: u64 = 86_400;
    /// 2026-12-19T00:00:00Z.
    const NOW: u64 = 1_797_638_400;

    fn conn(id: &str, process: &str, chains: &[&str], upload: u64, download: u64) -> ConnectionInfo {
        ConnectionInfo {
            id: id.into(),
            host: "secret-host.example".into(),
            dst_ip: "192.0.2.7".into(),
            dst_port: "443".into(),
            network: "tcp".into(),
            process: process.into(),
            rule: "final".into(),
            chains: chains.iter().map(|c| c.to_string()).collect(),
            upload,
            download,
        }
    }

    fn started(tag: &str) -> (PathBuf, UsageTracker) {
        let dir = scratch(tag);
        let tracker = UsageTracker::open(&dir);
        tracker.start_session("p1", "Germany", NOW);
        (dir, tracker)
    }

    /// One sample taken `secs` seconds after `NOW`, with totals equal to `raw`.
    fn sample(t: &UsageTracker, raw: (u64, u64), conns: &[ConnectionInfo], secs: u64) -> SampleOutput {
        t.record_sample(raw.0, raw.1, conns, &[], Instant::now() + Duration::from_secs(secs), NOW + secs)
    }

    fn paths(tunnel_up: u64, tunnel_down: u64, direct_up: u64, direct_down: u64) -> PathBytes {
        PathBytes { tunnel_up, tunnel_down, direct_up, direct_down }
    }

    fn app<'a>(s: &'a UsageStats, name: &str) -> &'a AppUsage {
        s.by_app.iter().find(|a| a.app == name).unwrap_or_else(|| panic!("no app {name}"))
    }

    fn server<'a>(s: &'a UsageStats, id: &str) -> &'a ProfileUsage {
        s.by_profile.iter().find(|p| p.profile_id == id).unwrap_or_else(|| panic!("no server {id}"))
    }

    #[test]
    fn splits_tunnel_direct_and_unidentified() {
        let (dir, t) = started("split");
        let out = sample(
            &t,
            (100, 1000),
            &[
                conn("a", r"C:\x\Chrome.exe", &["proxy"], 30, 300),
                conn("b", r"C:\x\chrome.exe", &["direct"], 10, 100),
                conn("c", "", &["proxy"], 5, 50),
                conn("d", r"C:\x\lost.exe", &[], 7, 70),
            ],
            1,
        );
        assert_eq!((out.session_up, out.session_down), (100, 1000));
        let s = t.snapshot_at(NOW);
        assert_eq!(s.session_paths, paths(35, 350, 10, 100));
        assert_eq!(s.all_time_paths, s.session_paths);
        assert_eq!(s.daily[0].paths, s.session_paths);
        assert_eq!((s.daily[0].up_bytes, s.daily[0].down_bytes), (100, 1000));
        let chrome = app(&s, "chrome.exe");
        assert_eq!(chrome.all_time, paths(30, 300, 10, 100));
        assert_eq!((chrome.session, chrome.last_7d, chrome.last_30d), (chrome.all_time, chrome.all_time, chrome.all_time));
        assert_eq!(app(&s, "").all_time, paths(5, 50, 0, 0));
        assert_eq!(s.by_app.len(), 2);
        assert_eq!(s.by_app[0].app, "chrome.exe");
        // Only tunnel bytes reach the server.
        assert_eq!((server(&s, "p1").up_bytes, server(&s, "p1").down_bytes), (35, 350));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn counts_deltas_across_closed_connections_and_engine_restarts() {
        let (dir, t) = started("deltas");
        sample(&t, (100, 100), &[conn("a", "a.exe", &["proxy"], 100, 100)], 1);
        sample(&t, (150, 150), &[conn("a", "a.exe", &["proxy"], 140, 140)], 2);
        // "a" closed (its last 10 bytes are unidentified), "b" opened.
        sample(&t, (180, 180), &[conn("b", "b.exe", &["direct"], 20, 20)], 3);
        assert_eq!(t.lock().session.as_ref().unwrap().conns.len(), 1);
        let s = t.snapshot_at(NOW);
        assert_eq!(app(&s, "a.exe").all_time, paths(140, 140, 0, 0));
        assert_eq!(app(&s, "b.exe").all_time, paths(0, 0, 20, 20));
        assert_eq!(s.all_time_up_bytes, 180);

        // Engine restart: a reused id counts in full again.
        t.reset_raw_baseline();
        sample(&t, (30, 30), &[conn("b", "b.exe", &["direct"], 25, 25)], 4);
        let s = t.snapshot_at(NOW);
        assert_eq!(s.all_time_up_bytes, 210);
        assert_eq!(app(&s, "b.exe").all_time, paths(0, 0, 45, 45));

        // A connection counter that drops is treated as restarted.
        sample(&t, (40, 40), &[conn("b", "b.exe", &["direct"], 5, 5)], 5);
        assert_eq!(app(&t.snapshot_at(NOW), "b.exe").all_time, paths(0, 0, 50, 50));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attribution_never_exceeds_totals() {
        let (dir, t) = started("clamp");
        sample(&t, (10, 10), &[conn("a", "a.exe", &["proxy"], 50, 8), conn("b", "b.exe", &["direct"], 50, 8)], 1);
        let s = t.snapshot_at(NOW);
        assert_eq!(s.all_time_paths, paths(10, 8, 0, 2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn connections_stay_with_their_own_server_across_a_live_switch() {
        let (dir, t) = started("live-switch");
        let old = |n| conn("a", "a.exe", &["p-p1", "proxy"], n, n);
        sample(&t, (100, 100), &[old(100)], 1);
        t.on_switch("p2", "Netherlands", false, NOW + 1);
        sample(&t, (200, 200), &[old(160), conn("b", "a.exe", &["p-p2", "proxy"], 40, 40)], 2);
        let s = t.snapshot_at(NOW);
        assert_eq!((server(&s, "p1").name.as_str(), server(&s, "p1").up_bytes), ("Germany", 160));
        assert_eq!((server(&s, "p2").name.as_str(), server(&s, "p2").up_bytes), ("Netherlands", 40));

        // A selector member never made active is named once told.
        let other = [conn("c", "a.exe", &["p-p3"], 1, 1)];
        assert_eq!(t.unknown_profile_ids(&other).into_iter().collect::<Vec<_>>(), ["p3"]);
        t.remember_profile_name("p3", "France");
        assert!(t.unknown_profile_ids(&other).is_empty());
        sample(&t, (201, 201), &other, 3);
        assert_eq!(server(&t.snapshot_at(NOW), "p3").name, "France");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sidecar_upstream_traffic_is_not_counted_twice() {
        let (dir, t) = started("sidecar");
        let bins = [PathBuf::from(r"C:\engines\xray.exe")];
        let at = Instant::now() + Duration::from_secs(1);
        let conns = |n: u64| {
            [conn("a", "app.exe", &["proxy"], n, n), conn("s", r"c:\Engines\XRAY.EXE", &["direct"], n, n)]
        };
        let first = t.record_sample(200, 200, &conns(100), &bins, at, NOW + 1);
        assert_eq!((first.session_up, first.all_time_down), (100, 100));
        let next = t.record_sample(260, 260, &conns(130), &bins, at + Duration::from_secs(1), NOW + 2);
        assert_eq!((next.up_bps, next.down_bps, next.session_up), (30, 30, 130));
        let s = t.snapshot_at(NOW);
        assert_eq!((s.daily[0].up_bytes, s.all_time_up_bytes), (130, 130));
        assert_eq!(s.all_time_paths, paths(130, 130, 0, 0));
        assert_eq!(s.by_app.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_caps_fold_the_smallest_into_other() {
        let (dir, t) = started("caps");
        let conns: Vec<_> = (1..=MAX_APPS as u64 + 5)
            .map(|i| conn(&format!("c{i}"), &format!("app{i}.exe"), &["proxy"], i, 0))
            .collect();
        let sum: u64 = conns.iter().map(|c| c.upload).sum();
        sample(&t, (sum, 0), &conns, 1);
        let s = t.snapshot_at(NOW);
        assert_eq!(s.by_app.len(), MAX_APPS + 1);
        assert_eq!(app(&s, OTHER_APPS).all_time.tunnel_up, 1 + 2 + 3 + 4 + 5);
        assert_eq!(s.by_app.iter().map(|a| a.all_time.tunnel_up).sum::<u64>(), sum);
        assert_eq!(s.by_app.iter().map(|a| a.session.tunnel_up).sum::<u64>(), sum);
        assert_eq!(s.by_app.iter().map(|a| a.last_30d.tunnel_up).sum::<u64>(), sum);
        {
            let g = t.lock();
            let day = &g.persisted.app_daily[0].apps;
            assert_eq!(day.len(), MAX_APPS_PER_DAY + 1);
            assert_eq!(day.values().map(|b| b.tunnel_up).sum::<u64>(), sum);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_sum_calendar_days_back_from_today() {
        let dir = scratch("windows");
        let t = UsageTracker::open(&dir);
        t.start_session("p1", "Germany", NOW - 40 * DAY);
        // Days ago -> bytes; the gaps must not count as entries.
        let mut total = 0;
        for (ago, bytes) in [(40, 1), (30, 2), (29, 4), (7, 8), (6, 16), (0, 32)] {
            total += bytes;
            let at = Instant::now() + Duration::from_secs(41 - ago);
            let conns = [conn(&format!("c{ago}"), "a.exe", &["proxy"], bytes, 0)];
            t.record_sample(total, 0, &conns, &[], at, NOW - ago * DAY);
        }
        let s = t.snapshot_at(NOW);
        let a = app(&s, "a.exe");
        assert_eq!(a.last_7d.tunnel_up, 16 + 32);
        assert_eq!(a.last_30d.tunnel_up, 4 + 8 + 16 + 32);
        assert_eq!(a.all_time.tunnel_up, 63);
        // A later "today" moves the windows without any new traffic.
        let later = t.snapshot_at(NOW + 10 * DAY);
        assert_eq!(app(&later, "a.exe").last_7d, PathBytes::default());
        assert_eq!(app(&later, "a.exe").last_30d.tunnel_up, 8 + 16 + 32);
        assert!(t.lock().persisted.app_daily.len() <= MAX_APP_DAYS);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn usage_json_from_before_per_app_stats_loads_unchanged() {
        let dir = scratch("old-file");
        let old = r#"{"all_time_up_bytes":5,"all_time_down_bytes":6,"all_time_duration_secs":7,"total_sessions":2,
            "daily":[{"date":"2026-12-18","up_bytes":5,"down_bytes":6,"duration_secs":7}],
            "profiles":{"p1":{"profile_id":"p1","name":"Germany","up_bytes":5,"down_bytes":6,"duration_secs":7}}}"#;
        fs::write(dir.join("usage.json"), old).unwrap();
        let s = UsageTracker::open(&dir).snapshot_at(NOW);
        assert_eq!((s.all_time_up_bytes, s.all_time_down_bytes, s.total_sessions), (5, 6, 2));
        assert_eq!((s.daily[0].up_bytes, s.daily[0].paths), (5, PathBytes::default()));
        assert_eq!(server(&s, "p1").down_bytes, 6);
        assert!(s.by_app.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resets_clear_app_data_without_recounting_open_connections() {
        let (dir, t) = started("app-reset");
        let open = |n| [conn("a", "a.exe", &["proxy"], n, n)];
        sample(&t, (100, 100), &open(100), 1);

        let s = t.reset(UsageResetScope::Session).unwrap();
        assert_eq!(s.session_paths, PathBytes::default());
        assert_eq!(s.all_time_paths, paths(100, 100, 0, 0));
        sample(&t, (110, 110), &open(110), 2);
        assert_eq!(app(&t.snapshot_at(NOW), "a.exe").session, paths(10, 10, 0, 0));
        assert_eq!(app(&t.snapshot_at(NOW), "a.exe").all_time, paths(110, 110, 0, 0));

        let s = t.reset(UsageResetScope::AllTime).unwrap();
        assert!(s.by_app.is_empty() && s.daily.is_empty() && s.by_profile.is_empty());
        assert_eq!((s.session_paths, s.all_time_paths), Default::default());
        assert!(!fs::read_to_string(t.path()).unwrap().contains("a.exe"));
        sample(&t, (115, 115), &open(115), 3);
        let s = t.snapshot_at(NOW);
        assert_eq!((s.all_time_up_bytes, app(&s, "a.exe").all_time), (5, paths(5, 5, 0, 0)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_path_user_or_host_reaches_usage_json() {
        let (dir, t) = started("privacy");
        let conns = [
            conn("a", r"C:\Users\alice\AppData\Local\App\Tool.exe", &["proxy"], 1, 1),
            conn("b", r"C:\Apps\b.exe (DESKTOP\alice)", &["direct"], 1, 1),
            conn("c", "/home/alice/bin/c", &["direct"], 1, 1),
        ];
        sample(&t, (3, 3), &conns, 1);
        t.flush();
        let raw = fs::read_to_string(t.path()).unwrap();
        for leak in ["alice", "Users", "AppData", "secret-host", "192.0.2.7", "\\", "/"] {
            assert!(!raw.contains(leak), "{leak} in {raw}");
        }
        for name in ["tool.exe", "b.exe", r#""c""#] {
            assert!(raw.contains(name), "{name} missing");
        }
        let reloaded = UsageTracker::open(&dir);
        assert_eq!(reloaded.snapshot_at(NOW).by_app.len(), 3);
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
