// SPDX-License-Identifier: GPL-2.0-or-later

//! Minimal structured-enough logger: one line per event, UTC timestamps, appended to
//! `<dir>/service-YYYYMMDD.log`, plus an in-memory ring buffer and optional live listener.
//!
//! No external crates on purpose. A Windows service has no console, so anything that only goes to
//! stderr is invisible in production; every diagnostic must reach this file.
//!
//! * `XSECURE_LOG=debug|info|warn|error` sets the level (default `info`).
//! * Console mode also mirrors every line to stderr.
//! * A panic hook is installed so a crash leaves a `PANIC at file:line: message` line before the
//!   process dies.
//!
//! Usage: `use xsecure_service::{log_info, log_warn, log_error};` then
//! `log_info!("engine started in {:?}", elapsed);`

use std::collections::VecDeque;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use xsecure_ipc::LogEntry;

const MAX_ENTRIES: usize = 500;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "debug" | "trace" => Some(Level::Debug),
            "info" => Some(Level::Info),
            "warn" | "warning" => Some(Level::Warn),
            "error" => Some(Level::Error),
            _ => None,
        }
    }
}

pub type Listener = Arc<dyn Fn(LogEntry) + Send + Sync>;

struct Sink {
    day: String,
    file: Option<File>,
    entries: VecDeque<LogEntry>,
}

struct Logger {
    dir: PathBuf,
    console: bool,
    level: Level,
    sink: Mutex<Sink>,
    listener: Mutex<Option<Listener>>,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

/// Where the installed service keeps its logs: `%ProgramData%\xsecure\logs`.
pub fn default_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("xsecure")
        .join("logs")
}

/// Opens the log file for today and installs the panic hook. Calling it twice is harmless: the
/// first initialisation wins and later calls only report the path. A directory that cannot be
/// created or opened is not fatal; the service still runs, just without a file log.
pub fn init(dir: &Path, console: bool) -> PathBuf {
    let level = std::env::var("XSECURE_LOG").ok().and_then(|v| Level::parse(&v)).unwrap_or(Level::Info);
    let _ = std::fs::create_dir_all(dir);
    let logger = Logger {
        dir: dir.to_path_buf(),
        console,
        level,
        sink: Mutex::new(Sink { day: String::new(), file: None, entries: VecDeque::with_capacity(MAX_ENTRIES) }),
        listener: Mutex::new(None),
    };
    if LOGGER.set(logger).is_err() {
        return dir.to_path_buf();
    }

    std::panic::set_hook(Box::new(|info| {
        let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_else(|| "?".into());
        let msg = match info.payload().downcast_ref::<&str>() {
            Some(s) => (*s).to_string(),
            None => match info.payload().downcast_ref::<String>() {
                Some(s) => s.clone(),
                None => "non-string panic payload".to_string(),
            },
        };
        write(Level::Error, format_args!("PANIC at {loc}: {msg}"));
    }));

    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "?".into());
    write(Level::Info, format_args!("logger started: xsecure-service {} pid {}", env!("CARGO_PKG_VERSION"), std::process::id()));
    write(Level::Info, format_args!("exe: {exe}"));
    write(Level::Info, format_args!("level: {} (set XSECURE_LOG to change)", level.as_str()));
    dir.to_path_buf()
}

/// Register (or clear) a callback that receives new log entries after they are written.
/// Passing `None` clears the listener.
pub fn set_listener(cb: Option<Listener>) {
    if let Some(l) = LOGGER.get()
        && let Ok(mut g) = l.listener.lock()
    {
        *g = cb;
    }
}

/// Return up to `limit` most recent buffered log entries (oldest first).
pub fn recent(limit: usize) -> Vec<LogEntry> {
    let Some(l) = LOGGER.get() else { return Vec::new() };
    let Ok(sink) = l.sink.lock() else { return Vec::new() };
    let skip = sink.entries.len().saturating_sub(limit);
    sink.entries.iter().skip(skip).cloned().collect()
}

/// Appends one line attributed to `source` (e.g. `"service"` or `"engine"`). Never panics.
pub fn write_source(level: Level, source: &str, args: fmt::Arguments<'_>) {
    let message = fmt::format(args);
    let Some(l) = LOGGER.get() else {
        eprintln!("{:<5} [{source}] {message}", level.as_str());
        return;
    };
    if level < l.level {
        return;
    }

    let (date, time) = now();
    let ts = format!("{date}T{time}");
    let line = if source == "service" {
        format!("{ts} {:<5} {message}", level.as_str())
    } else {
        format!("{ts} {:<5} [{source}] {message}", level.as_str())
    };
    if l.console {
        eprintln!("{line}");
    }

    let entry = LogEntry { ts, level: level.as_str().to_string(), source: source.to_string(), message };

    if let Ok(mut sink) = l.sink.lock() {
        let day = date.replace('-', "");
        if sink.day != day {
            sink.day = day.clone();
            sink.file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(l.dir.join(format!("service-{day}.log")))
                .ok();
        }
        if let Some(f) = sink.file.as_mut() {
            let _ = f.write_all(line.as_bytes());
            let _ = f.write_all(b"\n");
            let _ = f.flush();
        }
        if sink.entries.len() >= MAX_ENTRIES {
            sink.entries.pop_front();
        }
        sink.entries.push_back(entry.clone());
    }

    // Invoke listener after releasing `sink` to avoid lock ordering / re-entrancy deadlocks.
    let cb = l.listener.lock().ok().and_then(|g| g.clone());
    if let Some(cb) = cb {
        cb(entry);
    }
}

/// Appends one line. Never panics: a broken log file must not take the service down.
pub fn write(level: Level, args: fmt::Arguments<'_>) {
    write_source(level, "service", args);
}

fn now() -> (String, String) {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let ms = d.subsec_millis();
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, mo, da) = civil_from_days(days);
    (format!("{y:04}-{mo:02}-{da:02}"), format!("{:02}:{:02}:{:02}.{ms:03}Z", sod / 3600, (sod % 3600) / 60, sod % 60))
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => { $crate::log::write($crate::log::Level::Debug, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => { $crate::log::write($crate::log::Level::Info, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => { $crate::log::write($crate::log::Level::Warn, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => { $crate::log::write($crate::log::Level::Error, format_args!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }
}
