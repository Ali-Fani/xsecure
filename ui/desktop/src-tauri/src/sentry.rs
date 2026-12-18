// SPDX-License-Identifier: MIT

//! Zero-dependency Sentry Envelope v1 client + linear-time privacy scrubber.
//!
//! Automatic crash/error reporting is strictly opt-in (`ui_settings.sentry_enabled`).
//! Manual bug reports are sent only when explicitly submitted by the user and when
//! a valid DSN is configured via build-time `XSECURE_SENTRY_DSN` (or runtime override).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

const MAX_BREADCRUMBS: usize = 50;
const MAX_ATTACHMENT_BYTES: usize = 256 * 1024;
const MAX_AUTO_EVENTS_PER_HOUR: usize = 10;
const DEDUPE_WINDOW: Duration = Duration::from_secs(300);

const SHARE_SCHEMES: &[&str] = &[
    "naive+https://",
    "naive+quic://",
    "openconnect://",
    "wireguard://",
    "hysteria2://",
    "shadowtls://",
    "hysteria://",
    "anytls://",
    "trojan://",
    "socks5://",
    "vless://",
    "vmess://",
    "socks://",
    "tuic://",
    "ssr://",
    "awg://",
    "hy2://",
    "ssh://",
    "ss://",
    "wg://",
];

const SECRET_PREFIXES: &[&str] = &[
    "authorization: bearer ",
    "clash_api_secret",
    "pre_shared_key",
    "private_key",
    "password",
    "bearer ",
    "secret",
    "token",
    "pass",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDsn {
    pub normalized: String,
    pub envelope_url: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize)]
struct Breadcrumb {
    timestamp: String,
    category: String,
    level: String,
    message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BugReportResult {
    pub sent: bool,
    pub event_id: Option<String>,
    pub error: Option<String>,
}

struct State {
    dsn: Option<ParsedDsn>,
    breadcrumbs: VecDeque<Breadcrumb>,
    recent_fingerprints: HashMap<String, Instant>,
    auto_event_times: VecDeque<Instant>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        let raw_dsn = resolve_dsn();
        let dsn = raw_dsn.as_deref().and_then(try_parse_dsn);
        Mutex::new(State {
            dsn,
            breadcrumbs: VecDeque::with_capacity(MAX_BREADCRUMBS),
            recent_fingerprints: HashMap::new(),
            auto_event_times: VecDeque::new(),
        })
    })
}

fn resolve_dsn() -> Option<String> {
    if let Ok(env_dsn) = std::env::var("XSECURE_SENTRY_DSN")
        && !env_dsn.trim().is_empty()
    {
        return Some(env_dsn.trim().to_string());
    }
    option_env!("XSECURE_SENTRY_DSN")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

pub fn is_configured() -> bool {
    state().lock().ok().is_some_and(|s| s.dsn.is_some())
}

pub fn is_auto_reporting_enabled() -> bool {
    is_configured() && crate::ui_settings::get().sentry_enabled
}

pub fn try_parse_dsn(raw: &str) -> Option<ParsedDsn> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let url = Url::parse(trimmed).ok()?;
    let scheme = url.scheme();
    let is_loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "::1"));
    if scheme != "https" && !(scheme == "http" && is_loopback) {
        return None;
    }

    let public_key = url.username();
    if public_key.is_empty() {
        return None;
    }
    let host = url.host_str()?;
    let segments: Vec<&str> = url
        .path_segments()?
        .filter(|s| !s.is_empty())
        .collect();
    let project_id = *segments.last()?;
    let prefix = if segments.len() > 1 {
        format!("/{}", segments[..segments.len() - 1].join("/"))
    } else {
        String::new()
    };
    let port_part = url
        .port()
        .map(|p| format!(":{p}"))
        .unwrap_or_default();

    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };

    Some(ParsedDsn {
        normalized: format!("{scheme}://{public_key}@{host_fmt}{port_part}{prefix}/{project_id}"),
        envelope_url: format!("{scheme}://{host_fmt}{port_part}{prefix}/api/{project_id}/envelope/"),
        public_key: public_key.to_string(),
    })
}

/// Redacts VPN share links, credential URLs, secret assignments, UUIDs,
/// user home paths, and non-loopback IPv4 addresses in linear time.
pub fn scrub(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let s = redact_share_links(input);
    let s = redact_cred_urls(&s);
    let s = redact_secret_assignments(&s);
    let s = redact_uuids(&s);
    let s = redact_user_paths(&s);
    redact_non_loopback_ipv4(&s)
}

fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle.as_bytes()))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_share_links(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        if at_boundary {
            let rest = &input[i..];
            if let Some(scheme) = SHARE_SCHEMES
                .iter()
                .find(|s| starts_with_ignore_ascii_case(rest, s))
            {
                let mut end = i + scheme.len();
                while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
                    end += 1;
                }
                out.push_str("<redacted-link>");
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_cred_urls(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        if at_boundary {
            let rest = &input[i..];
            let matched = if starts_with_ignore_ascii_case(rest, "https://") {
                Some(8)
            } else if starts_with_ignore_ascii_case(rest, "http://") {
                Some(7)
            } else {
                None
            };
            if let Some(slen) = matched {
                let mut end = i + slen;
                let mut has_at = false;
                let mut saw_slash = false;
                while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
                    if bytes[end] == b'@' && !saw_slash {
                        has_at = true;
                    } else if bytes[end] == b'/' {
                        saw_slash = true;
                    }
                    end += 1;
                }
                if has_at {
                    out.push_str("<redacted-url>");
                    i = end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_secret_assignments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        if at_boundary {
            let rest = &input[i..];
            if let Some(prefix) = SECRET_PREFIXES
                .iter()
                .find(|p| starts_with_ignore_ascii_case(rest, p))
            {
                let mut j = i + prefix.len();
                let needs_sep = !prefix.ends_with(' ');
                if needs_sep {
                    while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                        j += 1;
                    }
                    if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                        j += 1;
                        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                            j += 1;
                        }
                        let mut end = j;
                        while end < bytes.len()
                            && !bytes[end].is_ascii_whitespace()
                            && !matches!(bytes[end], b',' | b'"' | b';')
                        {
                            end += 1;
                        }
                        if end > j {
                            out.push_str(&input[i..j]);
                            out.push_str("<redacted>");
                            i = end;
                            continue;
                        }
                    }
                } else {
                    let mut end = j;
                    while end < bytes.len()
                        && !bytes[end].is_ascii_whitespace()
                        && !matches!(bytes[end], b',' | b'"' | b';')
                    {
                        end += 1;
                    }
                    if end > j {
                        out.push_str(&input[i..j]);
                        out.push_str("<redacted>");
                        i = end;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let left_ok = i == 0 || !is_word_byte(bytes[i - 1]);
        if left_ok && i + 36 <= bytes.len() && is_uuid(&bytes[i..i + 36]) {
            let right_ok = i + 36 == bytes.len() || !is_word_byte(bytes[i + 36]);
            if right_ok {
                out.push_str("<uuid>");
                i += 36;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_uuid(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn redact_user_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        // Windows: C:\Users\<name>
        if i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && starts_with_ignore_ascii_case(&input[i + 1..], r":\Users\")
            && (i == 0 || !is_word_byte(bytes[i - 1]))
        {
            let mut end = i + 9;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'\\' | b'/' | b'"')
            {
                end += 1;
            }
            if end > i + 9 {
                out.push_str(&input[i..i + 9]);
                out.push_str("<user>");
                i = end;
                continue;
            }
        }
        // POSIX: /home/<name> or /Users/<name>
        let mut matched_posix = false;
        for prefix in ["/home/", "/Users/"] {
            if input[i..].starts_with(prefix) && (i == 0 || !is_word_byte(bytes[i - 1])) {
                let mut end = i + prefix.len();
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(bytes[end], b'/' | b'"')
                {
                    end += 1;
                }
                if end > i + prefix.len() {
                    out.push_str(prefix);
                    out.push_str("<user>");
                    i = end;
                    matched_posix = true;
                    break;
                }
            }
        }
        if matched_posix {
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_non_loopback_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if left_ok && bytes[i].is_ascii_digit() {
            if let Some(end) = match_ipv4_end(bytes, i) {
                let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
                if right_ok {
                    let ip = &input[i..end];
                    if ip == "127.0.0.1" || ip == "0.0.0.0" {
                        out.push_str(ip);
                    } else {
                        out.push_str("<ip>");
                    }
                    i = end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_ipv4_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    for part in 0..4 {
        let d_start = pos;
        let mut val: u16 = 0;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            val = val * 10 + u16::from(bytes[pos] - b'0');
            pos += 1;
            if pos - d_start > 3 || val > 255 {
                return None;
            }
        }
        if pos == d_start || (pos - d_start > 1 && bytes[d_start] == b'0') {
            return None;
        }
        if part < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    Some(pos)
}

pub fn add_breadcrumb(category: &str, level: &str, message: &str) {
    let mut clean = scrub(message);
    if clean.len() > 400 {
        clean.truncate(400);
        clean.push('…');
    }
    let secs = unix_now();
    let crumb = Breadcrumb {
        timestamp: crate::log::format_unix_iso8601(secs),
        category: category.to_string(),
        level: level.to_ascii_lowercase(),
        message: clean,
    };
    if let Ok(mut guard) = state().lock() {
        if guard.breadcrumbs.len() >= MAX_BREADCRUMBS {
            guard.breadcrumbs.pop_front();
        }
        guard.breadcrumbs.push_back(crumb);
    }
}

fn allow_auto_event(fingerprint: &str) -> bool {
    let now = Instant::now();
    let Ok(mut guard) = state().lock() else {
        return false;
    };
    while let Some(&front) = guard.auto_event_times.front() {
        if now.duration_since(front) > Duration::from_secs(3600) {
            guard.auto_event_times.pop_front();
        } else {
            break;
        }
    }
    if guard.auto_event_times.len() >= MAX_AUTO_EVENTS_PER_HOUR {
        return false;
    }
    if let Some(&last) = guard.recent_fingerprints.get(fingerprint)
        && now.duration_since(last) < DEDUPE_WINDOW
    {
        return false;
    }
    if guard.recent_fingerprints.len() > 128 {
        guard
            .recent_fingerprints
            .retain(|_, t| now.duration_since(*t) < DEDUPE_WINDOW);
    }
    guard
        .recent_fingerprints
        .insert(fingerprint.to_string(), now);
    guard.auto_event_times.push_back(now);
    true
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_event_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = u128::from(std::process::id());
    let mixed = nanos ^ (pid << 64) ^ (nanos.rotate_left(37));
    format!("{mixed:032x}")
}

fn environment_name() -> &'static str {
    if cfg!(debug_assertions) {
        "development"
    } else {
        "production"
    }
}

fn build_envelope(
    dsn: &ParsedDsn,
    event_id: &str,
    event_payload: &Value,
    feedback_payload: Option<&Value>,
    attachment: Option<&[u8]>,
) -> Vec<u8> {
    let version = env!("CARGO_PKG_VERSION");
    let mut out = Vec::new();
    let header = json!({
        "event_id": event_id,
        "sent_at": crate::log::format_unix_iso8601(unix_now()),
        "dsn": dsn.normalized,
        "sdk": {
            "name": "xsecure.ui.sentry",
            "version": version,
        }
    });
    out.extend_from_slice(header.to_string().as_bytes());
    out.push(b'\n');

    write_item(&mut out, "event", event_payload.to_string().as_bytes(), "application/json", None, None);
    if let Some(fb) = feedback_payload {
        write_item(&mut out, "feedback", fb.to_string().as_bytes(), "application/json", None, None);
    }
    if let Some(bytes) = attachment
        && !bytes.is_empty()
    {
        write_item(
            &mut out,
            "attachment",
            bytes,
            "text/plain",
            Some("diagnostics.txt"),
            Some("event.attachment"),
        );
    }
    out
}

fn write_item(
    out: &mut Vec<u8>,
    item_type: &str,
    payload: &[u8],
    content_type: &str,
    filename: Option<&str>,
    attachment_type: Option<&str>,
) {
    let mut hdr = serde_json::Map::new();
    hdr.insert("type".into(), Value::String(item_type.into()));
    hdr.insert("length".into(), Value::from(payload.len()));
    hdr.insert("content_type".into(), Value::String(content_type.into()));
    if let Some(f) = filename {
        hdr.insert("filename".into(), Value::String(f.into()));
    }
    if let Some(a) = attachment_type {
        hdr.insert("attachment_type".into(), Value::String(a.into()));
    }
    out.extend_from_slice(Value::Object(hdr).to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload);
    out.push(b'\n');
}

pub fn build_diagnostics_report(extra_service_logs: &[String]) -> String {
    let ui_settings = crate::ui_settings::get();
    let version = env!("CARGO_PKG_VERSION");
    let mut out = String::new();
    out.push_str("=== xsecure diagnostics (scrubbed) ===\n");
    out.push_str(&format!(
        "Generated UTC: {}\n",
        crate::log::format_unix_iso8601(unix_now())
    ));
    out.push_str(&format!("UI Version:    v{version}\n"));
    out.push_str(&format!("OS:            {} ({})\n", std::env::consts::OS, std::env::consts::ARCH));
    out.push_str(&format!(
        "Language:      {}  Theme: {}\n",
        ui_settings.language, ui_settings.theme
    ));
    out.push_str("\n--- Recent UI logs ---\n");
    for entry in crate::log::recent(150) {
        out.push_str(&scrub(&entry.formatted()));
        out.push('\n');
    }
    if !extra_service_logs.is_empty() {
        out.push_str("\n--- Recent service / engine logs ---\n");
        for line in extra_service_logs {
            out.push_str(&scrub(line));
            out.push('\n');
        }
    }
    scrub(&out)
}

pub fn capture_auto_message(source: &str, level: &str, message: &str) {
    if !is_auto_reporting_enabled() {
        return;
    }
    let clean = scrub(message);
    let first_line = clean.lines().next().unwrap_or("");
    let fp = format!("log:{source}:{first_line}");
    if !allow_auto_event(&fp) {
        return;
    }
    let Some((dsn, crumbs)) = snapshot_dsn_and_crumbs() else {
        return;
    };
    let version = env!("CARGO_PKG_VERSION");
    let event_id = new_event_id();
    let payload = json!({
        "event_id": event_id,
        "timestamp": unix_now(),
        "platform": "native",
        "level": level.to_ascii_lowercase(),
        "release": format!("xsecure-ui@{version}"),
        "environment": environment_name(),
        "message": { "formatted": clean },
        "tags": {
            "report_type": "auto_log",
            "component": source,
            "ui_version": version,
            "os_arch": std::env::consts::ARCH,
        },
        "breadcrumbs": { "values": crumbs },
    });
    let envelope = build_envelope(&dsn, &event_id, &payload, None, None);
    let _ = std::thread::Builder::new()
        .name("sentry-upload".into())
        .spawn(move || {
            if let Err(err) = post_envelope(&dsn, &envelope) {
                crate::log::warn(format!("Sentry auto-upload failed ({err})"));
            }
        });
}

pub fn submit_bug_report(
    summary: &str,
    description: &str,
    contact_email: Option<&str>,
    diagnostics: Option<&str>,
) -> BugReportResult {
    let Some((dsn, crumbs)) = snapshot_dsn_and_crumbs() else {
        return BugReportResult {
            sent: false,
            event_id: None,
            error: Some("Crash/bug reporting endpoint (Sentry DSN) is not configured in this build.".into()),
        };
    };

    let clean_summary = scrub(summary).trim().to_string();
    let clean_desc = scrub(description).trim().to_string();
    let version = env!("CARGO_PKG_VERSION");
    let event_id = new_event_id();
    let ui_settings = crate::ui_settings::get();

    let event_payload = json!({
        "event_id": event_id,
        "timestamp": unix_now(),
        "platform": "native",
        "level": "info",
        "release": format!("xsecure-ui@{version}"),
        "environment": environment_name(),
        "message": {
            "formatted": if clean_summary.is_empty() {
                "User bug report".to_string()
            } else {
                format!("Bug report: {clean_summary}")
            }
        },
        "tags": {
            "report_type": "manual",
            "component": "ui",
            "ui_version": version,
            "language": ui_settings.language,
            "theme": ui_settings.theme,
            "os_arch": std::env::consts::ARCH,
        },
        "extra": {
            "description": clean_desc,
        },
        "breadcrumbs": { "values": crumbs },
    });

    let feedback_msg = if clean_summary.is_empty() {
        clean_desc
    } else {
        format!("{clean_summary}\n\n{clean_desc}")
    };
    let mut fb_ctx = serde_json::Map::new();
    fb_ctx.insert("message".into(), Value::String(feedback_msg));
    fb_ctx.insert("associated_event_id".into(), Value::String(event_id.clone()));
    fb_ctx.insert("source".into(), Value::String("in_app_dialog".into()));
    if let Some(email) = contact_email.map(str::trim).filter(|e| !e.is_empty()) {
        fb_ctx.insert("contact_email".into(), Value::String(email.into()));
    }
    let feedback_payload = json!({
        "event_id": new_event_id(),
        "timestamp": unix_now(),
        "level": "info",
        "environment": environment_name(),
        "release": format!("xsecure-ui@{version}"),
        "contexts": { "feedback": fb_ctx },
    });

    let attachment_storage: Option<Vec<u8>> = diagnostics.filter(|d| !d.trim().is_empty()).map(|d| {
        let scrubbed = scrub(d);
        let raw = scrubbed.into_bytes();
        if raw.len() > MAX_ATTACHMENT_BYTES {
            raw[raw.len() - MAX_ATTACHMENT_BYTES..].to_vec()
        } else {
            raw
        }
    });

    let envelope = build_envelope(
        &dsn,
        &event_id,
        &event_payload,
        Some(&feedback_payload),
        attachment_storage.as_deref(),
    );

    match post_envelope(&dsn, &envelope) {
        Ok(()) => BugReportResult {
            sent: true,
            event_id: Some(event_id),
            error: None,
        },
        Err(err) => {
            crate::log::warn(format!("sending Sentry bug report failed: {err}"));
            BugReportResult {
                sent: false,
                event_id: None,
                error: Some(err),
            }
        }
    }
}

fn snapshot_dsn_and_crumbs() -> Option<(ParsedDsn, Vec<Breadcrumb>)> {
    let guard = state().lock().ok()?;
    let dsn = guard.dsn.clone()?;
    let crumbs = guard.breadcrumbs.iter().cloned().collect();
    Some((dsn, crumbs))
}

#[cfg(windows)]
fn post_envelope(dsn: &ParsedDsn, body: &[u8]) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle,
        WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    let url = Url::parse(&dsn.envelope_url).map_err(|e| format!("invalid envelope url: {e}"))?;
    let host = url.host_str().ok_or("missing envelope host")?;
    let is_https = url.scheme() == "https";
    let port = url
        .port_or_known_default()
        .unwrap_or(if is_https { 443 } else { 80 });
    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };

    let version = env!("CARGO_PKG_VERSION");
    let ua_w = to_wide(&format!("xsecure-ui/{version}"));
    let host_w = to_wide(host);
    let verb_w = to_wide("POST");
    let path_w = to_wide(&path_and_query);
    let headers = format!(
        "Content-Type: application/x-sentry-envelope\r\nX-Sentry-Auth: Sentry sentry_version=7, sentry_client=xsecure.ui.sentry/{version}, sentry_key={}\r\n",
        dsn.public_key
    );
    let headers_w = to_wide(&headers);

    struct Handle(*mut core::ffi::c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: valid WinHTTP handle owned by this wrapper.
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    // SAFETY: WinHTTP API calls with NUL-terminated UTF-16 buffers and bounded timeouts.
    unsafe {
        let session = WinHttpOpen(
            ua_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let session = Handle(session);
        let _ = WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 15_000);

        let conn = WinHttpConnect(session.0, host_w.as_ptr(), port, 0);
        if conn.is_null() {
            return Err("WinHttpConnect failed".into());
        }
        let conn = Handle(conn);

        let flags = if is_https { WINHTTP_FLAG_SECURE } else { 0 };
        let req = WinHttpOpenRequest(
            conn.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        );
        if req.is_null() {
            return Err("WinHttpOpenRequest failed".into());
        }
        let req = Handle(req);

        let sent = WinHttpSendRequest(
            req.0,
            headers_w.as_ptr(),
            headers_w.len().saturating_sub(1) as u32,
            body.as_ptr().cast_mut().cast(),
            body.len() as u32,
            body.len() as u32,
            0,
        );
        if sent == 0 {
            return Err("WinHttpSendRequest failed".into());
        }
        if WinHttpReceiveResponse(req.0, ptr::null_mut()) == 0 {
            return Err("WinHttpReceiveResponse failed".into());
        }

        let mut status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        let queried = WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            (&mut status as *mut u32).cast(),
            &mut status_len,
            ptr::null_mut(),
        );
        if queried == 0 {
            return Err("WinHttpQueryHeaders failed".into());
        }
        if !(200..300).contains(&status) {
            return Err(format!("Sentry returned HTTP {status}"));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn post_envelope(_dsn: &ParsedDsn, _body: &[u8]) -> Result<(), String> {
    Err("HTTP transport for Sentry reporting is not yet implemented on this platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_parse_dsn_accepts_https_and_loopback_http() {
        let dsn = try_parse_dsn("https://abc123@o1.ingest.sentry.io/42").expect("valid https dsn");
        assert_eq!(dsn.public_key, "abc123");
        assert_eq!(dsn.envelope_url, "https://o1.ingest.sentry.io/api/42/envelope/");
        assert_eq!(dsn.normalized, "https://abc123@o1.ingest.sentry.io/42");

        let with_prefix =
            try_parse_dsn("https://key1:ignored@sentry.example.com:8443/sub/99").expect("prefix dsn");
        assert_eq!(
            with_prefix.envelope_url,
            "https://sentry.example.com:8443/sub/api/99/envelope/"
        );

        assert!(try_parse_dsn("http://key@127.0.0.1:9000/1").is_some());
        assert!(try_parse_dsn("http://key@evil.example.com/1").is_none());
        assert!(try_parse_dsn("https://no-key.example.com/1").is_none());
        assert!(try_parse_dsn("").is_none());
    }

    #[test]
    fn scrub_redacts_secrets_links_uuids_paths_and_non_loopback_ips() {
        let input = concat!(
            "Failed importing vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443#srv ",
            "url=https://user:pass@sub.example.com/feed ",
            "password=hunter2 secret: topsecret Authorization: Bearer abc.def.ghi ",
            r"file=C:\Users\Alice\AppData\Local\xsecure\log.txt ",
            "unix=/home/bob/.config/xsecure ",
            "uuid=12345678-1234-5678-1234-567812345678 ",
            "local=127.0.0.1 any=0.0.0.0 remote=198.51.100.7"
        );
        let cleaned = scrub(input);
        assert!(!cleaned.contains("vless://"), "{cleaned}");
        assert!(!cleaned.contains("hunter2"), "{cleaned}");
        assert!(!cleaned.contains("topsecret"), "{cleaned}");
        assert!(!cleaned.contains("abc.def.ghi"), "{cleaned}");
        assert!(!cleaned.contains("user:pass@"), "{cleaned}");
        assert!(!cleaned.contains("Alice"), "{cleaned}");
        assert!(!cleaned.contains("bob"), "{cleaned}");
        assert!(!cleaned.contains("12345678-1234-5678-1234-567812345678"), "{cleaned}");
        assert!(!cleaned.contains("203.0.113.10"), "{cleaned}");
        assert!(!cleaned.contains("198.51.100.7"), "{cleaned}");
        assert!(cleaned.contains("127.0.0.1"), "{cleaned}");
        assert!(cleaned.contains("0.0.0.0"), "{cleaned}");
        assert!(cleaned.contains("<redacted-link>"), "{cleaned}");
        assert!(cleaned.contains("<redacted-url>"), "{cleaned}");
        assert!(cleaned.contains("<redacted>"), "{cleaned}");
        assert!(cleaned.contains("<uuid>"), "{cleaned}");
        assert!(cleaned.contains(r"C:\Users\<user>"), "{cleaned}");
        assert!(cleaned.contains("/home/<user>"), "{cleaned}");
        assert!(cleaned.contains("<ip>"), "{cleaned}");
    }

    #[test]
    fn envelope_formats_ndjson_items_correctly() {
        let dsn = try_parse_dsn("https://pub@sentry.example.com/7").unwrap();
        let env = build_envelope(
            &dsn,
            "0123456789abcdef0123456789abcdef",
            &json!({"message": "hi"}),
            Some(&json!({"feedback": "ok"})),
            Some(b"diag-line"),
        );
        let text = String::from_utf8(env).unwrap();
        assert!(text.contains(r#""dsn":"https://pub@sentry.example.com/7""#));
        assert!(text.contains(r#""type":"event""#));
        assert!(text.contains(r#""type":"feedback""#));
        assert!(text.contains(r#""type":"attachment""#));
        assert!(text.contains("diag-line"));
    }
}
