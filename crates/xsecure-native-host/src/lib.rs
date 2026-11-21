// SPDX-License-Identifier: GPL-2.0-or-later

//! Browser native messaging framing, caller verification, method allowlisting,
//! and response/event scrubbing for `xsecure-native-host`.

use serde_json::{Map, Value};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

/// Maximum message size accepted from the browser extension (64 KiB).
pub const MAX_INBOUND_BYTES: usize = 64 * 1024;

/// Maximum message size sent to the browser extension (1 MiB, Chrome's limit).
pub const MAX_OUTBOUND_BYTES: usize = 1024 * 1024;

/// Minimum interval between forwarded `traffic` events.
pub const TRAFFIC_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Published Firefox add-on ID.
pub const FIREFOX_EXT_ID: &str = "xsecure@xsecure.local";

/// Published Chromium extension origins (`chrome-extension://<32-char-id>/`).
pub const PINNED_CHROMIUM_ORIGINS: &[&str] = &[];

const ALLOWED_METHODS: &[&str] = &[
    "status",
    "profiles.list",
    "profiles.ping",
    "profiles.urltest",
    "connect",
    "disconnect",
    "routing.list",
    "routing.activate",
    "routing.add_domains",
    "routing.remove_domains",
    "routing.match",
    "connections.list",
    "profiles.import",
    "subscriptions.add",
];

const ALLOWED_STATE_FIELDS: &[&str] = &[
    "state",
    "detail",
    "delay_ms",
    "mode",
    "proxy_port",
    "active_profile_id",
    "warning",
];

/// Read one native-messaging frame (4-byte little-endian length + UTF-8 JSON bytes).
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match r.read(&mut header[..1])? {
        0 => return Ok(None),
        1 => r.read_exact(&mut header[1..])?,
        _ => unreachable!(),
    }

    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_INBOUND_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid inbound frame length: {len}"),
        ));
    }

    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Write one native-messaging frame (4-byte little-endian length + payload).
pub fn write_frame<W: Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_OUTBOUND_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("outbound frame exceeds {MAX_OUTBOUND_BYTES} bytes"),
        ));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "outbound frame length overflow")
    })?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(bytes)?;
    w.flush()
}

fn is_valid_chromium_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("chrome-extension://") else {
        return false;
    };
    let Some(id) = rest.strip_suffix('/') else {
        return false;
    };
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p'))
}

/// Verify the browser caller argument (`args[1]`) against the pinned extension IDs
/// (or any valid unpacked Chromium origin in debug builds / when `allow_dev` is true).
pub fn is_allowed_caller(args: &[String], allow_dev: bool) -> bool {
    let Some(caller) = args.get(1) else {
        return allow_dev;
    };

    if caller == FIREFOX_EXT_ID || PINNED_CHROMIUM_ORIGINS.contains(&caller.as_str()) {
        return true;
    }

    if cfg!(debug_assertions) || allow_dev {
        return is_valid_chromium_origin(caller);
    }

    false
}

/// Check whether an IPC method name is permitted for the browser extension.
pub fn is_allowed_method(method: &str) -> bool {
    ALLOWED_METHODS.contains(&method)
}

/// Scrub `connections.list` results to expose only `host`, `rule`, and `chains`.
pub fn scrub_connections_result(val: Value) -> Value {
    let Value::Array(items) = val else {
        return val;
    };

    Value::Array(
        items
            .into_iter()
            .map(|item| {
                let mut scrubbed = Map::new();
                if let Some(obj) = item.as_object() {
                    for key in ["host", "rule", "chains"] {
                        if let Some(v) = obj.get(key) {
                            scrubbed.insert(key.to_string(), v.clone());
                        }
                    }
                }
                Value::Object(scrubbed)
            })
            .collect(),
    )
}

/// Filter and throttle service events forwarded to the extension.
/// Forwards `state` (with known status fields only) and throttled `traffic` events;
/// drops `log` and any unknown events.
pub fn forward_event_filter(
    ev: &Value,
    last_traffic: &mut Option<Instant>,
    min_interval: Duration,
) -> Option<Value> {
    let event_name = ev.get("event").and_then(Value::as_str)?;
    match event_name {
        "state" => {
            let mut out = Map::new();
            out.insert("event".to_string(), Value::String("state".to_string()));
            if let Some(data) = ev.get("data").and_then(Value::as_object) {
                let mut filtered = Map::new();
                for &field in ALLOWED_STATE_FIELDS {
                    if let Some(v) = data.get(field) {
                        filtered.insert(field.to_string(), v.clone());
                    }
                }
                out.insert("data".to_string(), Value::Object(filtered));
            }
            Some(Value::Object(out))
        }
        "traffic" => {
            let now = Instant::now();
            if let Some(prev) = *last_traffic {
                if now.duration_since(prev) < min_interval {
                    return None;
                }
            }
            *last_traffic = Some(now);
            Some(ev.clone())
        }
        _ => None,
    }
}
