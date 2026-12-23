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

/// Sentinel request id used when a request cannot be parsed, so the original id is
/// unknown. It is JavaScript's `Number.MAX_SAFE_INTEGER`, which the extension can
/// represent exactly, and is reserved for this purpose (never emitted by clients).
pub const PARSE_ERROR_ID: u64 = 9_007_199_254_740_991;

/// Minimum interval between forwarded `traffic` events.
pub const TRAFFIC_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Published Firefox add-on ID.
pub const FIREFOX_EXT_ID: &str = "xsecure@xsecure.local";

/// Published Chromium extension origins (`chrome-extension://<32-char-id>/`).
pub const PINNED_CHROMIUM_ORIGINS: &[&str] = &[
    "chrome-extension://oinemcpmkkflojighiaoanmgghbfnkma/",
];

const ALLOWED_METHODS: &[&str] = &[
    "status",
    "profiles.list",
    "chain.get",
    "chain.path",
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
    "kill_switch_blocking",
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

fn error_reply(id: u64, msg: &str) -> Vec<u8> {
    let mut payload = Map::new();
    payload.insert("id".to_string(), Value::from(id));
    payload.insert("result".to_string(), Value::Null);
    payload.insert("error".to_string(), Value::String(msg.to_string()));
    serde_json::to_vec(&Value::Object(payload)).unwrap_or_default()
}

/// Build the small error reply for an oversized outbound frame, preserving the
/// original request id. Returns `None` when the frame has no numeric `id`
/// (for example an event), where there is nothing to reply to.
pub fn oversized_frame_error(frame: &[u8]) -> Option<Vec<u8>> {
    let id = serde_json::from_slice::<Value>(frame)
        .ok()?
        .get("id")?
        .as_u64()?;
    Some(error_reply(id, "response exceeds maximum frame size"))
}

/// Write one outbound frame. An oversized frame is replaced by a small error
/// reply that keeps the request id and writing continues; any other I/O error
/// is fatal and returned to the caller.
pub fn write_outbound_frame<W: Write>(w: &mut W, frame: &[u8]) -> io::Result<()> {
    match write_frame(w, frame) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
            if let Some(reply) = oversized_frame_error(frame) {
                write_frame(w, &reply)?;
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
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

/// Verify the browser caller. Firefox launches the host as `[exe, <manifest path>, <add-on id>]`,
/// Chromium as `[exe, chrome-extension://<id>/]`. `allow_dev` is ignored in release builds.
pub fn is_allowed_caller(args: &[String], allow_dev: bool) -> bool {
    let allow_dev = cfg!(debug_assertions) && allow_dev;

    if args.get(2).map(String::as_str) == Some(FIREFOX_EXT_ID) {
        return true;
    }

    let Some(caller) = args.get(1) else {
        return allow_dev;
    };

    if PINNED_CHROMIUM_ORIGINS.contains(&caller.as_str()) {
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
        "routing" => Some(ev.clone()),
        _ => None,
    }
}
