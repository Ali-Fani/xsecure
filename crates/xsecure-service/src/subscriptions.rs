// SPDX-License-Identifier: GPL-2.0-or-later

//! Subscription download over WinHTTP (OS TLS stack; `ring` is licence-excluded, ADR 0008).
//!
//! The URL is user input and the body is untrusted, while we run as SYSTEM: only public
//! https hosts are accepted, redirects are followed manually (max 5) with each hop validated,
//! DNS resolutions are checked against private/loopback ranges before connecting directly,
//! and the body is size-capped while streaming.

use std::ffi::c_void;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinHttp::*;
use xsecure_core::{LinkError, Profile};

use crate::store::MAX_INPUT;

const MAX_REDIRECTS: usize = 5;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub user_agent: String,
    pub timeout: Duration,
    pub max_bytes: usize,
    pub allow_http: bool,
    /// Optional HTTP proxy (`http://127.0.0.1:port`) used when fetching through the active engine.
    pub proxy: Option<String>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            user_agent: format!("xsecure/{}", env!("CARGO_PKG_VERSION")),
            timeout: Duration::from_secs(20),
            max_bytes: MAX_INPUT,
            allow_http: false,
            proxy: None,
        }
    }
}

#[derive(Debug)]
pub enum FetchError {
    InvalidUrl(String),
    Http(u32),
    Status(u32),
    TooLarge(usize),
    TooManyRedirects,
    Timeout,
    NotUtf8,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(m) => write!(f, "invalid or disallowed url: {m}"),
            Self::Http(c) => write!(f, "winhttp error {c}"),
            Self::Status(s) => write!(f, "server returned HTTP status {s}"),
            Self::TooLarge(n) => write!(f, "response exceeds {n} bytes"),
            Self::TooManyRedirects => write!(f, "too many redirects"),
            Self::Timeout => write!(f, "timed out"),
            Self::NotUtf8 => write!(f, "response is not valid UTF-8"),
        }
    }
}

impl std::error::Error for FetchError {}

/// One entry point for callers: fetch, then parse with this.
pub fn parse_subscription(body: &str) -> (Vec<Profile>, Vec<LinkError>) {
    xsecure_core::parse_many(body)
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

fn bad<T>(m: &str) -> Result<T, FetchError> {
    Err(FetchError::InvalidUrl(m.into()))
}

fn v4_blocked(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64/10
}

fn v6_blocked(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return v4_blocked(v4);
    }
    let s = a.segments();
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xFE00) == 0xFC00 // unique local
        || (s[0] & 0xFFC0) == 0xFE80 // link local
}

pub fn ip_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_blocked(v4),
        IpAddr::V6(v6) => v6_blocked(v6),
    }
}

/// Validate a resolved IP slice (reject empty or any private/loopback/link-local/CGNAT address).
pub fn validate_resolved_ips(ips: &[IpAddr]) -> Result<(), FetchError> {
    if ips.is_empty() {
        return bad("cannot resolve host");
    }
    if ips.iter().copied().any(ip_blocked) {
        return bad("host resolves to private address");
    }
    Ok(())
}

/// Resolve a non-literal hostname with a bounded timeout and reject private targets before connecting.
fn verify_resolved_host(host: &str, port: u16) -> Result<(), FetchError> {
    let bare = host.trim_matches(['[', ']']);
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let h = bare.to_string();
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let res = (h.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.map(|sa| sa.ip()).collect::<Vec<_>>());
        let _ = tx.send(res);
    });
    match rx.recv_timeout(DNS_TIMEOUT) {
        Ok(Ok(ips)) => validate_resolved_ips(&ips),
        Ok(Err(_)) => bad("cannot resolve host"),
        Err(_) => Err(FetchError::Timeout),
    }
}

/// Validate a subscription URL (initial or redirect target) and split it for WinHTTP.
pub fn validate_url(url: &str, allow_http: bool) -> Result<ParsedUrl, FetchError> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return bad("illegal character");
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        if !allow_http {
            return bad("http not allowed");
        }
        (false, r)
    } else {
        return bad("scheme must be https");
    };
    let rest = rest.split('#').next().unwrap_or("");
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(end);
    if auth.contains('@') {
        return bad("userinfo not allowed");
    }
    let (host, port_s) = if let Some(r) = auth.strip_prefix('[') {
        let Some((h, p)) = r.split_once(']') else { return bad("bad ipv6 literal") };
        let ip: Ipv6Addr = h.parse().map_err(|_| FetchError::InvalidUrl("bad ipv6".into()))?;
        if v6_blocked(ip) {
            return bad("private address");
        }
        let p = match p.strip_prefix(':') {
            Some(p) => Some(p),
            None if p.is_empty() => None,
            None => return bad("bad authority"),
        };
        (format!("[{h}]"), p)
    } else {
        let (h, p) = match auth.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (auth, None),
        };
        if h.is_empty() {
            return bad("empty host");
        }
        if !h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')) {
            return bad("illegal host character");
        }
        let lower = h.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() || lower == "localhost" || lower.ends_with(".localhost") {
            return bad("localhost not allowed");
        }
        if let Ok(ip) = lower.parse::<Ipv4Addr>() {
            if v4_blocked(ip) {
                return bad("private address");
            }
        } else if lower.rsplit('.').next().is_some_and(|l| l.starts_with(|c: char| c.is_ascii_digit())) {
            // 2130706433 / 0x7f.1 style: the OS resolver may read these as IPv4. TLDs never start with a digit.
            return bad("non-canonical ip literal");
        }
        (h.to_string(), p)
    };
    let port = match port_s {
        None if https => 443,
        None => 80,
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n != 0 => n,
            _ => return bad("bad port"),
        },
    };
    let path = if tail.is_empty() || tail.starts_with('?') { format!("/{tail}") } else { tail.to_string() };
    Ok(ParsedUrl { https, host, port, path })
}

struct Handle(*mut c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn last_err() -> FetchError {
    use windows_sys::Win32::Foundation::GetLastError;
    let c = unsafe { GetLastError() };
    if c == ERROR_WINHTTP_TIMEOUT { FetchError::Timeout } else { FetchError::Http(c) }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn open_session(ua: &str, timeout: Duration, proxy: Option<&str>) -> Result<Handle, FetchError> {
    let ua = wide(ua);
    let mut s = if let Some(p) = proxy {
        let pw = wide(p);
        let bypass = wide("<local>");
        Handle(unsafe {
            WinHttpOpen(ua.as_ptr(), WINHTTP_ACCESS_TYPE_NAMED_PROXY, pw.as_ptr(), bypass.as_ptr(), 0)
        })
    } else {
        let mut h = Handle(unsafe {
            WinHttpOpen(ua.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0)
        });
        if h.0.is_null() {
            // Automatic proxy needs Windows 8.1+; fall back to the default proxy config.
            h = Handle(unsafe {
                WinHttpOpen(ua.as_ptr(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, null(), null(), 0)
            });
        }
        h
    };
    if s.0.is_null() {
        return Err(last_err());
    }
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    if unsafe { WinHttpSetTimeouts(s.0, ms, ms, ms, ms) } == 0 {
        return Err(last_err());
    }
    let _ = &mut s;
    Ok(s)
}

/// Download `url`; returns the UTF-8 body. See module docs for the trust model.
pub fn fetch(url: &str, opts: &FetchOptions) -> Result<String, FetchError> {
    let deadline = Instant::now() + opts.timeout;
    let mut target = validate_url(url, opts.allow_http)?;
    let session = open_session(&opts.user_agent, opts.timeout, opts.proxy.as_deref())?;
    for _ in 0..=MAX_REDIRECTS {
        if opts.proxy.is_none() {
            verify_resolved_host(&target.host, target.port)?;
        }
        match fetch_once(&session, &target, opts, deadline)? {
            Hop::Body(b) => return String::from_utf8(b).map_err(|_| FetchError::NotUtf8),
            Hop::Redirect(loc) => {
                // Only absolute or "/"-rooted Location values; anything else is rejected, not guessed.
                let next = if loc.starts_with('/') && !loc.starts_with("//") {
                    let scheme = if target.https { "https" } else { "http" };
                    format!("{scheme}://{}:{}{loc}", target.host, target.port)
                } else {
                    loc
                };
                target = validate_url(&next, opts.allow_http)?;
            }
        }
    }
    Err(FetchError::TooManyRedirects)
}

enum Hop {
    Body(Vec<u8>),
    Redirect(String),
}

fn fetch_once(session: &Handle, t: &ParsedUrl, opts: &FetchOptions, deadline: Instant) -> Result<Hop, FetchError> {
    let host = wide(t.host.trim_matches(['[', ']']));
    let conn = Handle(unsafe { WinHttpConnect(session.0, host.as_ptr(), t.port, 0) });
    if conn.0.is_null() {
        return Err(last_err());
    }
    let path = wide(&t.path);
    let verb = wide("GET");
    let flags = if t.https { WINHTTP_FLAG_SECURE } else { 0 };
    let req = Handle(unsafe { WinHttpOpenRequest(conn.0, verb.as_ptr(), path.as_ptr(), null(), null(), null(), flags) });
    if req.0.is_null() {
        return Err(last_err());
    }
    // We follow redirects ourselves so every hop is validated before any request is sent.
    let off: u32 = WINHTTP_DISABLE_REDIRECTS;
    if unsafe { WinHttpSetOption(req.0, WINHTTP_OPTION_DISABLE_FEATURE, &off as *const u32 as *const c_void, 4) } == 0 {
        return Err(last_err());
    }
    if unsafe { WinHttpSendRequest(req.0, null(), 0, null(), 0, 0, 0) } == 0
        || unsafe { WinHttpReceiveResponse(req.0, null_mut()) } == 0
    {
        return Err(last_err());
    }
    let mut status: u32 = 0;
    let mut len: u32 = 4;
    if unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status as *mut u32 as *mut c_void,
            &mut len,
            null_mut(),
        )
    } == 0
    {
        return Err(last_err());
    }
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let mut buf = vec![0u16; 4096];
        let mut blen = (buf.len() * 2) as u32;
        if unsafe {
            WinHttpQueryHeaders(req.0, WINHTTP_QUERY_LOCATION, null(), buf.as_mut_ptr() as *mut c_void, &mut blen, null_mut())
        } == 0
        {
            return Err(last_err());
        }
        let n = ((blen / 2) as usize).min(buf.len());
        return Ok(Hop::Redirect(String::from_utf16_lossy(&buf[..n])));
    }
    if !(200..300).contains(&status) {
        return Err(FetchError::Status(status));
    }
    let mut body = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        if Instant::now() > deadline {
            return Err(FetchError::Timeout);
        }
        let mut n: u32 = 0;
        if unsafe { WinHttpReadData(req.0, chunk.as_mut_ptr() as *mut c_void, chunk.len() as u32, &mut n) } == 0 {
            return Err(last_err());
        }
        if n == 0 {
            return Ok(Hop::Body(body));
        }
        if body.len() + n as usize > opts.max_bytes {
            return Err(FetchError::TooLarge(opts.max_bytes));
        }
        body.extend_from_slice(&chunk[..n as usize]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_ip_ssrf_check() {
        assert!(validate_resolved_ips(&[]).is_err());
        assert!(validate_resolved_ips(&["127.0.0.1".parse().unwrap()]).is_err());
        assert!(validate_resolved_ips(&["1.1.1.1".parse().unwrap(), "10.0.0.1".parse().unwrap()]).is_err());
        assert!(validate_resolved_ips(&["::1".parse().unwrap()]).is_err());
        assert!(validate_resolved_ips(&["::ffff:192.168.1.1".parse().unwrap()]).is_err());
        assert!(validate_resolved_ips(&["1.1.1.1".parse().unwrap(), "2606:4700::1111".parse().unwrap()]).is_ok());
    }
}
