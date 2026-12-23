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

use crate::sources::{HttpRequest, HttpResponse, Verb};
use crate::store::MAX_INPUT;

const MAX_REDIRECTS: usize = 5;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Cloudflare's device API refuses some TLS 1.3 clients; the known third-party client uses 1.2.
const TLS12_ONLY_HOST: &str = "api.cloudflareclient.com";

#[derive(Clone)]
pub struct FetchOptions {
    pub user_agent: String,
    pub timeout: Duration,
    pub max_bytes: usize,
    pub allow_http: bool,
    /// Optional HTTP proxy (`http://[user:password@]127.0.0.1:port`) used when fetching through the
    /// active engine.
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
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15
        || o[0] >= 240 // 240.0.0.0/4
}

fn v6_blocked(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return v4_blocked(v4);
    }
    let s = a.segments();
    if s[..6].iter().all(|&x| x == 0) {
        // IPv4-compatible ::/96
        return v4_blocked(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
    }
    if s[0] == 0x0064 && s[1] == 0xFF9B && s[2..6].iter().all(|&x| x == 0) {
        // NAT64 64:ff9b::/96
        return true;
    }
    if s[0] == 0x2002 {
        // 6to4
        return v4_blocked(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8));
    }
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
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if ip_blocked(ip) { bad("private address") } else { Ok(()) };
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
    let (proxy, _) = split_proxy(opts.proxy.as_deref());
    let session = open_session(&opts.user_agent, opts.timeout, proxy.as_deref())?;
    for _ in 0..=MAX_REDIRECTS {
        // When routing through the active local proxy (e.g. SystemProxy + Kill Switch), local OS
        // DNS is blocked by WFP and could leak or be poisoned; validate literals in validate_url
        // and let sing-box resolve through remote DNS. When direct, check OS DNS against SSRF.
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

/// A sent request whose status has arrived. The request is closed before its connection.
struct Opened {
    req: Handle,
    _conn: Handle,
    status: u32,
}

struct Outgoing<'a> {
    /// Answered to the proxy only, never to the server.
    proxy_auth: Option<(&'a str, &'a str)>,
    https: bool,
    host: &'a str,
    port: u16,
    path: &'a str,
    verb: &'a str,
    headers: &'a [(&'static str, String)],
    body: &'a [u8],
    /// `WINHTTP_DISABLE_*` flags.
    disable: u32,
}

/// Splits `http://user:password@host:port` into the address WinHTTP takes and the credentials.
fn split_proxy(proxy: Option<&str>) -> (Option<String>, Option<(&str, &str)>) {
    let Some(proxy) = proxy else { return (None, None) };
    let rest = proxy.strip_prefix("http://").unwrap_or(proxy);
    match rest.rsplit_once('@') {
        Some((userinfo, address)) => (Some(format!("http://{address}")), userinfo.split_once(':')),
        None => (Some(proxy.to_string()), None),
    }
}

fn open_request(session: &Handle, out: &Outgoing<'_>) -> Result<Opened, FetchError> {
    let host = wide(out.host.trim_matches(['[', ']']));
    let conn = Handle(unsafe { WinHttpConnect(session.0, host.as_ptr(), out.port, 0) });
    if conn.0.is_null() {
        return Err(last_err());
    }
    let path = wide(out.path);
    let verb = wide(out.verb);
    let flags = if out.https { WINHTTP_FLAG_SECURE } else { 0 };
    let req = Handle(unsafe { WinHttpOpenRequest(conn.0, verb.as_ptr(), path.as_ptr(), null(), null(), null(), flags) });
    if req.0.is_null() {
        return Err(last_err());
    }
    // WinHTTP drops credentials the caller sets while authentication is disabled. It still signs in
    // only with what `WinHttpSetCredentials` is given, which here is the proxy's password.
    let off = match out.proxy_auth {
        Some(_) => out.disable & !WINHTTP_DISABLE_AUTHENTICATION,
        None => out.disable,
    };
    if off != 0 && unsafe { WinHttpSetOption(req.0, WINHTTP_OPTION_DISABLE_FEATURE, &off as *const u32 as *const c_void, 4) } == 0 {
        return Err(last_err());
    }
    for (name, value) in out.headers {
        let header = wide(&format!("{name}: {value}"));
        // u32::MAX: the text is null-terminated.
        if unsafe { WinHttpAddRequestHeaders(req.0, header.as_ptr(), u32::MAX, WINHTTP_ADDREQ_FLAG_ADD) } == 0 {
            return Err(last_err());
        }
    }
    let len = u32::try_from(out.body.len()).map_err(|_| FetchError::TooLarge(u32::MAX as usize))?;
    let body = if out.body.is_empty() { null() } else { out.body.as_ptr() as *const c_void };
    let exchange = || -> Result<u32, FetchError> {
        // SAFETY: a live request; `body` outlives the call and `len` is its length.
        if unsafe { WinHttpSendRequest(req.0, null(), 0, body, len, len, 0) } == 0
            || unsafe { WinHttpReceiveResponse(req.0, null_mut()) } == 0
        {
            return Err(last_err());
        }
        let mut status: u32 = 0;
        let mut size: u32 = 4;
        if unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                &mut status as *mut u32 as *mut c_void,
                &mut size,
                null_mut(),
            )
        } == 0
        {
            return Err(last_err());
        }
        Ok(status)
    };
    let mut status = exchange()?;
    if status == 407
        && let Some((user, password)) = out.proxy_auth
    {
        let (user, password) = (wide(user), wide(password));
        // SAFETY: a live request and two null-terminated strings.
        if unsafe {
            WinHttpSetCredentials(req.0, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, user.as_ptr(), password.as_ptr(), null_mut())
        } == 0
        {
            return Err(last_err());
        }
        status = exchange()?;
    }
    Ok(Opened { req, _conn: conn, status })
}

fn read_body(req: &Handle, max_bytes: usize, deadline: Instant) -> Result<Vec<u8>, FetchError> {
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
            return Ok(body);
        }
        if body.len() + n as usize > max_bytes {
            return Err(FetchError::TooLarge(max_bytes));
        }
        body.extend_from_slice(&chunk[..n as usize]);
    }
}

fn fetch_once(session: &Handle, t: &ParsedUrl, opts: &FetchOptions, deadline: Instant) -> Result<Hop, FetchError> {
    let opened = open_request(
        session,
        &Outgoing {
            proxy_auth: split_proxy(opts.proxy.as_deref()).1,
            https: t.https,
            host: &t.host,
            port: t.port,
            path: &t.path,
            verb: "GET",
            headers: &[],
            body: &[],
            // We follow redirects ourselves so every hop is validated before any request is sent.
            disable: WINHTTP_DISABLE_REDIRECTS,
        },
    )?;
    let (req, status) = (&opened.req, opened.status);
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
    read_body(req, opts.max_bytes, deadline).map(Hop::Body)
}

/// One HTTPS request of a provider. Unlike [`fetch`], every status is returned with its body and a
/// redirect is never followed. No cookies, and no automatic authentication: the service runs as
/// SYSTEM and must not offer the machine's credentials.
pub(crate) fn send(request: &HttpRequest, proxy: Option<&str>) -> Result<HttpResponse, FetchError> {
    let deadline = Instant::now() + request.timeout;
    let path = request.path.as_str();
    if !path.starts_with('/') || path.chars().any(|c| matches!(c, '#' | '\\') || c.is_control() || c.is_whitespace()) {
        return bad("illegal path");
    }
    let target = validate_url(&format!("https://{}{path}", request.host), false)?;
    if request.headers.iter().any(|(_, value)| value.chars().any(char::is_control)) {
        return bad("illegal header");
    }
    if proxy.is_none() {
        verify_resolved_host(&target.host, target.port)?;
    }
    let (address, proxy_auth) = split_proxy(proxy);
    let session = open_session(request.user_agent, request.timeout, address.as_deref())?;
    if request.host == TLS12_ONLY_HOST {
        let protocols: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        // SAFETY: a live session and a u32 option of its own size.
        if unsafe {
            WinHttpSetOption(session.0, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols as *const u32 as *const c_void, 4)
        } == 0
        {
            return Err(last_err());
        }
    }
    let verb = match request.verb {
        Verb::Get => "GET",
        Verb::Post => "POST",
        Verb::Put => "PUT",
        Verb::Patch => "PATCH",
        Verb::Delete => "DELETE",
    };
    let opened = open_request(
        &session,
        &Outgoing {
            proxy_auth,
            https: target.https,
            host: &target.host,
            port: target.port,
            path: &target.path,
            verb,
            headers: &request.headers,
            body: &request.body,
            disable: WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION,
        },
    )?;
    let body = read_body(&opened.req, request.max_bytes, deadline)?;
    Ok(HttpResponse { status: opened.status, body })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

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

    fn blocked(s: &str) -> bool {
        ip_blocked(s.parse().unwrap())
    }

    #[test]
    fn range_192_0_0_slash_24() {
        assert!(blocked("192.0.0.1"));
        assert!(blocked("192.0.0.255"));
        assert!(!blocked("192.0.1.1"));
        assert!(!blocked("192.0.2.1"));
    }

    #[test]
    fn range_198_18_slash_15() {
        assert!(blocked("198.18.0.1"));
        assert!(blocked("198.19.255.255"));
        assert!(!blocked("198.17.255.255"));
        assert!(!blocked("198.20.0.1"));
    }

    #[test]
    fn range_240_slash_4() {
        assert!(blocked("240.0.0.1"));
        assert!(blocked("255.255.255.254"));
    }

    #[test]
    fn range_cgnat_100_64_slash_10() {
        assert!(blocked("100.64.0.1"));
        assert!(blocked("100.127.255.254"));
        assert!(!blocked("100.63.255.255"));
        assert!(!blocked("100.128.0.1"));
    }

    #[test]
    fn range_nat64() {
        assert!(blocked("64:ff9b::1.2.3.4"));
        assert!(blocked("64:ff9b::808:808"));
    }

    #[test]
    fn range_6to4() {
        assert!(blocked("2002:c0a8:101::1"));
        assert!(!blocked("2002:808:808::1"));
    }

    #[test]
    fn range_ipv4_mapped_and_compatible() {
        assert!(blocked("::ffff:10.0.0.1"));
        assert!(!blocked("::ffff:8.8.8.8"));
        assert!(blocked("::10.0.0.1"));
    }

    #[test]
    fn public_addresses_allowed() {
        assert!(!blocked("8.8.8.8"));
        assert!(!blocked("2606:4700::1111"));
    }

    #[test]
    fn verify_host_ip_literal() {
        assert!(verify_resolved_host("100.64.0.1", 443).is_err());
        assert!(verify_resolved_host("8.8.8.8", 443).is_ok());
        assert!(verify_resolved_host("localhost", 443).is_err());
    }

    /// Serves one canned reply on loopback and hands back what it received.
    fn serve(reply: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut got = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).unwrap();
                got.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&got);
                let body_len = text
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                if n == 0 || text.split_once("\r\n\r\n").is_some_and(|(_, body)| body.len() >= body_len) {
                    break;
                }
            }
            stream.write_all(reply.as_bytes()).unwrap();
            String::from_utf8(got).unwrap()
        });
        (port, server)
    }

    /// With the flags `send` uses, which turn WinHTTP's automatic authentication off. HTTPS matters
    /// separately: the password then has to go on the CONNECT, not inside the tunnel.
    #[test]
    fn a_proxy_that_asks_for_the_password_gets_it() {
        const ASK: &str = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n";
        const DONE: &str = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        for https in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let proxy = std::thread::spawn(move || {
                let mut seen: Vec<String> = Vec::new();
                // WinHTTP may answer on the same connection or open another.
                while seen.len() < 2 {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut got = [0u8; 4096];
                    while seen.len() < 2 {
                        let n = stream.read(&mut got).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        seen.push(String::from_utf8_lossy(&got[..n]).into_owned());
                        let _ = stream.write_all(if seen.len() == 1 { ASK } else { DONE }.as_bytes());
                    }
                }
                seen
            });
            let address = format!("http://user:secret@127.0.0.1:{port}");
            let (address, proxy_auth) = split_proxy(Some(&address));
            let session = open_session("test-agent/1", Duration::from_secs(5), address.as_deref()).unwrap();
            // The reply to the tunnel request is an error either way; what was sent is what counts.
            let _ = open_request(
                &session,
                &Outgoing {
                    proxy_auth,
                    https,
                    host: "example.invalid",
                    port: if https { 443 } else { 80 },
                    path: "/a",
                    verb: "GET",
                    headers: &[],
                    body: &[],
                    disable: WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION,
                },
            );
            let seen = proxy.join().unwrap();
            assert!(!seen[0].contains("Proxy-Authorization"), "{}", seen[0]);
            // base64 of `user:secret`
            assert!(seen[1].contains("Proxy-Authorization: Basic dXNlcjpzZWNyZXQ="), "https={https}: {}", seen[1]);
        }
    }

    /// `open_request` then `read_body`, as `send` uses them, but over plain HTTP to loopback.
    fn exchange(reply: &'static str, verb: &str, max: usize) -> (u32, Result<Vec<u8>, FetchError>, String) {
        let (port, server) = serve(reply);
        let session = open_session("test-agent/1", Duration::from_secs(5), None).unwrap();
        let headers = [("X-Test", "one two".to_string()), ("Authorization", "Bearer t".to_string())];
        let opened = open_request(
            &session,
            &Outgoing {
                proxy_auth: None,
                https: false,
                host: "127.0.0.1",
                port,
                path: "/a?b=1",
                verb,
                headers: &headers,
                body: b"payload",
                disable: WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION,
            },
        )
        .unwrap();
        let body = read_body(&opened.req, max, Instant::now() + Duration::from_secs(5));
        (opened.status, body, server.join().unwrap())
    }

    #[test]
    fn a_request_arrives_as_built_and_any_status_comes_back() {
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi";
        let (status, body, got) = exchange(ok, "PATCH", 2);
        assert_eq!((status, body.unwrap()), (200, b"hi".to_vec()));
        assert!(got.starts_with("PATCH /a?b=1 HTTP/1.1\r\n"), "{got}");
        for want in ["X-Test: one two\r\n", "Authorization: Bearer t\r\n", "User-Agent: test-agent/1\r\n"] {
            assert!(got.contains(want), "{want} is missing from {got}");
        }
        assert!(got.ends_with("\r\n\r\npayload"), "{got}");

        let moved = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nmoved";
        let (status, body, _) = exchange(moved, "GET", 64);
        assert_eq!((status, body.unwrap()), (302, b"moved".to_vec()));
        let denied = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno";
        let (status, body, got) = exchange(denied, "GET", 64);
        assert_eq!((status, body.unwrap()), (401, b"no".to_vec()));
        assert!(!got.contains("NTLM"), "no credentials are offered");

        let (_, body, _) = exchange(ok, "POST", 1);
        assert!(matches!(body, Err(FetchError::TooLarge(1))));
    }

    #[test]
    fn send_refuses_bad_paths_and_headers() {
        let request = |verb, path: &str, header: &str| HttpRequest {
            verb,
            host: "example.invalid",
            path: path.into(),
            user_agent: "test",
            headers: vec![("X-Test", header.into())],
            body: vec![],
            timeout: Duration::from_secs(5),
            max_bytes: 16,
        };
        for path in ["", "a", "@evil.example/", "/a#b", "/a\\b", "/a b", "/a\r\nX: y", "/a\tb", "/a\u{0}"] {
            for verb in [Verb::Get, Verb::Post, Verb::Put, Verb::Patch, Verb::Delete] {
                let result = send(&request(verb, path, "v"), None);
                assert!(matches!(result, Err(FetchError::InvalidUrl(_))), "{path:?}");
            }
        }
        for header in ["a\r\nX: y", "a\nb", "a\u{0}"] {
            // A proxy, so nothing is resolved: the header alone must stop it.
            let result = send(&request(Verb::Get, "/", header), Some("http://127.0.0.1:1"));
            assert!(matches!(result, Err(FetchError::InvalidUrl(_))), "{header:?}");
        }
    }
}
