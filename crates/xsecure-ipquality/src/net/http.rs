// SPDX-License-Identifier: GPL-2.0-or-later

//! One-request-per-connection HTTP/1.1 GET. No redirects are followed here.

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use super::tls::TlsConn;
use super::{ProxyUrl, Route, connect};
use crate::error::{Error, Result};

const MAX_HEAD: usize = 64 * 1024;
const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    /// Names are lower-cased.
    pub headers: Vec<(String, String)>,
    /// Capped at the requested size.
    pub body: Vec<u8>,
    pub truncated: bool,
    /// Proxy dial + TLS + time to first response byte.
    pub ttfb: Duration,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub timeout: Duration,
    pub max_body: usize,
}

/// GET `url` through the proxy.
pub async fn get(proxy: &ProxyUrl, url: &str, accept: Option<&str>, limits: Limits) -> Result<Response> {
    get_via(Route::Proxy(proxy), url, accept, limits).await
}

pub(crate) async fn get_via(route: Route<'_>, url: &str, accept: Option<&str>, limits: Limits) -> Result<Response> {
    tokio::time::timeout(limits.timeout, request(route, url, accept, limits.max_body))
        .await
        .map_err(|_| Error::Timeout)?
}

enum Conn {
    Plain(TcpStream),
    Tls(Box<TlsConn>),
}

impl Conn {
    async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Self::Plain(s) => Ok(s.write_all(data).await?),
            Self::Tls(s) => s.write_all(data).await,
        }
    }

    async fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        match self {
            Self::Plain(s) => Ok(s.read(out).await?),
            Self::Tls(s) => s.read(out).await,
        }
    }
}

/// Buffered reader over a connection.
struct Reader {
    conn: Conn,
    buf: Vec<u8>,
}

impl Reader {
    async fn fill(&mut self) -> Result<usize> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.conn.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    /// Take everything up to and including `delim`.
    async fn until(&mut self, delim: &[u8], max: usize) -> Result<Vec<u8>> {
        loop {
            if let Some(pos) = self.buf.windows(delim.len()).position(|w| w == delim) {
                return Ok(self.buf.drain(..pos + delim.len()).collect());
            }
            if self.buf.len() > max {
                return Err(Error::Protocol("header too large".into()));
            }
            if self.fill().await? == 0 {
                return Err(Error::Protocol("connection closed early".into()));
            }
        }
    }

    /// Move up to `want` bytes into `out`, stopping at `cap`. Returns false once `cap` is hit.
    async fn copy(&mut self, mut want: usize, out: &mut Vec<u8>, cap: usize) -> Result<bool> {
        while want > 0 {
            if self.buf.is_empty() && self.fill().await? == 0 {
                return Err(Error::Protocol("body ended early".into()));
            }
            let n = want.min(self.buf.len());
            let room = cap - out.len();
            out.extend(self.buf.drain(..n).take(room));
            if n > room {
                return Ok(false);
            }
            want -= n;
        }
        Ok(true)
    }

    /// Returns whether the body was truncated at `cap`.
    async fn chunked(&mut self, out: &mut Vec<u8>, cap: usize) -> Result<bool> {
        loop {
            let line = self.until(b"\r\n", 1024).await?;
            let size = std::str::from_utf8(&line)
                .ok()
                .and_then(|l| l.split(';').next())
                .and_then(|l| usize::from_str_radix(l.trim(), 16).ok())
                .ok_or_else(|| Error::Protocol("bad chunk size".into()))?;
            if size == 0 {
                return Ok(false);
            }
            if !self.copy(size, out, cap).await? {
                return Ok(true);
            }
            self.until(b"\r\n", 2).await?;
        }
    }

    async fn read_rest(&mut self, out: &mut Vec<u8>, cap: usize) -> Result<bool> {
        loop {
            let room = cap - out.len();
            let over = self.buf.len() > room;
            out.extend(self.buf.drain(..).take(room));
            if over {
                return Ok(true);
            }
            if self.fill().await? == 0 {
                return Ok(false);
            }
        }
    }
}

fn parse_head(head: &[u8]) -> Result<(u16, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .filter(|l| l.starts_with("HTTP/1."))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| Error::Protocol("bad status line".into()))?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Ok((status, headers))
}

async fn request(route: Route<'_>, url: &str, accept: Option<&str>, max_body: usize) -> Result<Response> {
    let url = Url::parse(url).map_err(|e| Error::InvalidUrl(e.to_string()))?;
    let tls = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err(Error::InvalidUrl("scheme must be http or https".into())),
    };
    let host = url.host().ok_or_else(|| Error::InvalidUrl("missing host".into()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| Error::InvalidUrl("missing port".into()))?;

    let started = Instant::now();
    let tcp = connect(route, &host, port).await?;
    let mut conn = if tls {
        let name = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
        Conn::Tls(Box::new(TlsConn::connect(tcp, name).await?))
    } else {
        Conn::Plain(tcp)
    };

    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    // EU exits get a consent wall instead of the page unless a choice is already recorded.
    let consent = match url.domain() {
        Some("www.youtube.com" | "www.google.com") => "Cookie: SOCS=CAI\r\n",
        _ => "",
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\nAccept: {}\r\n\
         Accept-Language: en-US,en;q=0.9\r\nAccept-Encoding: identity\r\nConnection: close\r\n{consent}\r\n",
        accept.unwrap_or(BROWSER_ACCEPT),
    );
    conn.write_all(req.as_bytes()).await?;

    let mut reader = Reader { conn, buf: Vec::new() };
    if reader.fill().await? == 0 {
        return Err(Error::Protocol("no response".into()));
    }
    let ttfb = started.elapsed();
    let (status, headers) = loop {
        let head = reader.until(b"\r\n\r\n", MAX_HEAD).await?;
        let parsed = parse_head(&head)?;
        if parsed.0 >= 200 {
            break parsed;
        }
    };

    let mut response = Response {
        status,
        headers,
        ttfb,
        ..Response::default()
    };
    if matches!(status, 204 | 304) || max_body == 0 {
        return Ok(response);
    }
    let chunked = response
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let length = response.header("content-length").and_then(|v| v.parse::<usize>().ok());
    let mut body = Vec::new();
    response.truncated = if chunked {
        reader.chunked(&mut body, max_body).await?
    } else if let Some(len) = length {
        !reader.copy(len, &mut body, max_body).await?
    } else {
        reader.read_rest(&mut body, max_body).await?
    };
    response.body = body;
    Ok(response)
}
