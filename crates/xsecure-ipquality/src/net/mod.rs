// SPDX-License-Identifier: GPL-2.0-or-later

//! Minimal async HTTP client that dials through the local engine inbound.
//!
//! Target host names are always handed to the proxy unresolved (`socks5h` semantics).

pub mod http;
mod tls;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use url::{Host, Url};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyKind {
    Socks5h,
    Http,
}

/// A loopback engine inbound: `socks5h://[user:pass@]127.0.0.1:port` or `http://...`.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    kind: ProxyKind,
    addr: SocketAddr,
    auth: Option<(String, String)>,
}

impl fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.kind {
            ProxyKind::Socks5h => "socks5h",
            ProxyKind::Http => "http",
        };
        let auth = if self.auth.is_some() { "***@" } else { "" };
        write!(f, "{scheme}://{auth}{}", self.addr)
    }
}

fn decode(s: &str) -> Result<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let hex = [bytes.next(), bytes.next()];
        let value = match hex {
            [Some(a), Some(b)] => (a as char).to_digit(16).zip((b as char).to_digit(16)),
            _ => None,
        };
        let (hi, lo) = value.ok_or(Error::InvalidProxy("bad percent encoding in credentials"))?;
        out.push((hi * 16 + lo) as u8);
    }
    String::from_utf8(out).map_err(|_| Error::InvalidProxy("credentials are not utf-8"))
}

impl std::str::FromStr for ProxyUrl {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let url = Url::parse(s).map_err(|_| Error::InvalidProxy("not a url"))?;
        let kind = match url.scheme() {
            "socks5h" => ProxyKind::Socks5h,
            "http" => ProxyKind::Http,
            _ => return Err(Error::InvalidProxy("scheme must be socks5h or http")),
        };
        let ip = match url.host_str() {
            Some("localhost") => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Some(h) => h.trim_matches(['[', ']']).parse::<IpAddr>().ok(),
            None => None,
        }
        .filter(IpAddr::is_loopback)
        .ok_or(Error::InvalidProxy("host must be a loopback address"))?;
        // `Url` drops a scheme's default port, so `http://127.0.0.1:80` reports none.
        let port = url.port_or_known_default().ok_or(Error::InvalidProxy("missing port"))?;
        let auth = if url.username().is_empty() {
            None
        } else {
            let user = decode(url.username())?;
            let pass = decode(url.password().unwrap_or(""))?;
            if user.len() > 255 || pass.len() > 255 {
                return Err(Error::InvalidProxy("credentials too long"));
            }
            Some((user, pass))
        };
        Ok(Self {
            kind,
            addr: SocketAddr::new(ip, port),
            auth,
        })
    }
}

/// How to reach a target.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Route<'a> {
    Proxy(&'a ProxyUrl),
    /// Host network and host DNS. Only used to download the offline datasets.
    Direct,
}

pub(crate) async fn connect(route: Route<'_>, host: &Host<&str>, port: u16) -> Result<TcpStream> {
    match route {
        Route::Direct => Ok(match host {
            Host::Domain(d) => TcpStream::connect((*d, port)).await?,
            Host::Ipv4(a) => TcpStream::connect((*a, port)).await?,
            Host::Ipv6(a) => TcpStream::connect((*a, port)).await?,
        }),
        Route::Proxy(p) => {
            let mut stream = TcpStream::connect(p.addr).await?;
            match p.kind {
                ProxyKind::Socks5h => socks5(&mut stream, p.auth.as_ref(), host, port).await?,
                ProxyKind::Http => http_connect(&mut stream, p.auth.as_ref(), host, port).await?,
            }
            Ok(stream)
        }
    }
}

fn proxy_err<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Proxy(m.into()))
}

async fn socks5_auth(s: &mut TcpStream, auth: Option<&(String, String)>) -> Result<()> {
    let method: u8 = if auth.is_some() { 2 } else { 0 };
    s.write_all(&[5, 1, method]).await?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).await?;
    if reply != [5, method] {
        return proxy_err("socks5 authentication method rejected");
    }
    if let Some((user, pass)) = auth {
        let mut msg = vec![1, user.len() as u8];
        msg.extend_from_slice(user.as_bytes());
        msg.push(pass.len() as u8);
        msg.extend_from_slice(pass.as_bytes());
        s.write_all(&msg).await?;
        s.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            return proxy_err("socks5 authentication failed");
        }
    }
    Ok(())
}

/// ATYP, address and port. ATYP 3 means the engine resolves the name at the far end.
fn socks_address(out: &mut Vec<u8>, host: &Host<&str>, port: u16) -> Result<()> {
    match host {
        Host::Domain(d) => {
            let len = u8::try_from(d.len()).map_err(|_| Error::InvalidUrl("host name too long".into()))?;
            out.extend_from_slice(&[3, len]);
            out.extend_from_slice(d.as_bytes());
        }
        Host::Ipv4(a) => {
            out.push(1);
            out.extend_from_slice(&a.octets());
        }
        Host::Ipv6(a) => {
            out.push(4);
            out.extend_from_slice(&a.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// Send one command and return the port the proxy bound.
async fn socks5_command(s: &mut TcpStream, command: u8, host: &Host<&str>, port: u16) -> Result<u16> {
    let mut req = vec![5, command, 0];
    socks_address(&mut req, host, port)?;
    s.write_all(&req).await?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return proxy_err(format!("socks5 request failed (code {})", head[1]));
    }
    let skip = match head[3] {
        1 => Ipv4Addr::BITS as usize / 8,
        4 => Ipv6Addr::BITS as usize / 8,
        3 => usize::from(s.read_u8().await?),
        other => return proxy_err(format!("socks5 bad address type {other}")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await?;
    Ok(s.read_u16().await?)
}

async fn socks5(s: &mut TcpStream, auth: Option<&(String, String)>, host: &Host<&str>, port: u16) -> Result<()> {
    socks5_auth(s, auth).await?;
    socks5_command(s, 1, host, port).await?;
    Ok(())
}

/// A SOCKS5 UDP association to one target. It lives as long as the control connection.
pub(crate) struct UdpRelay {
    _control: TcpStream,
    socket: UdpSocket,
    header: Vec<u8>,
}

/// Strip the SOCKS5 UDP header; `None` for fragments and malformed datagrams.
fn udp_payload(datagram: &[u8]) -> Option<&[u8]> {
    let (head, rest) = datagram.split_at_checked(4)?;
    if head[..3] != [0, 0, 0] {
        return None;
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => 1 + usize::from(*rest.first()?),
        _ => return None,
    };
    rest.get(skip + 2..)
}

impl UdpRelay {
    pub(crate) async fn open(proxy: &ProxyUrl, host: &str, port: u16) -> Result<Self> {
        if proxy.kind != ProxyKind::Socks5h {
            return Err(Error::Unsupported("UDP needs a socks5h proxy"));
        }
        let mut control = TcpStream::connect(proxy.addr).await?;
        socks5_auth(&mut control, proxy.auth.as_ref()).await?;
        let relay_port = socks5_command(&mut control, 3, &Host::Ipv4(Ipv4Addr::UNSPECIFIED), 0).await?;
        // The inbound is on loopback, so its own address is the only one we will send to.
        let local: IpAddr = match proxy.addr.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        };
        let socket = UdpSocket::bind((local, 0)).await?;
        socket.connect((proxy.addr.ip(), relay_port)).await?;
        let mut header = vec![0, 0, 0];
        socks_address(&mut header, &Host::Domain(host), port)?;
        Ok(Self {
            _control: control,
            socket,
            header,
        })
    }

    pub(crate) async fn send(&self, payload: &[u8]) -> Result<()> {
        let mut datagram = self.header.clone();
        datagram.extend_from_slice(payload);
        self.socket.send(&datagram).await?;
        Ok(())
    }

    /// Wait for a datagram whose payload equals `expected`; anything else is skipped.
    pub(crate) async fn recv_echo(&self, expected: &[u8]) -> Result<()> {
        let mut buf = [0u8; 2048];
        loop {
            let n = self.socket.recv(&mut buf).await?;
            if udp_payload(&buf[..n]) == Some(expected) {
                return Ok(());
            }
        }
    }
}

async fn http_connect(s: &mut TcpStream, auth: Option<&(String, String)>, host: &Host<&str>, port: u16) -> Result<()> {
    let authority = format!("{host}:{port}");
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((user, pass)) = auth {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;

    // Byte at a time: nothing past the header block may be consumed.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 8192 {
            return proxy_err("oversized CONNECT reply");
        }
        head.push(s.read_u8().await?);
    }
    let status = head.split(|b| *b == b' ').nth(1);
    if status != Some(b"200") {
        let code = status.map(|c| String::from_utf8_lossy(c).into_owned()).unwrap_or_default();
        return proxy_err(format!("CONNECT failed ({code})"));
    }
    Ok(())
}
