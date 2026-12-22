// SPDX-License-Identifier: GPL-2.0-or-later

//! Exit IP discovery and reverse DNS, both through the proxy.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::{HygieneProber, LiveProber};
use crate::net::ProxyUrl;
use crate::net::http::{self, Limits};
use crate::types::PtrClass;

// IP literals pin the address family without any name resolution.
const TRACE_V4: &str = "https://1.1.1.1/cdn-cgi/trace";
const TRACE_V6: &str = "https://[2606:4700:4700::1111]/cdn-cgi/trace";
const TRACE_FALLBACKS: [&str; 2] = ["https://www.cloudflare.com/cdn-cgi/trace", "https://api64.ipify.org/"];
const DOH: [&str; 2] = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"];
const V6_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitInfo {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub country: Option<String>,
}

impl ExitInfo {
    /// The address used for lookups: IPv4 when there is one.
    pub fn primary(&self) -> Option<IpAddr> {
        self.ipv4.map(IpAddr::V4).or(self.ipv6.map(IpAddr::V6))
    }

    fn add(&mut self, ip: Option<IpAddr>, country: Option<String>) {
        match ip {
            Some(IpAddr::V4(a)) => self.ipv4 = self.ipv4.or(Some(a)),
            Some(IpAddr::V6(a)) => self.ipv6 = self.ipv6.or(Some(a)),
            None => return,
        }
        self.country = self.country.take().or(country);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtrLookup {
    Found(String),
    Missing,
    Unknown,
}

/// Parse a `/cdn-cgi/trace` body (or a bare address).
pub fn parse_trace(body: &str) -> (Option<IpAddr>, Option<String>) {
    let field = |key: &str| body.lines().find_map(|l| l.strip_prefix(key)).map(str::trim);
    let ip = field("ip=").unwrap_or_else(|| body.trim()).parse().ok();
    // XX = unknown, T1 = Tor.
    let country = field("loc=")
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()) && *c != "XX")
        .map(str::to_ascii_uppercase);
    (ip, country)
}

/// The `in-addr.arpa` / `ip6.arpa` name for an address.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(a) => {
            let nibbles: String = a
                .octets()
                .iter()
                .rev()
                .map(|o| format!("{:x}.{:x}.", o & 0xf, o >> 4))
                .collect();
            format!("{nibbles}ip6.arpa")
        }
    }
}

pub fn parse_doh(body: &[u8]) -> PtrLookup {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return PtrLookup::Unknown;
    };
    match v["Status"].as_u64() {
        Some(3) => PtrLookup::Missing,
        Some(0) => v["Answer"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["type"] == 12)
            .and_then(|a| a["data"].as_str())
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .map_or(PtrLookup::Missing, PtrLookup::Found),
        _ => PtrLookup::Unknown,
    }
}

const DATACENTER_PATTERNS: &[&str] = &[
    "amazonaws",
    "googleusercontent",
    "cloudapp",
    "digitalocean",
    "linode",
    "vultr",
    "choopa",
    "ovh",
    "hetzner",
    "your-server",
    "contabo",
    "leaseweb",
    "scaleway",
    "poneytelecom",
    "oraclevcn",
    "vps",
    "server",
    "cloud",
    "colo",
    "dedicated",
    "datacenter",
    "hosting",
];
const RESIDENTIAL_PATTERNS: &[&str] = &[
    "dsl",
    "cable",
    "fiber",
    "fibre",
    "ftth",
    "fios",
    "dyn",
    "pool",
    "ppp",
    "dhcp",
    "broadband",
    "residential",
    "cust",
    "cpe",
    "mobile",
    "range",
    ".res.",
    "dip0.t-ipconnect",
];

/// Heuristic over the host name. Hosting patterns win over ISP patterns.
pub fn classify_ptr(name: &str) -> PtrClass {
    let name = name.to_ascii_lowercase();
    if DATACENTER_PATTERNS.iter().any(|p| name.contains(p)) {
        PtrClass::Datacenter
    } else if RESIDENTIAL_PATTERNS.iter().any(|p| name.contains(p)) {
        PtrClass::Residential
    } else {
        PtrClass::Other
    }
}

impl HygieneProber for LiveProber {
    async fn exit_info(&self, proxy: &ProxyUrl, timeout: Duration) -> ExitInfo {
        let trace = |url: &'static str, timeout: Duration| async move {
            let limits = Limits {
                timeout,
                max_body: 4096,
            };
            match http::get(proxy, url, Some("text/plain"), limits).await {
                Ok(r) if r.status == 200 => parse_trace(&String::from_utf8_lossy(&r.body)),
                _ => (None, None),
            }
        };
        let (v4, v6) = tokio::join!(trace(TRACE_V4, timeout), trace(TRACE_V6, timeout.min(V6_TIMEOUT)));
        let mut info = ExitInfo::default();
        info.add(v4.0, v4.1);
        info.add(v6.0, v6.1);
        for url in TRACE_FALLBACKS {
            if info.primary().is_some() {
                break;
            }
            let (ip, country) = trace(url, timeout).await;
            info.add(ip, country);
        }
        info
    }

    async fn ptr(&self, proxy: &ProxyUrl, ip: IpAddr, timeout: Duration) -> PtrLookup {
        let name = reverse_name(ip);
        let limits = Limits {
            timeout,
            max_body: 16 * 1024,
        };
        for base in DOH {
            let url = format!("{base}?name={name}&type=PTR");
            if let Ok(r) = http::get(proxy, &url, Some("application/dns-json"), limits).await
                && r.status == 200
            {
                match parse_doh(&r.body) {
                    PtrLookup::Unknown => {}
                    found => return found,
                }
            }
        }
        PtrLookup::Unknown
    }
}
