// SPDX-License-Identifier: GPL-2.0-or-later

//! Windows IP Helper API route surgery for kernel tunnels (ADR 0005).
//!
//! Provides route table manipulation for Include and Exclude split-tunneling modes,
//! CIDR aggregation, exact hostname resolution, and route tracking with rollback on drop.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

#[cfg(windows)]
use windows_sys::Win32::Foundation::NO_ERROR;
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
    InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use xsecure_core::{DomainMatch, RouteTarget, SplitMode, SplitTunnel, carve_cidrs};

use crate::{log_debug, log_info, log_warn};

/// Route table soft cap: exceeding this warning threshold may degrade network stack performance.
pub const ROUTE_SOFT_CAP: usize = 500;

/// Default route metric for installed split-tunneling routes.
pub const SPLIT_ROUTE_METRIC: u32 = 5;

/// Parsed IPv4 network prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Cidr {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 32 {
            return Err(format!("invalid IPv4 prefix length /{prefix}"));
        }
        let mask = if prefix == 0 { 0 } else { (!0u32) << (32 - prefix) };
        let net = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self { addr: net, prefix })
    }

    pub fn host(addr: Ipv4Addr) -> Self {
        Self { addr, prefix: 32 }
    }

    pub fn mask(&self) -> u32 {
        if self.prefix == 0 { 0 } else { (!0u32) << (32 - self.prefix) }
    }

    pub fn network_u32(&self) -> u32 {
        u32::from(self.addr)
    }

    pub fn contains(&self, other: &Self) -> bool {
        if self.prefix > other.prefix {
            return false;
        }
        (other.network_u32() & self.mask()) == self.network_u32()
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Parsed IPv6 network prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Cidr {
    pub addr: Ipv6Addr,
    pub prefix: u8,
}

impl Ipv6Cidr {
    pub fn new(addr: Ipv6Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 128 {
            return Err(format!("invalid IPv6 prefix length /{prefix}"));
        }
        let mask = if prefix == 0 { 0 } else { (!0u128) << (128 - prefix) };
        let net = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self { addr: net, prefix })
    }

    pub fn host(addr: Ipv6Addr) -> Self {
        Self { addr, prefix: 128 }
    }

    pub fn mask(&self) -> u128 {
        if self.prefix == 0 { 0 } else { (!0u128) << (128 - self.prefix) }
    }

    pub fn network_u128(&self) -> u128 {
        u128::from(self.addr)
    }

    pub fn contains(&self, other: &Self) -> bool {
        if self.prefix > other.prefix {
            return false;
        }
        (other.network_u128() & self.mask()) == self.network_u128()
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Normalized IP CIDR prefix (v4 or v6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

impl IpCidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let prefix: u8 = prefix_str.trim().parse().map_err(|_| format!("invalid CIDR prefix in {s}"))?;
            if let Ok(v4) = ip_str.trim().parse::<Ipv4Addr>() {
                return Ipv4Cidr::new(v4, prefix).map(IpCidr::V4);
            }
            if let Ok(v6) = ip_str.trim().parse::<Ipv6Addr>() {
                return Ipv6Cidr::new(v6, prefix).map(IpCidr::V6);
            }
            Err(format!("invalid IP address in {s}"))
        } else {
            if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
                return Ok(IpCidr::V4(Ipv4Cidr::host(v4)));
            }
            if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
                return Ok(IpCidr::V6(Ipv6Cidr::host(v6)));
            }
            Err(format!("unrecognized IP or CIDR: {s}"))
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(v4) => write!(f, "{v4}"),
            Self::V6(v6) => write!(f, "{v6}"),
        }
    }
}

/// Aggregates a slice of IPv4 CIDRs by eliminating redundant subnets and merging adjacent sibling prefixes.
pub fn aggregate_ipv4_cidrs(input: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
    if input.is_empty() {
        return Vec::new();
    }

    let set: BTreeSet<Ipv4Cidr> = input.iter().copied().collect();

    // 1. Eliminate redundant subnets (if A contains B, remove B).
    let mut list: Vec<Ipv4Cidr> = set.into_iter().collect();
    let mut i = 0;
    while i < list.len() {
        let a = list[i];
        list.retain(|&b| a == b || !a.contains(&b));
        i += 1;
    }

    // 2. Iteratively merge adjacent sibling prefixes of equal length.
    let mut changed = true;
    while changed {
        changed = false;
        list.sort();
        let mut next = Vec::with_capacity(list.len());
        let mut idx = 0;
        while idx < list.len() {
            if idx + 1 < list.len() {
                let a = list[idx];
                let b = list[idx + 1];
                if a.prefix == b.prefix && a.prefix > 0 {
                    let diff = 1u32 << (32 - a.prefix);
                    let parent_mask = (!0u32) << (32 - (a.prefix - 1));
                    if (a.network_u32() & parent_mask) == (b.network_u32() & parent_mask)
                        && (a.network_u32() ^ b.network_u32()) == diff
                        && (a.network_u32() & diff) == 0
                    {
                        next.push(Ipv4Cidr {
                            addr: Ipv4Addr::from(a.network_u32() & parent_mask),
                            prefix: a.prefix - 1,
                        });
                        idx += 2;
                        changed = true;
                        continue;
                    }
                }
            }
            next.push(list[idx]);
            idx += 1;
        }
        list = next;
    }

    list.sort();
    list
}

/// Aggregates a slice of IPv6 CIDRs by eliminating redundant subnets and merging adjacent sibling prefixes.
pub fn aggregate_ipv6_cidrs(input: &[Ipv6Cidr]) -> Vec<Ipv6Cidr> {
    if input.is_empty() {
        return Vec::new();
    }

    let set: BTreeSet<Ipv6Cidr> = input.iter().copied().collect();
    let mut list: Vec<Ipv6Cidr> = set.into_iter().collect();

    let mut i = 0;
    while i < list.len() {
        let a = list[i];
        list.retain(|&b| a == b || !a.contains(&b));
        i += 1;
    }

    let mut changed = true;
    while changed {
        changed = false;
        list.sort();
        let mut next = Vec::with_capacity(list.len());
        let mut idx = 0;
        while idx < list.len() {
            if idx + 1 < list.len() {
                let a = list[idx];
                let b = list[idx + 1];
                if a.prefix == b.prefix && a.prefix > 0 {
                    let diff = 1u128 << (128 - a.prefix);
                    let parent_mask = (!0u128) << (128 - (a.prefix - 1));
                    if (a.network_u128() & parent_mask) == (b.network_u128() & parent_mask)
                        && (a.network_u128() ^ b.network_u128()) == diff
                        && (a.network_u128() & diff) == 0
                    {
                        next.push(Ipv6Cidr {
                            addr: Ipv6Addr::from(a.network_u128() & parent_mask),
                            prefix: a.prefix - 1,
                        });
                        idx += 2;
                        changed = true;
                        continue;
                    }
                }
            }
            next.push(list[idx]);
            idx += 1;
        }
        list = next;
    }

    list.sort();
    list
}

/// Resolves exact hostnames (`DomainMatch::Exact`) to distinct IP addresses with a bounded timeout.
///
/// Ignores non-exact domains (suffix/keyword/regex) because kernel route surgery
/// can only route specific IP destination ranges.
pub fn resolve_exact_hostnames(domains: &[DomainMatch]) -> Vec<IpAddr> {
    const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
    let mut resolved = BTreeSet::new();
    for d in domains {
        if let DomainMatch::Exact(host) = d {
            let host_trimmed = host.trim().trim_end_matches('.');
            if host_trimmed.is_empty() {
                continue;
            }
            if let Ok(ip) = host_trimmed.parse::<IpAddr>() {
                resolved.insert(ip);
                continue;
            }
            let target = format!("{host_trimmed}:80");
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::spawn(move || {
                let ips = target
                    .to_socket_addrs()
                    .map(|iter| iter.map(|sa| sa.ip()).collect::<Vec<_>>());
                let _ = tx.send(ips);
            });
            match rx.recv_timeout(DNS_TIMEOUT) {
                Ok(Ok(ips)) => resolved.extend(ips),
                Ok(Err(_)) | Err(_) => {
                    log_debug!("exact hostname resolution skipped or timed out for {host}");
                }
            }
        }
    }
    resolved.into_iter().collect()
}

/// Checks if route count exceeds the soft-cap threshold and returns an advisory warning if so.
pub fn check_route_count_warning(count: usize) -> Option<String> {
    if count > ROUTE_SOFT_CAP {
        Some(format!(
            "Split-tunneling route table contains {count} routes (soft cap {ROUTE_SOFT_CAP}); network routing performance may be degraded."
        ))
    } else {
        None
    }
}

/// Represents an installed IP route entry that can be deleted on rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledRoute {
    pub cidr: IpCidr,
    pub if_index: u32,
    pub next_hop: Option<IpAddr>,
    pub metric: u32,
}

/// Information about a network adapter's default route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRouteInfo {
    pub if_index: u32,
    pub luid: u64,
    pub next_hop: Option<IpAddr>,
    pub metric: u32,
}

#[cfg(windows)]
/// Finds the best physical/non-tunnel default route (`0.0.0.0/0` or `::/0`) from the Windows route table.
pub fn find_default_route(family: u16, excluded_if_index: Option<u32>) -> Option<DefaultRouteInfo> {
    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let ret = unsafe { GetIpForwardTable2(family, &mut table_ptr) };
    if ret != NO_ERROR || table_ptr.is_null() {
        return None;
    }

    let mut best: Option<DefaultRouteInfo> = None;
    unsafe {
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        for row in rows {
            if Some(row.InterfaceIndex) == excluded_if_index {
                continue;
            }
            if row.DestinationPrefix.PrefixLength == 0 {
                let next_hop = match row.NextHop.si_family {
                    AF_INET => {
                        let ip_be = row.NextHop.Ipv4.sin_addr.S_un.S_addr;
                        let ip = Ipv4Addr::from(u32::from_be(ip_be));
                        if ip.is_unspecified() { None } else { Some(IpAddr::V4(ip)) }
                    }
                    AF_INET6 => {
                        let bytes = row.NextHop.Ipv6.sin6_addr.u.Byte;
                        let ip = Ipv6Addr::from(bytes);
                        if ip.is_unspecified() { None } else { Some(IpAddr::V6(ip)) }
                    }
                    _ => None,
                };
                let metric = row.Metric;
                let info = DefaultRouteInfo {
                    if_index: row.InterfaceIndex,
                    luid: row.InterfaceLuid.Value,
                    next_hop,
                    metric,
                };
                if best.is_none() || best.is_some_and(|b| metric < b.metric) {
                    best = Some(info);
                }
            }
        }
        FreeMibTable(table_ptr as *const _);
    }
    best
}

#[cfg(not(windows))]
pub fn find_default_route(_family: u16, _excluded_if_index: Option<u32>) -> Option<DefaultRouteInfo> {
    None
}

/// Default and other broad routes (prefix /16 or shorter) plus host routes to tunnels, for logs.
#[cfg(windows)]
pub fn describe_wide_routes() -> Vec<String> {
    let mut lines = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: the API allocates the table; it is freed below.
        if unsafe { GetIpForwardTable2(family, &mut table_ptr) } != NO_ERROR || table_ptr.is_null() {
            continue;
        }
        unsafe {
            let table = &*table_ptr;
            for row in std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize) {
                let len = row.DestinationPrefix.PrefixLength;
                let (prefix, next_hop): (IpAddr, IpAddr) = if family == AF_INET {
                    let p = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr;
                    let n = row.NextHop.Ipv4.sin_addr.S_un.S_addr;
                    (Ipv4Addr::from(u32::from_be(p)).into(), Ipv4Addr::from(u32::from_be(n)).into())
                } else {
                    (
                        Ipv6Addr::from(row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte).into(),
                        Ipv6Addr::from(row.NextHop.Ipv6.sin6_addr.u.Byte).into(),
                    )
                };
                let multicast_or_link = prefix.is_multicast()
                    || matches!(prefix, IpAddr::V6(v6) if v6.segments()[0] == 0xfe80);
                if len <= 16 && !multicast_or_link {
                    lines.push(format!(
                        "{prefix}/{len} via {next_hop} ifindex {} metric {}",
                        row.InterfaceIndex, row.Metric
                    ));
                }
            }
            FreeMibTable(table_ptr as *const _);
        }
    }
    lines
}

#[cfg(not(windows))]
pub fn describe_wide_routes() -> Vec<String> {
    Vec::new()
}

#[cfg(windows)]
fn populate_forward_row(
    row: &mut MIB_IPFORWARD_ROW2,
    cidr: &IpCidr,
    if_index: u32,
    next_hop: Option<IpAddr>,
    metric: u32,
) {
    row.InterfaceIndex = if_index;
    row.Metric = metric;
    match cidr {
        IpCidr::V4(v4) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            row.DestinationPrefix.PrefixLength = v4.prefix;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.addr.octets());
            match next_hop {
                Some(IpAddr::V4(nh)) => {
                    row.NextHop.si_family = AF_INET;
                    row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(nh.octets());
                }
                _ => {
                    row.NextHop.si_family = AF_INET;
                }
            }
        }
        IpCidr::V6(v6) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET6;
            row.DestinationPrefix.PrefixLength = v6.prefix;
            row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = v6.addr.octets();
            match next_hop {
                Some(IpAddr::V6(nh)) => {
                    row.NextHop.si_family = AF_INET6;
                    row.NextHop.Ipv6.sin6_addr.u.Byte = nh.octets();
                }
                _ => {
                    row.NextHop.si_family = AF_INET6;
                }
            }
        }
    }
}

/// Applies an IP route entry to the Windows route table using `CreateIpForwardEntry2`.
#[cfg(windows)]
pub fn add_ip_route(
    cidr: &IpCidr,
    if_index: u32,
    next_hop: Option<IpAddr>,
    metric: u32,
) -> Result<InstalledRoute, String> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    populate_forward_row(&mut row, cidr, if_index, next_hop, metric);

    let ret = unsafe { CreateIpForwardEntry2(&row) };
    if ret != NO_ERROR && ret != 5010 /* ERROR_OBJECT_ALREADY_EXISTS */ {
        return Err(format!("CreateIpForwardEntry2 failed for {cidr}: Win32 error {ret}"));
    }

    Ok(InstalledRoute {
        cidr: *cidr,
        if_index,
        next_hop,
        metric,
    })
}

#[cfg(not(windows))]
pub fn add_ip_route(
    cidr: &IpCidr,
    if_index: u32,
    next_hop: Option<IpAddr>,
    metric: u32,
) -> Result<InstalledRoute, String> {
    Ok(InstalledRoute {
        cidr: *cidr,
        if_index,
        next_hop,
        metric,
    })
}

/// Deletes an installed IP route entry from the Windows route table using `DeleteIpForwardEntry2`.
#[cfg(windows)]
pub fn delete_ip_route(route: &InstalledRoute) -> Result<(), String> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    populate_forward_row(&mut row, &route.cidr, route.if_index, route.next_hop, route.metric);

    let ret = unsafe { DeleteIpForwardEntry2(&row) };
    if ret != NO_ERROR && ret != 1168 /* ERROR_NOT_FOUND */ {
        return Err(format!("DeleteIpForwardEntry2 failed for {}: Win32 error {ret}", route.cidr));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn delete_ip_route(_route: &InstalledRoute) -> Result<(), String> {
    Ok(())
}

/// RAII session manager that tracks all added routes and rolls them back on drop or explicit rollback.
#[derive(Debug, Default)]
pub struct RouteSession {
    routes: Vec<InstalledRoute>,
}

impl RouteSession {
    pub fn new() -> Self {
        Self { routes: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    pub fn record(&mut self, route: InstalledRoute) {
        self.routes.push(route);
    }

    /// Explicitly rolls back and deletes all routes installed by this session.
    pub fn rollback(&mut self) {
        for r in self.routes.drain(..).rev() {
            if let Err(e) = delete_ip_route(&r) {
                log_warn!("failed to rollback route {}: {e}", r.cidr);
            } else {
                log_debug!("rolled back route {}", r.cidr);
            }
        }
    }
}

impl Drop for RouteSession {
    fn drop(&mut self) {
        self.rollback();
    }
}

const GROUP_WARNING: &str = "Some group entries cannot be applied on this VPN type: routes follow IP ranges and \
                             exact host names in the mode's direction only";

/// What `apply_split_routes` installs: `ips` and `domains` go the mode's way, `opposite_ips`
/// only narrow them.
struct RoutePlan {
    ips: Vec<String>,
    domains: Vec<DomainMatch>,
    opposite_ips: Vec<String>,
    warning: Option<&'static str>,
}

fn in_any(ip: IpAddr, ranges: &[IpCidr]) -> bool {
    ranges.iter().any(|r| match (r, ip) {
        (IpCidr::V4(c), IpAddr::V4(a)) => c.contains(&Ipv4Cidr::host(a)),
        (IpCidr::V6(c), IpAddr::V6(a)) => c.contains(&Ipv6Cidr::host(a)),
        _ => false,
    })
}

fn plan_split(split: &SplitTunnel) -> RoutePlan {
    // Disabled matcher families contribute no routes.
    let mut plan = RoutePlan {
        ips: if split.rule_groups.ips.enabled { split.ips.clone() } else { Vec::new() },
        domains: if split.rule_groups.domains.enabled { split.domains.clone() } else { Vec::new() },
        opposite_ips: Vec::new(),
        warning: None,
    };
    let matched = if split.mode == SplitMode::Include { RouteTarget::Proxy } else { RouteTarget::Direct };
    let mut active = false;
    for g in split.groups.iter().filter(|g| g.enabled) {
        active = true;
        if g.target == matched {
            plan.ips.extend(g.ips.iter().cloned());
            plan.domains.extend(g.domains.iter().cloned());
        } else {
            plan.opposite_ips.extend(g.ips.iter().cloned());
            if !g.domains.is_empty() {
                plan.warning = Some(GROUP_WARNING);
            }
        }
    }
    if active && plan.domains.iter().any(|d| !matches!(d, DomainMatch::Exact(_))) {
        plan.warning = Some(GROUP_WARNING);
    }
    plan
}

/// Builds and configures route surgery for a split-tunnel profile.
///
/// - `tunnel_if_index`: the interface index of the tunnel adapter.
/// - `split`: the active split-tunnel configuration.
///
/// Returns `(RouteSession, Option<warning_string>)`.
pub fn apply_split_routes(
    tunnel_if_index: u32,
    split: &SplitTunnel,
) -> Result<(RouteSession, Option<String>), String> {
    let mut session = RouteSession::new();
    if split.mode == SplitMode::Off {
        return Ok((session, None));
    }
    let plan = plan_split(split);

    // 1. Gather all IP CIDRs from `split.ips`
    let mut v4_list = Vec::new();
    let mut v6_list = Vec::new();

    // Domain against IP: direct wins, so in Include mode a resolved proxy host inside a direct
    // group range gets no tunnel route.
    let direct: Vec<IpCidr> = if split.mode == SplitMode::Include {
        plan.opposite_ips.iter().filter_map(|c| IpCidr::parse(c).ok()).collect()
    } else {
        Vec::new()
    };
    let resolved: Vec<String> = resolve_exact_hostnames(&plan.domains)
        .into_iter()
        .filter(|ip| !in_any(*ip, &direct))
        .map(|ip| ip.to_string())
        .collect();
    let keep: Vec<&str> = plan.ips.iter().map(String::as_str).collect();
    let opposite: Vec<&str> = plan.opposite_ips.iter().map(String::as_str).collect();
    // Longest prefix wins between the two directions; an exact tie goes direct.
    let mut wanted = carve_cidrs(&keep, &opposite, split.mode == SplitMode::Exclude).map_err(|e| e.to_string())?;
    wanted.extend(resolved);

    for ip_str in &wanted {
        match IpCidr::parse(ip_str) {
            Ok(IpCidr::V4(c)) => v4_list.push(c),
            Ok(IpCidr::V6(c)) => v6_list.push(c),
            Err(e) => log_warn!("skipping unparseable split route {ip_str}: {e}"),
        }
    }

    // 2. Aggregate CIDRs
    let agg_v4 = aggregate_ipv4_cidrs(&v4_list);
    let agg_v6 = aggregate_ipv6_cidrs(&v6_list);
    let total_routes = agg_v4.len() + agg_v6.len();
    let warnings: Vec<String> =
        check_route_count_warning(total_routes).into_iter().chain(plan.warning.map(str::to_string)).collect();
    let warning = (!warnings.is_empty()).then(|| warnings.join("; "));

    match split.mode {
        SplitMode::Include => {
            // Include mode: route only specified networks via tunnel adapter.
            for c in agg_v4 {
                let cidr = IpCidr::V4(c);
                match add_ip_route(&cidr, tunnel_if_index, None, SPLIT_ROUTE_METRIC) {
                    Ok(r) => session.record(r),
                    Err(e) => {
                        session.rollback();
                        return Err(e);
                    }
                }
            }
            for c in agg_v6 {
                let cidr = IpCidr::V6(c);
                match add_ip_route(&cidr, tunnel_if_index, None, SPLIT_ROUTE_METRIC) {
                    Ok(r) => session.record(r),
                    Err(e) => {
                        session.rollback();
                        return Err(e);
                    }
                }
            }
        }
        SplitMode::Exclude => {
            // Exclude mode: default goes to tunnel; excluded ranges route to physical default gateway.
            #[cfg(windows)]
            let phys_v4 = find_default_route(AF_INET, Some(tunnel_if_index));
            #[cfg(not(windows))]
            let phys_v4: Option<DefaultRouteInfo> = None;

            #[cfg(windows)]
            let phys_v6 = find_default_route(AF_INET6, Some(tunnel_if_index));
            #[cfg(not(windows))]
            let phys_v6: Option<DefaultRouteInfo> = None;

            for c in agg_v4 {
                let cidr = IpCidr::V4(c);
                let (target_if, next_hop) = if let Some(p) = phys_v4 {
                    (p.if_index, p.next_hop)
                } else {
                    (tunnel_if_index, None)
                };
                match add_ip_route(&cidr, target_if, next_hop, 1) {
                    Ok(r) => session.record(r),
                    Err(e) => {
                        session.rollback();
                        return Err(e);
                    }
                }
            }

            for c in agg_v6 {
                let cidr = IpCidr::V6(c);
                let (target_if, next_hop) = if let Some(p) = phys_v6 {
                    (p.if_index, p.next_hop)
                } else {
                    (tunnel_if_index, None)
                };
                match add_ip_route(&cidr, target_if, next_hop, 1) {
                    Ok(r) => session.record(r),
                    Err(e) => {
                        session.rollback();
                        return Err(e);
                    }
                }
            }
        }
        SplitMode::Off => {}
    }

    log_info!(
        "applied split routes (mode {:?}, {} routes, warning: {:?})",
        split.mode,
        session.len(),
        warning
    );

    Ok((session, warning))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(target: RouteTarget, domains: Vec<DomainMatch>, ips: &[&str]) -> xsecure_core::NamedGroup {
        xsecure_core::NamedGroup {
            id: "g".into(),
            name: "Secret name".into(),
            enabled: true,
            target,
            domains,
            ips: ips.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn route_plan_takes_the_mode_direction_and_warns_about_the_rest() {
        let mut split = SplitTunnel {
            mode: SplitMode::Include,
            ips: vec!["10.0.0.0/8".into()],
            domains: vec![DomainMatch::Suffix("example.com".into())],
            ..SplitTunnel::default()
        };
        // Without groups: the base lists as before, no warning.
        let plan = plan_split(&split);
        assert_eq!((plan.ips.len(), plan.domains.len(), plan.opposite_ips.len()), (1, 1, 0));
        assert!(plan.warning.is_none());

        split.domains.clear();
        split.groups = vec![
            group(RouteTarget::Proxy, vec![DomainMatch::Exact("a.test".into())], &["192.0.2.0/24"]),
            group(RouteTarget::Direct, vec![], &["10.1.0.0/16"]),
        ];
        let plan = plan_split(&split);
        assert_eq!(plan.ips, ["10.0.0.0/8", "192.0.2.0/24"]);
        assert_eq!(plan.opposite_ips, ["10.1.0.0/16"]);
        assert!(plan.warning.is_none(), "IP-only opposite groups are honoured");

        split.groups.push(group(RouteTarget::Direct, vec![DomainMatch::Suffix("b.test".into())], &[]));
        let warning = plan_split(&split).warning.expect("opposite-target names cannot be honoured");
        assert!(!warning.contains("Secret"));

        split.groups = vec![group(RouteTarget::Proxy, vec![DomainMatch::Keyword("x".into())], &[])];
        assert!(plan_split(&split).warning.is_some());
    }

    #[test]
    fn cidr_parse_and_normalize() {
        let c1 = IpCidr::parse("192.168.1.55/24").unwrap();
        assert_eq!(c1.to_string(), "192.168.1.0/24");

        let c2 = IpCidr::parse("10.0.0.1").unwrap();
        assert_eq!(c2.to_string(), "10.0.0.1/32");

        let c3 = IpCidr::parse("2001:db8::1/64").unwrap();
        assert_eq!(c3.to_string(), "2001:db8::/64");

        let c4 = IpCidr::parse("fe80::1").unwrap();
        assert_eq!(c4.to_string(), "fe80::1/128");

        assert!(IpCidr::parse("999.1.1.1").is_err());
        assert!(IpCidr::parse("1.2.3.4/33").is_err());
        assert!(IpCidr::parse("2001:db8::/129").is_err());
    }

    #[test]
    fn cidr_aggregation_subsume() {
        let raw = vec![
            Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 16).unwrap(),
            Ipv4Cidr::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap(),
            Ipv4Cidr::new(Ipv4Addr::new(10, 0, 2, 5), 32).unwrap(),
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap(),
        ];
        let agg = aggregate_ipv4_cidrs(&raw);
        assert_eq!(agg.len(), 2);
        assert_eq!(agg[0].to_string(), "10.0.0.0/16");
        assert_eq!(agg[1].to_string(), "192.168.1.0/24");
    }

    #[test]
    fn cidr_aggregation_sibling_merging() {
        let raw = vec![
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 24).unwrap(),
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap(),
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 2, 0), 24).unwrap(),
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 3, 0), 24).unwrap(),
        ];
        let agg = aggregate_ipv4_cidrs(&raw);
        assert_eq!(agg.len(), 1);
        assert_eq!(agg[0].to_string(), "192.168.0.0/22");
    }

    #[test]
    fn cidr_aggregation_ipv6() {
        let raw = vec![
            Ipv6Cidr::new("2001:db8::".parse().unwrap(), 48).unwrap(),
            Ipv6Cidr::new("2001:db8:0:1::".parse().unwrap(), 64).unwrap(),
            Ipv6Cidr::new("2001:db8:1::".parse().unwrap(), 48).unwrap(),
        ];
        let agg = aggregate_ipv6_cidrs(&raw);
        assert_eq!(agg.len(), 1);
        assert_eq!(agg[0].to_string(), "2001:db8::/47");
    }

    #[test]
    fn soft_cap_warning() {
        assert!(check_route_count_warning(50).is_none());
        assert!(check_route_count_warning(500).is_none());
        let w = check_route_count_warning(501).unwrap();
        assert!(w.contains("501 routes"));
        assert!(w.contains("soft cap 500"));
    }

    #[test]
    fn resolve_exact_hostnames_extracts_ips_and_literals() {
        let domains = vec![
            DomainMatch::Exact("127.0.0.1".to_string()),
            DomainMatch::Exact("::1".to_string()),
            DomainMatch::Suffix("example.com".to_string()),
            DomainMatch::Keyword("foo".to_string()),
        ];
        let resolved = resolve_exact_hostnames(&domains);
        assert!(resolved.contains(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(resolved.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(resolved.len(), 2);
    }

    #[test]
    fn route_session_tracks_and_rollbacks() {
        let mut session = RouteSession::new();
        assert!(session.is_empty());
        let route = InstalledRoute {
            cidr: IpCidr::parse("10.10.0.0/16").unwrap(),
            if_index: 42,
            next_hop: None,
            metric: 10,
        };
        session.record(route);
        assert_eq!(session.len(), 1);
        session.rollback();
        assert!(session.is_empty());
    }
}
