// SPDX-License-Identifier: GPL-2.0-or-later

//! Server tests that go around our own TUN. Inside the TUN, sing-box answers a TCP handshake
//! itself, so a ping there measures nothing (every server reads 0-3 ms).

use std::io;
use std::mem;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpInterfaceEntry, MIB_IF_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, FD_SET, FIONBIO, INVALID_SOCKET, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IPPROTO_IP,
    IPPROTO_IPV6, IPPROTO_TCP, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0,
    SOCKET, SOCK_STREAM, SOL_SOCKET, SO_ERROR, TIMEVAL, WSADATA, WSAEWOULDBLOCK, WSAGetLastError, WSAStartup,
    closesocket, connect, getsockopt, ioctlsocket, select, setsockopt, socket,
};

use crate::netif;

const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_PROP_VIRTUAL: u32 = 53; // Wintun
const IF_TYPE_TUNNEL: u32 = 131;

/// True while one of our TUN adapters exists, i.e. ordinary sockets would be captured.
pub fn tunnel_up() -> bool {
    [xsecure_core::TUN_NAME, "xsecure-tun2"].iter().any(|n| netif::luid_by_alias(n).is_some())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Physical {
    pub index: u32,
    /// Interface alias, as sing-box's `default_interface` expects it.
    pub name: String,
}

/// The adapter that would carry the default route without any tunnel: a hardware adapter first
/// (a virtual switch only if there is none), then the lowest metric.
pub fn physical_interface(v6: bool) -> Option<Physical> {
    let family = if v6 { AF_INET6 } else { AF_INET };
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: table receives an allocation that is freed below.
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
        return None;
    }
    // SAFETY: on success the table holds NumEntries rows.
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    let best = rows
        .iter()
        .filter(|r| r.DestinationPrefix.PrefixLength == 0)
        .filter_map(|r| {
            // SAFETY: zeroed is a valid initial MIB_IF_ROW2; the index selects the row.
            let mut link: MIB_IF_ROW2 = unsafe { mem::zeroed() };
            link.InterfaceIndex = r.InterfaceIndex;
            // SAFETY: link is a valid in/out row.
            if unsafe { GetIfEntry2(&mut link) } != 0 || link.OperStatus != IfOperStatusUp {
                return None;
            }
            if [IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL].contains(&link.Type) {
                return None;
            }
            let len = link.Alias.iter().position(|&c| c == 0).unwrap_or(link.Alias.len());
            let name = String::from_utf16_lossy(&link.Alias[..len]);
            if name.starts_with(xsecure_core::TUN_NAME) || name.is_empty() {
                return None;
            }
            let hardware = link.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
            let metric = u64::from(r.Metric) + u64::from(interface_metric(family, r.InterfaceIndex));
            Some(((!hardware, metric), Physical { index: r.InterfaceIndex, name }))
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, p)| p);
    // SAFETY: table came from GetIpForwardTable2 and `rows` is no longer used.
    unsafe { FreeMibTable(table as *const _) };
    best
}

fn interface_metric(family: u16, index: u32) -> u32 {
    // SAFETY: zeroed then initialised by the API before use.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceIndex = index;
    // SAFETY: row is a valid in/out structure.
    if unsafe { GetIpInterfaceEntry(&mut row) } == 0 { row.Metric } else { 0 }
}

/// Set only by tests, through [`crate::ipc_server::Config`].
pub(crate) static NEVER_PIN: AtomicBool = AtomicBool::new(false);

/// Binds a temporary engine's outbound connections to the physical adapter while our TUN is up.
/// `auto_detect_interface` is not enough: a second instance could pick the running TUN.
pub fn pin_engine_config(config: &mut serde_json::Value) -> Result<(), String> {
    if NEVER_PIN.load(Ordering::Relaxed) || !tunnel_up() {
        return Ok(());
    }
    let adapter = physical_interface(false)
        .or_else(|| physical_interface(true))
        .ok_or("no network adapter found to test outside the tunnel")?;
    config["route"]["default_interface"] = serde_json::json!(adapter.name);
    Ok(())
}

/// The same for a temporary Xray: every outbound leaves through the physical adapter.
pub fn pin_xray_files(files: &mut xsecure_core::sidecar::SidecarFiles) -> Result<(), String> {
    if !tunnel_up() {
        return Ok(());
    }
    let adapter = physical_interface(false)
        .or_else(|| physical_interface(true))
        .ok_or("no network adapter found to test outside the tunnel")?;
    for (name, bytes) in &mut files.files {
        if name == "xray.json" {
            let mut config: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
            bind_xray_outbounds(&mut config, &adapter.name);
            *bytes = serde_json::to_vec(&config).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn bind_xray_outbounds(config: &mut serde_json::Value, interface: &str) {
    let Some(outbounds) = config["outbounds"].as_array_mut() else { return };
    // A server on this machine is not reachable through the adapter; neither is the fragment
    // outbound that dials for it.
    let local: Vec<String> = outbounds
        .iter()
        .filter(|o| dials_loopback(o))
        .filter_map(|o| o["streamSettings"]["sockopt"]["dialerProxy"].as_str().map(str::to_string))
        .collect();
    for outbound in outbounds {
        if !dials_loopback(outbound) && !outbound["tag"].as_str().is_some_and(|t| local.iter().any(|l| l == t)) {
            outbound["streamSettings"]["sockopt"]["interface"] = serde_json::json!(interface);
        }
    }
}

fn dials_loopback(outbound: &serde_json::Value) -> bool {
    let settings = &outbound["settings"];
    [&settings["address"], &settings["vnext"][0]["address"], &settings["servers"][0]["address"]]
        .into_iter()
        .filter_map(serde_json::Value::as_str)
        .any(|a| a == "localhost" || a.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()))
}

struct Socket(SOCKET);

impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: the socket is owned by this value.
        unsafe { closesocket(self.0) };
    }
}

fn last_error() -> io::Error {
    // SAFETY: reads the calling thread's Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn set_u32(s: &Socket, level: i32, option: i32, value: u32) -> io::Result<()> {
    // SAFETY: value is a 4-byte option that outlives the call.
    let rc = unsafe { setsockopt(s.0, level, option, (&value as *const u32).cast(), 4) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

/// TCP connect time over the interface `if_index`, whatever the route table says.
pub fn connect_ms(addr: SocketAddr, if_index: u32, timeout: Duration) -> io::Result<u32> {
    // SAFETY: WSAStartup is reference counted and may be called repeatedly.
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let mut data: WSADATA = unsafe { mem::zeroed() };
        unsafe { WSAStartup(0x0202, &mut data) };
    });
    let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    // SAFETY: plain socket creation; checked below.
    let raw = unsafe { socket(i32::from(family), SOCK_STREAM, IPPROTO_TCP) };
    if raw == INVALID_SOCKET {
        return Err(last_error());
    }
    let s = Socket(raw);
    if addr.is_ipv4() {
        // IPv4 takes the index in network byte order, IPv6 in host order.
        set_u32(&s, IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())?;
    } else {
        set_u32(&s, IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)?;
    }
    let mut nonblocking = 1u32;
    // SAFETY: valid socket and argument.
    if unsafe { ioctlsocket(s.0, FIONBIO, &mut nonblocking) } != 0 {
        return Err(last_error());
    }

    let start = Instant::now();
    let rc = match addr {
        SocketAddr::V4(a) => {
            let sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: a.port().to_be(),
                sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(a.ip().octets()) } },
                sin_zero: [0; 8],
            };
            // SAFETY: sa is a valid sockaddr of the given size.
            unsafe { connect(s.0, (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(), mem::size_of_val(&sa) as i32) }
        }
        SocketAddr::V6(a) => {
            let sa = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: a.ip().octets() } },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: a.scope_id() },
            };
            // SAFETY: sa is a valid sockaddr of the given size.
            unsafe { connect(s.0, (&sa as *const SOCKADDR_IN6).cast::<SOCKADDR>(), mem::size_of_val(&sa) as i32) }
        }
    };
    if rc != 0 {
        // SAFETY: reads the calling thread's Winsock error.
        if unsafe { WSAGetLastError() } != WSAEWOULDBLOCK {
            return Err(last_error());
        }
        let mut write = FD_SET { fd_count: 1, fd_array: [0; 64] };
        write.fd_array[0] = s.0;
        let mut failed = write;
        let tv = TIMEVAL { tv_sec: timeout.as_secs() as i32, tv_usec: timeout.subsec_micros() as i32 };
        // SAFETY: both sets and the timeout are valid for the call.
        match unsafe { select(0, std::ptr::null_mut(), &mut write, &mut failed, &tv) } {
            0 => return Err(io::ErrorKind::TimedOut.into()),
            n if n < 0 => return Err(last_error()),
            _ => {}
        }
        if failed.fd_count != 0 {
            let (mut code, mut len) = (0i32, 4i32);
            // SAFETY: code is a 4-byte out buffer.
            unsafe { getsockopt(s.0, SOL_SOCKET, SO_ERROR, (&mut code as *mut i32).cast(), &mut len) };
            return Err(io::Error::from_raw_os_error(code));
        }
    }
    Ok(start.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn every_xray_outbound_is_bound_and_keeps_its_settings() {
        let mut config = serde_json::json!({"outbounds": [
            {"protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "frag"}}},
            {"protocol": "freedom"},
        ]});
        bind_xray_outbounds(&mut config, "Ethernet");
        let sockopt = |i: usize| &config["outbounds"][i]["streamSettings"]["sockopt"];
        assert_eq!(*sockopt(0), serde_json::json!({"dialerProxy": "frag", "interface": "Ethernet"}));
        assert_eq!(*sockopt(1), serde_json::json!({"interface": "Ethernet"}));
    }

    #[test]
    fn a_server_on_this_machine_is_left_unbound() {
        let mut config = serde_json::json!({"outbounds": [
            {"tag": "a", "settings": {"vnext": [{"address": "127.0.0.1"}]},
             "streamSettings": {"sockopt": {"dialerProxy": "a-frag"}}},
            {"tag": "a-frag", "protocol": "freedom"},
            {"tag": "b", "settings": {"address": "example.com"}},
        ]});
        bind_xray_outbounds(&mut config, "Ethernet");
        assert!(config["outbounds"][0]["streamSettings"]["sockopt"]["interface"].is_null());
        assert!(config["outbounds"][1]["streamSettings"].is_null());
        assert_eq!(config["outbounds"][2]["streamSettings"]["sockopt"]["interface"], "Ethernet");
    }

    #[test]
    fn pinned_connect_reports_success_and_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Interface 1 is loopback on Windows.
        connect_ms(addr, 1, Duration::from_secs(2)).unwrap();
        drop(listener);
        assert!(connect_ms(addr, 1, Duration::from_secs(5)).is_err());
    }

    /// Run by hand with a TUN up: `cargo test -p xsecure-service --lib live_bypass -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs the network and, to mean anything, a connected TUN"]
    fn live_bypass() {
        let adapter = physical_interface(false).expect("physical adapter");
        println!("tunnel up: {}, adapter: {adapter:?}", tunnel_up());
        for target in ["192.0.2.1:443", "1.1.1.1:443", "8.8.8.8:443"] {
            let addr: SocketAddr = target.parse().unwrap();
            let direct = connect_ms(addr, adapter.index, Duration::from_secs(4)).map_err(|e| e.kind());
            println!("{target}: {direct:?}");
        }
    }
}
