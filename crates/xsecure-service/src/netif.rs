// SPDX-License-Identifier: GPL-2.0-or-later

//! Finds the sing-box TUN adapter's LUID for the kill switch and checks for conflicting VPN adapters.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIfEntry2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

/// First address of the TUN inbound in `xsecure_core::singbox` (`172.19.0.1/30`).
pub const TUN_ADDR: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);

/// NET_LUID value of the default-named TUN adapter, if present.
pub fn tun_luid() -> Option<u64> {
    tun_luid_named(xsecure_core::TUN_NAME)
}

/// NET_LUID value of the TUN adapter with this alias (falling back to the TUN address).
pub fn tun_luid_named(name: &str) -> Option<u64> {
    luid_by_alias(name).or_else(luid_by_addr)
}

/// NET_LUID of the adapter with this alias; `None` once it is gone.
pub fn luid_by_alias(name: &str) -> Option<u64> {
    let alias: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut l = NET_LUID_LH { Value: 0 };
    // SAFETY: alias is NUL-terminated; l is a valid out-pointer.
    (unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut l) } == 0).then_some(unsafe { l.Value })
}

/// Converts a `NET_LUID` value to its Windows `NET_IFINDEX`.
pub fn if_index_from_luid(luid: u64) -> Option<u32> {
    let l = NET_LUID_LH { Value: luid };
    let mut idx: u32 = 0;
    // SAFETY: l is a valid value-type LUID; idx receives the interface index.
    let rc = unsafe { ConvertInterfaceLuidToIndex(&l, &mut idx) };
    (rc == 0 && idx > 0).then_some(idx)
}

fn pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: Windows API strings are NUL-terminated.
    let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

fn for_each_adapter(mut f: impl FnMut(&IP_ADAPTER_ADDRESSES_LH) -> bool) {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut len = 16 * 1024u32;
    // u64 backing keeps the buffer 8-byte aligned for IP_ADAPTER_ADDRESSES_LH.
    let mut buf: Vec<u64>;
    for _ in 0..3 {
        buf = vec![0u64; (len as usize).div_ceil(8)];
        let p = buf.as_mut_ptr() as *mut _;
        // SAFETY: buf is at least `len` bytes; the API fills it or reports the size needed.
        let rc = unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), p, &mut len) };
        match rc {
            0 => {
                // SAFETY: on success the buffer holds a valid linked list living as long as buf.
                let mut a = p as *const IP_ADAPTER_ADDRESSES_LH;
                while !a.is_null() {
                    let ad = unsafe { &*a };
                    if !f(ad) {
                        return;
                    }
                    a = ad.Next;
                }
                return;
            }
            111 => continue, // ERROR_BUFFER_OVERFLOW: len now holds the size needed
            _ => return,
        }
    }
}

fn luid_by_addr() -> Option<u64> {
    let mut found = None;
    for_each_adapter(|ad| {
        let mut u = ad.FirstUnicastAddress;
        while !u.is_null() {
            let ua = unsafe { &*u };
            let sa = ua.Address.lpSockaddr;
            if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                let v4 = unsafe { &*(sa as *const SOCKADDR_IN) };
                let ip = Ipv4Addr::from(u32::from_be(unsafe { v4.sin_addr.S_un.S_addr }));
                if ip == TUN_ADDR {
                    found = Some(unsafe { ad.Luid.Value });
                    return false;
                }
            }
            u = ua.Next;
        }
        true
    });
    found
}

/// Detect active third-party VPN adapters/drivers that can interfere with sing-box process matching
/// or TUN routing (ADR 0005). Ignores xsecure's own TUN adapters.
pub fn detect_conflicting_vpns() -> Vec<String> {
    const VENDORS: [&str; 7] =
        ["windscribe", "mullvad", "expressvpn", "nordlynx", "protonvpn", "openvpn", "wintun"];
    let mut found = BTreeSet::new();
    for_each_adapter(|ad| {
        let friendly = pwstr(ad.FriendlyName);
        let desc = pwstr(ad.Description);
        let fl = friendly.to_ascii_lowercase();
        if fl == xsecure_core::TUN_NAME || fl == "xsecure-tun2" || fl == "xsecure ikev2" {
            return true;
        }
        let dl = desc.to_ascii_lowercase();
        let active = ad.OperStatus == IfOperStatusUp;
        if let Some(v) = VENDORS.iter().find(|&&k| fl.contains(k) || dl.contains(k))
            && (active || *v == "windscribe")
        {
            let label = if !friendly.is_empty() { friendly } else { desc };
            found.insert(label);
        }
        true
    });
    found.into_iter().collect()
}

/// The address in a `SOCKADDR`, if it is IPv4 or IPv6.
fn sockaddr_ip(sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: a non-null sockaddr from GetAdaptersAddresses matches its own family.
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let v4 = &*(sa as *const SOCKADDR_IN);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr))))
            }
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from((*(sa as *const SOCKADDR_IN6)).sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// `(sent, received)` byte counters of the adapter with this `NET_LUID`.
pub fn interface_bytes(luid: u64) -> Option<(u64, u64)> {
    // SAFETY: a zeroed row with only the LUID set is what GetIfEntry2 expects.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    (unsafe { GetIfEntry2(&mut row) } == 0).then_some((row.OutOctets, row.InOctets))
}

/// One line per adapter that is up: index, name, addresses, DNS servers and MTU.
pub fn describe_adapters() -> Vec<String> {
    let mut lines = Vec::new();
    for_each_adapter(|ad| {
        if ad.OperStatus != IfOperStatusUp {
            return true;
        }
        let (mut addrs, mut dns) = (Vec::new(), Vec::new());
        let mut u = ad.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: the lists belong to the adapter record and live as long as it does.
            let ua = unsafe { &*u };
            addrs.extend(sockaddr_ip(ua.Address.lpSockaddr).map(|ip| ip.to_string()));
            u = ua.Next;
        }
        let mut d = ad.FirstDnsServerAddress;
        while !d.is_null() {
            let server = unsafe { &*d };
            dns.extend(sockaddr_ip(server.Address.lpSockaddr).map(|ip| ip.to_string()));
            d = server.Next;
        }
        // SAFETY: reading the index from the union the API filled in.
        let index = unsafe { ad.Anonymous1.Anonymous.IfIndex };
        lines.push(format!(
            "{index} '{}' mtu {} addr [{}] dns [{}]",
            pwstr(ad.FriendlyName),
            ad.Mtu,
            addrs.join(" "),
            dns.join(" ")
        ));
        true
    });
    lines
}

/// DNS servers of the adapter with this `NET_LUID`, and whether it has a global IPv6 address.
pub fn adapter_dns_and_ipv6(luid: u64) -> (Vec<IpAddr>, bool) {
    let (mut dns, mut has_v6) = (Vec::new(), false);
    for_each_adapter(|ad| {
        // SAFETY: the lists belong to the adapter record and live as long as it does.
        if unsafe { ad.Luid.Value } != luid {
            return true;
        }
        let mut u = ad.FirstUnicastAddress;
        while !u.is_null() {
            let ua = unsafe { &*u };
            if let Some(IpAddr::V6(ip)) = sockaddr_ip(ua.Address.lpSockaddr) {
                // 2000::/3 is global unicast.
                has_v6 |= ip.segments()[0] & 0xe000 == 0x2000;
            }
            u = ua.Next;
        }
        let mut d = ad.FirstDnsServerAddress;
        while !d.is_null() {
            let server = unsafe { &*d };
            dns.extend(sockaddr_ip(server.Address.lpSockaddr));
            d = server.Next;
        }
        false
    });
    (dns, has_v6)
}

/// Returns `true` if `Tcpip6\Parameters\DisabledComponents` disables non-loopback IPv6 globally
/// (e.g. `0xFF` or bit `0x10`).
pub const fn is_ipv6_disabled_mask(mask: u32) -> bool {
    mask == 0xFF || (mask & 0x10) != 0
}

/// Checks `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\DisabledComponents` to detect
/// whether Windows IPv6 is disabled globally before creating a dual-stack TUN adapter.
pub fn windows_ipv6_disabled() -> bool {
    const HKEY_LOCAL_MACHINE: *mut core::ffi::c_void = 0x8000_0002_usize as *mut core::ffi::c_void;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    const ERROR_SUCCESS: i32 = 0;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            hkey: *mut core::ffi::c_void,
            sub_key: *const u16,
            value: *const u16,
            flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut core::ffi::c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }

    let subkey: Vec<u16> = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters".encode_utf16().chain(Some(0)).collect();
    let val_name: Vec<u16> = "DisabledComponents".encode_utf16().chain(Some(0)).collect();
    let mut val = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: subkey and val_name are NUL-terminated UTF-16; val is a valid u32 out-buffer.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut val as *mut u32).cast::<core::ffi::c_void>(),
            &mut size,
        )
    };
    rc == ERROR_SUCCESS && is_ipv6_disabled_mask(val)
}

#[cfg(test)]
mod tests {
    use super::is_ipv6_disabled_mask;

    #[test]
    fn disabled_components_mask_detection() {
        assert!(!is_ipv6_disabled_mask(0));
        assert!(!is_ipv6_disabled_mask(0x20)); // prefer IPv4 over IPv6, IPv6 still enabled
        assert!(is_ipv6_disabled_mask(0x10)); // disable IPv6 on all nontunnel interfaces
        assert!(is_ipv6_disabled_mask(0xFF)); // disable IPv6 on all interfaces
    }
}
