// SPDX-License-Identifier: GPL-2.0-or-later

//! Finds the sing-box TUN adapter's LUID for the kill switch and checks for conflicting VPN adapters.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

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
        if fl == xsecure_core::TUN_NAME || fl == "xsecure-tun2" {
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
