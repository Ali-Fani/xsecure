// SPDX-License-Identifier: GPL-2.0-or-later

//! Finds the sing-box TUN adapter's LUID for the kill switch: by its fixed alias
//! (`xsecure_core::TUN_NAME`), falling back to the address core assigns it (`TUN_ADDR`).

use std::net::Ipv4Addr;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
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

fn luid_by_addr() -> Option<u64> {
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
                let mut a = p as *const windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;
                while !a.is_null() {
                    let ad = unsafe { &*a };
                    let mut u = ad.FirstUnicastAddress;
                    while !u.is_null() {
                        let ua = unsafe { &*u };
                        let sa = ua.Address.lpSockaddr;
                        if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                            let v4 = unsafe { &*(sa as *const SOCKADDR_IN) };
                            let ip = Ipv4Addr::from(u32::from_be(unsafe { v4.sin_addr.S_un.S_addr }));
                            if ip == TUN_ADDR {
                                return Some(unsafe { ad.Luid.Value });
                            }
                        }
                        u = ua.Next;
                    }
                    a = ad.Next;
                }
                return None;
            }
            111 => continue, // ERROR_BUFFER_OVERFLOW: len now holds the size needed
            _ => return None,
        }
    }
    None
}
