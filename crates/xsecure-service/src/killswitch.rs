// SPDX-License-Identifier: GPL-2.0-or-later
//! User-mode WFP kill switch (ADR 0003 / 0006).
//!
//! Design: everything lives in our own persistent provider + sublayer, so the block survives a
//! service crash or reboot (fail-closed). `disable()` / `cleanup_stale()` enumerate and delete
//! every filter under our provider. Persistent means a crashed service leaves the machine
//! offline until the service restarts and the supervisor decides to call `cleanup_stale()`.
//!
//! DNS leaks: in TUN mode DNS is hijacked by sing-box, so the block-all needs no extra DNS rule.

// FFI structs are zeroed-then-filled by design; Vec<Box<_>> keeps pointed-to addresses stable.
#![allow(clippy::field_reassign_with_default, clippy::vec_box)]

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::core::GUID;

/// Our provider / sublayer keys (fixed so a restarted service can find stale state).
pub const PROVIDER_KEY: GUID = GUID::from_u128(0x7c0e3a52_91b4_4f0a_8d6e_2b5fc1a94e11);
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x7c0e3a52_91b4_4f0a_8d6e_2b5fc1a94e12);
/// Sublayer weight: high so we are arbitrated early.
pub const SUBLAYER_WEIGHT: u16 = 0xFF00;
/// Filter weights are FWP_UINT8 (0..=15). Permits beat the block-all.
pub const PERMIT_WEIGHT: u8 = 12;
pub const BLOCK_WEIGHT: u8 = 0;

const IS_LOOPBACK: u32 = 1; // FWP_CONDITION_FLAG_IS_LOOPBACK
const UDP: u8 = 17;

#[derive(Clone, Debug, Default)]
pub struct Allow {
    /// Interfaces (NET_LUID values) whose traffic is always allowed, e.g. the sing-box TUN.
    pub tunnel_luids: Vec<u64>,
    /// Executables allowed out any interface (engine binaries, excluded apps).
    pub app_paths: Vec<PathBuf>,
    /// RFC1918 / link-local / ULA / multicast v4+v6.
    pub allow_lan: bool,
    // DHCP (UDP 67/68, 546/547) and loopback are always allowed.
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    RecvV4,
    RecvV6,
}

impl Layer {
    pub const ALL: [Layer; 4] = [Layer::ConnectV4, Layer::ConnectV6, Layer::RecvV4, Layer::RecvV6];

    fn key(self) -> GUID {
        match self {
            Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Layer::RecvV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Layer::RecvV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    fn v6(self) -> bool {
        matches!(self, Layer::ConnectV6 | Layer::RecvV6)
    }
}

/// Conditions within one filter are ANDed across fields and ORed within the same field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    Loopback,
    Luid(u64),
    App(PathBuf),
    Proto(u8),
    RemotePort(u16),
    RemoteV4(u32, u32), // addr, mask (host order)
    RemoteV6([u8; 16], u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterDesc {
    pub name: &'static str,
    pub layer: Layer,
    pub weight: u8,
    pub permit: bool,
    pub conds: Vec<Cond>,
}

/// Pure: the full filter list for an `Allow` (permits at high weight, block-all last per layer).
pub fn build_filters(allow: &Allow) -> Vec<FilterDesc> {
    let v4_lan: [(u32, u32); 6] = [
        (0x0A00_0000, 0xFF00_0000),
        (0xAC10_0000, 0xFFF0_0000),
        (0xC0A8_0000, 0xFFFF_0000),
        (0xA9FE_0000, 0xFFFF_0000),
        (0xE000_0000, 0xF000_0000),
        (0xFFFF_FFFF, 0xFFFF_FFFF),
    ];
    let v6 = |b: u8| {
        let mut a = [0u8; 16];
        a[0] = b;
        a
    };
    let mut out = Vec::new();
    for layer in Layer::ALL {
        let mut permit = |name, conds: Vec<Cond>| {
            out.push(FilterDesc { name, layer, weight: PERMIT_WEIGHT, permit: true, conds });
        };
        permit("xsecure loopback", vec![Cond::Loopback]);
        let dhcp: [u16; 2] = if layer.v6() { [546, 547] } else { [67, 68] };
        let mut c = vec![Cond::Proto(UDP)];
        c.extend(dhcp.map(Cond::RemotePort));
        permit("xsecure dhcp", c);
        if !allow.tunnel_luids.is_empty() {
            permit("xsecure tunnel", allow.tunnel_luids.iter().map(|l| Cond::Luid(*l)).collect());
        }
        if !allow.app_paths.is_empty() {
            permit("xsecure apps", allow.app_paths.iter().cloned().map(Cond::App).collect());
        }
        if allow.allow_lan {
            let c = if layer.v6() {
                vec![Cond::RemoteV6(v6(0xFE), 10), Cond::RemoteV6(v6(0xFC), 7), Cond::RemoteV6(v6(0xFF), 8)]
            } else {
                v4_lan.iter().map(|(a, m)| Cond::RemoteV4(*a, *m)).collect()
            };
            permit("xsecure lan", c);
        }
        out.push(FilterDesc { name: "xsecure block all", layer, weight: BLOCK_WEIGHT, permit: false, conds: vec![] });
    }
    out
}

fn check(ctx: &str, code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::other(format!("{ctx}: 0x{code:08x}"))) }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> io::Result<Self> {
        let mut h: HANDLE = null_mut();
        let mut name = wide("xsecure");
        let mut session = FWPM_SESSION0::default(); // non-dynamic: objects outlive this handle
        session.displayData.name = name.as_mut_ptr();
        session.txnWaitTimeoutInMSec = 10_000;
        // SAFETY: valid session pointer; h receives the handle.
        check("FwpmEngineOpen0", unsafe { FwpmEngineOpen0(null(), 10, null(), &session, &mut h) })?;
        Ok(Engine(h))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: handle came from FwpmEngineOpen0.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Aborts the transaction on drop unless committed.
struct Txn<'a>(&'a Engine, bool);

impl<'a> Txn<'a> {
    fn begin(e: &'a Engine) -> io::Result<Self> {
        // SAFETY: valid engine handle.
        check("FwpmTransactionBegin0", unsafe { FwpmTransactionBegin0(e.0, 0) })?;
        Ok(Txn(e, false))
    }

    fn commit(mut self) -> io::Result<()> {
        // SAFETY: valid engine handle with an open transaction.
        check("FwpmTransactionCommit0", unsafe { FwpmTransactionCommit0(self.0.0) })?;
        self.1 = true;
        Ok(())
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if !self.1 {
            // SAFETY: valid engine handle with an open transaction.
            unsafe { FwpmTransactionAbort0(self.0.0) };
        }
    }
}

fn filter_ids(e: &Engine) -> io::Result<Vec<u64>> {
    let mut ids = Vec::new();
    let mut prov = PROVIDER_KEY;
    for layer in Layer::ALL {
        let mut t = FWPM_FILTER_ENUM_TEMPLATE0::default();
        t.providerKey = &mut prov;
        t.layerKey = layer.key();
        t.enumType = FWP_FILTER_ENUM_OVERLAPPING;
        t.actionMask = 0xFFFF_FFFF;
        let mut eh: HANDLE = null_mut();
        // SAFETY: template outlives the call.
        check("FwpmFilterCreateEnumHandle0", unsafe { FwpmFilterCreateEnumHandle0(e.0, &t, &mut eh) })?;
        let r = (|| loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut n = 0u32;
            // SAFETY: eh is a live enum handle; entries is freed below.
            check("FwpmFilterEnum0", unsafe { FwpmFilterEnum0(e.0, eh, 100, &mut entries, &mut n) })?;
            for i in 0..n as usize {
                // SAFETY: entries has n valid pointers.
                ids.push(unsafe { (**entries.add(i)).filterId });
            }
            // SAFETY: entries was allocated by WFP (null is tolerated).
            unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void) };
            if n < 100 {
                return Ok::<(), io::Error>(());
            }
        })();
        // SAFETY: eh came from CreateEnumHandle0.
        unsafe { FwpmFilterDestroyEnumHandle0(e.0, eh) };
        r?;
    }
    Ok(ids)
}

/// Deletes every filter, then our sublayer and provider. Caller owns the transaction.
fn remove_all(e: &Engine) -> io::Result<()> {
    for id in filter_ids(e)? {
        // SAFETY: valid handle and id.
        check("FwpmFilterDeleteById0", unsafe { FwpmFilterDeleteById0(e.0, id) })?;
    }
    const SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
    const PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
    // SAFETY: valid handle and key.
    let c = unsafe { FwpmSubLayerDeleteByKey0(e.0, &SUBLAYER_KEY) };
    if c != SUBLAYER_NOT_FOUND {
        check("FwpmSubLayerDeleteByKey0", c)?;
    }
    // SAFETY: valid handle and key.
    let c = unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER_KEY) };
    if c != PROVIDER_NOT_FOUND {
        check("FwpmProviderDeleteByKey0", c)?;
    }
    Ok(())
}

/// Owns the FFI storage that filter conditions point into.
#[derive(Default)]
struct Storage {
    u64s: Vec<Box<u64>>,
    v4s: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6s: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    apps: Vec<*mut FWP_BYTE_BLOB>,
}

impl Drop for Storage {
    fn drop(&mut self) {
        for a in &mut self.apps {
            // SAFETY: allocated by FwpmGetAppIdFromFileName0.
            unsafe { FwpmFreeMemory0(a as *mut _ as *mut *mut c_void) };
        }
    }
}

fn ffi_cond(s: &mut Storage, c: &Cond) -> io::Result<FWPM_FILTER_CONDITION0> {
    let mut f = FWPM_FILTER_CONDITION0::default();
    f.matchType = FWP_MATCH_EQUAL;
    match c {
        Cond::Loopback => {
            f.fieldKey = FWPM_CONDITION_FLAGS;
            f.matchType = FWP_MATCH_FLAGS_ALL_SET;
            f.conditionValue.r#type = FWP_UINT32;
            f.conditionValue.Anonymous.uint32 = IS_LOOPBACK;
        }
        Cond::Luid(l) => {
            f.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            s.u64s.push(Box::new(*l));
            f.conditionValue.r#type = FWP_UINT64;
            f.conditionValue.Anonymous.uint64 = &mut **s.u64s.last_mut().unwrap();
        }
        Cond::App(p) => {
            f.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            let w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
            let mut blob: *mut FWP_BYTE_BLOB = null_mut();
            // SAFETY: w is NUL-terminated; blob freed in Storage::drop.
            check("FwpmGetAppIdFromFileName0", unsafe { FwpmGetAppIdFromFileName0(w.as_ptr(), &mut blob) })?;
            s.apps.push(blob);
            f.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            f.conditionValue.Anonymous.byteBlob = blob;
        }
        Cond::Proto(p) => {
            f.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            f.conditionValue.r#type = FWP_UINT8;
            f.conditionValue.Anonymous.uint8 = *p;
        }
        Cond::RemotePort(p) => {
            f.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            f.conditionValue.r#type = FWP_UINT16;
            f.conditionValue.Anonymous.uint16 = *p;
        }
        Cond::RemoteV4(addr, mask) => {
            f.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            s.v4s.push(Box::new(FWP_V4_ADDR_AND_MASK { addr: *addr, mask: *mask }));
            f.conditionValue.r#type = FWP_V4_ADDR_MASK;
            f.conditionValue.Anonymous.v4AddrMask = &mut **s.v4s.last_mut().unwrap();
        }
        Cond::RemoteV6(addr, len) => {
            f.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            s.v6s.push(Box::new(FWP_V6_ADDR_AND_MASK { addr: *addr, prefixLength: *len }));
            f.conditionValue.r#type = FWP_V6_ADDR_MASK;
            f.conditionValue.Anonymous.v6AddrMask = &mut **s.v6s.last_mut().unwrap();
        }
    }
    Ok(f)
}

fn add_filter(e: &Engine, d: &FilterDesc) -> io::Result<()> {
    let mut st = Storage::default();
    let mut conds = d.conds.iter().map(|c| ffi_cond(&mut st, c)).collect::<io::Result<Vec<_>>>()?;
    let mut name = wide(d.name);
    let mut prov = PROVIDER_KEY;
    let mut f = FWPM_FILTER0::default();
    f.displayData.name = name.as_mut_ptr();
    f.flags = FWPM_FILTER_FLAG_PERSISTENT;
    f.providerKey = &mut prov;
    f.layerKey = d.layer.key();
    f.subLayerKey = SUBLAYER_KEY;
    f.weight.r#type = FWP_UINT8;
    f.weight.Anonymous.uint8 = d.weight;
    f.numFilterConditions = conds.len() as u32;
    f.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
    f.action.r#type = if d.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    let mut id = 0u64;
    // SAFETY: all pointers in f (name, provider, conditions, storage) outlive the call.
    check(d.name, unsafe { FwpmFilterAdd0(e.0, &f, null_mut(), &mut id) })
}

fn add_base(e: &Engine) -> io::Result<()> {
    let mut name = wide("xsecure kill switch");
    let mut p = FWPM_PROVIDER0::default();
    p.providerKey = PROVIDER_KEY;
    p.displayData.name = name.as_mut_ptr();
    p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    // SAFETY: p and name live across the call.
    check("FwpmProviderAdd0", unsafe { FwpmProviderAdd0(e.0, &p, null_mut()) })?;
    let mut prov = PROVIDER_KEY;
    let mut s = FWPM_SUBLAYER0::default();
    s.subLayerKey = SUBLAYER_KEY;
    s.displayData.name = name.as_mut_ptr();
    s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    s.providerKey = &mut prov;
    s.weight = SUBLAYER_WEIGHT;
    // SAFETY: s, name and prov live across the call.
    check("FwpmSubLayerAdd0", unsafe { FwpmSubLayerAdd0(e.0, &s, null_mut()) })
}

pub struct KillSwitch;

impl KillSwitch {
    /// Atomically replaces any existing kill switch with one matching `allow`.
    pub fn enable(allow: &Allow) -> io::Result<()> {
        let e = Engine::open()?;
        let t = Txn::begin(&e)?;
        remove_all(&e)?;
        add_base(&e)?;
        for d in build_filters(allow) {
            add_filter(&e, &d)?;
        }
        t.commit()
    }

    /// Removes everything under our provider. Idempotent.
    pub fn disable() -> io::Result<()> {
        let e = Engine::open()?;
        let t = Txn::begin(&e)?;
        remove_all(&e)?;
        t.commit()
    }

    /// Call at service start to drop state left by a previous run.
    pub fn cleanup_stale() -> io::Result<()> {
        Self::disable()
    }

    pub fn is_enabled() -> bool {
        Self::filter_count().is_ok_and(|n| n > 0)
    }

    /// Number of filters currently installed under our provider.
    pub fn filter_count() -> io::Result<usize> {
        Ok(filter_ids(&Engine::open()?)?.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permits_outweigh_block_and_base_rules_always_present() {
        let a = Allow { tunnel_luids: vec![7], app_paths: vec!["C:\\x.exe".into()], allow_lan: true };
        let f = build_filters(&a);
        for layer in Layer::ALL {
            let l: Vec<_> = f.iter().filter(|d| d.layer == layer).collect();
            let block: Vec<_> = l.iter().filter(|d| !d.permit).collect();
            assert_eq!(block.len(), 1);
            assert!(l.iter().filter(|d| d.permit).all(|d| d.weight > block[0].weight));
            assert!(l.iter().any(|d| d.conds == vec![Cond::Loopback]));
            assert!(l.iter().any(|d| d.name == "xsecure dhcp"));
            assert!(l.iter().any(|d| d.name == "xsecure tunnel" && d.conds == vec![Cond::Luid(7)]));
            assert!(l.iter().any(|d| d.name == "xsecure lan"));
        }
        let min = build_filters(&Allow::default());
        assert!(min.iter().all(|d| d.name != "xsecure lan" && d.name != "xsecure tunnel" && d.name != "xsecure apps"));
        assert!(min.iter().any(|d| d.name == "xsecure dhcp"));
    }
}
