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
        Self::open_with(0) // non-dynamic: objects outlive this handle
    }

    fn open_with(flags: u32) -> io::Result<Self> {
        let mut h: HANDLE = null_mut();
        let mut name = wide("xsecure");
        let mut session = FWPM_SESSION0::default();
        session.flags = flags;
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

/// Calls `f` for every filter on `layer`: ours only, or all providers' when `ours` is false.
fn for_each_filter(e: &Engine, layer: Layer, ours: bool, mut f: impl FnMut(&FWPM_FILTER0)) -> io::Result<()> {
    let mut prov = PROVIDER_KEY;
    let mut t = FWPM_FILTER_ENUM_TEMPLATE0::default();
    if ours {
        t.providerKey = &mut prov;
    }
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
            f(unsafe { &**entries.add(i) });
        }
        // SAFETY: entries was allocated by WFP (null is tolerated).
        unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void) };
        if n < 100 {
            return Ok::<(), io::Error>(());
        }
    })();
    // SAFETY: eh came from CreateEnumHandle0.
    unsafe { FwpmFilterDestroyEnumHandle0(e.0, eh) };
    r
}

fn filter_ids(e: &Engine) -> io::Result<Vec<u64>> {
    let mut ids = Vec::new();
    for layer in Layer::ALL {
        for_each_filter(e, layer, true, |f| ids.push(f.filterId))?;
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

/// The plain DOS path WFP expects: resolved to the real file, without a `\\?\` prefix.
fn dos_path(p: &std::path::Path) -> PathBuf {
    let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    match c.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(r) if !r.starts_with(r"UNC\") => PathBuf::from(r),
        _ => c,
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
            let w: Vec<u16> = dos_path(p).as_os_str().encode_wide().chain(Some(0)).collect();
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
    // Hard permit: other vendors' lower-weight sublayers cannot override it.
    f.flags = FWPM_FILTER_FLAG_PERSISTENT | if d.permit { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT } else { 0 };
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

/// Lets this process open TCP connections past the kill switch until dropped. The filters live in
/// a dynamic session, so Windows also removes them if the process dies.
pub struct ProbePermit {
    _session: Engine,
}

// SAFETY: a WFP engine handle may be used and closed from any thread.
unsafe impl Send for ProbePermit {}
unsafe impl Sync for ProbePermit {}

pub struct KillSwitch;

impl KillSwitch {
    /// A separate, higher sublayer with a hard permit: it beats our block-all without touching the
    /// persistent filters, so enabling or disabling the kill switch meanwhile is unaffected.
    pub fn permit_probes() -> io::Result<ProbePermit> {
        const TCP: u8 = 6;
        Self::permit_temporarily(&std::env::current_exe()?, Some(TCP))
    }

    /// The same for a helper that a server test starts, such as a temporary Xray.
    pub fn permit_temporarily(exe: &std::path::Path, protocol: Option<u8>) -> io::Result<ProbePermit> {
        const DYNAMIC: u32 = 1; // FWPM_SESSION_FLAG_DYNAMIC
        let e = Engine::open_with(DYNAMIC)?;
        // SAFETY: a random key, so concurrent tests never collide.
        let mut key = GUID::from_u128(0);
        check("UuidCreate", unsafe { windows_sys::Win32::System::Rpc::UuidCreate(&mut key) } as u32)?;
        let mut name = wide("xsecure server test");
        let mut layer = FWPM_SUBLAYER0::default();
        layer.subLayerKey = key;
        layer.displayData.name = name.as_mut_ptr();
        layer.weight = SUBLAYER_WEIGHT + 1;
        // SAFETY: layer and name live across the call.
        check("FwpmSubLayerAdd0", unsafe { FwpmSubLayerAdd0(e.0, &layer, null_mut()) })?;
        for at in [Layer::ConnectV4, Layer::ConnectV6] {
            let mut st = Storage::default();
            let mut conds = std::iter::once(Cond::App(exe.to_path_buf()))
                .chain(protocol.map(Cond::Proto))
                .collect::<Vec<_>>()
                .iter()
                .map(|c| ffi_cond(&mut st, c))
                .collect::<io::Result<Vec<_>>>()?;
            let mut f = FWPM_FILTER0::default();
            f.displayData.name = name.as_mut_ptr();
            f.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
            f.layerKey = at.key();
            f.subLayerKey = key;
            f.weight.r#type = FWP_UINT8;
            f.weight.Anonymous.uint8 = PERMIT_WEIGHT;
            f.numFilterConditions = conds.len() as u32;
            f.filterCondition = conds.as_mut_ptr();
            f.action.r#type = FWP_ACTION_PERMIT;
            let mut id = 0u64;
            // SAFETY: name, conditions and storage outlive the call.
            check("FwpmFilterAdd0", unsafe { FwpmFilterAdd0(e.0, &f, null_mut(), &mut id) })?;
        }
        Ok(ProbePermit { _session: e })
    }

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

    /// Human-readable dump of our filters per layer, plus app-id and foreign-block diagnostics.
    pub fn describe() -> io::Result<Vec<String>> {
        describe_impl(&Engine::open()?)
    }

    /// Number of filters currently installed under our provider.
    pub fn filter_count() -> io::Result<usize> {
        Ok(filter_ids(&Engine::open()?)?.len())
    }
}

fn gid(g: &GUID) -> u128 {
    ((g.data1 as u128) << 96) | ((g.data2 as u128) << 80) | ((g.data3 as u128) << 64) | u64::from_be_bytes(g.data4) as u128
}

fn pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: WFP strings are NUL-terminated.
    let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

fn blob_str(b: *const FWP_BYTE_BLOB) -> String {
    if b.is_null() {
        return "<null>".into();
    }
    // SAFETY: an app-id blob is `size` bytes of UTF-16 (incl. NUL).
    let b = unsafe { &*b };
    let w = unsafe { std::slice::from_raw_parts(b.data as *const u16, b.size as usize / 2) };
    String::from_utf16_lossy(w).trim_end_matches('\0').to_string()
}

/// The app id WFP computes for `path` (a lowercase NT device path).
pub fn app_id_of(path: &std::path::Path) -> io::Result<String> {
    let mut st = Storage::default();
    ffi_cond(&mut st, &Cond::App(path.to_path_buf()))?;
    Ok(blob_str(st.apps[0]))
}

/// NT path of this process's image, i.e. what the kernel reports as its ALE app id.
fn own_native_image() -> io::Result<String> {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, QueryFullProcessImageNameW};
    let mut buf = vec![0u16; 4096];
    let mut n = buf.len() as u32;
    // SAFETY: buf holds n u16s; flag 1 = PROCESS_NAME_NATIVE.
    if unsafe { QueryFullProcessImageNameW(GetCurrentProcess(), 1, buf.as_mut_ptr(), &mut n) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buf[..n as usize]))
}

fn describe_filter(f: &FWPM_FILTER0) -> String {
    let action = match f.action.r#type {
        FWP_ACTION_PERMIT => "PERMIT".to_string(),
        FWP_ACTION_BLOCK => "BLOCK".to_string(),
        a => format!("action 0x{a:x}"),
    };
    // SAFETY: FWP_UINT8 weights carry a u8; the effective weight is a pointer to a u64.
    let cfg = if f.weight.r#type == FWP_UINT8 {
        format!("uint8 {}", unsafe { f.weight.Anonymous.uint8 })
    } else {
        format!("type {}", f.weight.r#type)
    };
    let eff = if f.effectiveWeight.r#type == FWP_UINT64 && !unsafe { f.effectiveWeight.Anonymous.uint64 }.is_null() {
        format!("0x{:x}", unsafe { *f.effectiveWeight.Anonymous.uint64 })
    } else {
        "?".into()
    };
    let mut conds = Vec::new();
    for i in 0..f.numFilterConditions as usize {
        // SAFETY: filterCondition has numFilterConditions entries.
        let c = unsafe { &*f.filterCondition.add(i) };
        let k = c.fieldKey;
        let field = if gid(&k) == gid(&FWPM_CONDITION_ALE_APP_ID) {
            "app_id"
        } else if gid(&k) == gid(&FWPM_CONDITION_FLAGS) {
            "flags"
        } else if gid(&k) == gid(&FWPM_CONDITION_IP_LOCAL_INTERFACE) {
            "local_if"
        } else if gid(&k) == gid(&FWPM_CONDITION_IP_PROTOCOL) {
            "proto"
        } else if gid(&k) == gid(&FWPM_CONDITION_IP_REMOTE_PORT) {
            "remote_port"
        } else if gid(&k) == gid(&FWPM_CONDITION_IP_REMOTE_ADDRESS) {
            "remote_addr"
        } else {
            "other_field"
        };
        // SAFETY: the union member is chosen by the type tag.
        let v = unsafe {
            let a = &c.conditionValue.Anonymous;
            match c.conditionValue.r#type {
                FWP_UINT8 => a.uint8.to_string(),
                FWP_UINT16 => a.uint16.to_string(),
                FWP_UINT32 => format!("0x{:x}", a.uint32),
                FWP_UINT64 => format!("0x{:x}", *a.uint64),
                FWP_BYTE_BLOB_TYPE => blob_str(a.byteBlob),
                FWP_V4_ADDR_MASK => format!("{:08x}/{:08x}", (*a.v4AddrMask).addr, (*a.v4AddrMask).mask),
                FWP_V6_ADDR_MASK => format!("{:02x}../{}", (*a.v6AddrMask).addr[0], (*a.v6AddrMask).prefixLength),
                t => format!("type {t}"),
            }
        };
        conds.push(format!("{field} match={} {v}", c.matchType));
    }
    format!(
        "{action} '{}' weight={cfg} effective={eff} flags=0x{:x} conds=[{}]",
        pwstr(f.displayData.name),
        f.flags,
        conds.join("; ")
    )
}

fn describe_impl(e: &Engine) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    // Decisive check for an app permit that "does not match": the kernel's id for this process
    // versus what FwpmGetAppIdFromFileName0 yields for current_exe.
    match (own_native_image(), std::env::current_exe().map(|p| app_id_of(&p))) {
        (Ok(native), Ok(Ok(id))) => out.push(format!(
            "self: native image '{native}', WFP app id for current_exe '{id}' -> {}",
            if native.eq_ignore_ascii_case(&id) { "MATCH" } else { "MISMATCH" }
        )),
        (n, i) => out.push(format!("self: native image {n:?}, app id {i:?}")),
    }
    for layer in Layer::ALL {
        let mut n = 0;
        for_each_filter(e, layer, true, |f| {
            n += 1;
            out.push(format!("[{layer:?}] #{} {}", f.filterId, describe_filter(f)));
        })?;
        if n == 0 {
            out.push(format!("[{layer:?}] (no xsecure filters)"));
        }
    }
    // Foreign sublayers that arbitrate at or before ours, and their BLOCK filters on connect-v4.
    let mut heavy: Vec<(GUID, String, u16)> = Vec::new();
    let mut eh: HANDLE = null_mut();
    // SAFETY: a null template enumerates every sublayer.
    check("FwpmSubLayerCreateEnumHandle0", unsafe { FwpmSubLayerCreateEnumHandle0(e.0, null(), &mut eh) })?;
    let mut entries: *mut *mut FWPM_SUBLAYER0 = null_mut();
    let mut n = 0u32;
    // SAFETY: eh is live; entries is freed below.
    let rc = unsafe { FwpmSubLayerEnum0(e.0, eh, 1000, &mut entries, &mut n) };
    if rc == 0 {
        for i in 0..n as usize {
            // SAFETY: entries has n valid pointers.
            let s = unsafe { &**entries.add(i) };
            if gid(&s.subLayerKey) != gid(&SUBLAYER_KEY) && s.weight >= SUBLAYER_WEIGHT {
                heavy.push((s.subLayerKey, pwstr(s.displayData.name), s.weight));
            }
        }
        // SAFETY: entries was allocated by WFP.
        unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void) };
    }
    // SAFETY: eh came from CreateEnumHandle0.
    unsafe { FwpmSubLayerDestroyEnumHandle0(e.0, eh) };
    check("FwpmSubLayerEnum0", rc)?;
    for (_, name, w) in &heavy {
        out.push(format!("foreign sublayer weight=0x{w:x} (>= ours) '{name}'"));
    }
    let mut shown = 0;
    for_each_filter(e, Layer::ConnectV4, false, |f| {
        if gid(&f.subLayerKey) != gid(&SUBLAYER_KEY)
            && f.action.r#type == FWP_ACTION_BLOCK
            && heavy.iter().any(|(k, _, _)| gid(k) == gid(&f.subLayerKey))
            && shown < 30
        {
            shown += 1;
            out.push(format!("foreign BLOCK in higher sublayer [ConnectV4] #{} {}", f.filterId, describe_filter(f)));
        }
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_path_strips_verbatim_prefix() {
        let p = dos_path(std::path::Path::new(r"\\?\C:\Windows\System32\cmd.exe"));
        assert_eq!(p.to_str().unwrap().to_ascii_lowercase(), r"c:\windows\system32\cmd.exe");
    }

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
