// SPDX-License-Identifier: GPL-2.0-or-later

//! Persistent state (ADR 0003): `<dir>/state.bin`, DPAPI machine-scope encrypted on Windows,
//! written atomically (tmp + rename).

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use xsecure_core::{Profile, SplitTunnel, parse_many};

/// Cap on pasted/subscription input (docs/architecture.md test gaps).
pub const MAX_INPUT: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredProfile {
    pub id: String,
    pub profile: Profile,
    #[serde(default)]
    pub group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingProfile {
    pub id: String,
    pub name: String,
    pub split: SplitTunnel,
}

/// `url` is a credential: it lives only in the encrypted state file and is never sent over IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub last_updated_unix: Option<u64>,
    pub last_error: Option<String>,
    /// Ids of the profiles this subscription owns (replaced on every refresh).
    pub profile_ids: Vec<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub kill_switch: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "xsecure_ipc::default_remote_dns")]
    pub remote_dns: String,
    #[serde(default)]
    pub local_dns: Option<String>,
    #[serde(default)]
    pub geoip_url: Option<String>,
    #[serde(default)]
    pub geosite_url: Option<String>,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub proxy_port: Option<u16>,
    #[serde(default)]
    pub last_profile_id: Option<String>,
    #[serde(default)]
    pub last_mode: Option<xsecure_ipc::Mode>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            kill_switch: false,
            allow_lan: false,
            remote_dns: xsecure_ipc::default_remote_dns(),
            local_dns: None,
            geoip_url: None,
            geosite_url: None,
            auto_connect: false,
            proxy_port: None,
            last_profile_id: None,
            last_mode: None,
        }
    }
}

impl From<&Settings> for xsecure_ipc::Settings {
    fn from(s: &Settings) -> Self {
        Self {
            kill_switch: s.kill_switch,
            allow_lan: s.allow_lan,
            remote_dns: s.remote_dns.clone(),
            local_dns: s.local_dns.clone(),
            geoip_url: s.geoip_url.clone(),
            geosite_url: s.geosite_url.clone(),
            auto_connect: s.auto_connect,
            proxy_port: s.proxy_port,
            last_profile_id: s.last_profile_id.clone(),
            last_mode: s.last_mode,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub profiles: Vec<StoredProfile>,
    pub routing: Vec<RoutingProfile>,
    pub active_routing: Option<String>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub settings: Settings,
}

pub struct Store {
    dir: PathBuf,
    state: State,
}

/// Random 128-bit id as 32 hex chars.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("OS random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn same_endpoint_and_proto(a: &Profile, b: &Profile) -> bool {
    a.server == b.server && a.port == b.port && a.protocol == b.protocol
}

impl Store {
    /// Open (creating if needed) without touching the directory ACL. Used by tests.
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Self::load(dir)
    }

    /// `%ProgramData%\xsecure`. Every call re-verifies the directory is a plain directory and
    /// forces owner = Administrators and a protected SYSTEM + Administrators DACL (an attacker
    /// may have pre-created it). Refuses to start if that fails.
    #[cfg(windows)]
    pub fn open_default() -> io::Result<Self> {
        let pd = std::env::var_os("ProgramData").ok_or_else(|| invalid("ProgramData not set"))?;
        let dir = PathBuf::from(pd).join("xsecure");
        dpapi::secure_dir(&dir)?;
        Self::load(dir)
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    fn load(dir: PathBuf) -> io::Result<Self> {
        let state = match fs::read(dir.join("state.bin")) {
            Ok(raw) => {
                let json = unprotect(&raw)?;
                serde_json::from_slice(&json).map_err(|e| invalid(e.to_string()))?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        Ok(Self { dir, state })
    }

    fn save(&self) -> io::Result<()> {
        let json = serde_json::to_vec(&self.state).map_err(|e| invalid(e.to_string()))?;
        let blob = protect(&json)?;
        let tmp = self.dir.join("state.bin.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&blob)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, self.dir.join("state.bin"))
    }

    /// Run `f` on the state; on a failed save, restore the previous in-memory state.
    fn mutate<T>(&mut self, f: impl FnOnce(&mut State) -> T) -> io::Result<T> {
        let before = self.state.clone();
        let out = f(&mut self.state);
        if let Err(e) = self.save() {
            self.state = before;
            return Err(e);
        }
        Ok(out)
    }

    /// Returns (added ids, per-link error messages). Does not deduplicate.
    pub fn add_from_links(&mut self, text: &str) -> io::Result<(Vec<String>, Vec<String>)> {
        if text.len() > MAX_INPUT {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "input exceeds 4 MiB"));
        }
        let (ok, bad) = parse_many(text);
        let ids = self.mutate(|s| {
            ok.into_iter()
                .map(|profile| {
                    let id = new_id();
                    s.profiles.push(StoredProfile { id: id.clone(), profile, group: None });
                    id
                })
                .collect::<Vec<_>>()
        })?;
        Ok((ids, bad.iter().map(|e| e.to_string()).collect()))
    }

    /// Import links while skipping profiles whose endpoint + protocol already exist in the store.
    /// Returns `(added_ids, errors, duplicate_count)`.
    pub fn import_links(&mut self, text: &str) -> io::Result<(Vec<String>, Vec<String>, usize)> {
        if text.len() > MAX_INPUT {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "input exceeds 4 MiB"));
        }
        let (ok, bad) = parse_many(text);
        let (ids, dups) = self.mutate(|s| {
            let mut added = Vec::new();
            let mut dups = 0usize;
            for profile in ok {
                if s.profiles.iter().any(|existing| same_endpoint_and_proto(&existing.profile, &profile)) {
                    dups += 1;
                    continue;
                }
                let id = new_id();
                s.profiles.push(StoredProfile { id: id.clone(), profile, group: None });
                added.push(id);
            }
            (added, dups)
        })?;
        Ok((ids, bad.iter().map(|e| e.to_string()).collect(), dups))
    }

    pub fn list(&self) -> &[StoredProfile] {
        &self.state.profiles
    }

    pub fn get(&self, id: &str) -> Option<&StoredProfile> {
        self.state.profiles.iter().find(|p| p.id == id)
    }

    pub fn routing(&self) -> (&[RoutingProfile], Option<&str>) {
        (&self.state.routing, self.state.active_routing.as_deref())
    }

    pub fn remove(&mut self, id: &str) -> io::Result<bool> {
        self.mutate(|s| {
            let n = s.profiles.len();
            s.profiles.retain(|p| p.id != id);
            for sub in &mut s.subscriptions {
                sub.profile_ids.retain(|p| p != id);
            }
            s.profiles.len() != n
        })
    }

    pub fn subscriptions(&self) -> &[Subscription] {
        &self.state.subscriptions
    }

    pub fn subscription(&self, id: &str) -> Option<&Subscription> {
        self.state.subscriptions.iter().find(|s| s.id == id)
    }

    pub fn add_subscription(&mut self, name: String, url: String) -> io::Result<String> {
        self.add_subscription_with_ua(name, url, None)
    }

    pub fn add_subscription_with_ua(
        &mut self,
        name: String,
        url: String,
        user_agent: Option<String>,
    ) -> io::Result<String> {
        let id = new_id();
        let sub = Subscription {
            id: id.clone(),
            name,
            url,
            last_updated_unix: None,
            last_error: None,
            profile_ids: vec![],
            user_agent,
        };
        self.mutate(|s| s.subscriptions.push(sub))?;
        Ok(id)
    }

    /// Removes the subscription and the profiles it owns.
    pub fn remove_subscription(&mut self, id: &str) -> io::Result<bool> {
        self.mutate(|s| {
            let Some(i) = s.subscriptions.iter().position(|x| x.id == id) else { return false };
            let sub = s.subscriptions.remove(i);
            s.profiles.retain(|p| !sub.profile_ids.contains(&p.id));
            true
        })
    }

    /// Records a refresh outcome in one atomic save: on `Ok` the subscription's profiles are
    /// replaced; on `Err` they are kept and only `last_error` changes. `Ok(None)` = id vanished.
    pub fn apply_refresh(&mut self, id: &str, result: Result<Vec<Profile>, String>, now: u64) -> io::Result<Option<usize>> {
        self.mutate(|s| {
            let sub = s.subscriptions.iter_mut().find(|x| x.id == id)?;
            match result {
                Err(e) => {
                    sub.last_error = Some(e);
                    Some(sub.profile_ids.len())
                }
                Ok(profiles) => {
                    let old = std::mem::take(&mut sub.profile_ids);
                    let group = Some(sub.name.clone());
                    let new: Vec<StoredProfile> = profiles
                        .into_iter()
                        .map(|profile| StoredProfile { id: new_id(), profile, group: group.clone() })
                        .collect();
                    sub.profile_ids = new.iter().map(|p| p.id.clone()).collect();
                    sub.last_error = None;
                    sub.last_updated_unix = Some(now);
                    let n = new.len();
                    s.profiles.retain(|p| !old.contains(&p.id));
                    s.profiles.extend(new);
                    Some(n)
                }
            }
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.state.settings
    }

    pub fn set_kill_switch(&mut self, on: bool) -> io::Result<()> {
        self.mutate(|s| s.settings.kill_switch = on)
    }

    pub fn set_settings(&mut self, settings: Settings) -> io::Result<()> {
        self.mutate(|s| s.settings = settings)
    }

    pub fn set_last_connection(&mut self, profile_id: String, mode: xsecure_ipc::Mode) -> io::Result<()> {
        self.mutate(|s| {
            s.settings.last_profile_id = Some(profile_id);
            s.settings.last_mode = Some(mode);
        })
    }

    pub fn set_routing(&mut self, routing: Vec<RoutingProfile>, active: Option<String>) -> io::Result<()> {
        if let Some(a) = &active
            && !routing.iter().any(|r| &r.id == a)
        {
            return Err(invalid("active routing profile not in list"));
        }
        self.mutate(|s| {
            s.routing = routing;
            s.active_routing = active;
        })
    }

    pub fn upsert_routing(&mut self, profile: RoutingProfile) -> io::Result<()> {
        self.mutate(|s| {
            if let Some(existing) = s.routing.iter_mut().find(|r| r.id == profile.id) {
                *existing = profile;
            } else {
                s.routing.push(profile);
            }
        })
    }

    pub fn remove_routing(&mut self, id: &str) -> io::Result<bool> {
        self.mutate(|s| {
            let n = s.routing.len();
            s.routing.retain(|r| r.id != id);
            if s.active_routing.as_deref() == Some(id) {
                s.active_routing = s.routing.first().map(|r| r.id.clone());
            }
            s.routing.len() != n
        })
    }

    pub fn activate_routing(&mut self, id: Option<String>) -> io::Result<()> {
        if let Some(ref a) = id
            && !self.state.routing.iter().any(|r| &r.id == a)
        {
            return Err(invalid("unknown routing profile"));
        }
        self.mutate(|s| s.active_routing = id)
    }
}

#[cfg(windows)]
pub use dpapi::{protect, unprotect};
#[cfg(not(windows))]
pub fn protect(b: &[u8]) -> io::Result<Vec<u8>> {
    Ok(b.to_vec())
}
#[cfg(not(windows))]
pub fn unprotect(b: &[u8]) -> io::Result<Vec<u8>> {
    Ok(b.to_vec())
}

#[cfg(windows)]
pub mod dpapi {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use super::invalid;
    use crate::winsec::Sd;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
        CryptUnprotectData,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle, OPEN_EXISTING,
        READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
    };

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
    }

    fn take(ok: i32, out: CRYPT_INTEGER_BLOB) -> io::Result<Vec<u8>> {
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success pbData points to cbData bytes allocated by the API; freed here.
        unsafe {
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData as _);
            Ok(v)
        }
    }

    pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        // SAFETY: input outlives the call.
        let ok = unsafe {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        take(ok, out)
    }

    pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        // SAFETY: input outlives the call.
        let ok = unsafe {
            CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        take(ok, out)
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: valid handle owned by this guard.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn sid_string(sid: PSID) -> String {
        let mut p: *mut u16 = null_mut();
        // SAFETY: sid is a valid SID; the returned string is freed with LocalFree.
        unsafe {
            if ConvertSidToStringSidW(sid, &mut p) == 0 {
                return String::new();
            }
            let mut n = 0;
            while *p.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
            LocalFree(p as _);
            s
        }
    }

    fn write_event_log_warning(msg: &str) {
        let src: Vec<u16> = "xsecure".encode_utf16().chain(Some(0)).collect();
        let text: Vec<u16> = msg.encode_utf16().chain(Some(0)).collect();
        // SAFETY: NUL-terminated UTF-16 buffers outlive the calls.
        unsafe {
            let h = RegisterEventSourceW(null(), src.as_ptr());
            if !h.is_null() {
                let mut ptrs = [text.as_ptr()];
                let _ = ReportEventW(h, EVENTLOG_WARNING_TYPE, 0, 1, null_mut(), 1, 0, ptrs.as_mut_ptr(), null());
                let _ = DeregisterEventSource(h);
            }
        }
    }

    /// Create-or-open `dir` (parent must exist), check it is a real directory (no reparse
    /// point), and force owner = BUILTIN\Administrators plus a protected SYSTEM + Administrators
    /// DACL. Works on one handle opened with FILE_FLAG_OPEN_REPARSE_POINT and share mode 0, so
    /// the directory cannot be swapped between the check and the ACL change (SetSecurityInfo on
    /// the handle rather than SetNamedSecurityInfo on the path).
    /// If the previous owner was not SYSTEM/Administrators, existing contents are untrusted
    /// (e.g. a planted state.bin) and are deleted.
    pub fn secure_dir(dir: &Path) -> io::Result<()> {
        match std::fs::create_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: wide is NUL-terminated.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let h = Handle(h);
        // SAFETY: zeroed POD out-parameter; handle valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(invalid("state directory is not a plain directory"));
        }

        let mut owner: PSID = null_mut();
        let mut old_sd = null_mut();
        // SAFETY: out-pointers are valid; old_sd is freed below.
        let rc = unsafe {
            GetSecurityInfo(
                h.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut old_sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let old_owner = sid_string(owner);
        unsafe { LocalFree(old_sd as _) };
        let trusted = old_owner == "S-1-5-18" || old_owner == "S-1-5-32-544";

        let want = Sd::from_sddl("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
        let (mut new_owner, mut dacl, mut present, mut defaulted): (PSID, *mut ACL, i32, i32) =
            (null_mut(), null_mut(), 0, 0);
        // SAFETY: want.0 is a valid descriptor that outlives the pointers taken from it.
        let ok = unsafe {
            GetSecurityDescriptorOwner(want.0, &mut new_owner, &mut defaulted) != 0
                && GetSecurityDescriptorDacl(want.0, &mut present, &mut dacl, &mut defaulted) != 0
        };
        if !ok || present == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: handle has WRITE_OWNER | WRITE_DAC; owner and dacl point into `want`.
        let rc = unsafe {
            SetSecurityInfo(
                h.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                new_owner,
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        drop(h);

        if !trusted {
            let msg = format!(
                "xsecure state directory {} had untrusted owner {old_owner}; wiping contents",
                dir.display()
            );
            crate::log_error!("{msg}");
            write_event_log_warning(&msg);
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                // remove_dir_all removes a junction itself rather than following it.
                if std::fs::symlink_metadata(&path)?.is_dir() {
                    std::fs::remove_dir_all(&path)?
                } else {
                    std::fs::remove_file(&path)?
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prof(n: &str) -> Profile {
        xsecure_core::parse_link(&format!("trojan://pw@example.com:443#{n}")).unwrap()
    }

    #[test]
    fn old_state_without_new_fields_loads() {
        let old = r#"{"profiles":[],"routing":[],"active_routing":null}"#;
        let s: State = serde_json::from_str(old).unwrap();
        assert!(s.subscriptions.is_empty() && !s.settings.kill_switch);
        assert_eq!(s.settings.remote_dns, "https://1.1.1.1/dns-query");
    }

    #[test]
    fn refresh_replaces_keeps_on_error_and_remove_drops_profiles() {
        let mut st = Store::open(std::env::temp_dir().join(format!("xsecure-store-unit-{}", new_id()))).unwrap();
        st.add_from_links("trojan://pw@example.com:443#manual").unwrap();
        let id = st.add_subscription("s".into(), "https://sub.example.com/x?t=1".into()).unwrap();
        assert_eq!(st.apply_refresh(&id, Ok(vec![prof("a"), prof("b")]), 5).unwrap(), Some(2));
        assert_eq!(st.list().len(), 3);
        assert_eq!(st.list().iter().filter(|p| p.group.as_deref() == Some("s")).count(), 2);
        // Error: old profiles stay, error recorded.
        assert_eq!(st.apply_refresh(&id, Err("boom".into()), 6).unwrap(), Some(2));
        assert_eq!(st.list().len(), 3);
        assert_eq!(st.subscription(&id).unwrap().last_error.as_deref(), Some("boom"));
        // Success replaces.
        assert_eq!(st.apply_refresh(&id, Ok(vec![prof("c")]), 7).unwrap(), Some(1));
        assert_eq!(st.list().len(), 2);
        assert_eq!(st.subscription(&id).unwrap().last_error, None);
        assert!(st.remove_subscription(&id).unwrap());
        assert_eq!(st.list().len(), 1);
        assert_eq!(st.apply_refresh(&id, Err("x".into()), 8).unwrap(), None);
    }

    #[test]
    fn import_links_skips_duplicates_and_granular_routing_works() {
        let mut st = Store::open(std::env::temp_dir().join(format!("xsecure-store-dup-{}", new_id()))).unwrap();
        let (a1, e1, d1) = st
            .import_links("trojan://pw@example.com:443#one\ntrojan://pw@example.com:443#dup\n")
            .unwrap();
        assert_eq!((a1.len(), e1.len(), d1), (1, 0, 1));
        let (a2, _, d2) = st.import_links("trojan://pw@example.com:443#dup2").unwrap();
        assert_eq!((a2.len(), d2), (0, 1));

        let rp = RoutingProfile {
            id: "r1".into(),
            name: "LAN".into(),
            split: SplitTunnel {
                mode: xsecure_core::SplitMode::Exclude,
                apps: vec![],
                ips: vec![],
                domains: vec![],
                geoip: vec![],
                geosite: vec![],
            },
        };
        st.upsert_routing(rp.clone()).unwrap();
        st.activate_routing(Some("r1".into())).unwrap();
        assert_eq!(st.routing().1, Some("r1"));
        assert!(st.remove_routing("r1").unwrap());
        assert_eq!(st.routing().1, None);
    }
}
