// SPDX-License-Identifier: GPL-2.0-or-later

//! Persistent state (ADR 0003): `<dir>/state.bin`, DPAPI machine-scope encrypted on Windows,
//! written atomically (tmp + rename).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use xsecure_core::{Profile, SplitTunnel, parse_many, validate_chain};

/// Cap on pasted/subscription input (docs/architecture.md test gaps).
pub const MAX_INPUT: usize = 4 * 1024 * 1024;
/// Hard cap on stored profiles across imports and subscription refreshes.
pub const MAX_PROFILES: usize = 10_000;
/// Corrupt `state.bin` copies kept in the store directory; older ones are deleted.
const MAX_QUARANTINED: usize = 3;
const STATE_FILE: &str = "state.bin";
/// Copy of the previous good `state.bin`, used when the main file cannot be decoded.
const BAK_FILE: &str = "state.bin.bak";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredProfile {
    pub id: String,
    pub profile: Profile,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub via: Option<String>,
}

fn clear_via(profiles: &mut [StoredProfile], removed: impl Fn(&str) -> bool) {
    for profile in profiles {
        if profile.via.as_deref().is_some_and(&removed) {
            profile.via = None;
        }
    }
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
    /// Ids of the profiles this subscription owns (refreshed on every refresh; unchanged profiles keep their id).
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
    #[serde(default)]
    pub last_group: Option<String>,
    #[serde(default = "xsecure_ipc::default_tun_stack")]
    pub tun_stack: String,
    #[serde(default)]
    pub tun_ipv6: bool,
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
            last_group: None,
            tun_stack: xsecure_ipc::default_tun_stack(),
            tun_ipv6: false,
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
            last_group: s.last_group.clone(),
            tun_stack: s.tun_stack.clone(),
            tun_ipv6: s.tun_ipv6,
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

use crate::platform::secrets::{self, DataScope};

pub struct Store {
    dir: PathBuf,
    scope: DataScope,
    state: State,
    /// True when `state.bin` on disk is known-good (loaded, or absent). False after recovering
    /// from `.bak`: the bad main file must not be rotated into `.bak` on the next save.
    main_verified: bool,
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

/// Dedup key. `Protocol` has no `Hash`, so its `Debug` form (stable, unit-like variants) stands in.
fn endpoint_key(p: &Profile) -> (String, u16, String) {
    (p.server.clone(), p.port, format!("{:?}", p.protocol))
}

/// Refresh identity: same server, port and protocol parameters. The display name may change.
fn same_params(a: &Profile, b: &Profile) -> bool {
    a.server == b.server && a.port == b.port && a.protocol == b.protocol
}

fn over_limit_msg(skipped: usize) -> String {
    format!("skipped {skipped} profiles over the {MAX_PROFILES} profile limit")
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn decode(raw: &[u8]) -> io::Result<State> {
    let json = unprotect(raw)?;
    serde_json::from_slice(&json).map_err(|e| invalid(e.to_string()))
}

/// Writes `dir/name` via `name.tmp` + rename. The new file inherits the protected `dir` DACL,
/// same as `state.bin`.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, dir.join(name))
}

/// Moves the undecodable `state.bin` aside to `state.bin.corrupt-<unix-seconds>`.
fn quarantine(dir: &Path) -> io::Result<PathBuf> {
    let dst = dir.join(format!("{STATE_FILE}.corrupt-{}", unix_now()));
    fs::rename(dir.join(STATE_FILE), &dst)?;
    prune_quarantine(dir, MAX_QUARANTINED)?;
    Ok(dst)
}

/// Keeps the `keep` newest `state.bin.corrupt-<ts>` files, deleting the rest.
fn prune_quarantine(dir: &Path, keep: usize) -> io::Result<()> {
    let prefix = format!("{STATE_FILE}.corrupt-");
    let mut files: Vec<(u64, PathBuf)> = fs::read_dir(dir)?
        .filter_map(|e| {
            let e = e.ok()?;
            let ts: u64 = e.file_name().to_str()?.strip_prefix(&prefix)?.parse().ok()?;
            Some((ts, e.path()))
        })
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    for (_, path) in files.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

impl Store {
    /// Open (creating if needed) without touching the directory ACL. Used by tests.
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        Self::open_with_scope(dir, DataScope::Machine)
    }

    /// Open (creating if needed) with an explicit DPAPI scope without touching the directory ACL.
    pub fn open_with_scope(dir: PathBuf, scope: DataScope) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Self::load(dir, scope)
    }

    /// Open a per-user state store (`--user-mode`) with user-scope DPAPI and current-user + SYSTEM DACL.
    pub fn open_user(dir: PathBuf) -> io::Result<Self> {
        secrets::secure_state_dir(&dir, DataScope::User)?;
        Self::load(dir, DataScope::User)
    }

    /// `%ProgramData%\xsecure`. Every call re-verifies the directory is a plain directory and
    /// forces owner = Administrators and a protected SYSTEM + Administrators DACL (an attacker
    /// may have pre-created it). Refuses to start if that fails.
    #[cfg(windows)]
    pub fn open_default() -> io::Result<Self> {
        let pd = std::env::var_os("ProgramData").ok_or_else(|| invalid("ProgramData not set"))?;
        let dir = PathBuf::from(pd).join("xsecure");
        secrets::secure_state_dir(&dir, DataScope::Machine)?;
        Self::load(dir, DataScope::Machine)
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    pub fn scope(&self) -> DataScope {
        self.scope
    }

    /// I/O errors (other than NotFound) fail the load. A file that cannot be decrypted or parsed
    /// falls back to `state.bin.bak`, then to quarantine + empty state, so the service still
    /// starts (persistent WFP filters must not keep the machine offline).
    fn load(dir: PathBuf, scope: DataScope) -> io::Result<Self> {
        let raw = match fs::read(dir.join(STATE_FILE)) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Self { dir, scope, state: State::default(), main_verified: true });
            }
            Err(e) => return Err(e),
        };
        if let Ok(state) = decode(&raw) {
            return Ok(Self { dir, scope, state, main_verified: true });
        }
        if let Some(state) = fs::read(dir.join(BAK_FILE)).ok().and_then(|b| decode(&b).ok()) {
            crate::log_warn!("state.bin could not be decrypted or parsed; recovered from state.bin.bak");
            return Ok(Self { dir, scope, state, main_verified: false });
        }
        match quarantine(&dir) {
            Ok(path) => crate::log_warn!(
                "state.bin could not be decrypted or parsed; quarantined as {}; starting with empty state",
                path.display()
            ),
            Err(e) => crate::log_error!("state.bin is corrupt and could not be quarantined ({e}); starting with empty state"),
        }
        Ok(Self { dir, scope, state: State::default(), main_verified: true })
    }

    fn save(&mut self) -> io::Result<()> {
        let json = serde_json::to_vec(&self.state).map_err(|e| invalid(e.to_string()))?;
        let blob = secrets::protect(&json, self.scope)?;
        if self.main_verified
            && let Ok(previous) = fs::read(self.dir.join(STATE_FILE))
            && let Err(e) = write_atomic(&self.dir, BAK_FILE, &previous)
        {
            // Backup is best effort: a failed copy must not block the state save.
            crate::log_error!("could not refresh state.bin.bak: {e}");
        }
        write_atomic(&self.dir, STATE_FILE, &blob)?;
        self.main_verified = true;
        Ok(())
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

    /// Returns (added ids, per-link error messages). Does not deduplicate. Profiles beyond
    /// `MAX_PROFILES` are skipped and reported as an error message.
    pub fn add_from_links(&mut self, text: &str) -> io::Result<(Vec<String>, Vec<String>)> {
        if text.len() > MAX_INPUT {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "input exceeds 4 MiB"));
        }
        let (ok, bad) = parse_many(text);
        let (ids, skipped) = self.mutate(|s| {
            let room = MAX_PROFILES.saturating_sub(s.profiles.len());
            let skipped = ok.len().saturating_sub(room);
            let ids = ok
                .into_iter()
                .take(room)
                .map(|profile| {
                    let id = new_id();
                    s.profiles.push(StoredProfile { id: id.clone(), profile, group: None, via: None });
                    id
                })
                .collect::<Vec<_>>();
            (ids, skipped)
        })?;
        let mut errors: Vec<String> = bad.iter().map(|e| e.to_string()).collect();
        if skipped > 0 {
            errors.push(over_limit_msg(skipped));
        }
        Ok((ids, errors))
    }

    /// Import links while skipping profiles whose endpoint + protocol already exist in the store.
    /// Returns `(added_ids, errors, duplicate_count)`; profiles beyond `MAX_PROFILES` are skipped
    /// and reported in `errors`.
    pub fn import_links(&mut self, text: &str) -> io::Result<(Vec<String>, Vec<String>, usize)> {
        if text.len() > MAX_INPUT {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "input exceeds 4 MiB"));
        }
        let (ok, bad) = parse_many(text);
        let (ids, dups, skipped) = self.mutate(|s| {
            let mut keys: HashSet<_> = s.profiles.iter().map(|p| endpoint_key(&p.profile)).collect();
            let mut added = Vec::new();
            let (mut dups, mut skipped) = (0usize, 0usize);
            for profile in ok {
                if !keys.insert(endpoint_key(&profile)) {
                    dups += 1;
                    continue;
                }
                if s.profiles.len() >= MAX_PROFILES {
                    skipped += 1;
                    continue;
                }
                let id = new_id();
                s.profiles.push(StoredProfile { id: id.clone(), profile, group: None, via: None });
                added.push(id);
            }
            (added, dups, skipped)
        })?;
        let mut errors: Vec<String> = bad.iter().map(|e| e.to_string()).collect();
        if skipped > 0 {
            errors.push(over_limit_msg(skipped));
        }
        Ok((ids, errors, dups))
    }

    pub fn list(&self) -> &[StoredProfile] {
        &self.state.profiles
    }

    pub fn get(&self, id: &str) -> Option<&StoredProfile> {
        self.state.profiles.iter().find(|p| p.id == id)
    }

    pub fn first_hop(&self, exit: &StoredProfile) -> Option<&Profile> {
        exit.via.as_deref().and_then(|id| self.get(id)).map(|p| &p.profile)
    }

    pub fn set_via(&mut self, id: &str, via: Option<String>) -> io::Result<bool> {
        let err = |message: &str| io::Error::new(io::ErrorKind::InvalidInput, message.to_string());
        let exit = self.get(id).ok_or_else(|| err("unknown profile"))?;
        if let Some(first_id) = &via {
            if first_id == id {
                return Err(err("a server cannot connect through itself"));
            }
            let first = self.get(first_id).ok_or_else(|| err("unknown first hop"))?;
            if first.via.is_some() {
                return Err(err("the first hop already connects through another server"));
            }
            if self.list().iter().any(|p| p.via.as_deref() == Some(id)) {
                return Err(err("this server is already a first hop"));
            }
            validate_chain(&exit.profile, &first.profile).map_err(|e| err(&e.to_string()))?;
        }
        if exit.via == via {
            return Ok(false);
        }
        self.mutate(|s| {
            if let Some(exit) = s.profiles.iter_mut().find(|p| p.id == id) {
                exit.via = via;
            }
            true
        })
    }

    pub fn routing(&self) -> (&[RoutingProfile], Option<&str>) {
        (&self.state.routing, self.state.active_routing.as_deref())
    }

    /// True when a subscription owns the profile, so a refresh would replace it.
    pub fn is_managed(&self, id: &str) -> bool {
        self.state.subscriptions.iter().any(|s| s.profile_ids.iter().any(|p| p == id))
    }

    /// Replaces a profile, or adds the new version beside it when `as_copy`. Returns the saved id.
    pub fn update_profile(&mut self, id: &str, profile: Profile, as_copy: bool) -> io::Result<String> {
        let err = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_string());
        let original = self.get(id).ok_or_else(|| err("unknown profile"))?;
        if !as_copy && self.is_managed(id) {
            return Err(err("this server comes from a subscription; save it as a copy"));
        }
        if as_copy && self.state.profiles.len() >= MAX_PROFILES {
            return Err(err("too many profiles"));
        }
        if let Some(first) = self.first_hop(original) {
            validate_chain(&profile, first).map_err(|e| err(&e.to_string()))?;
        }
        if !as_copy {
            for exit in self.list().iter().filter(|p| p.via.as_deref() == Some(id)) {
                validate_chain(&exit.profile, &profile).map_err(|e| err(&e.to_string()))?;
            }
        }
        let via = original.via.clone();
        self.mutate(|s| {
            if as_copy {
                let id = new_id();
                s.profiles.push(StoredProfile { id: id.clone(), profile, group: None, via });
                return id;
            }
            if let Some(sp) = s.profiles.iter_mut().find(|p| p.id == id) {
                sp.profile = profile;
            }
            id.to_string()
        })
    }

    pub fn remove(&mut self, id: &str) -> io::Result<bool> {
        self.mutate(|s| {
            let n = s.profiles.len();
            s.profiles.retain(|p| p.id != id);
            clear_via(&mut s.profiles, |via| via == id);
            for sub in &mut s.subscriptions {
                sub.profile_ids.retain(|p| p != id);
            }
            if s.settings.last_profile_id.as_deref() == Some(id) {
                s.settings.last_profile_id = None;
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
            let removed: HashSet<_> = sub.profile_ids.iter().map(String::as_str).collect();
            s.profiles.retain(|p| !removed.contains(p.id.as_str()));
            clear_via(&mut s.profiles, |via| removed.contains(via));
            true
        })
    }

    /// Records a refresh outcome in one atomic save: on `Ok` the subscription's profiles are
    /// replaced, but a new profile with the same server, port and protocol as an old one keeps the
    /// old id (profiles beyond `MAX_PROFILES` are skipped and noted in `last_error`); on `Err`
    /// they are kept and only `last_error` changes. `Ok(None)` = id vanished.
    pub fn apply_refresh(&mut self, id: &str, result: Result<Vec<Profile>, String>, now: u64) -> io::Result<Option<usize>> {
        self.mutate(|s| {
            let sub = s.subscriptions.iter_mut().find(|x| x.id == id)?;
            match result {
                Err(e) => {
                    sub.last_error = Some(e);
                    Some(sub.profile_ids.len())
                }
                Ok(profiles) => {
                    let old: HashSet<String> = std::mem::take(&mut sub.profile_ids).into_iter().collect();
                    let group = Some(sub.name.clone());
                    // Old entries are pulled out so an unchanged profile can keep its id (connections
                    // and routing refer to ids). Entries left in `pool` after the loop are removed.
                    let (mut pool, rest): (Vec<StoredProfile>, Vec<StoredProfile>) =
                        std::mem::take(&mut s.profiles).into_iter().partition(|p| old.contains(&p.id));
                    s.profiles = rest;
                    let room = MAX_PROFILES.saturating_sub(s.profiles.len());
                    let skipped = profiles.len().saturating_sub(room);
                    let new: Vec<StoredProfile> = profiles
                        .into_iter()
                        .take(room)
                        .map(|profile| match pool.iter().position(|o| same_params(&o.profile, &profile)) {
                            Some(i) => {
                                let o = pool.swap_remove(i);
                                StoredProfile { profile, ..o }
                            }
                            None => StoredProfile { id: new_id(), profile, group: group.clone(), via: None },
                        })
                        .collect();
                    sub.profile_ids = new.iter().map(|p| p.id.clone()).collect();
                    sub.last_error = (skipped > 0).then(|| over_limit_msg(skipped));
                    sub.last_updated_unix = Some(now);
                    let n = new.len();
                    s.profiles.extend(new);
                    let removed: HashSet<_> = pool.iter().map(|p| p.id.as_str()).collect();
                    clear_via(&mut s.profiles, |via| removed.contains(via));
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

    pub fn set_last_connection(
        &mut self,
        profile_id: String,
        mode: xsecure_ipc::Mode,
        group: Option<String>,
    ) -> io::Result<()> {
        self.mutate(|s| {
            s.settings.last_group = group;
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
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, GetFileInformationByHandle, OPEN_EXISTING,
        READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
    };

    pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
        crate::platform::secrets::protect(data, crate::platform::secrets::DataScope::Machine)
    }

    pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
        crate::platform::secrets::unprotect(data)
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
    fn via_validates_both_hops_and_profile_edits() {
        let mut st = Store::open(tmp_dir("validate-via")).unwrap();
        let (ids, errors) = st.add_from_links(concat!(
            "socks5://exit.example:1080\n",
            "socks5://first.example:1080\n",
            "http://tcp-only.example:3128\n",
            "hysteria2://pw@udp-exit.example:443\n",
            "ikev2://user:pw@kernel.example\n",
        )).unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        let [exit, first, tcp, udp, kernel] = ids.as_slice() else { panic!("missing profile") };
        let expect_error = |result: io::Result<bool>, msg: &str| assert!(result.unwrap_err().to_string().contains(msg));
        expect_error(st.set_via("unknown", None), "unknown profile");
        expect_error(st.set_via(exit, Some("unknown".into())), "unknown first hop");
        expect_error(st.set_via(exit, Some(exit.clone())), "itself");
        expect_error(st.set_via(udp, Some(tcp.clone())), "supports UDP");
        expect_error(st.set_via(kernel, Some(first.clone())), "cannot be chained");
        expect_error(st.set_via(exit, Some(kernel.clone())), "cannot act as a first hop");
        assert!(st.set_via(exit, Some(first.clone())).unwrap());
        assert!(!st.set_via(exit, Some(first.clone())).unwrap());
        expect_error(st.set_via(first, Some(tcp.clone())), "already a first hop");
        expect_error(st.set_via(tcp, Some(exit.clone())), "already connects through");

        assert!(st.set_via(udp, Some(first.clone())).unwrap());
        let tcp_profile = st.get(tcp).unwrap().profile.clone();
        assert!(st.update_profile(first, tcp_profile, false).unwrap_err().to_string().contains("supports UDP"));
        let exit_profile = st.get(exit).unwrap().profile.clone();
        let copy = st.update_profile(exit, exit_profile, true).unwrap();
        assert_eq!(st.get(&copy).unwrap().via.as_ref(), Some(first));
        let reloaded = Store::open(st.dir().to_path_buf()).unwrap();
        assert_eq!(reloaded.get(&copy).unwrap().via.as_ref(), Some(first));
        assert!(st.remove(first).unwrap());
        for id in [exit, udp, &copy] {
            assert!(st.get(id).unwrap().via.is_none());
        }
    }

    #[test]
    fn refresh_keeps_via_and_clears_links_to_removed_subscription_profiles() {
        let mut st = Store::open(tmp_dir("subscription-via")).unwrap();
        let sub = st.add_subscription("s".into(), "https://sub.example.com/x".into()).unwrap();
        let (manual, _) = st.add_from_links("socks5://manual.example:1080").unwrap();
        let a = prof_at("a.example", "a");
        let b = prof_at("b.example", "b");
        st.apply_refresh(&sub, Ok(vec![a.clone(), b.clone()]), 1).unwrap();
        let ids = st.subscription(&sub).unwrap().profile_ids.clone();
        st.set_via(&ids[0], Some(ids[1].clone())).unwrap();
        st.set_via(&manual[0], Some(ids[1].clone())).unwrap();
        st.apply_refresh(&sub, Ok(vec![a.clone(), b.clone()]), 2).unwrap();
        assert_eq!(st.get(&ids[0]).unwrap().via.as_ref(), Some(&ids[1]));
        st.apply_refresh(&sub, Ok(vec![a, prof_at("c.example", "c")]), 3).unwrap();
        assert!(st.get(&ids[0]).unwrap().via.is_none());
        assert!(st.get(&manual[0]).unwrap().via.is_none());
        st.set_via(&manual[0], Some(ids[0].clone())).unwrap();
        assert!(st.remove_subscription(&sub).unwrap());
        assert!(st.get(&manual[0]).unwrap().via.is_none());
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
                app_routes: vec![],
                rule_groups: Default::default(),
                groups: vec![],
            },
        };
        st.upsert_routing(rp.clone()).unwrap();
        st.activate_routing(Some("r1".into())).unwrap();
        assert_eq!(st.routing().1, Some("r1"));
        assert!(st.remove_routing("r1").unwrap());
        assert_eq!(st.routing().1, None);
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("xsecure-store-{tag}-{}", new_id()))
    }

    fn quarantined(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("state.bin.corrupt-"))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn corrupt_state_is_quarantined_and_store_starts_empty() {
        let dir = tmp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(STATE_FILE), b"not a valid state blob").unwrap();
        let mut st = Store::open(dir.clone()).unwrap();
        assert!(st.list().is_empty());
        assert_eq!(quarantined(&dir).len(), 1);
        assert!(!dir.join(STATE_FILE).exists());
        st.add_from_links("trojan://pw@example.com:443#a").unwrap();
        assert_eq!(Store::open(dir).unwrap().list().len(), 1);
    }

    #[test]
    fn good_bak_is_used_when_main_is_corrupt() {
        let dir = tmp_dir("bak");
        let mut st = Store::open(dir.clone()).unwrap();
        st.add_from_links("trojan://pw@example.com:443#a").unwrap();
        st.add_from_links("trojan://pw@example.com:444#b").unwrap();
        drop(st);
        assert!(dir.join(BAK_FILE).exists());
        fs::write(dir.join(STATE_FILE), b"garbage").unwrap();

        let mut st = Store::open(dir.clone()).unwrap();
        assert_eq!(st.list().len(), 1);
        assert!(quarantined(&dir).is_empty());
        // The corrupt main file must not overwrite the good backup on the next save.
        st.add_from_links("trojan://pw@example.com:445#c").unwrap();
        let bak = decode(&fs::read(dir.join(BAK_FILE)).unwrap()).unwrap();
        assert_eq!(bak.profiles.len(), 1);
    }

    #[test]
    fn old_quarantine_files_are_pruned_to_three() {
        let dir = tmp_dir("prune");
        fs::create_dir_all(&dir).unwrap();
        for ts in [1000u64, 1001, 1002, 1003, 1004] {
            fs::write(dir.join(format!("state.bin.corrupt-{ts}")), b"x").unwrap();
        }
        fs::write(dir.join(STATE_FILE), b"garbage").unwrap();
        Store::open(dir.clone()).unwrap();
        let q = quarantined(&dir);
        assert_eq!(q.len(), MAX_QUARANTINED, "{q:?}");
        for old in ["1000", "1001", "1002"] {
            assert!(!dir.join(format!("state.bin.corrupt-{old}")).exists());
        }
        assert!(dir.join("state.bin.corrupt-1003").exists());
        assert!(dir.join("state.bin.corrupt-1004").exists());
    }

    #[test]
    fn profile_cap_is_enforced_on_add_import_and_refresh() {
        let mut st = Store::open(tmp_dir("cap")).unwrap();
        let text = "trojan://pw@example.com:443#x\n".repeat(MAX_PROFILES - 2);
        let (ids, errs) = st.add_from_links(&text).unwrap();
        assert_eq!((ids.len(), errs.len()), (MAX_PROFILES - 2, 0));

        let (added, errs, dups) = st
            .import_links("trojan://pw@a.example.com:443#1\ntrojan://pw@b.example.com:443#2\ntrojan://pw@c.example.com:443#3\n")
            .unwrap();
        assert_eq!((added.len(), dups), (2, 0));
        assert_eq!(errs, vec![over_limit_msg(1)]);
        assert_eq!(st.list().len(), MAX_PROFILES);

        let sub = st.add_subscription("s".into(), "https://sub.example.com/x".into()).unwrap();
        assert_eq!(st.apply_refresh(&sub, Ok(vec![prof("a")]), 1).unwrap(), Some(0));
        assert_eq!(st.subscription(&sub).unwrap().last_error, Some(over_limit_msg(1)));
        assert_eq!(st.list().len(), MAX_PROFILES);
    }

    fn prof_at(host: &str, name: &str) -> Profile {
        xsecure_core::parse_link(&format!("trojan://pw@{host}:443#{name}")).unwrap()
    }

    #[test]
    fn refresh_with_identical_profiles_keeps_all_ids() {
        let mut st = Store::open(tmp_dir("keep-all")).unwrap();
        let sub = st.add_subscription("s".into(), "https://sub.example.com/x".into()).unwrap();
        let batch = || vec![prof_at("a.example.com", "a"), prof_at("b.example.com", "b")];
        st.apply_refresh(&sub, Ok(batch()), 1).unwrap();
        let before = st.subscription(&sub).unwrap().profile_ids.clone();
        st.apply_refresh(&sub, Ok(batch()), 2).unwrap();
        assert_eq!(st.subscription(&sub).unwrap().profile_ids, before);
        assert_eq!(st.list().len(), 2);
    }

    #[test]
    fn refresh_removed_and_added_keeps_unchanged_ids() {
        let mut st = Store::open(tmp_dir("keep-some")).unwrap();
        let sub = st.add_subscription("s".into(), "https://sub.example.com/x".into()).unwrap();
        st.apply_refresh(&sub, Ok(vec![prof_at("a.example.com", "a"), prof_at("b.example.com", "b")]), 1).unwrap();
        let before = st.subscription(&sub).unwrap().profile_ids.clone();
        // "b" is gone, "c" is new, "a" is unchanged.
        st.apply_refresh(&sub, Ok(vec![prof_at("a.example.com", "a"), prof_at("c.example.com", "c")]), 2).unwrap();
        let after = st.subscription(&sub).unwrap().profile_ids.clone();
        assert_eq!(after[0], before[0]);
        assert!(!after.contains(&before[1]));
        assert_eq!(st.list().len(), 2);
        assert!(st.get(&before[1]).is_none());
        assert!(st.get(&after[1]).is_some());
    }

    #[test]
    fn edited_profile_gets_a_new_id() {
        let mut st = Store::open(tmp_dir("edited")).unwrap();
        let sub = st.add_subscription("s".into(), "https://sub.example.com/x".into()).unwrap();
        st.apply_refresh(&sub, Ok(vec![prof_at("a.example.com", "a")]), 1).unwrap();
        let before = st.subscription(&sub).unwrap().profile_ids.clone();
        // Same name and server, different password: different protocol parameters.
        let edited = xsecure_core::parse_link("trojan://pw2@a.example.com:443#a").unwrap();
        st.apply_refresh(&sub, Ok(vec![edited]), 2).unwrap();
        let after = st.subscription(&sub).unwrap().profile_ids.clone();
        assert_ne!(after[0], before[0]);
        assert!(st.get(&before[0]).is_none());
        assert_eq!(st.list().len(), 1);
    }
}
