// SPDX-License-Identifier: GPL-2.0-or-later

use std::path::PathBuf;

use xsecure_service::store::{MAX_INPUT, Store};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xsecure-test-{name}-{}", xsecure_service::store::new_id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const LINKS: &str = "trojan://s3cretpass-UNIQUE@example.com:443?sni=example.com#one\n\
                     vless://11111111-2222-3333-4444-555555555555@example.org:443?security=none&type=tcp#two\n\
                     bogus://nothing\n";

#[test]
fn round_trip_and_no_plaintext_on_disk() {
    let dir = tmp("rt");
    let mut s = Store::open(dir.clone()).unwrap();
    let (ids, errs) = s.add_from_links(LINKS).unwrap();
    assert_eq!((ids.len(), errs.len()), (2, 1));
    assert_eq!(ids[0].len(), 32);
    let before = s.list().to_vec();
    drop(s);

    let s = Store::open(dir.clone()).unwrap();
    assert_eq!(s.list(), &before[..]);
    assert!(s.get(&ids[1]).is_some());

    let raw = std::fs::read(dir.join("state.bin")).unwrap();
    let hay = String::from_utf8_lossy(&raw);
    #[cfg(windows)]
    assert!(!hay.contains("s3cretpass-UNIQUE"), "password found in state.bin");
    let _ = hay;
}

#[test]
fn remove_persists() {
    let dir = tmp("rm");
    let mut s = Store::open(dir.clone()).unwrap();
    let (ids, _) = s.add_from_links(LINKS).unwrap();
    assert!(s.remove(&ids[0]).unwrap());
    assert!(!s.remove(&ids[0]).unwrap());
    assert_eq!(Store::open(dir).unwrap().list().len(), 1);
}

#[test]
fn failed_write_keeps_old_file() {
    let dir = tmp("atomic");
    let mut s = Store::open(dir.clone()).unwrap();
    s.add_from_links(LINKS).unwrap();
    let old = std::fs::read(dir.join("state.bin")).unwrap();
    // A directory squatting on the tmp name makes the tmp write fail.
    std::fs::create_dir(dir.join("state.bin.tmp")).unwrap();
    assert!(s.add_from_links(LINKS).is_err());
    assert_eq!(std::fs::read(dir.join("state.bin")).unwrap(), old);
    assert_eq!(s.list().len(), 2, "in-memory state rolled back");
}

#[test]
fn input_cap() {
    let mut s = Store::open(tmp("cap")).unwrap();
    assert!(s.add_from_links(&"a".repeat(MAX_INPUT + 1)).is_err());
}

fn server(link: &str) -> xsecure_core::Profile {
    xsecure_core::parse_link(link).unwrap()
}

const WARP_SERVER: &str = "trojan://provider-pass@example.net:443?sni=example.net#warp";

/// The state file as JSON, to plant records an app of this version would not write.
#[cfg(windows)]
fn edit_state(dir: &std::path::Path, edit: impl FnOnce(&mut serde_json::Value)) {
    use xsecure_service::store::dpapi::{protect, unprotect};
    let path = dir.join("state.bin");
    let mut state = serde_json::from_slice(&unprotect(&std::fs::read(&path).unwrap()).unwrap()).unwrap();
    edit(&mut state);
    std::fs::write(&path, protect(&serde_json::to_vec(&state).unwrap()).unwrap()).unwrap();
}

#[cfg(windows)]
fn read_state(dir: &std::path::Path) -> serde_json::Value {
    use xsecure_service::store::dpapi::unprotect;
    serde_json::from_slice(&unprotect(&std::fs::read(dir.join("state.bin")).unwrap()).unwrap()).unwrap()
}

#[test]
fn provider_record_round_trips_and_keeps_data_after_removal() {
    let dir = tmp("provider");
    let mut s = Store::open(dir.clone()).unwrap();
    s.add_from_links(LINKS).unwrap();
    #[cfg(windows)]
    assert!(read_state(&dir).get("providers").is_none(), "an empty record set is not written");

    let data = serde_json::json!({ "device": "abc" });
    s.set_provider_data("warp", data.clone()).unwrap();
    let id = s.put_provider_server("warp", "main", server(WARP_SERVER)).unwrap();
    let renamed = server("trojan://provider-pass@example.net:8443?sni=example.net#warp2");
    assert_eq!(s.put_provider_server("warp", "main", renamed.clone()).unwrap(), id, "put twice keeps the id");
    assert_eq!(s.list().len(), 3);

    let mut s = Store::open(dir.clone()).unwrap();
    assert_eq!(s.provider_data("warp"), Some(&data));
    let stored = s.provider_server("warp", "main").unwrap();
    assert_eq!((stored.id.as_str(), &stored.profile, &stored.group), (id.as_str(), &renamed, &None));
    assert_eq!(s.provider_of(&id), Some("warp"));
    assert!(s.provider_of("nope").is_none() && !s.is_managed(&id));

    assert!(s.remove(&id).unwrap());
    assert!(s.provider_server("warp", "main").is_none() && s.provider_of(&id).is_none());
    assert_eq!(s.provider_data("warp"), Some(&data), "removing the server keeps the identity");
    let again = s.put_provider_server("warp", "main", renamed).unwrap();
    assert_ne!(again, id);
}

#[test]
fn provider_server_limits() {
    let dir = tmp("provider-limits");
    let mut s = Store::open(dir).unwrap();
    let long = "a".repeat(65);
    for key in ["", "A", "a b", "a/b", long.as_str()] {
        let err = s.put_provider_server("vpngate", key, server(WARP_SERVER)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{key:?}");
    }
    for i in 0..50 {
        s.put_provider_server("vpngate", &format!("relay_{i}.x-y"), server(WARP_SERVER)).unwrap();
    }
    assert!(s.put_provider_server("vpngate", "one-more", server(WARP_SERVER)).is_err());
    s.put_provider_server("vpngate", "relay_0.x-y", server(WARP_SERVER)).unwrap();
    s.put_provider_server("warp", &"a".repeat(64), server(WARP_SERVER)).unwrap();

    let many: String = (0..xsecure_service::store::MAX_PROFILES - s.list().len())
        .map(|i| format!("socks://10.0.{}.{}:1080#s\n", i / 256, i % 256))
        .collect();
    s.add_from_links(&many).unwrap();
    assert_eq!(s.list().len(), xsecure_service::store::MAX_PROFILES);
    assert!(s.put_provider_server("aether", "main", server(WARP_SERVER)).is_err());
    s.put_provider_server("vpngate", "relay_1.x-y", server(WARP_SERVER)).expect("replacing needs no room");
}

#[cfg(windows)]
#[test]
fn unknown_record_fields_survive_and_a_malformed_record_blocks_only_its_source() {
    let dir = tmp("provider-raw");
    let mut s = Store::open(dir.clone()).unwrap();
    let id = s.put_provider_server("warp", "main", server(WARP_SERVER)).unwrap();
    drop(s);
    edit_state(&dir, |state| {
        state["providers"]["warp"]["later"] = serde_json::json!({ "kept": true });
        state["providers"]["vpngate"] = serde_json::json!("not an object");
        state["providers"]["aether"] = serde_json::json!({ "data": 1, "servers": [] });
    });

    let mut s = Store::open(dir.clone()).unwrap();
    assert_eq!(s.list().len(), 1);
    assert_eq!(s.provider_of(&id), Some("warp"));
    for broken in ["vpngate", "aether"] {
        assert!(s.provider_data(broken).is_none() && s.provider_server(broken, "main").is_none());
        let before = std::fs::read(dir.join("state.bin")).unwrap();
        let err = s.set_provider_data(broken, serde_json::json!({})).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let err = s.put_provider_server(broken, "main", server(WARP_SERVER)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(dir.join("state.bin")).unwrap(), before);
    }
    s.set_provider_data("warp", serde_json::json!({ "n": 2 })).unwrap();
    s.remove(&id).unwrap();

    let state = read_state(&dir);
    assert_eq!(state["providers"]["warp"]["later"]["kept"], true);
    assert_eq!(state["providers"]["warp"]["servers"], serde_json::json!({}));
    assert_eq!(state["providers"]["vpngate"], "not an object");
    assert_eq!(state["providers"]["aether"]["servers"], serde_json::json!([]));
}

#[cfg(windows)]
#[test]
fn a_damaged_record_owns_every_server_no_subscription_owns() {
    use serde_json::json;

    let dir = tmp("provider-damaged");
    let mut s = Store::open(dir.clone()).unwrap();
    let sub = s.add_subscription("sub".into(), "https://sub.invalid/".into()).unwrap();
    s.apply_refresh(&sub, Ok(vec![server("trojan://pw@sub.example:443#s")]), 1).unwrap();
    let subscribed = s.list()[0].id.clone();
    let warp = s.put_provider_server("warp", "main", server(WARP_SERVER)).unwrap();
    let (ids, _) = s.add_from_links("trojan://pw@own.example:443#own").unwrap();
    drop(s);

    for record in [
        json!([warp]),
        json!("damaged"),
        json!(null),
        json!({ "servers": [warp] }),
        json!({ "servers": warp }),
        json!({ "servers": null }),
        json!({ "servers": { "main": [warp] } }),
        json!({ "servers": { "main": 5 } }),
    ] {
        edit_state(&dir, |state| state["providers"]["warp"] = record.clone());
        let s = Store::open(dir.clone()).unwrap();
        assert_eq!(s.provider_of(&warp), Some("warp"), "{record}");
        assert_eq!(s.provider_of(&ids[0]), Some("warp"), "it could be the damaged record's: {record}");
        assert_eq!(s.provider_of(&subscribed), None, "{record}");
    }
}

#[cfg(windows)]
#[test]
fn a_server_of_a_newer_version_keeps_its_owner() {
    let dir = tmp("provider-downgrade");
    let mut s = Store::open(dir.clone()).unwrap();
    let id = s.put_provider_server("warp", "main", server(WARP_SERVER)).unwrap();
    drop(s);

    // Downgrade: the stored protocol is one this version does not know.
    let mut newer = serde_json::Value::Null;
    let mut known = serde_json::Value::Null;
    edit_state(&dir, |state| {
        let protocol = &mut state["profiles"][0]["profile"]["protocol"];
        known = std::mem::replace(protocol, serde_json::json!({ "Future": {} }));
        newer = state["profiles"][0].clone();
    });

    // A provider refresh neither remaps nor replaces it.
    let mut s = Store::open(dir.clone()).unwrap();
    assert!(s.provider_server("warp", "main").is_none());
    let err = s.put_provider_server("warp", "main", server(WARP_SERVER)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    s.set_provider_data("warp", serde_json::json!({ "n": 1 })).unwrap();
    // Nothing is removed, so the mapping stays.
    assert!(!s.remove(&id).unwrap());
    assert_eq!(s.provider_of(&id), Some("warp"));
    drop(s);
    let state = read_state(&dir);
    assert_eq!(state["profiles"], serde_json::json!([newer]));
    assert_eq!(state["providers"]["warp"]["servers"]["main"], id.as_str());

    // Upgrade: the same server, still owned.
    edit_state(&dir, |state| state["profiles"][0]["profile"]["protocol"] = known);
    let s = Store::open(dir).unwrap();
    assert_eq!(s.provider_server("warp", "main").unwrap().id, id);
    assert_eq!(s.provider_of(&id), Some("warp"));
}

#[test]
fn a_failed_remove_keeps_the_mapping() {
    let dir = tmp("provider-failed-remove");
    let mut s = Store::open(dir.clone()).unwrap();
    let id = s.put_provider_server("warp", "main", server(WARP_SERVER)).unwrap();
    // A directory squatting on the tmp name makes the save fail.
    std::fs::create_dir(dir.join("state.bin.tmp")).unwrap();
    assert!(s.remove(&id).is_err());
    assert_eq!(s.provider_of(&id), Some("warp"));
    assert_eq!(s.provider_server("warp", "main").unwrap().id, id);
}

#[cfg(windows)]
#[test]
fn dpapi_round_trip() {
    use xsecure_service::store::dpapi::{protect, unprotect};
    let blob = protect(b"hunter2-plain").unwrap();
    assert!(!blob.windows(13).any(|w| w == b"hunter2-plain"));
    assert_eq!(unprotect(&blob).unwrap(), b"hunter2-plain");
}

#[cfg(windows)]
mod win {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, ConvertStringSidToSidW,
        GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, TOKEN_ELEVATION,
        TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn token() -> HANDLE {
        let mut t: HANDLE = null_mut();
        // SAFETY: valid out-pointer; pseudo-handle needs no close.
        assert_ne!(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) }, 0);
        t
    }

    pub fn is_elevated() -> bool {
        let t = token();
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0;
        // SAFETY: e is a correctly sized out-buffer.
        let ok = unsafe {
            GetTokenInformation(t, TokenElevation, &mut e as *mut _ as _, size_of::<TOKEN_ELEVATION>() as u32, &mut n)
        };
        unsafe { CloseHandle(t) };
        ok != 0 && e.TokenIsElevated != 0
    }

    fn sid_str(sid: PSID) -> String {
        let mut p: *mut u16 = null_mut();
        // SAFETY: valid SID; string freed with LocalFree.
        unsafe {
            assert_ne!(ConvertSidToStringSidW(sid, &mut p), 0);
            let n = (0..).take_while(|&i| *p.add(i) != 0).count();
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
            LocalFree(p as _);
            s
        }
    }

    /// The current user's SID string, or BUILTIN\Users if that user is already trusted by secure_dir.
    pub fn untrusted_owner_sid() -> String {
        let t = token();
        let mut buf = vec![0u8; 512];
        let mut n = 0;
        // SAFETY: buf is large enough for TOKEN_USER + SID.
        let ok = unsafe { GetTokenInformation(t, TokenUser, buf.as_mut_ptr() as _, buf.len() as u32, &mut n) };
        unsafe { CloseHandle(t) };
        assert_ne!(ok, 0);
        let sid = sid_str(unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid });
        if sid == "S-1-5-18" || sid == "S-1-5-32-544" { "S-1-5-32-545".into() } else { sid }
    }

    pub fn set_owner(dir: &Path, sid: &str) {
        let mut s: Vec<u16> = sid.encode_utf16().chain(Some(0)).collect();
        let mut psid: PSID = null_mut();
        // SAFETY: s is NUL-terminated; psid freed below.
        unsafe {
            assert_ne!(ConvertStringSidToSidW(s.as_mut_ptr(), &mut psid), 0);
            let mut w = wide(dir);
            let rc = SetNamedSecurityInfoW(
                w.as_mut_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                psid,
                null_mut(),
                null_mut(),
                null_mut(),
            );
            LocalFree(psid as _);
            assert_eq!(rc, 0, "SetNamedSecurityInfoW owner failed");
        }
    }

    /// SDDL of owner + DACL.
    pub fn sddl(dir: &Path) -> String {
        let w = wide(dir);
        let mut sd = null_mut();
        let mut out: *mut u16 = null_mut();
        // SAFETY: out-pointers valid; both allocations freed with LocalFree.
        unsafe {
            let rc = GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            );
            assert_eq!(rc, 0, "GetNamedSecurityInfoW failed");
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut out,
                null_mut(),
            );
            assert_ne!(ok, 0);
            let n = (0..).take_while(|&i| *out.add(i) != 0).count();
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(out, n));
            LocalFree(out as _);
            LocalFree(sd as _);
            s
        }
    }

    /// Assert owner BA, protected DACL, exactly the SY + BA full-access OICI ACEs.
    pub fn assert_locked(dir: &Path) {
        let s = sddl(dir);
        eprintln!("SDDL {}: {s}", dir.display());
        let d = s.find("D:").expect("no DACL");
        assert_eq!(&s[..d], "O:BA", "owner must be BA");
        let (flags, aces) = s[d + 2..].split_once('(').expect("no ACEs");
        assert!(flags.contains('P'), "DACL not protected: {flags}");
        let mut got: Vec<String> =
            format!("({aces}").split_terminator(')').map(|a| a.trim_start_matches('(').replace(";FA;", ";0x1f01ff;")).collect();
        got.sort();
        assert_eq!(got, ["A;OICI;0x1f01ff;;;BA", "A;OICI;0x1f01ff;;;SY"], "unexpected ACEs in {s}");
    }

    pub fn assert_owner_ba(dir: &Path) {
        assert!(sddl(dir).starts_with("O:BA"), "owner is not BA");
    }
}

#[cfg(windows)]
#[test]
fn secure_dir_refuses_junction_and_locks_real_dir() {
    use xsecure_service::store::dpapi::secure_dir;
    let base = tmp("secure");
    let real = base.join("real");
    std::fs::create_dir(&real).unwrap();
    let junction = base.join("junction");
    let ok = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&real)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "mklink /J failed");
    let err = secure_dir(&junction).unwrap_err();
    assert!(err.to_string().contains("not a plain directory"), "{err}");

    // Setting owner = Administrators needs an elevated token (the service is SYSTEM).
    if !win::is_elevated() {
        eprintln!("SKIP: not elevated (lock part of secure_dir test)");
        return;
    }
    let fresh = base.join("fresh");
    secure_dir(&fresh).unwrap();
    win::assert_locked(&fresh);
}

#[cfg(windows)]
#[test]
fn secure_dir_wipes_planted_contents() {
    use xsecure_service::store::dpapi::secure_dir;
    if !win::is_elevated() {
        eprintln!("SKIP: not elevated (secure_dir_wipes_planted_contents)");
        return;
    }
    let dir = tmp("wipe");
    std::fs::write(dir.join("state.bin"), b"junk").unwrap();
    win::set_owner(&dir, &win::untrusted_owner_sid());
    secure_dir(&dir).unwrap();
    assert!(!dir.join("state.bin").exists(), "planted file survived");
    win::assert_owner_ba(&dir);

    // Already BA-owned: contents are trusted and kept.
    std::fs::write(dir.join("state.bin"), b"keep").unwrap();
    secure_dir(&dir).unwrap();
    assert_eq!(std::fs::read(dir.join("state.bin")).unwrap(), b"keep");
}

#[test]
fn a_provider_commit_stores_everything_or_nothing() {
    let dir = tmp("provider-commit");
    let mut s = Store::open(dir.clone()).unwrap();
    let old = serde_json::json!({ "device": "old" });
    s.commit_provider("warp", old.clone(), vec![("main", Some(server(WARP_SERVER)))]).unwrap();
    let before = s.list().to_vec();

    // The second server is refused after the data and the first one were already changed.
    let changes = vec![("main", None), ("Not A Key", Some(server(WARP_SERVER)))];
    assert!(s.commit_provider("warp", serde_json::json!({ "device": "new" }), changes).is_err());
    for s in [s, Store::open(dir).unwrap()] {
        assert_eq!(s.provider_data("warp"), Some(&old));
        assert_eq!(s.list(), &before[..]);
        assert!(s.provider_server("warp", "main").is_some());
    }
}
