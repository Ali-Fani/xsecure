// SPDX-License-Identifier: GPL-2.0-or-later

//! Programs that run a server for sing-box and offer it as a loopback SOCKS port. An engine only
//! describes itself; `sidecar.rs` verifies, starts, watches and stops it.
//!
//! No defaults on purpose: a new engine has to answer every question.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use xsecure_core::{Profile, SidecarEndpoint, SidecarFiles, SidecarKind};

use crate::supervisor::hex;

mod amneziawg;
mod psiphon;
mod tor;
mod xray;

/// A program in the engine folder, pinned by SHA-256 in `engines/versions.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binary {
    /// File name in the engine folder.
    pub file: &'static str,
    pub pin_table: &'static str,
    pub pin_key: &'static str,
}

#[derive(Clone, Copy)]
pub(crate) enum Readiness {
    /// The port answers. Only for engines whose open port means a working configuration.
    Port,
    /// An output line matches, then the port answers. Lines are raw: test them, never log them.
    LogThenPort(fn(&str) -> bool),
}

/// Folders chosen by the service. A struct, so later needs do not change every engine.
pub(crate) struct EngineCx<'a> {
    pub engine_dir: &'a Path,
    /// Private folder of this start, removed when the engine stops.
    pub dir: &'a Path,
}

pub(crate) struct Launch {
    /// Fixed flags and service-chosen paths. Values from a server go into `files`.
    pub args: Vec<OsString>,
    pub files: SidecarFiles,
    pub endpoint: SidecarEndpoint,
    pub ready: Readiness,
    pub timeout: Duration,
}

pub(crate) trait SidecarEngine: Sync {
    /// Shown in errors, e.g. `xray exited early`.
    fn label(&self) -> &'static str;

    /// Every program this server needs, the one to start first. The only list: it feeds the hash
    /// check, the kill switch and the rule that keeps engines out of our own tunnel. A program
    /// that is not needed must be left out, because a missing file stops the kill switch.
    fn binaries(&self, profile: &Profile) -> Vec<Binary>;

    /// Called after all `binaries` are verified and locked. Must not start anything.
    fn prepare(&self, profile: &Profile, cx: &EngineCx<'_>) -> Result<Launch, String>;
}

/// The engine that runs servers of `kind`.
pub(crate) fn engine(kind: SidecarKind) -> &'static dyn SidecarEngine {
    match kind {
        SidecarKind::Xray => &xray::Xray,
        SidecarKind::Tor => &tor::Tor,
        SidecarKind::Psiphon => &psiphon::Psiphon,
        SidecarKind::AmneziaWg => &amneziawg::AmneziaWg,
    }
}

/// A fresh username and password for an engine's loopback SOCKS port.
pub(crate) fn random_socks_creds() -> Result<(String, String), String> {
    let mut ub = [0u8; 16];
    let mut pb = [0u8; 16];
    getrandom::fill(&mut ub).map_err(|e| e.to_string())?;
    getrandom::fill(&mut pb).map_err(|e| e.to_string())?;
    Ok((hex(&ub), hex(&pb)))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use xsecure_core::{EngineKind, parse_link};

    use super::*;
    use crate::sidecar::sidecar_binary_paths;
    use crate::supervisor::EnginePins;

    const XRAY: &str = "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=xhttp#x";
    const TOR: &str = "tor://direct#t";
    const TOR_OBFS4: &str = "tor://bridges?transport=obfs4&bridge=obfs4%201.2.3.4%3A443#t";
    const TOR_CONJURE: &str = "tor://bridges?bridge=conjure%201.2.3.4%3A80#t";
    const TOR_BOTH: &str = "tor://bridges?bridge=obfs4%201.2.3.4%3A443&bridge=conjure%201.2.3.4%3A80#t";
    const PSIPHON: &str = "psiphon://US#p";
    const AWG: &str = "awg://PRIV@1.2.3.4:51820?publickey=PUB&address=10.0.0.2%2F32";

    fn profile(link: &str) -> (Profile, SidecarKind) {
        let profile = parse_link(link).unwrap();
        let EngineKind::Sidecar(kind) = profile.engine() else { panic!("{link} has no sidecar") };
        (profile, kind)
    }

    #[test]
    fn every_program_is_pinned_and_listed_where_the_kill_switch_looks() {
        let dir = Path::new(r"C:\engines");
        let pins = EnginePins::embedded();
        let cases: [(&str, &[&str]); 7] = [
            (XRAY, &["xray.exe"]),
            (TOR, &["tor.exe"]),
            (TOR_OBFS4, &["tor.exe", "lyrebird.exe"]),
            (TOR_CONJURE, &["tor.exe", "conjure-client.exe"]),
            (TOR_BOTH, &["tor.exe", "lyrebird.exe", "conjure-client.exe"]),
            (PSIPHON, &["psiphon-tunnel-core.exe"]),
            (AWG, &["xsecure-awg.exe"]),
        ];
        for (link, files) in cases {
            let (profile, kind) = profile(link);
            for binary in engine(kind).binaries(&profile) {
                assert!(pins.get(binary.pin_table, binary.pin_key).is_some(), "{} has no pin", binary.file);
            }
            let want: Vec<_> = files.iter().map(|f| dir.join(f)).collect();
            assert_eq!(sidecar_binary_paths(kind, &profile, dir), want, "{link}");
        }
    }

    #[test]
    fn every_engine_describes_how_to_start_it() {
        let root = std::env::temp_dir().join(format!("xsecure-engines-{}", crate::store::new_id()));
        let (engine_dir, dir) = (root.join("engines"), root.join("run"));
        std::fs::create_dir_all(&engine_dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            engine_dir.join("psiphon-network.json"),
            br#"{"PropagationChannelId":"A","SponsorId":"B","TargetServerEntry":"abc"}"#,
        )
        .unwrap();
        let cx = EngineCx { engine_dir: &engine_dir, dir: &dir };

        let cases = [
            (XRAY, "xray", &["run", "-c"][..], "xray.json", true, true, 15),
            (TOR, "tor", &["-f"][..], "torrc", false, false, 60),
            (TOR_BOTH, "tor", &["-f"][..], "torrc", false, false, 60),
            (PSIPHON, "psiphon", &["-config"][..], "psiphon.json", false, false, 60),
            (AWG, "xsecure-awg", &["-config"][..], "awg.json", true, true, 15),
        ];
        for (link, label, flags, file, password, udp, timeout) in cases {
            let (profile, kind) = profile(link);
            assert_eq!(engine(kind).label(), label);
            let launch = engine(kind).prepare(&profile, &cx).unwrap_or_else(|e| panic!("{label}: {e}"));
            let mut args: Vec<OsString> = flags.iter().map(OsString::from).collect();
            args.push(dir.join(file).into_os_string());
            assert_eq!(launch.args, args);
            assert!(launch.files.files.iter().any(|(name, _)| name == file), "{label} writes {file}");
            assert_eq!(launch.endpoint.username.is_some(), password, "{label}");
            assert_eq!(launch.endpoint.password.is_some(), password, "{label}");
            assert_eq!(launch.endpoint.udp, udp, "{label}");
            assert_eq!(launch.timeout, Duration::from_secs(timeout), "{label}");
            match launch.ready {
                Readiness::Port => assert!(matches!(kind, SidecarKind::Xray | SidecarKind::AmneziaWg)),
                Readiness::LogThenPort(f) => {
                    let line = match kind {
                        SidecarKind::Tor => "[notice] Bootstrapped 100% (done): Done",
                        SidecarKind::Psiphon => r#"{"noticeType":"Tunnels","data":{"count":1}}"#,
                        _ => panic!("{label} must be ready when its port answers"),
                    };
                    assert!(f(line) && !f("Bootstrapped 50%"));
                }
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
