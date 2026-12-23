// SPDX-License-Identifier: GPL-2.0-or-later

//! Tor, with lyrebird or conjure-client when the bridges need one.

use std::ffi::OsString;
use std::time::Duration;

use xsecure_core::{Profile, Protocol, SidecarEndpoint, build_tor_config};

use super::{Binary, EngineCx, Launch, Readiness, SidecarEngine};
use crate::supervisor::free_port;

pub(super) struct Tor;

fn is_conjure_bridge(line: &str) -> bool {
    let mut words = line.split_whitespace();
    match words.next() {
        Some("Bridge" | "bridge") => words.next() == Some("conjure"),
        first => first == Some("conjure"),
    }
}

fn tor_needs_lyrebird(profile: &Profile) -> bool {
    matches!(
        &profile.protocol,
        Protocol::Tor { bridges, transport }
            if bridges.iter().any(|b| !is_conjure_bridge(b))
                || (bridges.is_empty() && transport.as_deref().is_some_and(|t| !t.trim().is_empty()))
    )
}

fn tor_needs_conjure(profile: &Profile) -> bool {
    matches!(&profile.protocol, Protocol::Tor { bridges, .. } if bridges.iter().any(|b| is_conjure_bridge(b)))
}

fn bootstrapped(line: &str) -> bool {
    line.contains("Bootstrapped 100%")
}

impl SidecarEngine for Tor {
    fn label(&self) -> &'static str {
        "tor"
    }

    fn binaries(&self, profile: &Profile) -> Vec<Binary> {
        let binary = |file, pin_key| Binary { file, pin_table: "tor", pin_key };
        let mut binaries = vec![binary("tor.exe", "exe_sha256")];
        if tor_needs_lyrebird(profile) {
            binaries.push(binary("lyrebird.exe", "lyrebird_sha256"));
        }
        if tor_needs_conjure(profile) {
            binaries.push(binary("conjure-client.exe", "conjure-client_sha256"));
        }
        binaries
    }

    fn prepare(&self, profile: &Profile, cx: &EngineCx<'_>) -> Result<Launch, String> {
        let helper = |needed: bool, file: &str| needed.then(|| cx.engine_dir.join(file).to_string_lossy().into_owned());
        let lyrebird = helper(tor_needs_lyrebird(profile), "lyrebird.exe");
        let conjure = helper(tor_needs_conjure(profile), "conjure-client.exe");

        let port = free_port()?;
        let data_dir = cx.dir.join("data");
        let files =
            build_tor_config(profile, port, &data_dir.to_string_lossy(), lyrebird.as_deref(), conjure.as_deref())
                .map_err(|e| e.to_string())?;
        Ok(Launch {
            args: vec![OsString::from("-f"), cx.dir.join("torrc").into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: None, password: None, udp: false },
            ready: Readiness::LogThenPort(bootstrapped),
            timeout: Duration::from_secs(60),
        })
    }
}
