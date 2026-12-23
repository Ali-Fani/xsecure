// SPDX-License-Identifier: GPL-2.0-or-later

//! Psiphon ConsoleClient.

use std::ffi::OsString;
use std::time::Duration;

use xsecure_core::{Profile, SidecarEndpoint, build_psiphon_config};

use super::{Binary, EngineCx, Launch, Readiness, SidecarEngine};
use crate::supervisor::free_port;

pub(super) struct Psiphon;

/// Psiphon network values, supplied by whoever builds or installs the app; never stored in the repo.
const PSIPHON_NETWORK_FILE: &str = "psiphon-network.json";

fn psiphon_notice_ready(line: &str) -> bool {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line)
        && v.get("noticeType").and_then(|t| t.as_str()) == Some("Tunnels")
        && v.get("data").and_then(|d| d.get("count")).and_then(|c| c.as_u64()).is_some_and(|c| c > 0)
    {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    lower.contains("tunnel established")
}

impl SidecarEngine for Psiphon {
    fn label(&self) -> &'static str {
        "psiphon"
    }

    fn binaries(&self, _: &Profile) -> Vec<Binary> {
        vec![Binary { file: "psiphon-tunnel-core.exe", pin_table: "psiphon-tunnel-core", pin_key: "exe_sha256" }]
    }

    fn prepare(&self, profile: &Profile, cx: &EngineCx<'_>) -> Result<Launch, String> {
        let network = std::fs::read(cx.engine_dir.join(PSIPHON_NETWORK_FILE)).map_err(|_| {
            format!("Psiphon is not set up: {PSIPHON_NETWORK_FILE} is missing from the engine folder")
        })?;

        let port = free_port()?;
        let data_dir = cx.dir.join("data");
        let files = build_psiphon_config(profile, port, &data_dir.to_string_lossy(), &network).map_err(|e| e.to_string())?;
        Ok(Launch {
            args: vec![OsString::from("-config"), cx.dir.join("psiphon.json").into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: None, password: None, udp: false },
            ready: Readiness::LogThenPort(psiphon_notice_ready),
            timeout: Duration::from_secs(60),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psiphon_notice_parser_requires_nonzero_tunnels() {
        assert!(!psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":0}}"#));
        assert!(psiphon_notice_ready(r#"{"noticeType":"Tunnels","data":{"count":1}}"#));
        assert!(psiphon_notice_ready("Tunnel established"));
    }
}
