// SPDX-License-Identifier: GPL-2.0-or-later

//! Xray-core, for the transports sing-box does not speak (ADR 0002). The shared process of a server
//! group is started by `RunningSidecar::start_xray_hub`, not through this trait.

use std::ffi::OsString;
use std::time::Duration;

use xsecure_core::{Profile, SidecarEndpoint, build_xray_config};

use super::{Binary, EngineCx, Launch, Readiness, SidecarEngine, random_socks_creds};
use crate::supervisor::free_port;

pub(super) struct Xray;

impl SidecarEngine for Xray {
    fn label(&self) -> &'static str {
        "xray"
    }

    fn binaries(&self, _: &Profile) -> Vec<Binary> {
        vec![Binary { file: "xray.exe", pin_table: "xray", pin_key: "exe_sha256" }]
    }

    fn prepare(&self, profile: &Profile, cx: &EngineCx<'_>) -> Result<Launch, String> {
        let port = free_port()?;
        let (username, password) = random_socks_creds()?;
        let files = build_xray_config(profile, port, &username, &password).map_err(|e| e.to_string())?;
        Ok(Launch {
            args: vec![OsString::from("run"), OsString::from("-c"), cx.dir.join("xray.json").into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: Some(username), password: Some(password), udp: true },
            ready: Readiness::Port,
            timeout: Duration::from_secs(15),
        })
    }
}
