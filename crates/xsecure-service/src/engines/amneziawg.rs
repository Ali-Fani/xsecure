// SPDX-License-Identifier: GPL-2.0-or-later

//! The first-party AmneziaWG helper (`helpers/xsecure-awg`).

use std::ffi::OsString;
use std::time::Duration;

use xsecure_core::{Profile, SidecarEndpoint, build_awg_config};

use super::{Binary, EngineCx, Launch, Readiness, SidecarEngine, random_socks_creds};
use crate::supervisor::free_port;

pub(super) struct AmneziaWg;

impl SidecarEngine for AmneziaWg {
    fn label(&self) -> &'static str {
        "xsecure-awg"
    }

    fn binaries(&self, _: &Profile) -> Vec<Binary> {
        vec![Binary { file: "xsecure-awg.exe", pin_table: "xsecure-awg", pin_key: "exe_sha256" }]
    }

    fn prepare(&self, profile: &Profile, cx: &EngineCx<'_>) -> Result<Launch, String> {
        let port = free_port()?;
        let (username, password) = random_socks_creds()?;
        let files = build_awg_config(profile, port, &username, &password).map_err(|e| e.to_string())?;
        Ok(Launch {
            args: vec![OsString::from("-config"), cx.dir.join("awg.json").into_os_string()],
            files,
            endpoint: SidecarEndpoint { port, username: Some(username), password: Some(password), udp: true },
            ready: Readiness::Port,
            timeout: Duration::from_secs(15),
        })
    }
}
