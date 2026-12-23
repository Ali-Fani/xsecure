// SPDX-License-Identifier: GPL-2.0-or-later

//! Programs that run a server for sing-box and offer it as a loopback SOCKS port. An engine only
//! describes itself; `sidecar.rs` verifies, starts, watches and stops it.
//!
//! No defaults on purpose: a new engine has to answer every question.

// Contract only until package 1B moves the engines here; 1B removes this line.
#![allow(dead_code)]

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use xsecure_core::{Profile, SidecarEndpoint, SidecarFiles};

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
