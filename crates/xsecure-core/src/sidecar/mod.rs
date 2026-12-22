// SPDX-License-Identifier: GPL-2.0-or-later

//! Sidecar config builders (Xray-core, Tor, Psiphon ConsoleClient); see ADR 0002.
//!
//! Pure data builders: no OS calls, no user-controlled file paths.

use std::fmt;

pub mod awg;
pub mod openconnect;
pub mod psiphon;
pub mod tor;
pub mod xray;

pub use awg::build_awg_config;
pub use openconnect::{build_openconnect_config, openconnect_stdin_secret};
pub use psiphon::build_psiphon_config;
pub use tor::build_tor_config;
pub use xray::{build_xray_config, build_xray_hub_config};

/// Relative `(filename, contents)` pairs produced by a sidecar config builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarFiles {
    pub files: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarConfigError {
    WrongEngine,
    Empty(&'static str),
    InvalidValue(&'static str),
    Unsupported(&'static str),
}

impl fmt::Display for SidecarConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongEngine => write!(f, "profile does not use this sidecar engine"),
            Self::Empty(what) => write!(f, "empty {what}"),
            Self::InvalidValue(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported sidecar option: {what}"),
        }
    }
}

impl std::error::Error for SidecarConfigError {}

pub(crate) fn require_non_empty<'a>(s: &'a str, what: &'static str) -> Result<&'a str, SidecarConfigError> {
    if s.trim().is_empty() || s.contains('\0') {
        Err(SidecarConfigError::Empty(what))
    } else {
        Ok(s)
    }
}
