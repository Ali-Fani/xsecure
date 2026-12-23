// SPDX-License-Identifier: GPL-2.0-or-later

//! Firewall kill-switch abstraction (WFP on Windows; stubs on Unix for future nftables/pf).

use std::io;

#[cfg(windows)]
pub use crate::killswitch::Allow;

#[cfg(not(windows))]
#[derive(Clone, Debug, Default)]
pub struct Allow {
    pub tunnel_luids: Vec<u64>,
    pub app_paths: Vec<std::path::PathBuf>,
    pub allow_lan: bool,
}

#[cfg(windows)]
pub fn is_enabled() -> bool {
    crate::killswitch::KillSwitch::is_enabled()
}

#[cfg(windows)]
pub fn enable(allow: &Allow) -> io::Result<()> {
    crate::killswitch::KillSwitch::enable(allow)
}

#[cfg(windows)]
pub fn disable() -> io::Result<()> {
    crate::killswitch::KillSwitch::disable()
}

#[cfg(windows)]
pub fn cleanup_stale() -> io::Result<()> {
    crate::killswitch::KillSwitch::cleanup_stale()
}

#[cfg(windows)]
pub fn filter_count() -> io::Result<usize> {
    crate::killswitch::KillSwitch::filter_count()
}

#[cfg(windows)]
pub fn describe() -> io::Result<Vec<String>> {
    crate::killswitch::KillSwitch::describe()
}

#[cfg(not(windows))]
pub fn is_enabled() -> bool {
    false
}

#[cfg(not(windows))]
pub fn enable(_allow: &Allow) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "kill switch is not implemented on this OS"))
}

#[cfg(not(windows))]
pub fn disable() -> io::Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn cleanup_stale() -> io::Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn filter_count() -> io::Result<usize> {
    Ok(0)
}

#[cfg(not(windows))]
pub fn describe() -> io::Result<Vec<String>> {
    Ok(vec!["kill switch unsupported on this OS".into()])
}

/// The firewall operations the service performs, so tests can inject failures without touching the
/// machine's real filters.
pub trait Firewall: Send + Sync {
    /// Atomically replaces the policy; after an error the previous policy is still in force.
    fn enable(&self, allow: &Allow) -> io::Result<()>;
    fn disable(&self) -> io::Result<()>;
}

/// The real thing: WFP on Windows.
pub struct SystemFirewall;

impl Firewall for SystemFirewall {
    fn enable(&self, allow: &Allow) -> io::Result<()> {
        enable(allow)
    }

    fn disable(&self) -> io::Result<()> {
        disable()
    }
}
