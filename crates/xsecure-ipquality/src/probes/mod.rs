// SPDX-License-Identifier: GPL-2.0-or-later

//! Probe traits (mockable) and the live implementation that goes through the proxy.

pub mod behavioral;
pub mod games;
pub mod hygiene;
pub mod network;

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use crate::error::Result;
use crate::net::ProxyUrl;
use crate::profiles::ProbeSpec;
use crate::types::{GameResult, ProbeOutcome};

pub use games::{GAME_TARGETS, GameCheck, GameTarget};
pub use hygiene::{ExitInfo, PtrLookup};

pub trait BehavioralProber: Send + Sync + 'static {
    fn probe(&self, proxy: &ProxyUrl, spec: &ProbeSpec, timeout: Duration) -> impl Future<Output = ProbeOutcome> + Send;
}

pub trait NetworkProber: Send + Sync + 'static {
    /// One fresh HTTPS request; returns the time to first byte including dial and TLS.
    fn sample(&self, proxy: &ProxyUrl, timeout: Duration) -> impl Future<Output = Result<Duration>> + Send;

    /// Download at most `max_bytes` and return megabits per second.
    fn throughput(
        &self,
        proxy: &ProxyUrl,
        max_bytes: usize,
        timeout: Duration,
    ) -> impl Future<Output = Result<f64>> + Send;

    /// Check one game target; `None` when this proxy cannot carry it.
    fn game(
        &self,
        proxy: &ProxyUrl,
        target: &'static GameTarget,
        timeout: Duration,
    ) -> impl Future<Output = Option<GameResult>> + Send;
}

pub trait HygieneProber: Send + Sync + 'static {
    fn exit_info(&self, proxy: &ProxyUrl, timeout: Duration) -> impl Future<Output = ExitInfo> + Send;

    fn ptr(&self, proxy: &ProxyUrl, ip: IpAddr, timeout: Duration) -> impl Future<Output = PtrLookup> + Send;
}

/// Real probes over the proxy.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveProber;
