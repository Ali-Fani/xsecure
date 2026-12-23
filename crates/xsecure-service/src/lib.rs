// SPDX-License-Identifier: GPL-2.0-or-later

pub mod auto_select;
#[cfg(windows)]
pub mod bypass;
#[cfg(windows)]
mod chain_path;
pub mod clash;
pub mod log;
pub mod platform;
pub mod usage;
#[cfg(windows)]
mod engine_text;
#[cfg(windows)]
mod engines;
#[cfg(windows)]
mod sources;
#[cfg(windows)]
pub mod ipc_server;
#[cfg(windows)]
pub mod quality;
pub mod store;
#[cfg(windows)]
pub mod routes;
#[cfg(windows)]
pub mod diagnostics;
pub mod kernel_tunnel;
#[cfg(windows)]
pub mod split_driver;
#[cfg(windows)]
pub mod subscriptions;
#[cfg(windows)]
pub mod supervisor;
#[cfg(windows)]
pub mod killswitch;
#[cfg(windows)]
pub mod netif;
#[cfg(windows)]
pub mod service_ctl;
#[cfg(windows)]
pub mod sidecar;
#[cfg(windows)]
mod winsec;
#[cfg(windows)]
mod x25519;
