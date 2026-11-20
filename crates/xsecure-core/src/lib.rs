// SPDX-License-Identifier: GPL-2.0-or-later

//! Data-only model for `xsecure-core`.
//!
//! This crate makes no OS calls. It holds the profile and split-tunnel models,
//! plus (later) the share-link parsers and config generators.

pub mod links;
pub mod profile;
pub mod protocol;
pub mod singbox;
pub mod split_tunnel;

pub use links::{LinkError, parse_link, parse_many};
pub use profile::{Profile, Protocol, Security, Transport};
pub use protocol::ProtocolKind;
pub use split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel};
pub use singbox::{BuildError, BuildOptions, ConnectMode, RuleSetUrls, SidecarEndpoint, TUN_NAME, build_config};
