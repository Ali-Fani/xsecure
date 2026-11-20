// SPDX-License-Identifier: GPL-2.0-or-later

//! Data-only model for `xsecure-core`.
//!
//! This crate makes no OS calls. It holds the profile and split-tunnel models,
//! plus (later) the share-link parsers and config generators.

pub mod protocol;
pub mod split_tunnel;

pub use protocol::ProtocolKind;
pub use split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel};
