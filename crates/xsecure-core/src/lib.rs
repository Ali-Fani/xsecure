// SPDX-License-Identifier: GPL-2.0-or-later

//! Data-only model for `xsecure-core`.
//!
//! This crate makes no OS calls. It holds the profile and split-tunnel models,
//! share-link/WireGuard parsers, share-link exporter, and sing-box config generator.

pub mod carve;
pub mod links;
pub mod profile;
pub mod protocol;
#[allow(dead_code)] // Parallel registry until the protocol ports are wired.
mod protocols;
pub mod sidecar;
pub mod singbox;
pub mod split_tunnel;

pub use carve::{MAX_CARVED_EXTRA, carve_cidrs};
/// Server IP quality scoring. Unlike the rest of this crate it does network and file I/O.
#[cfg(feature = "ip-quality")]
pub use xsecure_ipquality as ip_quality;

pub use links::{
    LinkError, openvpn_endpoint, parse_link, parse_many, parse_openvpn_conf,
    parse_wireguard_conf, to_link,
};
pub use profile::{
    AmneziaWgParams, IkeV2AuthMethod, OpenConnectProto, OpenVpnProto, Profile, Protocol, Security, TlsFragment,
    Transport,
};
pub use protocol::{EngineKind, ProtocolKind, SidecarKind};
pub use sidecar::{
    SidecarConfigError, SidecarFiles, build_awg_config, build_psiphon_config,
    build_tor_config, build_xray_config, build_xray_hub_config,
};
pub use singbox::{
    BuildError, BuildOptions, ConnectMode, FirstHop, ProbeInbound, RuleSetUrls, SidecarEndpoint, TUN_NAME, TunStack, build_config,
    build_group_config, build_link_config, build_probe_config, build_selector_config_with, build_urltest_config, build_urltest_config_with, build_user_rule_sets, validate_dns_url,
    validate_rule_set_template, validate_split, validate_tun_stack,
    build_config_via, build_urltest_config_with_via, chain_supports_udp, validate_chain,
};
pub use split_tunnel::{AppMatch, AppRoute, DomainMatch, NamedGroup, RouteMatch, RouteTarget, RuleGroup, RuleGroups, SplitMode, SplitTunnel, match_host};
