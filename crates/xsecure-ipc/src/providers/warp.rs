// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Cloudflare WARP messages. WARP servers are ordinary WireGuard servers that the provider owns.
//! The identity is shared by everyone who uses this PC.

use serde::{Deserialize, Serialize};

/// What the user can ask for. No `Debug`: it may carry secrets.
///
/// `outer` picks the second identity, the outer hop of WARP-in-WARP.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpAction"))]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// Registers a new device with Cloudflare, replacing this identity only when it succeeds.
    /// Refused unless the user accepted Cloudflare's terms.
    Register {
        accept_terms: bool,
        #[serde(default)]
        outer: bool,
    },
    /// Uses the user's own identity: a WireGuard `.conf` file or `wireguard://` link.
    Import {
        text: String,
        #[serde(default)]
        outer: bool,
    },
    /// Binds the user's WARP+ licence key to the registered device.
    SetLicense {
        key: String,
    },
    /// Reads the plan of the registered device.
    Refresh,
    SetOptions {
        options: Options,
    },
    /// Tries the endpoints with real traffic and keeps the fastest one that works.
    Scan,
    /// Forgets the identity on this PC. Cloudflare is not contacted.
    Remove {
        #[serde(default)]
        outer: bool,
    },
}

/// Which address of Cloudflare's endpoint to dial.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpEndpointFamily"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointFamily {
    #[default]
    Auto,
    Ipv4,
    Ipv6,
}

/// Which addresses the tunnel itself carries.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpTunnelFamily"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelFamily {
    #[default]
    Both,
    Ipv4,
    Ipv6,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpOptions"))]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Options {
    /// `host:port` to dial instead of the one Cloudflare gave.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// The same for the outer hop.
    #[serde(default)]
    pub outer_endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_family: EndpointFamily,
    #[serde(default)]
    pub tunnel_family: TunnelFamily,
    /// Tunnel MTU; 1280 when unset.
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Seconds between keepalive packets; none when unset.
    #[serde(default)]
    pub keepalive: Option<u16>,
    /// Replaces the three reserved bytes Cloudflare gave this device.
    #[serde(default)]
    pub reserved: Option<[u8; 3]>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpOrigin"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Registered,
    Imported,
}

/// What may be known about one identity. Never its keys, token or licence.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpIdentity"))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub origin: Origin,
    /// Absent after the user removed the server.
    pub server_id: Option<String>,
    /// The endpoint it came with.
    pub endpoint: String,
    /// `free`, `limited`, `unlimited` or `team`, as last read.
    pub account_type: Option<String>,
    pub warp_plus: Option<bool>,
    /// WARP+ data left, in bytes.
    pub premium_data: Option<u64>,
    pub has_license: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpScan"))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scan {
    pub tested: u32,
    pub working: u32,
    /// The endpoint it kept, and its delay.
    pub endpoint: Option<String>,
    pub delay_ms: Option<u32>,
}

/// What clients may see. Never keys, tokens or licence codes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "WarpState"))]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub main: Option<Identity>,
    #[serde(default)]
    pub outer: Option<Identity>,
    #[serde(default)]
    pub options: Options,
    #[serde(default)]
    pub scan: Option<Scan>,
}
