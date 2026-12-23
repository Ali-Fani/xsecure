// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! VPN Gate consent, refresh and relay selection.

use serde::{Deserialize, Serialize};

/// What the user can ask for. No `Debug`: it may carry secrets.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "VpngateAction"))]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    AcceptConsent,
    Refresh,
    AddRelay { key: String },
}

/// What clients may see. Never keys, tokens or licence codes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "VpngateState"))]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub consented: bool,
    #[serde(default)]
    pub truncated: bool,
    pub relays: Vec<Relay>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "VpngateRelay"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relay {
    pub key: String,
    #[serde(default)]
    pub name: String,
    pub country: String,
    pub score: u64,
    pub ping: Option<u32>,
    pub speed: u64,
    pub sessions: u32,
    pub uptime: u64,
    pub port: u16,
    pub tcp: bool,
    pub saved: bool,
}
