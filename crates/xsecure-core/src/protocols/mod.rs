// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure protocol contracts. The registry stays private until the parallel ports agree.

use crate::{BuildError, EngineKind, LinkError, Profile, Protocol};
use serde_json::Value;

pub(crate) struct LinkInput<'a> {
    pub scheme: &'a str,
    pub full: &'a str,
    pub rest: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dial {
    Stream,
    NeedsUdp,
    InspectNative,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hop {
    Native,
    XrayBridge,
    Disabled(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    pub engine: EngineKind,
    pub udp: bool,
    pub udp_needs_udp_path: bool,
    pub dial: Dial,
    pub ip_tunnel: bool,
    pub logs_in_on_start: bool,
    pub entry: Hop,
    pub exit: Hop,
}

/// Keep endpoint placement with the emitted config. Never log the payload.
pub(crate) enum Native {
    Outbound(Value),
    Endpoint(Value),
}

pub(crate) struct ExitContext {
    pub effective_udp: bool,
}

pub(crate) trait Driver: Sync {
    fn name(&self) -> &'static str;
    fn schemes(&self) -> &'static [&'static str];
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError>;
    fn export(&self, profile: &Profile) -> String;
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError>;
    fn facts(&self, profile: &Profile) -> Facts;
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError>;
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str>;
    fn behind_entry(&self, config: &mut Value, context: ExitContext);
}

// Names only until the tolerant reader ships and the real payloads are specified.
// No serde tags, accepted schemes, engine selection or fallback driver.
pub(crate) enum Reserved {
    Aether,
    Dnstt,
}

// Inject the table so this contract compiles without dummy drivers.
pub(crate) struct Registry {
    pub vless: &'static dyn Driver,
    pub vmess: &'static dyn Driver,
    pub trojan: &'static dyn Driver,
    pub shadowsocks: &'static dyn Driver,
    pub hysteria2: &'static dyn Driver,
    pub hysteria: &'static dyn Driver,
    pub tuic: &'static dyn Driver,
    pub wireguard: &'static dyn Driver,
    pub ssh: &'static dyn Driver,
    pub anytls: &'static dyn Driver,
    pub shadowtls: &'static dyn Driver,
    pub naive: &'static dyn Driver,
    pub socks: &'static dyn Driver,
    pub http: &'static dyn Driver,
    pub tor: &'static dyn Driver,
    pub psiphon: &'static dyn Driver,
    pub amneziawg: &'static dyn Driver,
    pub openconnect: &'static dyn Driver,
    pub openvpn: &'static dyn Driver,
    pub ikev2: &'static dyn Driver,
}

impl Registry {
    pub fn driver(&self, protocol: &Protocol) -> &'static dyn Driver {
        match protocol {
            Protocol::Vless { .. } => self.vless,
            Protocol::Vmess { .. } => self.vmess,
            Protocol::Trojan { .. } => self.trojan,
            Protocol::Shadowsocks { .. } => self.shadowsocks,
            Protocol::Hysteria2 { .. } => self.hysteria2,
            Protocol::Hysteria { .. } => self.hysteria,
            Protocol::Tuic { .. } => self.tuic,
            Protocol::WireGuard { .. } => self.wireguard,
            Protocol::Ssh { .. } => self.ssh,
            Protocol::AnyTls { .. } => self.anytls,
            Protocol::ShadowTls { .. } => self.shadowtls,
            Protocol::Naive { .. } => self.naive,
            Protocol::Socks { .. } => self.socks,
            Protocol::Http { .. } => self.http,
            Protocol::Tor { .. } => self.tor,
            Protocol::Psiphon { .. } => self.psiphon,
            Protocol::AmneziaWg { .. } => self.amneziawg,
            Protocol::OpenConnect { .. } => self.openconnect,
            Protocol::OpenVpn { .. } => self.openvpn,
            Protocol::IkeV2 { .. } => self.ikev2,
        }
    }
}
