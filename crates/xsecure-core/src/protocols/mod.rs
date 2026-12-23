// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure protocol contracts. The registry stays private until the parallel ports agree.

use crate::links::validate_edit;
use crate::singbox::{outbound, sidecar_direct_hosts, xray_transport_needs_udp};
use crate::{
    BuildError, EngineKind, LinkError, Profile, Protocol, SidecarKind, parse_link, to_link,
};
use serde_json::{Map, Value, json};

mod ikev2;
mod openconnect;
mod openvpn;
mod psiphon;
mod quic;
mod shadowsocks;
mod simple;
mod tls_proxies;
mod tor;
mod v2ray;
mod wireguard;

#[cfg(test)]
mod edge_tests;
#[cfg(test)]
mod tests;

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

static REGISTRY: Registry = Registry {
    vless: &v2ray::VLESS,
    vmess: &v2ray::VMESS,
    trojan: &v2ray::TROJAN,
    shadowsocks: &shadowsocks::SHADOWSOCKS,
    anytls: &tls_proxies::ANYTLS,
    shadowtls: &tls_proxies::SHADOWTLS,
    wireguard: &wireguard::WIREGUARD,
    amneziawg: &wireguard::AMNEZIAWG,
    openvpn: &openvpn::OPENVPN,
    openconnect: &openconnect::OPENCONNECT,
    ikev2: &ikev2::IKEV2,
    hysteria2: &quic::HYSTERIA2,
    hysteria: &quic::HYSTERIA,
    tuic: &quic::TUIC,
    ssh: &simple::SSH,
    naive: &simple::NAIVE,
    socks: &simple::SOCKS,
    http: &simple::HTTP,
    tor: &tor::TOR,
    psiphon: &psiphon::PSIPHON,
};

static ALL: &[&dyn Driver] = &[
    &v2ray::VLESS,
    &v2ray::VMESS,
    &v2ray::TROJAN,
    &shadowsocks::SHADOWSOCKS,
    &tls_proxies::ANYTLS,
    &tls_proxies::SHADOWTLS,
    &wireguard::WIREGUARD,
    &wireguard::AMNEZIAWG,
    &openvpn::OPENVPN,
    &openconnect::OPENCONNECT,
    &ikev2::IKEV2,
    &quic::HYSTERIA2,
    &quic::HYSTERIA,
    &quic::TUIC,
    &simple::SSH,
    &simple::NAIVE,
    &simple::SOCKS,
    &simple::HTTP,
    &tor::TOR,
    &psiphon::PSIPHON,
];

pub(crate) fn driver(protocol: &Protocol) -> &'static dyn Driver {
    REGISTRY.driver(protocol)
}

pub(crate) fn by_scheme(lower: &str) -> Option<&'static dyn Driver> {
    ALL.iter()
        .copied()
        .find(|driver| driver.schemes().contains(&lower))
}

fn check_edit_fields(profile: &Profile) -> Result<&str, LinkError> {
    let name = profile.name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(LinkError::BadValue("name"));
    }
    if profile
        .server
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(LinkError::BadValue("server"));
    }
    Ok(name)
}

/// Strict edit check for every protocol except OpenVPN: the profile must survive its own link.
fn check_round_trip(driver: &dyn Driver, profile: &Profile) -> Result<Profile, LinkError> {
    check_edit_fields(profile)?;
    let link = driver.export(profile);
    let full = link.trim();
    let (scheme, rest) = full
        .split_once("://")
        .ok_or(LinkError::BadValue("server settings"))?;
    let scheme = scheme.to_ascii_lowercase();
    let parsed = driver.parse(LinkInput {
        scheme: &scheme,
        full,
        rest,
    })?;
    if parsed != *profile {
        return Err(LinkError::BadValue("server settings"));
    }
    Ok(profile.clone())
}

/// Every `native` starts here: an empty server is reported before any other build error.
fn require_server(profile: &Profile) -> Result<(), BuildError> {
    if profile.server.is_empty() {
        return Err(BuildError::Empty("profile server"));
    }
    Ok(())
}

/// Fields common to all sing-box outbounds. Endpoints have another shape and only use
/// [`require_server`].
fn native_outbound(
    profile: &Profile,
    tag: &str,
    kind: &str,
) -> Result<Map<String, Value>, BuildError> {
    require_server(profile)?;
    let mut out = Map::new();
    out.insert("type".into(), json!(kind));
    out.insert("tag".into(), json!(tag));
    out.insert("server".into(), json!(profile.server));
    out.insert("server_port".into(), json!(profile.port));
    Ok(out)
}

/// Upstream hosts of a protocol that only dials `profile.server`.
fn server_hosts<'a>(profile: &'a Profile, native: Option<&Native>) -> Vec<&'a str> {
    if native.is_none() && profile.server.is_empty() {
        return Vec::new();
    }
    vec![profile.server.as_str()]
}

/// A driver was called with another protocol's profile. Unreachable through [`driver`];
/// never include the profile in the message.
#[cold]
fn mismatch(name: &'static str) -> ! {
    unreachable!("{name} driver received another protocol")
}

struct Legacy {
    name: &'static str,
    schemes: &'static [&'static str],
}

impl Driver for Legacy {
    fn name(&self) -> &'static str {
        self.name
    }

    fn schemes(&self) -> &'static [&'static str] {
        self.schemes
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        parse_link(input.full)
    }

    fn export(&self, profile: &Profile) -> String {
        to_link(profile)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        validate_edit(profile)
    }

    fn facts(&self, profile: &Profile) -> Facts {
        let engine = profile.engine();
        let entry = match engine {
            EngineKind::KernelTunnel => {
                Hop::Disabled("Chaining through a Windows IKEv2 connection is unavailable")
            }
            EngineKind::Sidecar(SidecarKind::Tor) => {
                Hop::Disabled("Tor cannot be used in a two-hop connection")
            }
            EngineKind::Sidecar(SidecarKind::Psiphon) => {
                Hop::Disabled("Psiphon cannot be used in a two-hop connection")
            }
            EngineKind::Sidecar(SidecarKind::AmneziaWg) => {
                Hop::Disabled("AmneziaWG cannot be used in a two-hop connection")
            }
            EngineKind::Sidecar(SidecarKind::Xray) => Hop::XrayBridge,
            EngineKind::SingBox if matches!(profile.protocol, Protocol::ShadowTls { .. }) => {
                Hop::Disabled("ShadowTLS cannot be used in a two-hop connection")
            }
            EngineKind::SingBox => Hop::Native,
        };
        let exit = if engine == EngineKind::KernelTunnel {
            Hop::Disabled("Windows dials IKEv2 itself; it cannot be a chained exit")
        } else {
            entry
        };
        let dial = match exit {
            Hop::Disabled(_) => Dial::Stream,
            Hop::XrayBridge if xray_transport_needs_udp(profile) => Dial::NeedsUdp,
            Hop::XrayBridge => Dial::Stream,
            Hop::Native
                if matches!(
                    profile.protocol,
                    Protocol::Hysteria { .. }
                        | Protocol::Hysteria2 { .. }
                        | Protocol::Tuic { .. }
                        | Protocol::WireGuard { .. }
                ) =>
            {
                Dial::NeedsUdp
            }
            Hop::Native => Dial::InspectNative,
        };
        Facts {
            engine,
            udp: profile.supports_udp(),
            udp_needs_udp_path: matches!(
                profile.protocol,
                Protocol::Socks { .. } | Protocol::Shadowsocks { mux: false, .. }
            ),
            dial,
            ip_tunnel: matches!(
                profile.protocol,
                Protocol::WireGuard { .. }
                    | Protocol::OpenVpn { .. }
                    | Protocol::OpenConnect { .. }
            ),
            logs_in_on_start: profile.logs_in_on_start(),
            entry,
            exit,
        }
    }

    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        Ok(match outbound::build_tagged(profile, tag)? {
            outbound::Proxy::Outbound(value) => Native::Outbound(value),
            outbound::Proxy::Endpoint(value) => Native::Endpoint(value),
        })
    }

    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        let value = match native {
            Some(Native::Outbound(value) | Native::Endpoint(value)) => value,
            None => return sidecar_direct_hosts(profile),
        };
        if !matches!(profile.protocol, Protocol::OpenVpn { .. }) {
            return vec![profile.server.as_str()];
        }
        value["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|remote| remote["server"].as_str())
            .collect()
    }

    fn behind_entry(&self, config: &mut Value, context: ExitContext) {
        match self.name {
            "openconnect" => config["no_udp"] = json!(true),
            "socks" | "shadowsocks" if !context.effective_udp => config["network"] = json!("tcp"),
            _ => {}
        }
    }
}
