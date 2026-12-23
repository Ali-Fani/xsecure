// SPDX-License-Identifier: GPL-2.0-or-later

//! WireGuard `.conf` INI parser (`[Interface]` + `[Peer]`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{LinkError, Res, default_name, host_port, list, non_empty, require};
use crate::profile::{AmneziaWgParams, Profile, Protocol};

enum Section {
    None,
    Interface,
    Peer,
    Other,
}

fn parse_u16(val: &str, what: &'static str) -> Res<u16> {
    val.parse::<u16>().map_err(|_| LinkError::BadValue(what))
}

fn parse_u32(val: &str, what: &'static str) -> Res<u32> {
    val.parse::<u32>().map_err(|_| LinkError::BadValue(what))
}

/// The `N` bytes of a base64 WireGuard key or reserved field.
pub fn decode_wireguard_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    STANDARD.decode(text.trim()).ok()?.try_into().ok()
}

pub fn encode_wireguard_bytes(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Parse a WireGuard or AmneziaWG `.conf` file into a `Profile`.
pub fn parse_wireguard_conf(text: &str, fallback_name: &str) -> Res<Profile> {
    let (mut private_key, mut mtu, mut local_addresses) = (None::<String>, None::<u16>, Vec::new());
    let (mut peer_public_key, mut pre_shared_key, mut endpoint, mut reserved) =
        (None::<String>, None::<String>, None::<String>, None::<[u8; 3]>);
    let mut keepalive = None::<u16>;
    let mut awg = AmneziaWgParams::default();
    let mut section = Section::None;
    let mut seen_interface = false;
    let mut seen_peer = false;

    for raw in text.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "interface" => {
                    seen_interface = true;
                    Section::Interface
                }
                "peer" => {
                    if seen_peer {
                        // Ignore additional peers beyond the first.
                        Section::Other
                    } else {
                        seen_peer = true;
                        Section::Peer
                    }
                }
                _ => Section::Other,
            };
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => private_key = Some(val.to_string()),
                "address" => local_addresses.extend(list(Some(val))),
                "mtu" => {
                    mtu = Some(parse_u16(val, "mtu")?);
                }
                "dns" => awg.dns.extend(list(Some(val))),
                "jc" => awg.jc = Some(parse_u16(val, "jc")?),
                "jmin" => awg.jmin = Some(parse_u16(val, "jmin")?),
                "jmax" => awg.jmax = Some(parse_u16(val, "jmax")?),
                "s1" => awg.s1 = Some(parse_u16(val, "s1")?),
                "s2" => awg.s2 = Some(parse_u16(val, "s2")?),
                "h1" => awg.h1 = Some(parse_u32(val, "h1")?),
                "h2" => awg.h2 = Some(parse_u32(val, "h2")?),
                "h3" => awg.h3 = Some(parse_u32(val, "h3")?),
                "h4" => awg.h4 = Some(parse_u32(val, "h4")?),
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => peer_public_key = Some(val.to_string()),
                "presharedkey" => pre_shared_key = non_empty(Some(val.to_string())),
                "endpoint" => endpoint = Some(val.to_string()),
                // `off` and 0 both mean none.
                "persistentkeepalive" => keepalive = val.parse().ok().filter(|k| *k > 0),
                "reserved" => {
                    let b: Vec<u8> = val
                        .split(',')
                        .map(|x| x.trim().parse())
                        .collect::<Result<_, _>>()
                        .map_err(|_| LinkError::BadValue("reserved"))?;
                    reserved = Some(<[u8; 3]>::try_from(b).map_err(|_| LinkError::BadValue("reserved"))?);
                }
                _ => {}
            },
            Section::None | Section::Other => {}
        }
    }

    if !seen_interface {
        return Err(LinkError::Missing("[Interface]"));
    }
    if !seen_peer {
        return Err(LinkError::Missing("[Peer]"));
    }
    if let (Some(jmin), Some(jmax)) = (awg.jmin, awg.jmax)
        && jmin > jmax
    {
        return Err(LinkError::BadValue("jmin > jmax"));
    }
    let private_key = require(private_key.unwrap_or_default(), "private key")?;
    let peer_public_key = require(peer_public_key.unwrap_or_default(), "peer public key")?;
    let ep = endpoint.ok_or(LinkError::Missing("endpoint"))?;
    let (server, port) = host_port(&ep)?;
    let name = non_empty(Some(fallback_name.trim().to_string())).unwrap_or_else(|| default_name(&server, port));
    let protocol = if awg.is_empty() {
        Protocol::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
            keepalive,
        }
    } else {
        Protocol::AmneziaWg {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            awg,
        }
    };
    Ok(Profile { name, server, port, protocol })
}
