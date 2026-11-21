// SPDX-License-Identifier: GPL-2.0-or-later

//! WireGuard `.conf` INI parser (`[Interface]` + `[Peer]`).

use super::{LinkError, Res, default_name, host_port, list, non_empty, require};
use crate::profile::{Profile, Protocol};

enum Section {
    None,
    Interface,
    Peer,
    Other,
}

/// Parse a WireGuard `.conf` file into a `Profile`.
pub fn parse_wireguard_conf(text: &str, fallback_name: &str) -> Res<Profile> {
    let (mut private_key, mut mtu, mut local_addresses) = (None::<String>, None::<u16>, Vec::new());
    let (mut peer_public_key, mut pre_shared_key, mut endpoint, mut reserved) =
        (None::<String>, None::<String>, None::<String>, None::<[u8; 3]>);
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
                    mtu = Some(val.parse::<u16>().map_err(|_| LinkError::BadValue("mtu"))?);
                }
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => peer_public_key = Some(val.to_string()),
                "presharedkey" => pre_shared_key = non_empty(Some(val.to_string())),
                "endpoint" => endpoint = Some(val.to_string()),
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
    let private_key = require(private_key.unwrap_or_default(), "private key")?;
    let peer_public_key = require(peer_public_key.unwrap_or_default(), "peer public key")?;
    let ep = endpoint.ok_or(LinkError::Missing("endpoint"))?;
    let (server, port) = host_port(&ep)?;
    let name = non_empty(Some(fallback_name.trim().to_string())).unwrap_or_else(|| default_name(&server, port));
    Ok(Profile {
        name,
        server,
        port,
        protocol: Protocol::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
        },
    })
}
