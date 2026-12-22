// SPDX-License-Identifier: GPL-2.0-or-later

//! Game-related targets reachable through a proxy.
//!
//! Only endpoints that send a reply are listed, because a proxy may report a TCP connect as
//! done before the far end is reached. Valve's relays and Epic's ping hosts answer ICMP only,
//! which SOCKS cannot carry, so for those publishers only account/web services are checked.

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Host;

use super::network::summarize;
use crate::error::{Error, Result};
use crate::net::http::{self, Limits};
use crate::net::{ProxyUrl, Route, UdpRelay, connect};
use crate::types::GameResult;

const UDP_PACKETS: u8 = 6;
/// The beacons allow 3 packets per second per source address.
const UDP_PACE: Duration = Duration::from_millis(350);
const UDP_WAIT: Duration = Duration::from_millis(1500);
const TCP_SAMPLES: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameCheck {
    /// Echo beacon: real round-trip time, jitter and loss.
    UdpEcho { host: &'static str, port: u16 },
    /// Any HTTP status counts as an answer.
    Http { url: &'static str },
    /// Minecraft server-list status request.
    Minecraft { host: &'static str, port: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameTarget {
    pub id: &'static str,
    pub check: GameCheck,
}

const fn udp(id: &'static str, host: &'static str) -> GameTarget {
    GameTarget {
        id,
        check: GameCheck::UdpEcho { host, port: 7770 },
    }
}

const fn web(id: &'static str, url: &'static str) -> GameTarget {
    GameTarget {
        id,
        check: GameCheck::Http { url },
    }
}

pub const GAME_TARGETS: [GameTarget; 9] = [
    udp("aws_eu_central", "gamelift-ping.eu-central-1.api.aws"),
    udp("aws_us_east", "gamelift-ping.us-east-1.api.aws"),
    udp("aws_ap_southeast", "gamelift-ping.ap-southeast-1.api.aws"),
    web("battlenet_us", "http://us.actual.battle.net:1119/"),
    web("battlenet_eu", "http://eu.actual.battle.net:1119/"),
    web("riot", "https://auth.riotgames.com/"),
    web("steam", "https://api.steampowered.com/"),
    web("epic", "https://account-public-service-prod.ol.epicgames.com/"),
    GameTarget {
        id: "minecraft_hypixel",
        check: GameCheck::Minecraft {
            host: "mc.hypixel.net",
            port: 25565,
        },
    },
];

fn result(target: &GameTarget, samples: &[Option<Duration>]) -> GameResult {
    let m = summarize(samples);
    GameResult {
        id: target.id.into(),
        udp: matches!(target.check, GameCheck::UdpEcho { .. }),
        sent: m.attempts,
        received: m.attempts - m.failures,
        median_ms: m.median_ms,
        jitter_ms: m.jitter_ms,
    }
}

fn varint(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        out.push(if value == 0 { byte } else { byte | 0x80 });
        if value == 0 {
            return;
        }
    }
}

async fn minecraft(proxy: &ProxyUrl, host: &str, port: u16) -> Result<Duration> {
    let started = Instant::now();
    let mut stream = connect(Route::Proxy(proxy), &Host::Domain(host), port).await?;
    // Handshake (protocol 767, next state 1 = status) followed by the status request.
    let mut body = vec![0];
    varint(&mut body, 767);
    varint(&mut body, host.len() as u32);
    body.extend_from_slice(host.as_bytes());
    body.extend_from_slice(&port.to_be_bytes());
    body.push(1);
    let mut packet = Vec::new();
    varint(&mut packet, body.len() as u32);
    packet.extend_from_slice(&body);
    packet.extend_from_slice(&[1, 0]);
    stream.write_all(&packet).await?;
    stream.read_u8().await?;
    Ok(started.elapsed())
}

async fn once(proxy: &ProxyUrl, check: GameCheck, timeout: Duration) -> Option<Duration> {
    match check {
        GameCheck::Http { url } => {
            let limits = Limits { timeout, max_body: 0 };
            http::get(proxy, url, None, limits).await.ok().map(|r| r.ttfb)
        }
        GameCheck::Minecraft { host, port } => tokio::time::timeout(timeout, minecraft(proxy, host, port))
            .await
            .ok()
            .and_then(Result::ok),
        GameCheck::UdpEcho { .. } => None,
    }
}

/// `None` when this kind of proxy cannot carry the check at all.
pub(super) async fn run(proxy: &ProxyUrl, target: &GameTarget, timeout: Duration) -> Option<GameResult> {
    let mut samples = Vec::new();
    if let GameCheck::UdpEcho { host, port } = target.check {
        let relay = match tokio::time::timeout(timeout, UdpRelay::open(proxy, host, port)).await {
            Ok(Ok(relay)) => Some(relay),
            Ok(Err(Error::Unsupported(_))) => return None,
            // A server or engine that refuses UDP is a result, not a gap.
            _ => None,
        };
        for seq in 0..UDP_PACKETS {
            let Some(relay) = &relay else {
                samples.push(None);
                continue;
            };
            if seq > 0 {
                tokio::time::sleep(UDP_PACE).await;
            }
            let payload = [b'x', b's', b'q', seq];
            let started = Instant::now();
            let answered = relay.send(&payload).await.is_ok()
                && matches!(
                    tokio::time::timeout(UDP_WAIT, relay.recv_echo(&payload)).await,
                    Ok(Ok(()))
                );
            samples.push(answered.then(|| started.elapsed()));
        }
    } else {
        for _ in 0..TCP_SAMPLES {
            samples.push(once(proxy, target.check, timeout).await);
        }
    }
    Some(result(target, &samples))
}
