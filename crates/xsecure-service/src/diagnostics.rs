// SPDX-License-Identifier: GPL-2.0-or-later

//! What the machine's networking looks like while a kernel VPN is up, written to the service log.
//! A full tunnel can cut off whoever is debugging it, so the record has to be read afterwards.
//! Logs addresses, routes and probe results only: never credentials or traffic contents.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::{log_info, netif, routes};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Records the adapters and routes now, then probes the network shortly after and again later.
pub fn watch_kernel_tunnel(luid: u64) {
    std::thread::spawn(move || {
        for (label, wait) in [("just connected", 2), ("after 20 s", 18)] {
            std::thread::sleep(Duration::from_secs(wait));
            if netif::if_index_from_luid(luid).is_none() {
                return;
            }
            snapshot(label, luid);
        }
    });
}

fn snapshot(label: &str, luid: u64) {
    let if_index = netif::if_index_from_luid(luid).unwrap_or(0);
    let (sent, received) = netif::interface_bytes(luid).unwrap_or((0, 0));
    log_info!("diag [{label}]: tunnel ifindex {if_index}, {sent} bytes sent, {received} received");
    for line in netif::describe_adapters() {
        log_info!("diag [{label}]: adapter {line}");
    }
    for line in routes::describe_wide_routes() {
        log_info!("diag [{label}]: route {line}");
    }
    log_info!("diag [{label}]: dns lookup {}", timed(|| {
        let addrs: Vec<_> = ("example.com", 80).to_socket_addrs()?.map(|a| a.ip().to_string()).collect();
        Ok(addrs.join(" "))
    }));
    log_info!("diag [{label}]: tcp 1.1.1.1:443 {}", connect("1.1.1.1:443"));
    log_info!("diag [{label}]: tcp ipv6 {}", connect("[2606:4700:4700::1111]:443"));
    // A response spanning several packets shows an MTU problem that a bare handshake would not.
    log_info!("diag [{label}]: http example.com {}", timed(|| {
        let addr = ("example.com", 80)
            .to_socket_addrs()?
            .find(SocketAddr::is_ipv4)
            .ok_or_else(|| std::io::Error::other("no IPv4 address"))?;
        let mut s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
        s.set_read_timeout(Some(TIMEOUT))?;
        s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")?;
        let mut body = Vec::new();
        s.take(64 * 1024).read_to_end(&mut body)?;
        Ok(format!("{} bytes", body.len()))
    }));
}

fn connect(addr: &str) -> String {
    timed(|| {
        let addr: SocketAddr = addr.parse().map_err(std::io::Error::other)?;
        let s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
        Ok(format!("from {}", s.local_addr()?.ip()))
    })
}

fn timed(f: impl FnOnce() -> std::io::Result<String>) -> String {
    let start = Instant::now();
    match f() {
        Ok(v) => format!("ok in {} ms: {v}", start.elapsed().as_millis()),
        Err(e) => format!("FAILED after {} ms: {e}", start.elapsed().as_millis()),
    }
}
