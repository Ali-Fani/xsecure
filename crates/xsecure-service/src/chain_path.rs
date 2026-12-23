// SPDX-License-Identifier: GPL-2.0-or-later

//! Path diagnostics for a running engine. The public IP requests always use its private inbound.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use xsecure_core::SidecarEndpoint;
use xsecure_ipquality::ProxyUrl;
use xsecure_ipquality::probes::{HygieneProber, LiveProber};

use crate::ipc_server::resolve_with_timeout;
use crate::supervisor::lock_or_recover;

#[derive(Clone, Default)]
pub(crate) struct PathInfo {
    pub in_ip: Option<String>,
    pub out_ip: Option<String>,
    pub out_country: Option<String>,
}

struct CachedProbe {
    pid: u32,
    info: Arc<Mutex<PathInfo>>,
}

pub(crate) struct PathProbe {
    endpoint: SidecarEndpoint,
    current: Mutex<Option<CachedProbe>>,
}

impl PathProbe {
    pub fn new(endpoint: SidecarEndpoint) -> Self {
        Self { endpoint, current: Mutex::new(None) }
    }

    pub fn reset(&self) {
        *lock_or_recover(&self.current) = None;
    }

    pub fn read(&self, pid: u32, first_host: &str) -> PathInfo {
        let mut current = lock_or_recover(&self.current);
        if let Some(cached) = current.as_ref()
            && cached.pid == pid
        {
            return lock_or_recover(&cached.info).clone();
        }
        let initial = PathInfo {
            in_ip: first_host.parse::<IpAddr>().ok().map(|ip| ip.to_string()),
            ..PathInfo::default()
        };
        let cache = Arc::new(Mutex::new(initial.clone()));
        *current = Some(CachedProbe { pid, info: cache.clone() });
        let host = first_host.to_string();
        let endpoint = self.endpoint.clone();
        let _ = std::thread::Builder::new().name("chain-path".into()).spawn(move || {
            if let Ok(addr) = resolve_with_timeout(&host, 0, Duration::from_secs(2)) {
                lock_or_recover(&cache).in_ip = Some(addr.ip().to_string());
            }
            if let (Some(user), Some(password)) = (endpoint.username, endpoint.password) {
                let url = format!("socks5h://{user}:{password}@127.0.0.1:{}", endpoint.port);
                if let (Ok(proxy), Ok(runtime)) = (
                    url.parse::<ProxyUrl>(),
                    tokio::runtime::Builder::new_current_thread().enable_all().build(),
                ) {
                    let info = runtime.block_on(LiveProber.exit_info(&proxy, Duration::from_secs(5)));
                    let mut current = lock_or_recover(&cache);
                    current.out_ip = info.primary().map(|ip| ip.to_string());
                    current.out_country = info.country;
                }
            }
        });
        initial
    }
}
