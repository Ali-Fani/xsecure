// SPDX-License-Identifier: GPL-2.0-or-later

use serde::{Deserialize, Serialize};

use crate::protocol::ProtocolKind;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: Protocol,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Protocol {
    Vless {
        uuid: String,
        flow: Option<String>,
        security: Security,
        transport: Transport,
        #[serde(default)]
        mux: bool,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        cipher: String,
        security: Security,
        transport: Transport,
        #[serde(default)]
        mux: bool,
    },
    Trojan {
        password: String,
        security: Security,
        transport: Transport,
        #[serde(default)]
        mux: bool,
    },
    Shadowsocks {
        method: String,
        password: String,
        plugin: Option<String>,
        plugin_opts: Option<String>,
        #[serde(default)]
        mux: bool,
    },
    Hysteria2 {
        password: String,
        sni: Option<String>,
        insecure: bool,
        obfs_password: Option<String>,
    },
    Hysteria {
        auth: Option<String>,
        up_mbps: u32,
        down_mbps: u32,
        obfs: Option<String>,
        sni: Option<String>,
        alpn: Vec<String>,
        insecure: bool,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: Option<String>,
        alpn: Vec<String>,
        sni: Option<String>,
        insecure: bool,
    },
    WireGuard {
        private_key: String,
        peer_public_key: String,
        pre_shared_key: Option<String>,
        local_addresses: Vec<String>,
        mtu: Option<u16>,
        reserved: Option<[u8; 3]>,
    },
    Ssh {
        user: String,
        password: Option<String>,
        private_key: Option<String>,
    },
    AnyTls {
        password: String,
        security: Security,
    },
    ShadowTls {
        version: u8,
        password: Option<String>,
        security: Security,
    },
    Naive {
        username: Option<String>,
        password: Option<String>,
        quic: bool,
        sni: Option<String>,
        insecure: bool,
    },
    Socks {
        username: Option<String>,
        password: Option<String>,
    },
    Http {
        username: Option<String>,
        password: Option<String>,
        tls: Security,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Security {
    None,
    Tls {
        sni: Option<String>,
        alpn: Vec<String>,
        fingerprint: Option<String>,
        insecure: bool,
    },
    Reality {
        sni: Option<String>,
        public_key: String,
        short_id: Option<String>,
        fingerprint: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Transport {
    Tcp,
    Ws { path: String, host: Option<String> },
    Grpc { service_name: String },
    H2 { path: String, host: Option<String> },
    HttpUpgrade { path: String, host: Option<String> },
    Quic,
    Xhttp { path: String, host: Option<String>, mode: Option<String> },
}

impl Profile {
    /// Which engine runs this profile (ADR 0002 / 0006): xhttp needs xray, the rest sing-box.
    pub fn kind(&self) -> ProtocolKind {
        match &self.protocol {
            Protocol::Vless { transport, .. }
            | Protocol::Vmess { transport, .. }
            | Protocol::Trojan { transport, .. }
                if matches!(transport, Transport::Xhttp { .. }) =>
            {
                ProtocolKind::Sidecar
            }
            _ => ProtocolKind::SingBox,
        }
    }

    /// Lowercase protocol identifier used in IPC summaries and UI display.
    pub fn protocol_name(&self) -> &'static str {
        match &self.protocol {
            Protocol::Vless { .. } => "vless",
            Protocol::Vmess { .. } => "vmess",
            Protocol::Trojan { .. } => "trojan",
            Protocol::Shadowsocks { .. } => "shadowsocks",
            Protocol::Hysteria2 { .. } => "hysteria2",
            Protocol::Hysteria { .. } => "hysteria",
            Protocol::Tuic { .. } => "tuic",
            Protocol::WireGuard { .. } => "wireguard",
            Protocol::Ssh { .. } => "ssh",
            Protocol::AnyTls { .. } => "anytls",
            Protocol::ShadowTls { .. } => "shadowtls",
            Protocol::Naive { .. } => "naive",
            Protocol::Socks { .. } => "socks",
            Protocol::Http { .. } => "http",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vless(transport: Transport) -> Profile {
        Profile {
            name: "n".into(),
            server: "h".into(),
            port: 443,
            protocol: Protocol::Vless {
                uuid: "u".into(),
                flow: None,
                security: Security::None,
                transport,
                mux: false,
            },
        }
    }

    #[test]
    fn kind_by_transport() {
        let x = Transport::Xhttp { path: "/".into(), host: None, mode: None };
        assert_eq!(vless(x).kind(), ProtocolKind::Sidecar);
        assert_eq!(vless(Transport::Tcp).kind(), ProtocolKind::SingBox);
        assert_eq!(vless(Transport::Quic).kind(), ProtocolKind::SingBox);
        let ss = Profile {
            name: "n".into(),
            server: "h".into(),
            port: 1,
            protocol: Protocol::Shadowsocks {
                method: "m".into(),
                password: "p".into(),
                plugin: None,
                plugin_opts: None,
                mux: false,
            },
        };
        assert_eq!(ss.kind(), ProtocolKind::SingBox);
        assert_eq!(ss.protocol_name(), "shadowsocks");
    }
}
