// SPDX-License-Identifier: GPL-2.0-or-later

use serde::{Deserialize, Serialize};

use crate::protocol::{EngineKind, ProtocolKind, SidecarKind};

/// TLS ClientHello fragmentation settings (Xray-core `fragment` outbound).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsFragment {
    pub packets: String,
    pub length: String,
    pub interval: String,
}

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
        #[serde(default)]
        fragment: Option<TlsFragment>,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        cipher: String,
        security: Security,
        transport: Transport,
        #[serde(default)]
        mux: bool,
        #[serde(default)]
        fragment: Option<TlsFragment>,
    },
    Trojan {
        password: String,
        security: Security,
        transport: Transport,
        #[serde(default)]
        mux: bool,
        #[serde(default)]
        fragment: Option<TlsFragment>,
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
    Tor {
        #[serde(default)]
        bridges: Vec<String>,
        #[serde(default)]
        transport: Option<String>,
    },
    Psiphon {
        #[serde(default)]
        region: Option<String>,
        #[serde(default)]
        sponsor_id: Option<String>,
        #[serde(default)]
        propagation_channel_id: Option<String>,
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
    /// Concrete engine that runs this profile (ADR 0002 / 0006).
    pub fn engine(&self) -> EngineKind {
        match &self.protocol {
            Protocol::Vless { transport, fragment, .. }
            | Protocol::Vmess { transport, fragment, .. }
            | Protocol::Trojan { transport, fragment, .. }
                if matches!(transport, Transport::Xhttp { .. }) || fragment.is_some() =>
            {
                EngineKind::Sidecar(SidecarKind::Xray)
            }
            Protocol::Tor { .. } => EngineKind::Sidecar(SidecarKind::Tor),
            Protocol::Psiphon { .. } => EngineKind::Sidecar(SidecarKind::Psiphon),
            _ => EngineKind::SingBox,
        }
    }

    /// Which engine kind runs this profile (ADR 0002 / 0006).
    pub fn kind(&self) -> ProtocolKind {
        self.engine().into()
    }

    /// Whether this profile's underlying transport/sidecar supports UDP forwarding.
    pub fn supports_udp(&self) -> bool {
        !matches!(self.protocol, Protocol::Tor { .. } | Protocol::Psiphon { .. })
    }

    /// Lowercase engine identifier used by logs and supervisor.
    pub fn engine_name(&self) -> &'static str {
        match self.engine() {
            EngineKind::SingBox => "sing-box",
            EngineKind::Sidecar(SidecarKind::Xray) => "xray",
            EngineKind::Sidecar(SidecarKind::Tor) => "tor",
            EngineKind::Sidecar(SidecarKind::Psiphon) => "psiphon",
            EngineKind::KernelTunnel => "kernel-tunnel",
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
            Protocol::Tor { .. } => "tor",
            Protocol::Psiphon { .. } => "psiphon",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vless(transport: Transport, fragment: Option<TlsFragment>) -> Profile {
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
                fragment,
            },
        }
    }

    #[test]
    fn kind_and_engine_by_protocol() {
        let x = Transport::Xhttp { path: "/".into(), host: None, mode: None };
        let frag = TlsFragment { packets: "tlshello".into(), length: "100-200".into(), interval: "10-20".into() };
        assert_eq!(vless(x, None).kind(), ProtocolKind::Sidecar);
        assert_eq!(vless(Transport::Tcp, Some(frag)).engine(), EngineKind::Sidecar(SidecarKind::Xray));
        assert_eq!(vless(Transport::Tcp, None).kind(), ProtocolKind::SingBox);
        assert_eq!(vless(Transport::Quic, None).kind(), ProtocolKind::SingBox);
        assert!(vless(Transport::Tcp, None).supports_udp());

        let tor = Profile {
            name: "t".into(),
            server: "tor.local".into(),
            port: 9050,
            protocol: Protocol::Tor { bridges: vec![], transport: None },
        };
        assert_eq!(tor.engine(), EngineKind::Sidecar(SidecarKind::Tor));
        assert_eq!(tor.kind(), ProtocolKind::Sidecar);
        assert_eq!(tor.engine_name(), "tor");
        assert_eq!(tor.protocol_name(), "tor");
        assert!(!tor.supports_udp());

        let psiphon = Profile {
            name: "p".into(),
            server: "psiphon.local".into(),
            port: 1080,
            protocol: Protocol::Psiphon { region: Some("DE".into()), sponsor_id: None, propagation_channel_id: None },
        };
        assert_eq!(psiphon.engine(), EngineKind::Sidecar(SidecarKind::Psiphon));
        assert_eq!(psiphon.kind(), ProtocolKind::Sidecar);
        assert_eq!(psiphon.engine_name(), "psiphon");
        assert_eq!(psiphon.protocol_name(), "psiphon");
        assert!(!psiphon.supports_udp());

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
        assert_eq!(ss.engine_name(), "sing-box");
        assert_eq!(ss.protocol_name(), "shadowsocks");
    }

    #[test]
    fn old_json_without_fragment_deserializes() {
        let old = r#"{"name":"n","server":"h","port":443,"protocol":{"Vless":{"uuid":"u","flow":null,"security":"None","transport":"Tcp"}}}"#;
        let p: Profile = serde_json::from_str(old).unwrap();
        assert_eq!(p.engine(), EngineKind::SingBox);
    }
}
