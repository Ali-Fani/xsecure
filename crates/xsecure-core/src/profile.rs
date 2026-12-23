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

/// AmneziaWG interface/obfuscation parameters (`[Interface]` `DNS` and `Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1`..`H4`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AmneziaWgParams {
    #[serde(default)]
    pub jc: Option<u16>,
    #[serde(default)]
    pub jmin: Option<u16>,
    #[serde(default)]
    pub jmax: Option<u16>,
    #[serde(default)]
    pub s1: Option<u16>,
    #[serde(default)]
    pub s2: Option<u16>,
    #[serde(default)]
    pub h1: Option<u32>,
    #[serde(default)]
    pub h2: Option<u32>,
    #[serde(default)]
    pub h3: Option<u32>,
    #[serde(default)]
    pub h4: Option<u32>,
    /// DNS servers from the `.conf` `DNS` line, as IP address strings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
}

impl AmneziaWgParams {
    /// Returns `true` when no AmneziaWG obfuscation parameters are set.
    pub fn is_empty(&self) -> bool {
        self.jc.is_none()
            && self.jmin.is_none()
            && self.jmax.is_none()
            && self.s1.is_none()
            && self.s2.is_none()
            && self.h1.is_none()
            && self.h2.is_none()
            && self.h3.is_none()
            && self.h4.is_none()
    }
}

/// OpenConnect `--protocol` backend selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenConnectProto {
    #[default]
    AnyConnect,
    GlobalProtect,
    Fortinet,
    Pulse,
    Nc,
    F5,
    Array,
}

impl OpenConnectProto {
    /// Lowercase protocol name expected by OpenConnect (`--protocol=<name>` / `protocol=<name>`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AnyConnect => "anyconnect",
            Self::GlobalProtect => "gp",
            Self::Fortinet => "fortinet",
            Self::Pulse => "pulse",
            Self::Nc => "nc",
            Self::F5 => "f5",
            Self::Array => "array",
        }
    }
}

/// OpenVPN transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenVpnProto {
    #[default]
    Udp,
    Tcp,
}

impl OpenVpnProto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

impl std::fmt::Display for OpenVpnProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// IKEv2 / IPsec authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IkeV2AuthMethod {
    #[default]
    EapMschapv2,
    Mschapv2,
    Psk,
    Certificate,
}

impl IkeV2AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EapMschapv2 => "eap-mschapv2",
            Self::Mschapv2 => "mschapv2",
            Self::Psk => "psk",
            Self::Certificate => "certificate",
        }
    }
}

impl std::fmt::Display for IkeV2AuthMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for IkeV2AuthMethod {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "eap" | "eap-mschapv2" | "eap_mschapv2" => Ok(Self::EapMschapv2),
            "mschapv2" | "mschap" => Ok(Self::Mschapv2),
            "psk" | "presharedkey" | "pre-shared-key" => Ok(Self::Psk),
            "cert" | "certificate" => Ok(Self::Certificate),
            _ => Err("unknown ikev2 auth method"),
        }
    }
}

fn default_true() -> bool {
    true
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<String>,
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
    AmneziaWg {
        private_key: String,
        peer_public_key: String,
        pre_shared_key: Option<String>,
        local_addresses: Vec<String>,
        mtu: Option<u16>,
        #[serde(default)]
        awg: AmneziaWgParams,
    },
    OpenConnect {
        #[serde(default)]
        protocol: OpenConnectProto,
        username: Option<String>,
        password: Option<String>,
        authgroup: Option<String>,
        servercert: Option<String>,
    },
    OpenVpn {
        #[serde(default)]
        proto: OpenVpnProto,
        ovpn_config: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default = "default_true")]
        prefer_dco: bool,
    },
    IkeV2 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert_pem: Option<String>,
        #[serde(default)]
        auth_method: IkeV2AuthMethod,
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
    Xhttp {
        path: String,
        host: Option<String>,
        mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extra: Option<serde_json::Value>,
    },
}

impl Profile {
    /// Concrete engine that runs this profile (ADR 0002 / 0006).
    pub fn engine(&self) -> EngineKind {
        match &self.protocol {
            Protocol::Vless { transport, fragment, encryption, .. }
                if matches!(transport, Transport::Xhttp { .. })
                    || fragment.is_some()
                    || encryption.as_deref().is_some_and(|e| !e.is_empty() && !e.eq_ignore_ascii_case("none")) =>
            {
                EngineKind::Sidecar(SidecarKind::Xray)
            }
            Protocol::Vmess { transport, fragment, .. } | Protocol::Trojan { transport, fragment, .. }
                if matches!(transport, Transport::Xhttp { .. }) || fragment.is_some() =>
            {
                EngineKind::Sidecar(SidecarKind::Xray)
            }
            Protocol::Tor { .. } => EngineKind::Sidecar(SidecarKind::Tor),
            Protocol::Psiphon { .. } => EngineKind::Sidecar(SidecarKind::Psiphon),
            Protocol::AmneziaWg { .. } => EngineKind::Sidecar(SidecarKind::AmneziaWg),
            Protocol::IkeV2 { .. } => EngineKind::KernelTunnel,
            _ => EngineKind::SingBox,
        }
    }

    /// Which engine kind runs this profile (ADR 0002 / 0006).
    pub fn kind(&self) -> ProtocolKind {
        self.engine().into()
    }

    /// Whether this profile's underlying transport/sidecar supports UDP forwarding.
    pub fn supports_udp(&self) -> bool {
        !matches!(
            &self.protocol,
            Protocol::Tor { .. } | Protocol::Psiphon { .. } | Protocol::Http { .. }
                | Protocol::Ssh { .. } | Protocol::ShadowTls { .. }
        )
    }

    /// Whether starting an engine with this profile logs in to the server straight away. Such
    /// profiles must stay out of server groups, or every one of them would connect at once.
    pub fn logs_in_on_start(&self) -> bool {
        matches!(self.protocol, Protocol::OpenVpn { .. } | Protocol::OpenConnect { .. })
    }

    /// Lowercase engine identifier used by logs and supervisor.
    pub fn engine_name(&self) -> &'static str {
        match self.engine() {
            EngineKind::SingBox => "sing-box",
            EngineKind::Sidecar(SidecarKind::Xray) => "xray",
            EngineKind::Sidecar(SidecarKind::Tor) => "tor",
            EngineKind::Sidecar(SidecarKind::Psiphon) => "psiphon",
            EngineKind::Sidecar(SidecarKind::AmneziaWg) => "xsecure-awg",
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
            Protocol::AmneziaWg { .. } => "amneziawg",
            Protocol::OpenConnect { .. } => "openconnect",
            Protocol::OpenVpn { .. } => "openvpn",
            Protocol::IkeV2 { .. } => "ikev2",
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
                encryption: None,
                security: Security::None,
                transport,
                mux: false,
                fragment,
            },
        }
    }

    #[test]
    fn kind_and_engine_by_protocol() {
        let x = Transport::Xhttp { path: "/".into(), host: None, mode: None, extra: None };
        let frag = TlsFragment { packets: "tlshello".into(), length: "100-200".into(), interval: "10-20".into() };
        assert_eq!(vless(x, None).kind(), ProtocolKind::Sidecar);
        assert_eq!(vless(Transport::Tcp, Some(frag)).engine(), EngineKind::Sidecar(SidecarKind::Xray));
        let mut enc_vless = vless(Transport::Tcp, None);
        if let Protocol::Vless { ref mut encryption, .. } = enc_vless.protocol {
            *encryption = Some("mlkem768x25519plus.native.0rtt.abc".into());
        }
        assert_eq!(enc_vless.engine(), EngineKind::Sidecar(SidecarKind::Xray));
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

        let awg = Profile {
            name: "a".into(),
            server: "1.2.3.4".into(),
            port: 51820,
            protocol: Protocol::AmneziaWg {
                private_key: "priv".into(),
                peer_public_key: "pub".into(),
                pre_shared_key: None,
                local_addresses: vec!["10.0.0.2/32".into()],
                mtu: None,
                awg: AmneziaWgParams { jc: Some(4), ..Default::default() },
            },
        };
        assert_eq!(awg.engine(), EngineKind::Sidecar(SidecarKind::AmneziaWg));
        assert_eq!(awg.kind(), ProtocolKind::Sidecar);
        assert_eq!(awg.engine_name(), "xsecure-awg");
        assert_eq!(awg.protocol_name(), "amneziawg");
        assert!(awg.supports_udp());
        assert!(AmneziaWgParams::default().is_empty());

        let oc = Profile {
            name: "oc".into(),
            server: "vpn.example.com".into(),
            port: 443,
            protocol: Protocol::OpenConnect {
                protocol: OpenConnectProto::GlobalProtect,
                username: Some("alice".into()),
                password: None,
                authgroup: None,
                servercert: None,
            },
        };
        assert_eq!(oc.engine(), EngineKind::SingBox);
        assert_eq!(oc.kind(), ProtocolKind::SingBox);
        assert_eq!(oc.engine_name(), "sing-box");
        assert_eq!(oc.protocol_name(), "openconnect");
        assert!(oc.supports_udp());

        let ovpn = Profile {
            name: "ovpn".into(),
            server: "ovpn.example.com".into(),
            port: 1194,
            protocol: Protocol::OpenVpn {
                proto: OpenVpnProto::Udp,
                ovpn_config: "client\ndev tun".into(),
                username: Some("user".into()),
                password: Some("pass".into()),
                prefer_dco: true,
            },
        };
        assert_eq!(ovpn.engine(), EngineKind::SingBox);
        assert_eq!(ovpn.kind(), ProtocolKind::SingBox);
        assert_eq!(ovpn.engine_name(), "sing-box");
        assert_eq!(ovpn.protocol_name(), "openvpn");
        assert!(ovpn.supports_udp());

        let ovpn_tcp = Profile {
            name: "ovpn-tcp".into(),
            server: "ovpn.example.com".into(),
            port: 443,
            protocol: Protocol::OpenVpn {
                proto: OpenVpnProto::Tcp,
                ovpn_config: "client\ndev tun".into(),
                username: None,
                password: None,
                prefer_dco: false,
            },
        };
        assert!(ovpn_tcp.supports_udp());

        let ike = Profile {
            name: "ike".into(),
            server: "ike.example.com".into(),
            port: 500,
            protocol: Protocol::IkeV2 {
                username: Some("user".into()),
                password: Some("pass".into()),
                remote_id: Some("server.id".into()),
                ca_cert_pem: None,
                auth_method: IkeV2AuthMethod::EapMschapv2,
            },
        };
        assert_eq!(ike.engine(), EngineKind::KernelTunnel);
        assert_eq!(ike.kind(), ProtocolKind::KernelTunnel);
        assert_eq!(ike.engine_name(), "kernel-tunnel");
        assert_eq!(ike.protocol_name(), "ikev2");
        assert!(ike.supports_udp());
    }

    #[test]
    fn old_json_without_fragment_deserializes() {
        let old = r#"{"name":"n","server":"h","port":443,"protocol":{"Vless":{"uuid":"u","flow":null,"security":"None","transport":"Tcp"}}}"#;
        let p: Profile = serde_json::from_str(old).unwrap();
        assert_eq!(p.engine(), EngineKind::SingBox);
    }
}
