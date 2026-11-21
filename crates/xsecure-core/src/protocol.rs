// SPDX-License-Identifier: GPL-2.0-or-later

use serde::{Deserialize, Serialize};

/// Tunnel engine kind; see ADR 0006 (`docs/adr/0006-interface-tunnels.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolKind {
    SingBox,
    Sidecar,
    KernelTunnel,
}

/// Specific SOCKS sidecar engine behind sing-box; see ADR 0002.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SidecarKind {
    Xray,
    Tor,
    Psiphon,
    AmneziaWg,
    OpenConnect,
}

/// Concrete engine selection for a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineKind {
    SingBox,
    Sidecar(SidecarKind),
    KernelTunnel,
}

impl From<EngineKind> for ProtocolKind {
    fn from(engine: EngineKind) -> Self {
        match engine {
            EngineKind::SingBox => Self::SingBox,
            EngineKind::Sidecar(_) => Self::Sidecar,
            EngineKind::KernelTunnel => Self::KernelTunnel,
        }
    }
}
