// SPDX-License-Identifier: GPL-2.0-or-later

use serde::{Deserialize, Serialize};

/// Tunnel engine kind; see ADR 0006 (`docs/adr/0006-interface-tunnels.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolKind {
    SingBox,
    Sidecar,
    KernelTunnel,
}
