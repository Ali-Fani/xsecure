// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Messages of the fixed `providers.*` methods. Each provider owns the types in its own file.
//!
//! `Action` types may carry secrets the user typed, so they never implement `Debug`. `State` types
//! are what clients see: they say that a secret exists, never what it is.

use serde::{Deserialize, Serialize};

pub mod aether;
pub mod vpngate;
pub mod warp;

/// Where servers or identities come from. Protocols and engines are not providers.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId {
    Warp,
    Vpngate,
    Aether,
}

impl ProviderId {
    pub const ALL: [Self; 3] = [Self::Warp, Self::Vpngate, Self::Aether];

    /// The wire name, and the key of the provider's record in the stored state.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warp => "warp",
            Self::Vpngate => "vpngate",
            Self::Aether => "aether",
        }
    }
}

/// Params of `providers.get` and `providers.cancel`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderParams {
    pub provider: ProviderId,
}

/// One item of `providers.list`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSummary {
    pub id: ProviderId,
    /// False while this version only reserves the name; `get` and `run` are then refused.
    pub available: bool,
    pub busy: bool,
}

/// Params of `providers.run`: `{"provider": "warp", "action": ...}`. Changing options is an action
/// too. The reply only says that it started; `providers.get` has the outcome.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "provider", content = "action", rename_all = "snake_case")]
pub enum ProviderAction {
    Warp(warp::Action),
    Vpngate(vpngate::Action),
    Aether(aether::Action),
}

impl ProviderAction {
    pub fn id(&self) -> ProviderId {
        match self {
            Self::Warp(_) => ProviderId::Warp,
            Self::Vpngate(_) => ProviderId::Vpngate,
            Self::Aether(_) => ProviderId::Aether,
        }
    }
}

/// `{"provider": "warp", "state": {...}}`, never with secrets.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "provider", content = "state", rename_all = "snake_case")]
// One is built per `providers.get`, so boxing would buy nothing.
#[allow(clippy::large_enum_variant)]
pub enum ProviderState {
    Warp(warp::State),
    Vpngate(vpngate::State),
    Aether(aether::State),
}

/// Result of `providers.get`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderStatus {
    /// An action is running; ask again until it is false.
    pub busy: bool,
    /// Why the last action failed. Cleared when the next one starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(flatten)]
    pub state: ProviderState,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_shape() {
        for id in ProviderId::ALL {
            assert_eq!(serde_json::to_value(id).unwrap(), id.as_str());
        }
        let status = ProviderStatus {
            busy: true,
            error: None,
            state: ProviderState::Vpngate(vpngate::State::default()),
        };
        let wire = json!({ "busy": true, "provider": "vpngate", "state": { "consented": false, "truncated": false, "relays": [] } });
        assert_eq!(serde_json::to_value(&status).unwrap(), wire);
        assert_eq!(serde_json::from_value::<ProviderStatus>(wire).unwrap(), status);
        let unknown = json!({ "provider": "warp", "action": { "type": "nonsense" } });
        assert!(serde_json::from_value::<ProviderAction>(unknown).is_err());
    }
}
