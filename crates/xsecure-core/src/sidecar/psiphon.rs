// SPDX-License-Identifier: GPL-2.0-or-later

//! Psiphon ConsoleClient JSON config builder.

use serde_json::{Map, Value, json};

use super::{SidecarConfigError, SidecarFiles, require_non_empty};
use crate::profile::{Profile, Protocol};

/// Keys copied from the operator-supplied network file. Everything else in it is ignored, so the
/// file cannot move the local ports or data directory.
const NETWORK_KEYS: &[&str] = &[
    "PropagationChannelId",
    "SponsorId",
    "RemoteServerListURLs",
    "ObfuscatedServerListRootURLs",
    "RemoteServerListSignaturePublicKey",
    "ServerEntrySignaturePublicKey",
    "TargetServerEntry",
];

fn valid_region(r: &str) -> bool {
    r.len() == 2 && r.bytes().all(|b| b.is_ascii_uppercase())
}

/// Build `psiphon.json` for Psiphon ConsoleClient (`LocalSocksProxyPort`).
///
/// `network_json` holds the Psiphon network values (`NETWORK_KEYS`). tunnel-core has no built-in
/// discovery: without a server list URL or a server entry it waits forever.
pub fn build_psiphon_config(
    profile: &Profile,
    socks_port: u16,
    data_dir: &str,
    network_json: &[u8],
) -> Result<SidecarFiles, SidecarConfigError> {
    let Protocol::Psiphon { region, sponsor_id, propagation_channel_id } = &profile.protocol else {
        return Err(SidecarConfigError::WrongEngine);
    };
    if socks_port == 0 {
        return Err(SidecarConfigError::InvalidValue("socks_port"));
    }
    require_non_empty(data_dir, "data_dir")?;

    let mut cfg = Map::new();
    cfg.insert("LocalSocksProxyPort".into(), json!(socks_port));
    cfg.insert("DisableLocalHTTPProxy".into(), json!(true));
    cfg.insert("DataRootDirectory".into(), json!(data_dir));
    cfg.insert("EmitDiagnosticNotices".into(), json!(true));
    cfg.insert("DisableRemoteServerListFetcher".into(), json!(false));

    let network: Map<String, Value> =
        serde_json::from_slice(network_json).map_err(|_| SidecarConfigError::InvalidValue("psiphon network file"))?;
    for key in NETWORK_KEYS {
        if let Some(v) = network.get(*key) {
            cfg.insert((*key).into(), v.clone());
        }
    }
    let has = |k: &str| cfg.get(k).is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()) || v.as_array().is_some_and(|a| !a.is_empty()));
    let has_list = (has("RemoteServerListURLs") || has("ObfuscatedServerListRootURLs"))
        && has("RemoteServerListSignaturePublicKey");
    if !has_list && !has("TargetServerEntry") {
        return Err(SidecarConfigError::Empty("psiphon server source"));
    }

    // A profile's own IDs win over the file's.
    for (key, own) in [("SponsorId", sponsor_id), ("PropagationChannelId", propagation_channel_id)] {
        if let Some(id) = own.as_deref().filter(|s| !s.is_empty()) {
            cfg.insert(key.into(), json!(id));
        }
        if !cfg.get(key).and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
            return Err(SidecarConfigError::Empty(key));
        }
    }

    if let Some(r) = region.as_deref().filter(|r| !r.is_empty()) {
        if !valid_region(r) {
            return Err(SidecarConfigError::InvalidValue("psiphon region"));
        }
        cfg.insert("EgressRegion".into(), json!(r));
    }

    let bytes = serde_json::to_vec_pretty(&Value::Object(cfg)).expect("valid psiphon json");
    Ok(SidecarFiles { files: vec![("psiphon.json".to_string(), bytes)] })
}
