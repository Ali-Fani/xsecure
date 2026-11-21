// SPDX-License-Identifier: GPL-2.0-or-later

//! Psiphon ConsoleClient JSON config builder.

use serde_json::{Map, Value, json};

use super::{SidecarConfigError, SidecarFiles, require_non_empty};
use crate::profile::{Profile, Protocol};

const DEFAULT_HEX_ID: &str = "0000000000000000";

fn valid_region(r: &str) -> bool {
    r.len() == 2 && r.bytes().all(|b| b.is_ascii_uppercase())
}

/// Build `psiphon.json` for Psiphon ConsoleClient (`LocalSocksProxyPort`).
pub fn build_psiphon_config(
    profile: &Profile,
    socks_port: u16,
    data_dir: &str,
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

    let sponsor = sponsor_id.as_deref().filter(|s| !s.is_empty()).unwrap_or(DEFAULT_HEX_ID);
    let propagation = propagation_channel_id.as_deref().filter(|s| !s.is_empty()).unwrap_or(DEFAULT_HEX_ID);
    cfg.insert("SponsorId".into(), json!(sponsor));
    cfg.insert("PropagationChannelId".into(), json!(propagation));

    if let Some(r) = region.as_deref().filter(|r| !r.is_empty()) {
        if !valid_region(r) {
            return Err(SidecarConfigError::InvalidValue("psiphon region"));
        }
        cfg.insert("EgressRegion".into(), json!(r));
    }

    let bytes = serde_json::to_vec_pretty(&Value::Object(cfg)).expect("valid psiphon json");
    Ok(SidecarFiles { files: vec![("psiphon.json".to_string(), bytes)] })
}
