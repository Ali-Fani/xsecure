// SPDX-License-Identifier: GPL-2.0-or-later

//! Server IP quality and use-case scoring, measured through the local engine inbound.
//!
//! No reputation APIs and no API keys. Probe targets are resolved by the proxy, never on
//! this host. The only direct traffic is [`refresh_offline_dbs`], which the caller invokes.
//!
//! ```no_run
//! # async fn demo() -> xsecure_ipquality::Result<()> {
//! use xsecure_ipquality::{EvaluateOptions, Evaluator, UseCaseProfile};
//!
//! let evaluator = Evaluator::new(std::path::Path::new("data"));
//! let report = evaluator
//!     .evaluate_server("socks5h://127.0.0.1:2080", &UseCaseProfile::balanced(), &EvaluateOptions::default())
//!     .await?;
//! let gaming = xsecure_ipquality::rescore_with_profile(&report.raw_metrics, &UseCaseProfile::gaming_realtime());
//! # let _ = gaming; Ok(())
//! # }
//! ```

mod cache;
mod error;
mod evaluator;
pub mod net;
pub mod offline_db;
pub mod probes;
pub mod profiles;
pub mod scorer;
pub mod types;

pub use cache::TtlCache;
pub use error::{Error, Result};
pub use evaluator::{CancelToken, EvaluateOptions, Evaluator, ServerTarget};
pub use net::ProxyUrl;
pub use offline_db::{
    CidrTable, OfflineDb, OfflineInfo, OfflineIpLookup, RefreshReport, classify_ip, needs_refresh,
    refresh_offline_dbs, refresh_offline_dbs_via,
};
pub use probes::{
    BehavioralProber, ExitInfo, GAME_TARGETS, GameCheck, GameTarget, HygieneProber, LiveProber, NetworkProber,
    PtrLookup,
};
pub use profiles::{ProbeSpec, UseCaseProfile, builtin_probes};
pub use scorer::rescore_with_profile;
pub use types::{
    CategoryScores, GameResult, IpQualityReport, IpType, NetworkMetrics, ProbeOutcome, PtrClass, RawMetrics, Tier, Verdict,
};
