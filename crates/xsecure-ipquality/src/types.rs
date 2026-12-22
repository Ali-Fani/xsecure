// SPDX-License-Identifier: GPL-2.0-or-later

//! Wire-ready report types. Everything here round-trips through serde.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpType {
    Residential,
    Business,
    Datacenter,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    S,
    A,
    B,
    C,
}

impl Tier {
    pub fn from_score(score: u8) -> Self {
        match score {
            85.. => Self::S,
            70..=84 => Self::A,
            50..=69 => Self::B,
            _ => Self::C,
        }
    }
}

/// Classification of the exit IP's reverse-DNS name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PtrClass {
    Residential,
    Datacenter,
    /// A name exists but matches neither pattern set.
    Other,
    /// The resolver answered that there is no PTR record.
    Missing,
    /// The lookup did not complete.
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Challenged,
    Blocked,
    /// Inconclusive (network error or unexpected answer). Never scored.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub id: String,
    pub verdict: Verdict,
    pub status: Option<u16>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub attempts: u32,
    pub failures: u32,
    pub median_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    /// Median absolute deviation of the successful latencies.
    pub jitter_ms: Option<f64>,
    /// `failures / attempts`, `0.0..=1.0`.
    pub failure_rate: f64,
    /// `None` when no throughput probe ran or it failed.
    pub throughput_mbps: Option<f64>,
    pub throughput_attempted: bool,
    /// Game targets, in registry order. Empty when not measured.
    #[serde(default)]
    pub games: Vec<GameResult>,
    #[serde(default)]
    pub games_attempted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GameResult {
    pub id: String,
    /// True for UDP echo beacons, whose numbers are a real ping.
    pub udp: bool,
    pub sent: u32,
    pub received: u32,
    pub median_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}

/// Everything measured about one server, independent of any profile.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RawMetrics {
    pub server_id: Option<String>,
    /// Unix seconds.
    pub collected_at: u64,
    pub egress_ipv4: Option<Ipv4Addr>,
    pub egress_ipv6: Option<Ipv6Addr>,
    /// `loc=` reported by the trace endpoint.
    pub trace_country: Option<String>,
    /// Country from the local `.mmdb`.
    pub db_country: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub ip_type: IpType,
    pub ptr_record: Option<String>,
    pub ptr_class: PtrClass,
    /// Names of the blocklists containing the exit IP. `None` when no list was loaded.
    pub blocklist_hits: Option<Vec<String>>,
    pub behavioral: Vec<ProbeOutcome>,
    pub network: Option<NetworkMetrics>,
    pub warnings: Vec<String>,
}

/// Per-category sub-scores (`0..=100`). `None` means no data; weights are re-normalized.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CategoryScores {
    pub behavioral: Option<f64>,
    pub network: Option<f64>,
    pub ip_profile: Option<f64>,
    pub hygiene: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpQualityReport {
    pub server_id: Option<String>,
    pub egress_ipv4: Option<Ipv4Addr>,
    pub egress_ipv6: Option<Ipv6Addr>,
    pub country_code: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub ip_type: IpType,
    pub ptr_record: Option<String>,
    pub category_scores: CategoryScores,
    pub applied_caps: Vec<String>,
    pub final_score: u8,
    pub tier: Tier,
    pub profile_used: String,
    pub raw_metrics: RawMetrics,
    /// Unix seconds.
    pub evaluated_at: u64,
    pub warnings: Vec<String>,
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
