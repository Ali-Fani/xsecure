// SPDX-License-Identifier: GPL-2.0-or-later

//! Use-case profiles: what to probe and how to weigh it.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CategoryWeights {
    pub behavioral: f64,
    pub network: f64,
    pub ip_profile: f64,
    pub hygiene: f64,
}

/// A value scoring 100 at or below `best`, 0 at or above `worst`, linear between.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Curve {
    pub best: f64,
    pub worst: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NetworkThresholds {
    pub median_ms: Curve,
    pub p95_ms: Curve,
    pub jitter_ms: Curve,
    /// Failure rate that scores 0.
    pub max_failure_rate: f64,
    /// Throughput that scores 100 (only used when `throughput` is enabled).
    pub target_mbps: f64,
    /// UDP ping to the nearest game region (only used when `games` is enabled).
    #[serde(default = "default_game_ping")]
    pub game_ping_ms: Curve,
}

fn default_game_ping() -> Curve {
    Curve {
        best: 60.0,
        worst: 300.0,
    }
}

/// A response rule for a data-driven behavioral probe.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeRules {
    /// Statuses that count as a pass.
    pub expect_status: Vec<u16>,
    pub blocked_status: Vec<u16>,
    /// A passing response must contain this.
    pub body_must_contain: Option<String>,
    /// Any of these in the body means blocked.
    pub body_blocked_markers: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// Status/body rules (plus Cloudflare challenge detection).
    #[default]
    Rules,
    /// Additionally treats a redirect to `/sorry` as a hard block.
    GoogleSearch,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub id: String,
    pub url: String,
    #[serde(default = "one")]
    pub weight: f64,
    #[serde(default)]
    pub kind: ProbeKind,
    #[serde(default)]
    pub rules: ProbeRules,
}

fn one() -> f64 {
    1.0
}

pub const PROBE_GOOGLE: &str = "google_search";
pub const PROBE_CLOUDFLARE: &str = "cloudflare_challenge";
pub const PROBE_YOUTUBE: &str = "youtube";
pub const PROBE_NETFLIX: &str = "netflix";
pub const PROBE_OPENAI: &str = "openai";
pub const PROBE_REDDIT: &str = "reddit";

/// The built-in probe registry.
pub fn builtin_probes() -> Vec<ProbeSpec> {
    let spec = |id: &str, url: &str, weight: f64, expect: &[u16], blocked: &[u16], markers: &[&str]| ProbeSpec {
        id: id.into(),
        url: url.into(),
        weight,
        kind: ProbeKind::Rules,
        rules: ProbeRules {
            expect_status: expect.to_vec(),
            blocked_status: blocked.to_vec(),
            body_must_contain: None,
            body_blocked_markers: markers.iter().map(|m| (*m).to_string()).collect(),
        },
    };
    let mut google = spec(
        PROBE_GOOGLE,
        "https://www.google.com/search?q=weather&hl=en",
        3.0,
        &[200, 301, 302],
        &[403, 429],
        &["detected unusual traffic"],
    );
    google.kind = ProbeKind::GoogleSearch;
    // The "not available" wording is also embedded in pages that do offer Premium, so require
    // the offer text instead of looking for a refusal.
    let mut youtube = spec(
        PROBE_YOUTUBE,
        "https://www.youtube.com/premium?hl=en",
        1.0,
        &[200],
        &[403, 429, 451],
        &[],
    );
    youtube.rules.body_must_contain = Some("ad-free".into());
    vec![
        google,
        spec(PROBE_CLOUDFLARE, "https://www.perplexity.ai/", 3.0, &[200, 301, 302, 307, 308], &[403, 429], &[]),
        youtube,
        spec(PROBE_NETFLIX, "https://www.netflix.com/title/70143836", 1.0, &[200, 301, 302], &[403, 404, 451], &[]),
        spec(
            PROBE_OPENAI,
            "https://api.openai.com/compliance/cookie_requirements",
            1.0,
            &[200, 401],
            &[403, 451],
            &["unsupported_country"],
        ),
        spec(PROBE_REDDIT, "https://www.reddit.com/", 1.0, &[200, 301, 302], &[403, 429, 451], &[]),
    ]
}

/// What makes a node fail a hard disqualifier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CapTrigger {
    BlocklistHit,
    /// The named probe returned `Blocked`.
    ProbeBlocked { probe: String },
    /// The named probe returned `Blocked` or `Challenged`.
    ProbeNotPassed { probe: String },
    FailureRateAbove { rate: f64 },
    /// Every UDP beacon was tried and none answered.
    UdpBlocked,
    DatacenterIp,
    GeoMismatch,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapRule {
    pub trigger: CapTrigger,
    pub max_score: u8,
}

fn default_caps() -> Vec<CapRule> {
    vec![
        CapRule {
            trigger: CapTrigger::BlocklistHit,
            max_score: 40,
        },
        CapRule {
            trigger: CapTrigger::ProbeBlocked {
                probe: PROBE_GOOGLE.into(),
            },
            max_score: 40,
        },
        CapRule {
            trigger: CapTrigger::FailureRateAbove { rate: 0.10 },
            max_score: 45,
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UseCaseProfile {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub weights: CategoryWeights,
    /// Built-in probe ids to score.
    pub probes: Vec<String>,
    #[serde(default)]
    pub custom_probes: Vec<ProbeSpec>,
    #[serde(default)]
    pub throughput: bool,
    /// Score the game targets as part of the network category.
    #[serde(default)]
    pub games: bool,
    pub thresholds: NetworkThresholds,
    /// Probe score (`0..=100`) for a CAPTCHA / JS challenge.
    pub challenge_score: f64,
    /// `ip_profile` score for a datacenter exit.
    pub datacenter_score: f64,
    #[serde(default = "default_caps")]
    pub caps: Vec<CapRule>,
}

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn thresholds(median: (f64, f64), p95: (f64, f64), jitter: (f64, f64), max_failure_rate: f64) -> NetworkThresholds {
    NetworkThresholds {
        median_ms: Curve {
            best: median.0,
            worst: median.1,
        },
        p95_ms: Curve {
            best: p95.0,
            worst: p95.1,
        },
        jitter_ms: Curve {
            best: jitter.0,
            worst: jitter.1,
        },
        max_failure_rate,
        target_mbps: 25.0,
        game_ping_ms: default_game_ping(),
    }
}

impl UseCaseProfile {
    /// Daily driver.
    pub fn balanced() -> Self {
        Self {
            name: "Balanced".into(),
            description: "Daily driver".into(),
            weights: CategoryWeights {
                behavioral: 0.40,
                network: 0.30,
                ip_profile: 0.20,
                hygiene: 0.10,
            },
            probes: ids(&[PROBE_GOOGLE, PROBE_CLOUDFLARE, PROBE_YOUTUBE, PROBE_REDDIT]),
            custom_probes: Vec::new(),
            throughput: false,
            games: false,
            thresholds: thresholds((250.0, 2000.0), (500.0, 4000.0), (30.0, 400.0), 0.25),
            challenge_score: 35.0,
            datacenter_score: 50.0,
            caps: default_caps(),
        }
    }

    /// AI tools, banking, logins.
    pub fn sensitive_accounts() -> Self {
        let mut caps = default_caps();
        caps.push(CapRule {
            trigger: CapTrigger::DatacenterIp,
            max_score: 69,
        });
        caps.push(CapRule {
            trigger: CapTrigger::GeoMismatch,
            max_score: 60,
        });
        Self {
            name: "SensitiveAccounts".into(),
            description: "AI tools, banking and logins".into(),
            weights: CategoryWeights {
                behavioral: 0.45,
                network: 0.10,
                ip_profile: 0.35,
                hygiene: 0.10,
            },
            probes: ids(&[PROBE_GOOGLE, PROBE_CLOUDFLARE, PROBE_OPENAI]),
            custom_probes: Vec::new(),
            throughput: false,
            games: false,
            thresholds: thresholds((300.0, 2500.0), (600.0, 5000.0), (50.0, 500.0), 0.25),
            challenge_score: 10.0,
            datacenter_score: 20.0,
            caps,
        }
    }

    /// Media and unlocks.
    pub fn streaming() -> Self {
        Self {
            name: "Streaming".into(),
            description: "Media playback and unlocks".into(),
            weights: CategoryWeights {
                behavioral: 0.45,
                network: 0.35,
                ip_profile: 0.05,
                hygiene: 0.15,
            },
            probes: ids(&[PROBE_GOOGLE, PROBE_YOUTUBE, PROBE_NETFLIX]),
            custom_probes: Vec::new(),
            throughput: true,
            games: false,
            thresholds: thresholds((250.0, 1800.0), (500.0, 3500.0), (40.0, 400.0), 0.20),
            challenge_score: 35.0,
            datacenter_score: 40.0,
            caps: default_caps(),
        }
    }

    /// Low latency and voice.
    pub fn gaming_realtime() -> Self {
        let mut caps = default_caps();
        caps.push(CapRule {
            trigger: CapTrigger::UdpBlocked,
            max_score: 60,
        });
        Self {
            name: "GamingRealtime".into(),
            description: "Low latency gaming and voice".into(),
            weights: CategoryWeights {
                behavioral: 0.15,
                network: 0.65,
                ip_profile: 0.10,
                hygiene: 0.10,
            },
            probes: ids(&[PROBE_GOOGLE, PROBE_CLOUDFLARE]),
            custom_probes: Vec::new(),
            throughput: false,
            games: true,
            thresholds: thresholds((150.0, 700.0), (220.0, 1000.0), (8.0, 100.0), 0.08),
            challenge_score: 35.0,
            datacenter_score: 70.0,
            caps,
        }
    }

    /// The four shipped presets.
    pub fn presets() -> Vec<Self> {
        vec![
            Self::balanced(),
            Self::sensitive_accounts(),
            Self::streaming(),
            Self::gaming_realtime(),
        ]
    }

    /// The probes this profile scores: known built-ins plus custom ones.
    pub fn probe_specs(&self) -> Vec<ProbeSpec> {
        let mut out: Vec<ProbeSpec> = builtin_probes()
            .into_iter()
            .filter(|p| self.probes.contains(&p.id))
            .collect();
        out.extend(self.custom_probes.iter().cloned());
        out
    }

    pub fn from_json(json: &str) -> Result<Self> {
        let p: Self = serde_json::from_str(json).map_err(|e| Error::InvalidProfile(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|e| Error::InvalidProfile(e.to_string()))
    }

    pub fn validate(&self) -> Result<()> {
        let fail = |m: String| Err(Error::InvalidProfile(m));
        let w = self.weights;
        let all = [w.behavioral, w.network, w.ip_profile, w.hygiene];
        if all.iter().any(|v| !v.is_finite() || *v < 0.0) {
            return fail("weights must be finite and non-negative".into());
        }
        let sum: f64 = all.iter().sum();
        if (sum - 1.0).abs() > 1e-6 {
            return fail(format!("weights must sum to 1.0, got {sum}"));
        }
        let t = self.thresholds;
        for (name, c) in [("median_ms", t.median_ms), ("p95_ms", t.p95_ms), ("jitter_ms", t.jitter_ms), ("game_ping_ms", t.game_ping_ms)] {
            if !(c.best.is_finite() && c.worst.is_finite() && c.best >= 0.0 && c.best < c.worst) {
                return fail(format!("{name}: need 0 <= best < worst"));
            }
        }
        if !(t.max_failure_rate > 0.0 && t.max_failure_rate <= 1.0) {
            return fail("max_failure_rate must be in (0, 1]".into());
        }
        if !(t.target_mbps.is_finite() && t.target_mbps > 0.0) {
            return fail("target_mbps must be positive".into());
        }
        for s in [self.challenge_score, self.datacenter_score] {
            if !(0.0..=100.0).contains(&s) {
                return fail("challenge_score and datacenter_score must be in 0..=100".into());
            }
        }
        if self.caps.iter().any(|c| c.max_score > 100) {
            return fail("cap max_score must be <= 100".into());
        }
        let builtins = builtin_probes();
        if let Some(id) = self.probes.iter().find(|id| !builtins.iter().any(|p| &p.id == *id)) {
            return fail(format!("unknown probe '{id}'"));
        }
        for p in &self.custom_probes {
            if builtins.iter().any(|b| b.id == p.id) {
                return fail(format!("custom probe '{}' reuses a built-in id", p.id));
            }
            if !(p.weight.is_finite() && p.weight > 0.0) {
                return fail(format!("probe '{}' needs a positive weight", p.id));
            }
            match url::Url::parse(&p.url) {
                Ok(u) if matches!(u.scheme(), "http" | "https") => {}
                _ => return fail(format!("probe '{}' needs an http(s) url", p.id)),
            }
        }
        Ok(())
    }
}
