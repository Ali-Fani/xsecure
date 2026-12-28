// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure scoring: `RawMetrics` + `UseCaseProfile` -> `IpQualityReport`. No I/O.

use crate::profiles::{CapTrigger, Curve, UseCaseProfile};
use crate::types::{
    CategoryScores, IpQualityReport, IpType, NetworkMetrics, PtrClass, RawMetrics, Tier, Verdict, unix_now,
};

/// Map a measurement onto `0..=100` using a best/worst curve.
pub fn curve_score(value: f64, curve: Curve) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    ((curve.worst - value) / (curve.worst - curve.best) * 100.0).clamp(0.0, 100.0)
}

fn weighted_mean(items: impl IntoIterator<Item = (f64, Option<f64>)>) -> Option<f64> {
    let (mut sum, mut total) = (0.0, 0.0);
    for (w, s) in items {
        if let Some(s) = s
            && w > 0.0
        {
            sum += w * s;
            total += w;
        }
    }
    if total > 0.0 { Some(sum / total) } else { None }
}

fn behavioral(raw: &RawMetrics, profile: &UseCaseProfile, warnings: &mut Vec<String>) -> Option<f64> {
    let items: Vec<(f64, Option<f64>)> = profile
        .probe_specs()
        .into_iter()
        .map(|spec| {
            let score = match raw.behavioral.iter().find(|o| o.id == spec.id) {
                Some(o) => match o.verdict {
                    Verdict::Pass => Some(100.0),
                    Verdict::Challenged => Some(profile.challenge_score),
                    Verdict::Blocked => Some(0.0),
                    Verdict::Failed => {
                        warnings.push(format!("probe '{}' was inconclusive", spec.id));
                        None
                    }
                },
                None => {
                    warnings.push(format!("probe '{}' has no data", spec.id));
                    None
                }
            };
            (spec.weight, score)
        })
        .collect();
    weighted_mean(items)
}

/// UDP beacons that answered at all were tried and none did.
fn udp_blocked(m: &NetworkMetrics) -> bool {
    m.games.iter().any(|g| g.udp) && m.games.iter().filter(|g| g.udp).all(|g| g.received == 0)
}

/// Players join the nearest region, so the best beacon sets latency and jitter.
fn games(m: &NetworkMetrics, profile: &UseCaseProfile) -> Option<f64> {
    let t = profile.thresholds;
    let udp = m.games.iter().any(|g| g.udp).then(|| {
        let nearest = m
            .games
            .iter()
            .filter(|g| g.udp && g.median_ms.is_some())
            .min_by(|a, b| a.median_ms.unwrap_or(f64::MAX).total_cmp(&b.median_ms.unwrap_or(f64::MAX)));
        nearest.map_or(0.0, |g| {
            let loss = 1.0 - f64::from(g.received) / f64::from(g.sent.max(1));
            weighted_mean([
                (0.5, g.median_ms.map(|v| curve_score(v, t.game_ping_ms))),
                (0.25, g.jitter_ms.map(|v| curve_score(v, t.jitter_ms))),
                (0.25, Some(curve_score(loss, Curve { best: 0.0, worst: 0.2 }))),
            ])
            .unwrap_or(0.0)
        })
    });
    let services: Vec<_> = m.games.iter().filter(|g| !g.udp).collect();
    let reachable = (!services.is_empty())
        .then(|| services.iter().filter(|g| g.received > 0).count() as f64 / services.len() as f64 * 100.0);
    weighted_mean([(0.7, udp), (0.3, reachable)])
}

fn network(m: &NetworkMetrics, profile: &UseCaseProfile, warnings: &mut Vec<String>) -> Option<f64> {
    if m.attempts == 0 {
        return None;
    }
    if m.median_ms.is_none() {
        return Some(0.0);
    }
    let t = profile.thresholds;
    let failure = curve_score(
        m.failure_rate,
        Curve {
            best: 0.0,
            worst: t.max_failure_rate,
        },
    );
    let base = weighted_mean([
        (0.40, m.median_ms.map(|v| curve_score(v, t.median_ms))),
        (0.15, m.p95_ms.map(|v| curve_score(v, t.p95_ms))),
        (0.20, m.jitter_ms.map(|v| curve_score(v, t.jitter_ms))),
        (0.25, Some(failure)),
    ])?;
    let base = if !profile.games {
        base
    } else if let Some(score) = games(m, profile) {
        0.6 * base + 0.4 * score
    } else {
        warnings.push("game servers were not measured; scored on web latency only".into());
        base
    };
    if !profile.throughput {
        return Some(base);
    }
    match m.throughput_mbps {
        Some(mbps) => Some(0.8 * base + 0.2 * (mbps / t.target_mbps * 100.0).clamp(0.0, 100.0)),
        None => {
            warnings.push(
                if m.throughput_attempted {
                    "throughput probe failed; scored on latency only"
                } else {
                    "throughput was not measured; scored on latency only"
                }
                .into(),
            );
            Some(base)
        }
    }
}

fn ip_profile(raw: &RawMetrics, profile: &UseCaseProfile) -> Option<f64> {
    match raw.ip_type {
        IpType::Residential => Some(100.0),
        IpType::Business => Some(80.0),
        IpType::Datacenter => Some(profile.datacenter_score),
        IpType::Unknown => None,
    }
}

fn geo_mismatch(raw: &RawMetrics) -> bool {
    matches!((&raw.trace_country, &raw.db_country), (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b))
}

fn listed(raw: &RawMetrics) -> bool {
    raw.blocklist_hits.as_ref().is_some_and(|h| !h.is_empty())
}

fn hygiene(raw: &RawMetrics) -> Option<f64> {
    let geo_known = raw.trace_country.is_some() && raw.db_country.is_some();
    if raw.blocklist_hits.is_none() && !geo_known && raw.ptr_class == PtrClass::Unknown {
        return None;
    }
    if listed(raw) {
        return Some(0.0);
    }
    let mut score: f64 = 100.0;
    if geo_mismatch(raw) {
        score -= 40.0;
    }
    match raw.ptr_class {
        PtrClass::Missing => score -= 25.0,
        PtrClass::Datacenter => score -= 10.0,
        PtrClass::Residential | PtrClass::Other | PtrClass::Unknown => {}
    }
    Some(score.max(0.0))
}

fn cap_reason(trigger: &CapTrigger, raw: &RawMetrics) -> Option<String> {
    let verdict = |probe: &str| raw.behavioral.iter().find(|o| o.id == probe).map(|o| o.verdict);
    match trigger {
        CapTrigger::BlocklistHit => raw
            .blocklist_hits
            .as_ref()
            .filter(|h| !h.is_empty())
            .map(|h| format!("listed on blocklist: {}", h.join(", "))),
        CapTrigger::ProbeBlocked { probe } => {
            (verdict(probe) == Some(Verdict::Blocked)).then(|| format!("'{probe}' hard block"))
        }
        CapTrigger::ProbeNotPassed { probe } => matches!(verdict(probe), Some(Verdict::Blocked | Verdict::Challenged))
            .then(|| format!("'{probe}' blocked or challenged")),
        CapTrigger::FailureRateAbove { rate } => raw
            .network
            .as_ref()
            .filter(|m| m.failure_rate > *rate)
            .map(|m| format!("request failure rate {:.0}%", m.failure_rate * 100.0)),
        CapTrigger::UdpBlocked => raw
            .network
            .as_ref()
            .is_some_and(udp_blocked)
            .then(|| "UDP does not get through".into()),
        CapTrigger::DatacenterIp => (raw.ip_type == IpType::Datacenter).then(|| "datacenter exit IP".into()),
        CapTrigger::GeoMismatch => geo_mismatch(raw).then(|| "GeoIP country mismatch".into()),
    }
}

/// A node with no exit IP and no successful request is dead, whatever else we know.
fn unreachable(raw: &RawMetrics) -> bool {
    raw.egress_ipv4.is_none()
        && raw.egress_ipv6.is_none()
        && raw.network.as_ref().is_none_or(|m| m.median_ms.is_none())
        && raw.behavioral.iter().all(|o| o.verdict == Verdict::Failed)
}

/// Score already-collected metrics under a profile, with no network access.
pub fn rescore_with_profile(raw: &RawMetrics, profile: &UseCaseProfile) -> IpQualityReport {
    let mut warnings = raw.warnings.clone();
    let scores = CategoryScores {
        behavioral: behavioral(raw, profile, &mut warnings),
        network: raw.network.as_ref().and_then(|m| network(m, profile, &mut warnings)),
        ip_profile: ip_profile(raw, profile),
        hygiene: hygiene(raw),
    };
    let w = profile.weights;
    let parts = [
        ("behavioral", w.behavioral, scores.behavioral),
        ("network", w.network, scores.network),
        ("ip_profile", w.ip_profile, scores.ip_profile),
        ("hygiene", w.hygiene, scores.hygiene),
    ];
    for (name, weight, score) in parts {
        if score.is_none() && weight > 0.0 {
            warnings.push(format!("{name} unavailable; remaining weights re-normalized"));
        }
    }
    let total = weighted_mean(parts.map(|(_, w, s)| (w, s))).unwrap_or(0.0);
    let mut final_score = total.round().clamp(0.0, 100.0) as u8;

    let mut applied_caps = Vec::new();
    for rule in &profile.caps {
        if let Some(reason) = cap_reason(&rule.trigger, raw) {
            final_score = final_score.min(rule.max_score);
            applied_caps.push(format!("{reason} (max {})", rule.max_score));
        }
    }
    if unreachable(raw) {
        final_score = 0;
        applied_caps.push("server unreachable (max 0)".into());
    }

    IpQualityReport {
        server_id: raw.server_id.clone(),
        egress_ipv4: raw.egress_ipv4,
        egress_ipv6: raw.egress_ipv6,
        country_code: raw.trace_country.clone().or_else(|| raw.db_country.clone()),
        asn: raw.asn,
        asn_org: raw.asn_org.clone(),
        ip_type: raw.ip_type,
        ptr_record: raw.ptr_record.clone(),
        category_scores: scores,
        applied_caps,
        final_score,
        tier: Tier::from_score(final_score),
        profile_used: profile.name.clone(),
        raw_metrics: raw.clone(),
        evaluated_at: unix_now(),
        warnings,
    }
}
