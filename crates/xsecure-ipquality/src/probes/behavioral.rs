// SPDX-License-Identifier: GPL-2.0-or-later

//! Does the exit IP get blocked or challenged by real sites?

use std::time::Duration;

use super::{BehavioralProber, LiveProber};
use crate::net::ProxyUrl;
use crate::net::http::{self, Limits, Response};
use crate::profiles::{ProbeKind, ProbeSpec};
use crate::types::{ProbeOutcome, Verdict};

const MAX_BODY: usize = 1536 * 1024;
const CHALLENGE_MARKERS: &[&str] = &["challenge-platform", "cf-chl", "cf-turnstile", "<title>Just a moment"];

/// Turn a response into a verdict. Pure, so every rule is testable.
pub fn classify(spec: &ProbeSpec, response: &Response) -> (Verdict, Option<String>) {
    let status = response.status;
    let body = String::from_utf8_lossy(&response.body);
    let note = |v: Verdict, d: &str| (v, Some(d.to_string()));

    if response
        .header("cf-mitigated")
        .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
    {
        return note(Verdict::Challenged, "cf-mitigated: challenge");
    }
    if matches!(status, 403 | 503) && CHALLENGE_MARKERS.iter().any(|m| body.contains(m))
        || status == 200 && body.contains("<title>Just a moment")
    {
        return note(Verdict::Challenged, "challenge page");
    }
    if spec.kind == ProbeKind::GoogleSearch
        && (300..400).contains(&status)
        && response.header("location").is_some_and(|l| l.contains("/sorry"))
    {
        return note(Verdict::Blocked, "redirected to /sorry");
    }
    let rules = &spec.rules;
    if let Some(marker) = rules.body_blocked_markers.iter().find(|m| body.contains(m.as_str())) {
        return note(Verdict::Blocked, &format!("body contains '{marker}'"));
    }
    if rules.blocked_status.contains(&status) {
        return note(Verdict::Blocked, &format!("HTTP {status}"));
    }
    if !rules.expect_status.contains(&status) {
        return note(Verdict::Failed, &format!("unexpected HTTP {status}"));
    }
    match &rules.body_must_contain {
        Some(needle) if !body.contains(needle.as_str()) => note(Verdict::Blocked, "required content missing"),
        _ => (Verdict::Pass, None),
    }
}

impl BehavioralProber for LiveProber {
    async fn probe(&self, proxy: &ProxyUrl, spec: &ProbeSpec, timeout: Duration) -> ProbeOutcome {
        let limits = Limits {
            timeout,
            max_body: MAX_BODY,
        };
        let (verdict, status, detail) = match http::get(proxy, &spec.url, None, limits).await {
            Ok(r) => {
                let (verdict, detail) = classify(spec, &r);
                (verdict, Some(r.status), detail)
            }
            Err(e) => (Verdict::Failed, None, Some(e.to_string())),
        };
        ProbeOutcome {
            id: spec.id.clone(),
            verdict,
            status,
            detail,
        }
    }
}
