// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::HashMap;

use serde_json::Value;
use url::Url;

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    require_server,
};
use crate::links::export::{build_hostless_url, push_opt};
use crate::links::{non_empty, pct, validate_clean_field};
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol, SidecarKind};

pub(super) struct Psiphon;
pub(super) static PSIPHON: Psiphon = Psiphon;

fn parse_psiphon_region(raw: &str) -> Result<Option<String>, LinkError> {
    let r = raw.trim();
    if r.is_empty() || r.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    if r.len() == 2 && r.bytes().all(|b| b.is_ascii_uppercase()) {
        Ok(Some(r.to_string()))
    } else {
        Err(LinkError::BadValue("psiphon region"))
    }
}

impl Driver for Psiphon {
    fn name(&self) -> &'static str {
        "psiphon"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["psiphon"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let url = Url::parse(input.full).map_err(|e| LinkError::BadUrl(e.to_string()))?;
        let q: HashMap<String, String> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        let host_region = match url.host_str() {
            None | Some("") | Some("auto") | Some("psiphon.local") => None,
            Some(h) => parse_psiphon_region(h)?,
        };
        let region = match q.get("region").map(String::as_str) {
            Some(r) => parse_psiphon_region(r)?,
            None => host_region,
        };

        let sponsor_id = match q
            .get("sponsor")
            .or_else(|| q.get("sponsor_id"))
            .map(String::as_str)
            .filter(|v| !v.is_empty())
        {
            Some(v) => Some(validate_clean_field(v, "psiphon sponsor")?),
            None => None,
        };
        let propagation_channel_id = match q
            .get("propagation")
            .or_else(|| q.get("propagation_channel_id"))
            .map(String::as_str)
            .filter(|v| !v.is_empty())
        {
            Some(v) => Some(validate_clean_field(v, "psiphon propagation")?),
            None => None,
        };

        let name = non_empty(url.fragment().map(pct)).unwrap_or_else(|| match &region {
            Some(r) => format!("Psiphon ({r})"),
            None => "Psiphon".to_string(),
        });

        Ok(Profile {
            name,
            server: "psiphon.local".to_string(),
            port: 1080,
            protocol: Protocol::Psiphon {
                region,
                sponsor_id,
                propagation_channel_id,
            },
        })
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Psiphon {
            region,
            sponsor_id,
            propagation_channel_id,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        let host = region
            .as_deref()
            .filter(|r| !r.is_empty())
            .unwrap_or("auto");
        push_opt(&mut q, "sponsor", sponsor_id);
        push_opt(&mut q, "propagation", propagation_channel_id);
        build_hostless_url("psiphon", host, profile, &q)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::Sidecar(SidecarKind::Psiphon),
            udp: false,
            udp_needs_udp_path: false,
            dial: Dial::Stream,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Disabled("Psiphon cannot be used in a two-hop connection"),
            exit: Hop::Disabled("Psiphon cannot be used in a two-hop connection"),
        }
    }

    fn native(&self, profile: &Profile, _tag: &str) -> Result<Native, BuildError> {
        let Protocol::Psiphon { .. } = &profile.protocol else {
            mismatch(self.name())
        };
        require_server(profile)?;
        Err(BuildError::NotSingBox)
    }

    fn upstream_hosts<'a>(
        &self,
        _profile: &'a Profile,
        _native: Option<&'a Native>,
    ) -> Vec<&'a str> {
        Vec::new()
    }

    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

#[cfg(test)]
mod tests {
    use super::PSIPHON;
    use crate::protocols::tests::{check_driver, fixtures};
    use crate::protocols::{Driver, LinkInput, driver};
    use crate::{LinkError, Protocol};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = std::collections::BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["psiphon"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn psiphon_region_override_and_sponsor_trimming() {
        let link = "psiphon://DE?region=&sponsor_id=%20s%20";
        let profile = PSIPHON
            .parse(LinkInput {
                scheme: "psiphon",
                full: link,
                rest: "DE?region=&sponsor_id=%20s%20",
            })
            .expect("psiphon link");
        assert_eq!(profile.name, "Psiphon");
        assert_eq!(profile.server, "psiphon.local");
        assert_eq!(profile.port, 1080);
        assert_eq!(
            profile.protocol,
            Protocol::Psiphon {
                region: None,
                sponsor_id: Some("s".into()),
                propagation_channel_id: None,
            }
        );
    }

    #[test]
    fn psiphon_export_auto_validation_and_empty_upstream_hosts() {
        let profile = PSIPHON
            .parse(LinkInput {
                scheme: "psiphon",
                full: "psiphon://auto",
                rest: "auto",
            })
            .expect("psiphon auto");
        assert_eq!(PSIPHON.export(&profile), "psiphon://auto#Psiphon");
        assert_eq!(
            PSIPHON
                .parse(LinkInput {
                    scheme: "psiphon",
                    full: "psiphon://de",
                    rest: "de",
                })
                .err(),
            Some(LinkError::BadValue("psiphon region"))
        );
        assert!(PSIPHON.upstream_hosts(&profile, None).is_empty());
    }
}

#[cfg(test)]
mod pinned_tests {
    use super::PSIPHON;
    use crate::protocols::tests::parse_with;
    use crate::{LinkError, Profile, Protocol};

    fn profile(sponsor: Option<&str>, propagation: Option<&str>) -> Profile {
        Profile {
            name: "n".into(),
            server: "psiphon.local".into(),
            port: 1080,
            protocol: Protocol::Psiphon {
                region: Some("DE".into()),
                sponsor_id: sponsor.map(String::from),
                propagation_channel_id: propagation.map(String::from),
            },
        }
    }

    #[test]
    fn id_aliases_and_refusals() {
        assert!(
            parse_with(&PSIPHON, "psiphon://DE?propagation=a%22b#n")
                == Err(LinkError::BadValue("psiphon propagation")),
            "quote"
        );
        for (query, expected) in [
            (
                "propagation=%20p%20&propagation_channel_id=q",
                profile(None, Some("p")),
            ),
            ("sponsor=a&sponsor_id=b", profile(Some("a"), None)),
            // An empty first name still hides the second.
            ("sponsor=&sponsor_id=b", profile(None, None)),
            ("propagation=&propagation_channel_id=b", profile(None, None)),
        ] {
            let link = format!("psiphon://DE?{query}#n");
            assert!(parse_with(&PSIPHON, &link) == Ok(expected), "{query}");
        }
    }
}
