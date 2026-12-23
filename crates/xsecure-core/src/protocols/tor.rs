// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::Value;

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    require_server,
};
use crate::links::export::{build_hostless_url, push_opt};
use crate::links::tor::parse_tor_url;
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol, SidecarKind};

pub(super) struct Tor;
pub(super) static TOR: Tor = Tor;

impl Driver for Tor {
    fn name(&self) -> &'static str {
        "tor"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["tor"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        parse_tor_url(input.full)
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Tor { bridges, transport } = &profile.protocol else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        let mode = if bridges.is_empty() {
            "direct"
        } else {
            "bridges"
        };
        push_opt(&mut q, "transport", transport);
        for b in bridges {
            if !b.is_empty() {
                q.push(("bridge".into(), b.clone()));
            }
        }
        build_hostless_url("tor", mode, profile, &q)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::Sidecar(SidecarKind::Tor),
            udp: false,
            udp_needs_udp_path: false,
            dial: Dial::Stream,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Disabled("Tor cannot be used in a two-hop connection"),
            exit: Hop::Disabled("Tor cannot be used in a two-hop connection"),
        }
    }

    fn native(&self, profile: &Profile, _tag: &str) -> Result<Native, BuildError> {
        let Protocol::Tor { .. } = &profile.protocol else {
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
    use super::TOR;
    use crate::protocols::tests::{check_driver, fixtures};
    use crate::protocols::{Driver, LinkInput, driver};
    use crate::{LinkError, Protocol};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = std::collections::BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["tor"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn tor_bridges_preserve_order_and_duplicates() {
        let link = "tor://bridges?bridge=Bridge%20obfs4%20b&bridge=obfs4%20a&bridge=obfs4%20b";
        let profile = TOR
            .parse(LinkInput {
                scheme: "tor",
                full: link,
                rest: "bridges?bridge=Bridge%20obfs4%20b&bridge=obfs4%20a&bridge=obfs4%20b",
            })
            .expect("tor bridges");
        assert_eq!(profile.name, "Tor (obfs4)");
        assert_eq!(
            profile.protocol,
            Protocol::Tor {
                bridges: vec!["obfs4 b".into(), "obfs4 a".into(), "obfs4 b".into()],
                transport: Some("obfs4".into()),
            }
        );
    }

    #[test]
    fn tor_mode_validation_and_empty_upstream_hosts() {
        assert_eq!(
            TOR.parse(LinkInput {
                scheme: "tor",
                full: "tor://direct?bridge=x",
                rest: "direct?bridge=x",
            })
            .err(),
            Some(LinkError::BadValue("tor bridges"))
        );
        assert_eq!(
            TOR.parse(LinkInput {
                scheme: "tor",
                full: "tor://bridges",
                rest: "bridges",
            })
            .err(),
            Some(LinkError::Missing("tor bridge"))
        );
        let profile = TOR
            .parse(LinkInput {
                scheme: "tor",
                full: "tor://direct",
                rest: "direct",
            })
            .expect("tor direct");
        assert!(TOR.upstream_hosts(&profile, None).is_empty());
    }
}

#[cfg(test)]
mod pinned_tests {
    use super::TOR;
    use crate::protocols::Driver;
    use crate::{Profile, Protocol};

    #[test]
    fn bridge_export_keeps_order_and_duplicates() {
        let profile = Profile {
            name: "Tor (obfs4)".into(),
            server: "tor.local".into(),
            port: 9050,
            protocol: Protocol::Tor {
                bridges: vec!["obfs4 b".into(), "obfs4 a".into(), "obfs4 b".into()],
                transport: Some("obfs4".into()),
            },
        };
        assert!(
            TOR.export(&profile)
                == "tor://bridges?transport=obfs4&bridge=obfs4%20b&bridge=obfs4%20a&bridge=obfs4%20b#Tor%20(obfs4)",
            "export"
        );
    }
}
