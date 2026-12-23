// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::Value;

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    require_server, server_hosts,
};
use crate::links::export::{build_url, push_opt, userpass};
use crate::links::{Parts, non_empty};
use crate::{BuildError, EngineKind, IkeV2AuthMethod, LinkError, Profile, Protocol};

pub(super) struct IkeV2;
pub(super) static IKEV2: IkeV2 = IkeV2;

impl Driver for IkeV2 {
    fn name(&self) -> &'static str {
        "ikev2"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["ikev2"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, Some(500))?;
        let username = non_empty(Some(p.user.clone()));
        let password = non_empty(p.pass.clone());
        let remote_id = p
            .qs("remote_id")
            .or_else(|| p.qs("remoteid"))
            .or_else(|| p.qs("id"));
        let ca_cert_pem = p
            .qs("ca_cert_pem")
            .or_else(|| p.qs("ca_cert"))
            .or_else(|| p.qs("ca"));
        let auth_str = p.q("auth").unwrap_or("eap-mschapv2");
        let auth_method = auth_str
            .parse::<IkeV2AuthMethod>()
            .map_err(|_| LinkError::BadValue("auth method"))?;
        Ok(p.profile(Protocol::IkeV2 {
            username,
            password,
            remote_id,
            ca_cert_pem,
            auth_method,
        }))
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::IkeV2 {
            username,
            password,
            remote_id,
            ca_cert_pem,
            auth_method,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_opt(&mut q, "remote_id", remote_id);
        push_opt(&mut q, "ca_cert", ca_cert_pem);
        if *auth_method != IkeV2AuthMethod::EapMschapv2 {
            q.push(("auth".into(), auth_method.as_str().into()));
        }
        let auth = userpass(username, password);
        build_url("ikev2", auth.as_deref(), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::KernelTunnel,
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::Stream,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Disabled("Chaining through a Windows IKEv2 connection is unavailable"),
            exit: Hop::Disabled("Windows dials IKEv2 itself; it cannot be a chained exit"),
        }
    }
    fn native(&self, profile: &Profile, _tag: &str) -> Result<Native, BuildError> {
        require_server(profile)?;
        Err(BuildError::NotSingBox)
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use crate::protocols::driver;
    use crate::protocols::tests::{check_driver, fixtures};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["ikev2"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn chaining_reasons_and_auth_export() {
        let mut profile = fixtures()["ikev2-eap"].clone();
        let facts = IKEV2.facts(&profile);
        assert_eq!(
            facts.entry,
            Hop::Disabled("Chaining through a Windows IKEv2 connection is unavailable")
        );
        assert_eq!(
            facts.exit,
            Hop::Disabled("Windows dials IKEv2 itself; it cannot be a chained exit")
        );
        assert!(!IKEV2.export(&profile).contains("auth="));
        let Protocol::IkeV2 { auth_method, .. } = &mut profile.protocol else {
            panic!("expected IKEv2 fixture");
        };
        *auth_method = IkeV2AuthMethod::Psk;
        assert!(IKEV2.export(&profile).contains("auth=psk"));
    }
}

#[cfg(test)]
mod pinned_tests {
    use super::IKEV2;
    use crate::protocols::tests::parse_with;
    use crate::{IkeV2AuthMethod, Profile, Protocol};

    #[test]
    fn id_and_certificate_aliases_in_order() {
        for (query, id, ca) in [
            (
                "id=c&remoteid=b&remote_id=a&ca=C&ca_cert=B&ca_cert_pem=A",
                "a",
                "A",
            ),
            ("id=c&remoteid=b&ca=C&ca_cert=B", "b", "B"),
            ("id=c&ca=C", "c", "C"),
        ] {
            let expected = Profile {
                name: "n".into(),
                server: "h.example".into(),
                port: 500,
                protocol: Protocol::IkeV2 {
                    username: None,
                    password: None,
                    remote_id: Some(id.into()),
                    ca_cert_pem: Some(ca.into()),
                    auth_method: IkeV2AuthMethod::EapMschapv2,
                },
            };
            let link = format!("ikev2://h.example?{query}#n");
            assert!(parse_with(&IKEV2, &link) == Ok(expected), "{query}");
        }
    }
}
