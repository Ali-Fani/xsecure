// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::{Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    native_outbound, server_hosts,
};
use crate::links::export::{build_url, enc, push_security};
use crate::links::{Parts, non_empty, query_security, require};
use crate::singbox::outbound::{put, some_str, tls};
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol};

pub(super) struct AnyTls;
pub(super) static ANYTLS: AnyTls = AnyTls;

impl Driver for AnyTls {
    fn name(&self) -> &'static str {
        "anytls"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["anytls"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let password = require(p.user.clone(), "password")?;
        let security = query_security(&p, "tls")?;
        Ok(p.profile(Protocol::AnyTls { password, security }))
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::AnyTls { password, security } = &profile.protocol else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_security(&mut q, security);
        build_url("anytls", Some(&enc(password)), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::InspectNative,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::AnyTls { password, security } = &profile.protocol else {
            mismatch(self.name())
        };
        let mut o = native_outbound(profile, tag, "anytls")?;
        let t = tls(security).ok_or(BuildError::Unsupported("anytls requires TLS"))?;
        o.insert("password".into(), json!(password));
        o.insert("tls".into(), t);
        Ok(Native::Outbound(Value::Object(o)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct ShadowTls;
pub(super) static SHADOWTLS: ShadowTls = ShadowTls;

impl Driver for ShadowTls {
    fn name(&self) -> &'static str {
        "shadowtls"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["shadowtls"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let version = match p.q("version") {
            None => 3,
            Some(v) => match v.parse::<u8>() {
                Ok(n @ 1..=3) => n,
                _ => return Err(LinkError::BadValue("shadowtls version")),
            },
        };
        let password = non_empty(Some(p.user.clone()));
        if version >= 2 && password.is_none() {
            return Err(LinkError::Missing("password"));
        }
        let security = query_security(&p, "tls")?;
        Ok(p.profile(Protocol::ShadowTls {
            version,
            password,
            security,
        }))
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::ShadowTls {
            version,
            password,
            security,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        q.push(("version".into(), version.to_string()));
        push_security(&mut q, security);
        let auth = password.as_deref().filter(|s| !s.is_empty()).map(enc);
        build_url("shadowtls", auth.as_deref(), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: false,
            udp_needs_udp_path: false,
            dial: Dial::Stream,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Disabled("ShadowTLS cannot be used in a two-hop connection"),
            exit: Hop::Disabled("ShadowTLS cannot be used in a two-hop connection"),
        }
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::ShadowTls {
            version,
            password,
            security,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut o = native_outbound(profile, tag, "shadowtls")?;
        let t = tls(security).ok_or(BuildError::Unsupported("shadowtls requires TLS"))?;
        o.insert("version".into(), json!(version));
        put(&mut o, "password", some_str(password));
        o.insert("tls".into(), t);
        Ok(Native::Outbound(Value::Object(o)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }
    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::driver;
    use crate::protocols::tests::{check_driver, fixtures};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = std::collections::BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["anytls", "shadowtls"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 2);
    }

    use crate::Security;

    #[test]
    fn native_requires_tls() {
        let cases: [(&dyn Driver, Protocol, &str); 2] = [
            (
                &ANYTLS,
                Protocol::AnyTls {
                    password: "p".into(),
                    security: Security::None,
                },
                "anytls requires TLS",
            ),
            (
                &SHADOWTLS,
                Protocol::ShadowTls {
                    version: 1,
                    password: None,
                    security: Security::None,
                },
                "shadowtls requires TLS",
            ),
        ];
        for (driver, protocol, message) in cases {
            let profile = Profile {
                name: "n".into(),
                server: "h.example".into(),
                port: 443,
                protocol,
            };
            assert!(
                matches!(driver.native(&profile, "proxy"), Err(BuildError::Unsupported(reason)) if reason == message)
            );
        }
    }

    #[test]
    fn shadowtls_password_requirement_depends_on_version() {
        let v1 = SHADOWTLS
            .parse(LinkInput {
                scheme: "shadowtls",
                full: "shadowtls://h.example:443?version=1",
                rest: "h.example:443?version=1",
            })
            .unwrap();
        assert_eq!(
            v1.protocol,
            Protocol::ShadowTls {
                version: 1,
                password: None,
                security: Security::Tls {
                    sni: None,
                    alpn: vec![],
                    fingerprint: None,
                    insecure: false,
                },
            }
        );
        let v2 = SHADOWTLS.parse(LinkInput {
            scheme: "shadowtls",
            full: "shadowtls://h.example:443?version=2",
            rest: "h.example:443?version=2",
        });
        assert!(matches!(v2, Err(LinkError::Missing("password"))));
    }
}
