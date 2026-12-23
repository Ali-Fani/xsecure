// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::{Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    native_outbound, server_hosts,
};
use crate::links::export::{build_url, enc, push_opt};
use crate::links::{Parts, list, non_empty, require, truthy};
use crate::singbox::outbound::{put, some_str, tls};
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol, Security};

pub(super) struct Hysteria2;
pub(super) static HYSTERIA2: Hysteria2 = Hysteria2;

impl Driver for Hysteria2 {
    fn name(&self) -> &'static str {
        "hysteria2"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["hysteria2", "hy2"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        // hy2://user:pass@ is also seen; the server expects "user:pass" as the password.
        let password = match &p.pass {
            Some(pw) => format!("{}:{pw}", p.user),
            None => p.user.clone(),
        };
        let password = require(password, "password")?;
        let obfs_password = match p.q("obfs") {
            None => None,
            Some("salamander") => Some(
                p.qs("obfs-password")
                    .ok_or(LinkError::Missing("obfs-password"))?,
            ),
            Some(_) => return Err(LinkError::BadValue("obfs type")),
        };
        let (sni, insecure) = (p.qs("sni"), truthy(p.q("insecure")));
        Ok(p.profile(Protocol::Hysteria2 {
            password,
            sni,
            insecure,
            obfs_password,
        }))
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Hysteria2 {
            password,
            sni,
            insecure,
            obfs_password,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_opt(&mut q, "sni", sni);
        if *insecure {
            q.push(("insecure".into(), "1".into()));
        }
        if let Some(obfs) = obfs_password.as_deref().filter(|s| !s.is_empty()) {
            q.push(("obfs".into(), "salamander".into()));
            q.push(("obfs-password".into(), obfs.to_string()));
        }
        let auth = match password.split_once(':') {
            Some((u, p)) => format!("{}:{}", enc(u), enc(p)),
            None => enc(password),
        };
        build_url("hysteria2", Some(&auth), profile, &q)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::NeedsUdp,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }

    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Hysteria2 {
            password,
            sni,
            insecure,
            obfs_password,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut out = native_outbound(profile, tag, "hysteria2")?;
        out.insert("password".into(), json!(password));
        put(
            &mut out,
            "obfs",
            some_str(obfs_password).map(|pw| json!({"type": "salamander", "password": pw})),
        );
        let mut t = json!({"enabled": true, "alpn": ["h3"]});
        put(
            t.as_object_mut().expect("object"),
            "server_name",
            some_str(sni),
        );
        if *insecure {
            t["insecure"] = json!(true);
        }
        out.insert("tls".into(), t);
        Ok(Native::Outbound(Value::Object(out)))
    }

    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }

    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct Hysteria;
pub(super) static HYSTERIA: Hysteria = Hysteria;

impl Driver for Hysteria {
    fn name(&self) -> &'static str {
        "hysteria"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["hysteria"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let parse_mbps = |k: &str, default: u32| -> Result<u32, LinkError> {
            match p.q(k) {
                None => Ok(default),
                Some(v) => v
                    .parse::<u32>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or(LinkError::BadValue("bandwidth")),
            }
        };
        let auth = p.qs("auth").or_else(|| non_empty(Some(p.user.clone())));
        let up_mbps = parse_mbps("upmbps", 50)?;
        let down_mbps = parse_mbps("downmbps", 100)?;
        let obfs = p.qs("obfsParam").or_else(|| p.qs("obfs"));
        let sni = p.qs("sni").or_else(|| p.qs("peer"));
        let alpn = list(p.q("alpn"));
        let insecure = truthy(p.q("insecure").or(p.q("allowInsecure")));
        Ok(p.profile(Protocol::Hysteria {
            auth,
            up_mbps,
            down_mbps,
            obfs,
            sni,
            alpn,
            insecure,
        }))
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Hysteria {
            auth,
            up_mbps,
            down_mbps,
            obfs,
            sni,
            alpn,
            insecure,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_opt(&mut q, "auth", auth);
        q.push(("upmbps".into(), up_mbps.to_string()));
        q.push(("downmbps".into(), down_mbps.to_string()));
        push_opt(&mut q, "obfs", obfs);
        push_opt(&mut q, "sni", sni);
        if !alpn.is_empty() {
            q.push(("alpn".into(), alpn.join(",")));
        }
        if *insecure {
            q.push(("insecure".into(), "1".into()));
        }
        build_url("hysteria", None, profile, &q)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::NeedsUdp,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }

    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Hysteria {
            auth,
            up_mbps,
            down_mbps,
            obfs,
            sni,
            alpn,
            insecure,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut out = native_outbound(profile, tag, "hysteria")?;
        out.insert("up_mbps".into(), json!(up_mbps));
        out.insert("down_mbps".into(), json!(down_mbps));
        put(&mut out, "auth_str", some_str(auth));
        put(&mut out, "obfs", some_str(obfs));
        let mut t = json!({"enabled": true});
        if !alpn.is_empty() {
            t["alpn"] = json!(alpn);
        }
        put(
            t.as_object_mut().expect("object"),
            "server_name",
            some_str(sni),
        );
        if *insecure {
            t["insecure"] = json!(true);
        }
        out.insert("tls".into(), t);
        Ok(Native::Outbound(Value::Object(out)))
    }

    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }

    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct Tuic;
pub(super) static TUIC: Tuic = Tuic;

impl Driver for Tuic {
    fn name(&self) -> &'static str {
        "tuic"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["tuic"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let uuid = require(p.user.clone(), "uuid")?;
        let password = require(p.pass.clone().unwrap_or_default(), "password")?;
        let alpn = list(p.q("alpn"));
        let (congestion_control, sni) = (p.qs("congestion_control"), p.qs("sni"));
        let insecure = truthy(p.q("allow_insecure").or(p.q("insecure")));
        Ok(p.profile(Protocol::Tuic {
            uuid,
            password,
            congestion_control,
            alpn,
            sni,
            insecure,
        }))
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Tuic {
            uuid,
            password,
            congestion_control,
            alpn,
            sni,
            insecure,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_opt(&mut q, "congestion_control", congestion_control);
        if !alpn.is_empty() {
            q.push(("alpn".into(), alpn.join(",")));
        }
        push_opt(&mut q, "sni", sni);
        if *insecure {
            q.push(("allow_insecure".into(), "1".into()));
        }
        let auth = format!("{}:{}", enc(uuid), enc(password));
        build_url("tuic", Some(&auth), profile, &q)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: false,
            dial: Dial::NeedsUdp,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }

    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Tuic {
            uuid,
            password,
            congestion_control,
            alpn,
            sni,
            insecure,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut out = native_outbound(profile, tag, "tuic")?;
        out.insert("uuid".into(), json!(uuid));
        out.insert("password".into(), json!(password));
        put(&mut out, "congestion_control", some_str(congestion_control));
        let t = tls(&Security::Tls {
            sni: sni.clone(),
            alpn: alpn.clone(),
            fingerprint: None,
            insecure: *insecure,
        });
        put(&mut out, "tls", t);
        Ok(Native::Outbound(Value::Object(out)))
    }

    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }

    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{HYSTERIA, HYSTERIA2, TUIC};
    use crate::protocols::tests::{check_driver, fixtures};
    use crate::protocols::{Driver, LinkInput, Native, driver};
    use crate::{Profile, Protocol};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = std::collections::BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["hysteria2", "hysteria", "tuic"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 3);
    }

    #[test]
    fn hy2_colon_password_round_trip() {
        let profile = HYSTERIA2
            .parse(LinkInput {
                scheme: "hy2",
                full: "hy2://u:p%3Aq@h.example:443",
                rest: "u:p%3Aq@h.example:443",
            })
            .expect("hy2 link");
        assert_eq!(
            profile.protocol,
            Protocol::Hysteria2 {
                password: "u:p:q".into(),
                sni: None,
                insecure: false,
                obfs_password: None,
            }
        );
        assert_eq!(
            HYSTERIA2.export(&profile),
            "hysteria2://u:p%3Aq@h.example:443#h.example%3A443"
        );
    }

    #[test]
    fn hysteria_aliases_and_defaults() {
        let link =
            "hysteria://tok@h.example:443?obfsParam=a&obfs=b&peer=s&insecure=0&allowInsecure=1";
        let profile = HYSTERIA
            .parse(LinkInput {
                scheme: "hysteria",
                full: link,
                rest: "tok@h.example:443?obfsParam=a&obfs=b&peer=s&insecure=0&allowInsecure=1",
            })
            .expect("hysteria link");
        assert_eq!(
            profile.protocol,
            Protocol::Hysteria {
                auth: Some("tok".into()),
                up_mbps: 50,
                down_mbps: 100,
                obfs: Some("a".into()),
                sni: Some("s".into()),
                alpn: Vec::new(),
                insecure: false,
            }
        );
    }

    #[test]
    fn tuic_minimal_native_outbound() {
        let profile = Profile {
            name: "tuic".into(),
            server: "h.example".into(),
            port: 443,
            protocol: Protocol::Tuic {
                uuid: "u".into(),
                password: "p".into(),
                congestion_control: None,
                alpn: Vec::new(),
                sni: None,
                insecure: false,
            },
        };
        let built = TUIC.native(&profile, "proxy").expect("tuic outbound");
        let Native::Outbound(value) = built else {
            panic!("expected outbound");
        };
        assert_eq!(
            value,
            json!({
                "type": "tuic",
                "tag": "proxy",
                "server": "h.example",
                "server_port": 443,
                "uuid": "u",
                "password": "p",
                "tls": {
                    "enabled": true,
                },
            })
        );
    }
}

#[cfg(test)]
mod pinned_tests {
    use serde_json::json;

    use super::{HYSTERIA, HYSTERIA2, TUIC};
    use crate::protocols::tests::parse_with;
    use crate::protocols::{Driver, Native};
    use crate::{Profile, Protocol};

    fn profile(protocol: Protocol) -> Profile {
        Profile {
            name: "n".into(),
            server: "h.example".into(),
            port: 443,
            protocol,
        }
    }

    #[test]
    fn hysteria2_ignores_allow_insecure() {
        let expected = profile(Protocol::Hysteria2 {
            password: "pw".into(),
            sni: None,
            insecure: false,
            obfs_password: None,
        });
        let link = "hy2://pw@h.example:443?allowInsecure=1#n";
        assert!(parse_with(&HYSTERIA2, link) == Ok(expected), "insecure");
    }

    #[test]
    fn hysteria_precedence_and_alpn() {
        let expected = profile(Protocol::Hysteria {
            auth: Some("q".into()),
            up_mbps: 50,
            down_mbps: 100,
            obfs: None,
            sni: Some("a".into()),
            alpn: vec!["h3".into(), "hq".into()],
            insecure: false,
        });
        let link = "hysteria://tok@h.example:443?auth=q&sni=a&peer=b&alpn=h3,%20hq#n";
        assert!(parse_with(&HYSTERIA, link) == Ok(expected.clone()), "parse");
        assert!(
            HYSTERIA.export(&expected)
                == "hysteria://h.example:443?auth=q&upmbps=50&downmbps=100&sni=a&alpn=h3,hq#n",
            "export"
        );
        let Ok(Native::Outbound(out)) = HYSTERIA.native(&expected, "proxy") else {
            panic!("native");
        };
        assert!(out["tls"]["alpn"] == json!(["h3", "hq"]), "alpn");
    }

    #[test]
    fn tuic_prefers_allow_insecure() {
        for (query, insecure) in [
            ("allow_insecure=0&insecure=1", false),
            ("allow_insecure=1&insecure=0", true),
        ] {
            let expected = profile(Protocol::Tuic {
                uuid: "u".into(),
                password: "p".into(),
                congestion_control: None,
                alpn: Vec::new(),
                sni: None,
                insecure,
            });
            let link = format!("tuic://u:p@h.example:443?{query}#n");
            assert!(parse_with(&TUIC, &link) == Ok(expected), "{query}");
        }
    }
}
