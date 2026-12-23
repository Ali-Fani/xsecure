// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::{Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    native_outbound, require_server, server_hosts,
};
use crate::links::export::{build_url, enc, push_opt, push_security, userpass};
use crate::links::{Parts, b64_decode, non_empty, query_security, require, truthy};
use crate::singbox::outbound::{put, some_str, tls};
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol, Security};

pub(super) struct Ssh;
pub(super) static SSH: Ssh = Ssh;

impl Driver for Ssh {
    fn name(&self) -> &'static str {
        "ssh"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["ssh"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, Some(22))?;
        let user = require(p.user.clone(), "user")?;
        let (password, private_key) = (non_empty(p.pass.clone()), p.qs("privateKey"));
        Ok(p.profile(Protocol::Ssh {
            user,
            password,
            private_key,
        }))
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Ssh {
            user,
            password,
            private_key,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_opt(&mut q, "privateKey", private_key);
        let auth = match password.as_deref().filter(|s| !s.is_empty()) {
            Some(pw) => format!("{}:{}", enc(user), enc(pw)),
            None => enc(user),
        };
        build_url("ssh", Some(&auth), profile, &q)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: false,
            udp_needs_udp_path: false,
            dial: Dial::InspectNative,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }

    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Ssh {
            user,
            password,
            private_key,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut out = native_outbound(profile, tag, "ssh")?;
        out.insert("user".into(), json!(user));
        put(&mut out, "password", some_str(password));
        // Inline key material, never `private_key_path`: no service-side file reads (ADR 0003).
        put(&mut out, "private_key", some_str(private_key));
        Ok(Native::Outbound(Value::Object(out)))
    }

    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }

    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct Naive;
pub(super) static NAIVE: Naive = Naive;

impl Driver for Naive {
    fn name(&self) -> &'static str {
        "naive"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["naive+https", "naive+quic"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let quic = input.scheme == "naive+quic";
        let p = Parts::parse(input.full, Some(443))?;
        let username = non_empty(Some(p.user.clone()));
        let password = non_empty(p.pass.clone());
        let sni = p.qs("sni");
        let insecure = truthy(p.q("insecure").or(p.q("allowInsecure")));
        Ok(p.profile(Protocol::Naive {
            username,
            password,
            quic,
            sni,
            insecure,
        }))
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Naive {
            username,
            password,
            quic,
            sni,
            insecure,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        push_opt(&mut q, "sni", sni);
        if *insecure {
            q.push(("insecure".into(), "1".into()));
        }
        let auth = userpass(username, password);
        let scheme = if *quic { "naive+quic" } else { "naive+https" };
        build_url(scheme, auth.as_deref(), profile, &q)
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

    fn native(&self, profile: &Profile, _tag: &str) -> Result<Native, BuildError> {
        let Protocol::Naive { .. } = &profile.protocol else {
            mismatch(self.name())
        };
        require_server(profile)?;
        Err(BuildError::Unsupported(
            "naive outbound requires libcronet.dll, which xsecure does not bundle",
        ))
    }

    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }

    fn behind_entry(&self, _config: &mut Value, _context: ExitContext) {}
}

pub(super) struct Socks;
pub(super) static SOCKS: Socks = Socks;

impl Driver for Socks {
    fn name(&self) -> &'static str {
        "socks"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["socks", "socks5"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let p = Parts::parse(input.full, None)?;
        let (username, password) = if p.pass.is_none() && !p.user.is_empty() {
            if let Ok(decoded) = b64_decode(&p.user)
                && let Some((u, pw)) = decoded.split_once(':')
            {
                (
                    non_empty(Some(u.to_string())),
                    non_empty(Some(pw.to_string())),
                )
            } else {
                (non_empty(Some(p.user.clone())), None)
            }
        } else {
            (non_empty(Some(p.user.clone())), non_empty(p.pass.clone()))
        };
        Ok(p.profile(Protocol::Socks { username, password }))
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Socks { username, password } = &profile.protocol else {
            mismatch(self.name())
        };
        build_url(
            "socks5",
            userpass(username, password).as_deref(),
            profile,
            &[],
        )
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: true,
            dial: Dial::InspectNative,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }

    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Socks { username, password } = &profile.protocol else {
            mismatch(self.name())
        };
        let mut out = native_outbound(profile, tag, "socks")?;
        out.insert("version".into(), json!("5"));
        put(&mut out, "username", some_str(username));
        put(&mut out, "password", some_str(password));
        Ok(Native::Outbound(Value::Object(out)))
    }

    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }

    fn behind_entry(&self, config: &mut Value, context: ExitContext) {
        if !context.effective_udp {
            config["network"] = json!("tcp");
        }
    }
}

pub(super) struct Http;
pub(super) static HTTP: Http = Http;

impl Driver for Http {
    fn name(&self) -> &'static str {
        "http"
    }

    fn schemes(&self) -> &'static [&'static str] {
        &["http", "https"]
    }

    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let https = input.scheme == "https";
        let p = Parts::parse(input.full, Some(if https { 443 } else { 80 }))?;
        let username = non_empty(Some(p.user.clone()));
        let password = non_empty(p.pass.clone());
        let tls = query_security(&p, if https { "tls" } else { "none" })?;
        Ok(p.profile(Protocol::Http {
            username,
            password,
            tls,
        }))
    }

    fn export(&self, profile: &Profile) -> String {
        let Protocol::Http {
            username,
            password,
            tls,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        let auth = userpass(username, password);
        let scheme = match tls {
            Security::None => "http",
            Security::Tls {
                sni,
                alpn,
                fingerprint,
                insecure,
            } => {
                push_opt(&mut q, "sni", sni);
                if !alpn.is_empty() {
                    q.push(("alpn".into(), alpn.join(",")));
                }
                push_opt(&mut q, "fp", fingerprint);
                if *insecure {
                    q.push(("allowInsecure".into(), "1".into()));
                }
                "https"
            }
            Security::Reality { .. } => {
                push_security(&mut q, tls);
                "https"
            }
        };
        build_url(scheme, auth.as_deref(), profile, &q)
    }

    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }

    fn facts(&self, _profile: &Profile) -> Facts {
        Facts {
            engine: EngineKind::SingBox,
            udp: false,
            udp_needs_udp_path: false,
            dial: Dial::InspectNative,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }

    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Http {
            username,
            password,
            tls: sec,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut out = native_outbound(profile, tag, "http")?;
        put(&mut out, "username", some_str(username));
        put(&mut out, "password", some_str(password));
        put(&mut out, "tls", tls(sec));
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

    use super::{HTTP, NAIVE, SOCKS};
    use crate::protocols::tests::{check_driver, fixtures};
    use crate::protocols::{Driver, ExitContext, LinkInput, driver};
    use crate::{BuildError, Profile, Protocol, Security};

    #[test]
    fn matches_today_for_own_fixtures() {
        let cases = fixtures();
        let mut seen = std::collections::BTreeSet::new();
        for (id, profile) in &cases {
            let name = driver(&profile.protocol).name();
            if ["ssh", "naive", "socks", "http"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn socks_base64_userinfo() {
        let with_colon = SOCKS
            .parse(LinkInput {
                scheme: "socks",
                full: "socks://YWxpY2U6cHc=@h.example:1080",
                rest: "YWxpY2U6cHc=@h.example:1080",
            })
            .expect("base64 user:pass");
        assert_eq!(
            with_colon.protocol,
            Protocol::Socks {
                username: Some("alice".into()),
                password: Some("pw".into()),
            }
        );

        let without_colon = SOCKS
            .parse(LinkInput {
                scheme: "socks",
                full: "socks://bm9jb2xvbg@h.example:1080",
                rest: "bm9jb2xvbg@h.example:1080",
            })
            .expect("base64 without colon");
        assert_eq!(
            without_colon.protocol,
            Protocol::Socks {
                username: Some("bm9jb2xvbg".into()),
                password: None,
            }
        );
    }

    #[test]
    fn http_and_https_defaults_and_export() {
        let plain = HTTP
            .parse(LinkInput {
                scheme: "http",
                full: "http://h.example",
                rest: "h.example",
            })
            .expect("http");
        assert_eq!(plain.port, 80);
        assert_eq!(
            plain.protocol,
            Protocol::Http {
                username: None,
                password: None,
                tls: Security::None,
            }
        );

        let secure = HTTP
            .parse(LinkInput {
                scheme: "https",
                full: "https://h.example",
                rest: "h.example",
            })
            .expect("https");
        assert_eq!(secure.port, 443);
        assert_eq!(
            secure.protocol,
            Protocol::Http {
                username: None,
                password: None,
                tls: Security::Tls {
                    sni: None,
                    alpn: Vec::new(),
                    fingerprint: None,
                    insecure: false,
                },
            }
        );
        assert_eq!(
            HTTP.export(&secure),
            "https://h.example:443#h.example%3A443"
        );
    }

    #[test]
    fn naive_schemes_and_native_errors() {
        let https = NAIVE
            .parse(LinkInput {
                scheme: "naive+https",
                full: "naive+https://h.example",
                rest: "h.example",
            })
            .expect("naive+https");
        assert_eq!(https.port, 443);
        assert_eq!(
            https.protocol,
            Protocol::Naive {
                username: None,
                password: None,
                quic: false,
                sni: None,
                insecure: false,
            }
        );

        let quic = NAIVE
            .parse(LinkInput {
                scheme: "naive+quic",
                full: "naive+quic://h.example",
                rest: "h.example",
            })
            .expect("naive+quic");
        assert_eq!(
            quic.protocol,
            Protocol::Naive {
                username: None,
                password: None,
                quic: true,
                sni: None,
                insecure: false,
            }
        );

        assert_eq!(
            NAIVE.native(&https, "proxy").err(),
            Some(BuildError::Unsupported(
                "naive outbound requires libcronet.dll, which xsecure does not bundle",
            ))
        );

        let empty_server = Profile {
            server: String::new(),
            ..https
        };
        assert_eq!(
            NAIVE.native(&empty_server, "proxy").err(),
            Some(BuildError::Empty("profile server"))
        );
    }

    #[test]
    fn socks_and_http_behind_entry() {
        let mut socks_no_udp = json!({"type": "socks", "tag": "exit"});
        SOCKS.behind_entry(
            &mut socks_no_udp,
            ExitContext {
                effective_udp: false,
            },
        );
        assert_eq!(
            socks_no_udp,
            json!({"type": "socks", "tag": "exit", "network": "tcp"})
        );

        let mut socks_udp = json!({"type": "socks", "tag": "exit"});
        SOCKS.behind_entry(
            &mut socks_udp,
            ExitContext {
                effective_udp: true,
            },
        );
        assert_eq!(socks_udp, json!({"type": "socks", "tag": "exit"}));

        let mut http_no_udp = json!({"type": "http", "tag": "exit"});
        HTTP.behind_entry(
            &mut http_no_udp,
            ExitContext {
                effective_udp: false,
            },
        );
        assert_eq!(http_no_udp, json!({"type": "http", "tag": "exit"}));

        let mut http_udp = json!({"type": "http", "tag": "exit"});
        HTTP.behind_entry(
            &mut http_udp,
            ExitContext {
                effective_udp: true,
            },
        );
        assert_eq!(http_udp, json!({"type": "http", "tag": "exit"}));
    }
}

#[cfg(test)]
mod pinned_tests {
    use super::{HTTP, SOCKS};
    use crate::protocols::Driver;
    use crate::protocols::tests::parse_with;
    use crate::{Profile, Protocol, Security};

    fn https(alpn: &[&str], insecure: bool) -> Profile {
        Profile {
            name: "n".into(),
            server: "h.example".into(),
            port: 443,
            protocol: Protocol::Http {
                username: None,
                password: None,
                tls: Security::Tls {
                    sni: None,
                    alpn: alpn.iter().map(|a| a.to_string()).collect(),
                    fingerprint: None,
                    insecure,
                },
            },
        }
    }

    #[test]
    fn https_alpn_and_insecure_precedence() {
        let expected = https(&["h2", "http/1.1"], true);
        let link = "https://h.example?alpn=h2,http/1.1&allowInsecure=1#n";
        assert!(parse_with(&HTTP, link) == Ok(expected.clone()), "alpn");
        assert!(
            HTTP.export(&expected) == "https://h.example:443?alpn=h2,http%2F1.1&allowInsecure=1#n",
            "export"
        );
        let link = "https://h.example?allowInsecure=0&insecure=1#n";
        assert!(parse_with(&HTTP, link) == Ok(https(&[], false)), "insecure");
    }

    #[test]
    fn socks_base64_password_with_colon() {
        let expected = Profile {
            name: "n".into(),
            server: "h.example".into(),
            port: 1080,
            protocol: Protocol::Socks {
                username: Some("alice".into()),
                password: Some("p:w".into()),
            },
        };
        let link = "socks://YWxpY2U6cDp3@h.example:1080#n";
        assert!(parse_with(&SOCKS, link) == Ok(expected.clone()), "parse");
        assert!(
            SOCKS.export(&expected) == "socks5://alice:p%3Aw@h.example:1080#n",
            "export"
        );
    }
}
