// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    native_outbound, server_hosts,
};
use crate::links::export::build_url;
use crate::links::{b64_decode, default_name, host_port, non_empty, pct, require, truthy};
use crate::singbox::outbound::{put, put_mux, some_str};
use crate::{BuildError, EngineKind, LinkError, Profile, Protocol};

pub(super) struct Shadowsocks;
pub(super) static SHADOWSOCKS: Shadowsocks = Shadowsocks;

impl Driver for Shadowsocks {
    fn name(&self) -> &'static str {
        "shadowsocks"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["ss"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        let rest = input.rest;
        let (rest, frag) = rest
            .split_once('#')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
        let main = main.trim_end_matches('/');
        let (cred, hp) = match main.rsplit_once('@') {
            Some((user, hp)) => {
                let user = pct(user);
                (
                    if user.contains(':') {
                        user
                    } else {
                        b64_decode(&user)?
                    },
                    hp.to_string(),
                )
            }
            None => {
                let d = b64_decode(&pct(main))?;
                let (c, h) = d.rsplit_once('@').ok_or(LinkError::Missing("host"))?;
                (c.to_string(), h.to_string())
            }
        };
        let (method, password) = cred.split_once(':').ok_or(LinkError::Missing("password"))?;
        let (method, password) = (
            require(method.into(), "method")?,
            require(password.into(), "password")?,
        );
        let (server, port) = host_port(&hp)?;
        let pairs: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let plugin_val = pairs.get("plugin").map(String::as_str);
        let (plugin, plugin_opts) = match plugin_val.filter(|v| !v.is_empty()) {
            None => (None, None),
            Some(v) => match v.split_once(';') {
                Some((n, o)) => (non_empty(Some(n.into())), non_empty(Some(o.into()))),
                None => (Some(v.to_string()), None),
            },
        };
        let mux = truthy(pairs.get("mux").map(String::as_str));
        let name = non_empty(frag.map(pct)).unwrap_or_else(|| default_name(&server, port));
        Ok(Profile {
            name,
            server,
            port,
            protocol: Protocol::Shadowsocks {
                method,
                password,
                plugin,
                plugin_opts,
                mux,
            },
        })
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
            mux,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        let cred = STANDARD.encode(format!("{method}:{password}"));
        if let Some(pl) = plugin.as_deref().filter(|s| !s.is_empty()) {
            let full = match plugin_opts.as_deref().filter(|s| !s.is_empty()) {
                Some(o) => format!("{pl};{o}"),
                None => pl.to_string(),
            };
            q.push(("plugin".into(), full));
        }
        if *mux {
            q.push(("mux".into(), "1".into()));
        }
        build_url("ss", Some(&cred), profile, &q)
    }
    fn check_edit(&self, profile: &Profile) -> Result<Profile, LinkError> {
        check_round_trip(self, profile)
    }
    fn facts(&self, profile: &Profile) -> Facts {
        let Protocol::Shadowsocks { mux, .. } = &profile.protocol else {
            mismatch(self.name())
        };
        Facts {
            engine: EngineKind::SingBox,
            udp: true,
            udp_needs_udp_path: !*mux,
            dial: Dial::InspectNative,
            ip_tunnel: false,
            logs_in_on_start: false,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        let Protocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
            mux,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut o = native_outbound(profile, tag, "shadowsocks")?;
        o.insert("method".into(), json!(method));
        o.insert("password".into(), json!(password));
        put(&mut o, "plugin", some_str(plugin));
        put(&mut o, "plugin_opts", some_str(plugin_opts));
        put_mux(&mut o, *mux);
        Ok(Native::Outbound(Value::Object(o)))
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
            if ["shadowsocks"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn parses_plain_sip002_credentials_and_plugin() {
        let profile = SHADOWSOCKS
            .parse(LinkInput {
                scheme: "ss",
                full: "ss://aes-128-gcm:p%40w@h.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp",
                rest: "aes-128-gcm:p%40w@h.example:8388/?plugin=obfs-local%3Bobfs%3Dhttp",
            })
            .unwrap();
        assert_eq!(
            profile,
            Profile {
                name: "h.example:8388".into(),
                server: "h.example".into(),
                port: 8388,
                protocol: Protocol::Shadowsocks {
                    method: "aes-128-gcm".into(),
                    password: "p@w".into(),
                    plugin: Some("obfs-local".into()),
                    plugin_opts: Some("obfs=http".into()),
                    mux: false,
                },
            }
        );
    }

    #[test]
    fn shadowsocks_chain_udp_and_network() {
        for mux in [false, true] {
            let profile = Profile {
                name: "n".into(),
                server: "h.example".into(),
                port: 8388,
                protocol: Protocol::Shadowsocks {
                    method: "aes-128-gcm".into(),
                    password: "p".into(),
                    plugin: None,
                    plugin_opts: None,
                    mux,
                },
            };
            assert_eq!(SHADOWSOCKS.facts(&profile).udp_needs_udp_path, !mux);
        }
        let mut config = json!({"type": "shadowsocks"});
        SHADOWSOCKS.behind_entry(
            &mut config,
            ExitContext {
                effective_udp: true,
            },
        );
        assert_eq!(config, json!({"type": "shadowsocks"}));
        SHADOWSOCKS.behind_entry(
            &mut config,
            ExitContext {
                effective_udp: false,
            },
        );
        assert_eq!(config, json!({"type": "shadowsocks", "network": "tcp"}));
    }
}

#[cfg(test)]
mod pinned_tests {
    use super::SHADOWSOCKS;
    use crate::protocols::tests::parse_with;
    use crate::protocols::{Driver, Native};
    use crate::{LinkError, Profile, Protocol};

    fn profile(password: &str, port: u16, plugin: Option<&str>, opts: Option<&str>) -> Profile {
        Profile {
            name: "n".into(),
            server: "h.example".into(),
            port,
            protocol: Protocol::Shadowsocks {
                method: "aes-128-gcm".into(),
                password: password.into(),
                plugin: plugin.map(String::from),
                plugin_opts: opts.map(String::from),
                mux: false,
            },
        }
    }

    #[test]
    fn credential_forms() {
        for (link, expected) in [
            (
                "ss://aes-128-gcm:p@w@h.example:8388#n",
                profile("p@w", 8388, None, None),
            ),
            (
                "ss://YWVzLTEyOC1nY206cEB3QGguZXhhbXBsZTo4Mzg4#n",
                profile("p@w", 8388, None, None),
            ),
            (
                "ss://YWVzLTEyOC1nY206cHc%3D@h.example:8388#n",
                profile("pw", 8388, None, None),
            ),
            (
                "ss://YWVzLTEyOC1nY206cHdAaC5leGFtcGxlOjgzOA%3D%3D#n",
                profile("pw", 838, None, None),
            ),
            (
                "ss://YWVzLTEyOC1nY206cHc=@h.example:8388?plugin=obfs-local%3B#n",
                profile("pw", 8388, Some("obfs-local"), None),
            ),
        ] {
            assert!(parse_with(&SHADOWSOCKS, link) == Ok(expected), "{link}");
        }
    }

    #[test]
    fn empty_plugin_options() {
        let profile = profile("pw", 8388, Some("obfs-local"), Some(""));
        assert!(
            SHADOWSOCKS.export(&profile)
                == "ss://YWVzLTEyOC1nY206cHc=@h.example:8388?plugin=obfs-local#n",
            "export"
        );
        let Ok(Native::Outbound(out)) = SHADOWSOCKS.native(&profile, "proxy") else {
            panic!("native");
        };
        assert!(out["plugin"] == "obfs-local", "plugin");
        assert!(out.get("plugin_opts").is_none(), "plugin_opts");
        assert!(
            SHADOWSOCKS.check_edit(&profile) == Err(LinkError::BadValue("server settings")),
            "edit"
        );
    }
}
