// SPDX-License-Identifier: GPL-2.0-or-later

use serde_json::{Map, Value, json};

use super::{
    Dial, Driver, ExitContext, Facts, Hop, LinkInput, Native, check_round_trip, mismatch,
    require_server, server_hosts,
};
use crate::links::amnezia::parse_openconnect_link;
use crate::links::export::{build_url, push_opt, userpass};
use crate::singbox::outbound::put;
use crate::{BuildError, EngineKind, LinkError, OpenConnectProto, Profile, Protocol};

pub(super) struct OpenConnect;
pub(super) static OPENCONNECT: OpenConnect = OpenConnect;

impl Driver for OpenConnect {
    fn name(&self) -> &'static str {
        "openconnect"
    }
    fn schemes(&self) -> &'static [&'static str] {
        &["openconnect"]
    }
    fn parse(&self, input: LinkInput<'_>) -> Result<Profile, LinkError> {
        parse_openconnect_link(input.full)
    }
    fn export(&self, profile: &Profile) -> String {
        let Protocol::OpenConnect {
            protocol,
            username,
            password,
            authgroup,
            servercert,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        let mut q = Vec::new();
        q.push(("protocol".into(), protocol.as_str().into()));
        push_opt(&mut q, "authgroup", authgroup);
        push_opt(&mut q, "servercert", servercert);
        let auth = userpass(username, password);
        build_url("openconnect", auth.as_deref(), profile, &q)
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
            ip_tunnel: true,
            logs_in_on_start: true,
            entry: Hop::Native,
            exit: Hop::Native,
        }
    }
    fn native(&self, profile: &Profile, tag: &str) -> Result<Native, BuildError> {
        require_server(profile)?;
        let Protocol::OpenConnect {
            protocol,
            username,
            password,
            authgroup,
            servercert,
        } = &profile.protocol
        else {
            mismatch(self.name())
        };
        if *protocol == OpenConnectProto::Array {
            return Err(BuildError::Unsupported(
                "sing-box has no Array Networks support",
            ));
        }
        let host = profile.server.as_str();
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let mut e = Map::new();
        e.insert("type".into(), json!("openconnect"));
        e.insert("tag".into(), json!(tag));
        e.insert(
            "server".into(),
            json!(format!("https://{host}:{}", profile.port)),
        );
        e.insert("flavor".into(), json!(protocol.as_str()));
        put(&mut e, "username", username.as_ref().map(|v| json!(v)));
        put(&mut e, "password", password.as_ref().map(|v| json!(v)));
        put(&mut e, "auth_group", authgroup.as_ref().map(|v| json!(v)));
        put(
            &mut e,
            "tls",
            servercert
                .as_ref()
                .map(|v| json!({"peer_fingerprint": [v]})),
        );
        Ok(Native::Endpoint(Value::Object(e)))
    }
    fn upstream_hosts<'a>(&self, profile: &'a Profile, native: Option<&'a Native>) -> Vec<&'a str> {
        server_hosts(profile, native)
    }
    fn behind_entry(&self, config: &mut Value, _context: ExitContext) {
        config["no_udp"] = json!(true);
    }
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
            if ["openconnect"].contains(&name) {
                check_driver(id, profile, &cases);
                seen.insert(name);
            }
        }
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn native_brackets_ipv6_and_preserves_empty_username() {
        let mut profile = fixtures()["openconnect-anyconnect"].clone();
        profile.server = "2001:db8::1".into();
        profile.port = 8443;
        let Protocol::OpenConnect { username, .. } = &mut profile.protocol else {
            panic!("expected OpenConnect fixture");
        };
        *username = Some(String::new());
        let Ok(Native::Endpoint(endpoint)) = OPENCONNECT.native(&profile, "proxy") else {
            panic!("expected OpenConnect endpoint");
        };
        assert_eq!(endpoint["server"], "https://[2001:db8::1]:8443");
        assert_eq!(endpoint["username"], "");
    }

    #[test]
    fn chained_exit_always_disables_udp() {
        for effective_udp in [false, true] {
            let mut config = json!({});
            OPENCONNECT.behind_entry(&mut config, ExitContext { effective_udp });
            assert_eq!(config, json!({ "no_udp": true }));
        }
    }
}
