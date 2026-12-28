// SPDX-License-Identifier: GPL-2.0-or-later

//! Import individual proxy profiles only. Never run a subscription's Xray configuration.
use serde::Deserialize;
use serde_json::Value;

use super::{
    LinkError, Profile, Protocol, Res, Security, default_name, non_empty, transport, validate_edit,
};

pub(super) fn parse(text: &str) -> (Vec<Profile>, Vec<LinkError>) {
    let configs = match serde_json::from_str(text) {
        Ok(Value::Array(items)) => items,
        Ok(item) => vec![item],
        Err(_) => return (vec![], vec![LinkError::BadJson(String::new())]),
    };
    let (mut profiles, mut errors) = (Vec::new(), Vec::new());
    for config in configs {
        match profile(&config) {
            Ok(p) => profiles.push(p),
            Err(e) => errors.push(e),
        }
    }
    (profiles, errors)
}

#[derive(Deserialize)]
struct Server {
    address: String,
    port: u16,
    users: [User; 1],
}

#[derive(Deserialize)]
struct User {
    id: String,
    encryption: Option<String>,
    flow: Option<String>,
}

#[derive(Deserialize)]
struct Shadowsocks {
    address: String,
    port: u16,
    method: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Tls {
    server_name: Option<String>,
    fingerprint: Option<String>,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(default)]
    allow_insecure: bool,
    pinned_peer_cert_sha256: Option<String>,
    verify_peer_cert_by_name: Option<String>,
}

fn read<'a, T: Deserialize<'a>>(value: &'a Value) -> Res<T> {
    T::deserialize(value).map_err(|_| LinkError::BadValue("Xray settings"))
}

fn profile(config: &Value) -> Res<Profile> {
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or(LinkError::Missing("outbounds"))?;
    let mut proxies = outbounds.iter().filter(|o| {
        !matches!(
            o["protocol"].as_str(),
            Some("freedom" | "blackhole" | "dns")
        )
    });
    let out = proxies.next().ok_or(LinkError::Missing("proxy outbound"))?;
    if proxies.next().is_some() || !out["proxySettings"].is_null() {
        return Err(LinkError::BadValue("Xray proxy chain"));
    }
    let settings = &out["settings"];
    let stream = &out["streamSettings"];
    let (server, port, protocol) = match out["protocol"].as_str() {
        Some("shadowsocks") if stream.is_null() => {
            let [s]: [Shadowsocks; 1] = read(&settings["servers"])?;
            (
                s.address,
                s.port,
                Protocol::Shadowsocks {
                    method: s.method,
                    password: s.password,
                    plugin: None,
                    plugin_opts: None,
                    mux: false,
                },
            )
        }
        Some("vless") if stream["security"] == "tls" => {
            let [s]: [Server; 1] = read(&settings["vnext"])?;
            let [user] = s.users;
            let tls: Tls = read(&stream["tlsSettings"])?;
            let network = stream["network"].as_str().unwrap_or("tcp");
            let opts = match network {
                "tcp" | "raw"
                    if matches!(
                        stream["tcpSettings"]["header"]["type"].as_str(),
                        None | Some("none")
                    ) =>
                {
                    &Value::Null
                }
                "ws" => &stream["wsSettings"],
                "xhttp" => &stream["xhttpSettings"],
                _ => return Err(LinkError::BadValue("Xray transport")),
            };
            let host = read::<Option<String>>(&opts["host"])?.or(read(&opts["headers"]["Host"])?);
            let transport = transport(
                network,
                read(&opts["path"])?,
                host,
                None,
                read(&opts["mode"])?,
                None,
            )?;
            (
                s.address,
                s.port,
                Protocol::Vless {
                    uuid: user.id,
                    flow: non_empty(user.flow),
                    encryption: non_empty(user.encryption)
                        .filter(|v| !v.eq_ignore_ascii_case("none")),
                    pinned_peer_cert_sha256: tls.pinned_peer_cert_sha256,
                    verify_peer_cert_by_name: tls.verify_peer_cert_by_name,
                    security: Security::Tls {
                        sni: non_empty(tls.server_name),
                        fingerprint: non_empty(tls.fingerprint),
                        alpn: tls.alpn,
                        insecure: tls.allow_insecure,
                    },
                    transport,
                    mux: false,
                    fragment: None,
                },
            )
        }
        _ => return Err(LinkError::BadValue("Xray outbound")),
    };
    let name = non_empty(read(&config["remarks"])?).unwrap_or_else(|| default_name(&server, port));
    validate_edit(&Profile {
        name,
        server,
        port,
        protocol,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_xray_config, parse_link, parse_many, to_link};
    use serde_json::json;

    fn config(network: &str) -> Value {
        json!({
            "remarks": "Test server",
            "inbounds": [{"listen": "0.0.0.0", "port": 9999}],
            "outbounds": [
                {"protocol":"freedom"},
                {"protocol":"vless", "settings":{"vnext":[{
                    "address":"edge.example", "port":443,
                    "users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]
                }]}, "streamSettings":{
                    "network":network, "security":"tls",
                    "tlsSettings":{"serverName":"sni.example", "fingerprint":"chrome",
                        "pinnedPeerCertSha256":"ab".repeat(32), "verifyPeerCertByName":"cert.example"},
                    "wsSettings":{"path":"/ws"}, "xhttpSettings":{"path":"/xh","mode":"auto"}
                }},
                {"protocol":"blackhole"}
            ]
        })
    }

    #[test]
    fn imports_proxy_only_and_preserves_verification_through_export() {
        for net in ["tcp", "ws", "xhttp"] {
            let input = config(net);
            let (profiles, errors) = parse_many(&input.to_string());
            assert!(errors.is_empty());
            let p = &profiles[0];
            assert_eq!(p.name, "Test server");
            assert_eq!(p.engine_name(), "xray");
            assert_eq!(parse_link(&to_link(p)).unwrap(), *p);
            let files = build_xray_config(p, 10808, "u", "p").unwrap();
            let generated: Value = serde_json::from_slice(&files.files[0].1).unwrap();
            assert_eq!(generated["inbounds"][0]["port"], 10808);
            let stream = &generated["outbounds"][0]["streamSettings"];
            assert_eq!(stream["network"], if net == "tcp" { "raw" } else { net });
            assert_eq!(
                stream["tlsSettings"],
                input["outbounds"][1]["streamSettings"]["tlsSettings"]
            );
            if net != "tcp" {
                let key = format!("{net}Settings");
                assert_eq!(stream[&key], input["outbounds"][1]["streamSettings"][&key]);
            }
        }
    }

    #[test]
    fn rejects_bad_entries_independently() {
        let ss = json!({"outbounds":[{"protocol":"shadowsocks", "settings":{"servers":[
            {"address":"ss.example","port":443,"method":"aes-128-gcm","password":"test"}
        ]}}]});
        let mut bad = config("tcp");
        bad["outbounds"][1]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] =
            json!("invalid");
        let (profiles, errors) =
            parse_many(&json!([bad, config("unknown"), ss, config("ws")]).to_string());
        assert_eq!(errors.len(), 2);
        assert_eq!(profiles.len(), 2);
        assert!(matches!(profiles[0].protocol, Protocol::Shadowsocks { .. }));
        assert_eq!(profiles[1].engine_name(), "xray");
    }
}
