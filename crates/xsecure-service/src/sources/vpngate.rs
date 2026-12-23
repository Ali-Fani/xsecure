// SPDX-License-Identifier: GPL-2.0-or-later

//! VPN Gate discovery and explicit import as provider-owned OpenVPN profiles.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xsecure_core::Profile;
use xsecure_core::links::{decode_standard_base64, parse_openvpn_conf};
use xsecure_ipc::providers::{ProviderId, vpngate as ipc};

use super::{HttpRequest, MAX_DATA, Source, SourceCx, SourceError, Verb, ViewCx};
use crate::store::{MAX_INPUT, MAX_PROVIDER_SERVERS};
use crate::subscriptions::ip_blocked;

const HEADER: &str = "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64";
const MAX_ROWS: usize = 512;
const MAX_ROW: usize = 32 * 1024;
const MAX_PEM: usize = 4 * 1024;
// ISRG Root X1 SHA-256 fingerprint, over the DER certificate.
const ROOT_SHA256: &str = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6";
const BAD_LIST: SourceError = SourceError::Refused("VPN Gate returned an invalid relay list");

pub(crate) struct VpnGate;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Data {
    consented: bool,
    #[serde(default)]
    truncated: bool,
    relays: Vec<CachedRelay>,
}

#[derive(Deserialize, Serialize)]
struct CachedRelay {
    relay: ipc::Relay,
    config: String,
}

impl Source for VpnGate {
    type Action = ipc::Action;
    type State = ipc::State;

    const ID: ProviderId = ProviderId::Vpngate;
    const AVAILABLE: bool = true;

    fn state(cx: &ViewCx<'_>) -> Result<Self::State, SourceError> {
        let data: Data = cx.load()?;
        Ok(ipc::State {
            consented: data.consented,
            truncated: data.truncated,
            relays: data
                .relays
                .into_iter()
                .map(|mut item| {
                    item.relay.name = item.name();
                    item.relay.saved = cx.server_id(&item.relay.key).is_some();
                    item.relay
                })
                .collect(),
        })
    }

    fn run(cx: &SourceCx<'_>, action: Self::Action) -> Result<(), SourceError> {
        cx.check_cancelled()?;
        if matches!(action, ipc::Action::AcceptConsent) {
            return cx.update(|data: &mut Data| data.consented = true);
        }
        let data: Data = cx.view().load()?;
        if !data.consented {
            return Err(SourceError::Refused("accept VPN Gate's logging notice first"));
        }
        match action {
            ipc::Action::AcceptConsent => Ok(()),
            ipc::Action::Refresh => refresh(cx, ROOT_SHA256),
            ipc::Action::AddRelay { key } => {
                let relay = data
                    .relays
                    .iter()
                    .find(|r| r.relay.key == key)
                    .ok_or(SourceError::Refused("this VPN Gate relay is no longer listed"))?;
                // Preserve existing profiles even when the feed changes. Updating an active entry
                // could restart the tunnel, so a saved relay is immutable here.
                if cx.view().server_id(&key).is_some() {
                    return Ok(());
                }
                let profile = relay.profile().ok_or(BAD_LIST)?;
                cx.check_cancelled()?;
                cx.put_server(&key, profile).map(|_| ())
            }
        }
    }

    fn due(_: &ViewCx<'_>, _: u64) -> Option<Self::Action> {
        None
    }
}

fn refresh(cx: &SourceCx<'_>, root_sha256: &str) -> Result<(), SourceError> {
    let response = cx.fetch(&HttpRequest {
        verb: Verb::Get,
        host: "www.vpngate.net",
        path: "/api/iphone/".into(),
        user_agent: "xsecure",
        headers: Vec::new(),
        body: Vec::new(),
        timeout: Duration::from_secs(30),
        max_bytes: MAX_INPUT,
    })?;
    if response.status != 200 {
        return Err(SourceError::Refused("VPN Gate did not return a relay list"));
    }
    let (relays, truncated) = parse_list(&response.body, root_sha256)?;
    cx.check_cancelled()?;
    cx.update(|data: &mut Data| {
        data.relays = relays;
        data.truncated = truncated;
    })
}

impl CachedRelay {
    fn name(&self) -> String {
        // Profile names appear in usage records. Derive a stable label without a raw relay address.
        let digest = format!("{:x}", Sha256::digest(self.relay.key.as_bytes()));
        format!("VPN Gate {} {}", self.relay.country, &digest[..6])
    }

    fn profile(&self) -> Option<Profile> {
        parse_openvpn_conf(&self.config, &self.name()).ok()
    }
}

fn parse_list(body: &[u8], root_sha256: &str) -> Result<(Vec<CachedRelay>, bool), SourceError> {
    if body.len() > MAX_INPUT {
        return Err(BAD_LIST);
    }
    let text = std::str::from_utf8(body).map_err(|_| BAD_LIST)?;
    let mut lines = text.lines();
    if lines.next() != Some("*vpn_servers") || lines.next() != Some(HEADER) || lines.next_back() != Some("*") {
        return Err(BAD_LIST);
    }
    let mut relays = Vec::new();
    for (index, line) in lines.enumerate() {
        if index >= MAX_ROWS {
            return Err(BAD_LIST);
        }
        if let Some(relay) = parse_row(line, root_sha256) {
            relays.push(relay);
        }
    }
    if relays.is_empty() {
        return Err(SourceError::Refused("VPN Gate returned no usable relays"));
    }
    relays.sort_by(|a, b| b.relay.score.cmp(&a.relay.score).then_with(|| a.relay.key.cmp(&b.relay.key)));
    let mut keys = HashSet::new();
    relays.retain(|relay| keys.insert(relay.relay.key.clone()));
    let count = relays.len();
    let mut countries = HashSet::new();
    let (first, extra): (Vec<_>, Vec<_>) =
        relays.into_iter().partition(|relay| countries.insert(relay.relay.country.clone()));
    // Reserve room for the enclosing object and each comma. Offer the best relay from each
    // country first, then fill the remaining budget in score order.
    let mut bytes = 64;
    let mut bounded = Vec::new();
    for relay in first.into_iter().chain(extra) {
        let size = serde_json::to_vec(&relay).map_err(|_| BAD_LIST)?.len() + 1;
        if bytes + size > MAX_DATA {
            continue;
        }
        bytes += size;
        bounded.push(relay);
        if bounded.len() == MAX_PROVIDER_SERVERS {
            break;
        }
    }
    let truncated = bounded.len() < count;
    Ok((bounded, truncated))
}

fn parse_row(line: &str, root_sha256: &str) -> Option<CachedRelay> {
    if line.len() > MAX_ROW || line.chars().any(char::is_control) {
        return None;
    }
    let [host, raw_ip, score, ping, speed, _, country, sessions, uptime, users, traffic, _, operator, message, encoded] =
        csv_fields(line)?;
    let academic_only = |text: &str| {
        let normalized: String =
            text.bytes().filter(u8::is_ascii_alphanumeric).map(|b| char::from(b.to_ascii_lowercase())).collect();
        normalized.contains("academicuseonly")
    };
    if host.to_ascii_lowercase().starts_with("public-vpn") || academic_only(&operator) || academic_only(&message) {
        return None;
    }
    let ip: Ipv4Addr = raw_ip.parse().ok()?;
    if ip.to_string() != raw_ip
        || ip_blocked(ip.into())
        || ip.is_documentation()
        || matches!(ip.octets(), [192, 88, 99, _])
    {
        return None;
    }
    if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    decimal::<u64>(&users)?;
    decimal::<u64>(&traffic)?;
    let score = decimal(&score)?;
    let ping = if ping == "-" { None } else { Some(decimal(&ping)?) };
    let speed = decimal(&speed)?;
    let sessions = decimal(&sessions)?;
    let uptime = decimal(&uptime)?;
    let payload = decode_standard_base64(&encoded).ok()?;
    let text = std::str::from_utf8(&payload).ok()?;
    let (port, tcp, config) = canonical_config(text, ip, root_sha256)?;
    let key = format!("{ip}-{port}-{}", if tcp { "tcp" } else { "udp" });
    Some(CachedRelay {
        relay: ipc::Relay {
            key,
            name: String::new(),
            country,
            score,
            ping,
            speed,
            sessions,
            uptime,
            port,
            tcp,
            saved: false,
        },
        config,
    })
}

fn decimal<T: std::str::FromStr>(field: &str) -> Option<T> {
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

/// Single-line CSV records. Quotes are accepted only as delimiters or when doubled inside a field.
fn csv_fields(line: &str) -> Option<[String; 15]> {
    let mut rest = line;
    let mut fields = Vec::with_capacity(15);
    loop {
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut field = String::new();
            rest = quoted;
            loop {
                let (chunk, tail) = rest.split_once('"')?;
                field.push_str(chunk);
                rest = tail;
                if let Some(tail) = rest.strip_prefix('"') {
                    field.push('"');
                    rest = tail;
                } else {
                    break;
                }
            }
            fields.push(field);
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            let (field, tail) = rest.split_at(end);
            if field.contains('"') {
                return None;
            }
            fields.push(field.to_owned());
            rest = tail;
        }
        if rest.is_empty() {
            return fields.try_into().ok();
        }
        if fields.len() == 15 {
            return None;
        }
        rest = rest.strip_prefix(',')?;
    }
}

fn canonical_config(text: &str, ip: Ipv4Addr, root_sha256: &str) -> Option<(u16, bool, String)> {
    if text.lines().any(|line| line.chars().any(|c| c.is_control() && c != '\t')) {
        return None;
    }
    // The existing importer's allowlist rejects scripts, paths and unsupported directives.
    parse_openvpn_conf(text, "VPN Gate").ok()?;
    let mut directives = BTreeMap::new();
    let mut pem = BTreeMap::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if line.starts_with(['#', ';']) || line.is_empty() {
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|line| line.strip_suffix('>')) {
            let labels: &[_] = match tag {
                "ca" | "cert" => &["CERTIFICATE"],
                "key" => &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
                _ => return None,
            };
            let closing = format!("</{tag}>");
            // Real relay configs end a block with a blank line.
            let body = lines.by_ref().take_while(|line| *line != closing).filter(|line| !line.is_empty()).collect::<Vec<_>>();
            let (block, der) = parse_pem(&body, labels)?;
            if tag == "ca" && format!("{:x}", Sha256::digest(der)) != root_sha256 {
                return None;
            }
            if pem.insert(tag, block).is_some() {
                return None;
            }
            continue;
        }
        let line = line.split(['#', ';']).next()?.trim();
        let mut tokens = line.split_ascii_whitespace();
        let name = tokens.next()?;
        match name {
            "proto" | "remote" | "cipher" | "data-ciphers" | "auth" => {
                if directives.insert(name, tokens.collect::<Vec<_>>()).is_some() {
                    return None;
                }
            }
            "client" | "dev" | "resolv-retry" | "nobind" | "persist-key" | "persist-tun" | "verb" => {}
            _ => return None,
        }
    }
    let [proto] = directives.get("proto")?.as_slice() else {
        return None;
    };
    let tcp = match *proto {
        "tcp" | "tcp-client" => true,
        "udp" => false,
        _ => return None,
    };
    let [host, raw_port] = directives.get("remote")?.as_slice() else {
        return None;
    };
    let port = decimal::<u16>(raw_port).filter(|p| *p != 0)?;
    if *host != ip.to_string() {
        return None;
    }
    let [cipher] = directives.get("cipher")?.as_slice() else {
        return None;
    };
    let [auth] = directives.get("auth")?.as_slice() else {
        return None;
    };
    if !matches!(*cipher, "AES-128-CBC" | "AES-128-GCM" | "AES-256-GCM") || !matches!(*auth, "SHA1" | "SHA256") {
        return None;
    }
    if directives.get("data-ciphers").is_some_and(|tokens| tokens.as_slice() != [*cipher]) {
        return None;
    }
    let proto = if tcp { "tcp" } else { "udp" };
    let mut config = format!(
        "client\ndev tun\nproto {proto}\nremote {ip} {port}\ncipher {cipher}\ndata-ciphers {cipher}\nauth {auth}\nroute-nopull\nremote-cert-tls server\n"
    );
    for tag in ["ca", "cert", "key"] {
        let block = pem.get(tag)?;
        config.push_str(&format!("<{tag}>\n{block}</{tag}>\n"));
    }
    Some((port, tcp, config))
}

fn parse_pem(lines: &[&str], labels: &[&str]) -> Option<(String, Vec<u8>)> {
    let (head, rest) = lines.split_first()?;
    let (tail, body) = rest.split_last()?;
    let label = head.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
    if !labels.contains(&label)
        || *tail != format!("-----END {label}-----")
        || body.is_empty()
        || body.iter().any(|line| line.is_empty() || line.len() > 64)
        || body.iter().map(|line| line.len()).sum::<usize>() > MAX_PEM
    {
        return None;
    }
    let der = decode_standard_base64(&body.concat()).ok()?;
    // Require one complete DER SEQUENCE. The PEM cap bounds the length to two octets.
    let remaining = match der.as_slice() {
        [0x30, n @ 1..=127, body @ ..] if usize::from(*n) == body.len() => body,
        [0x30, 0x81, n @ 128..=255, body @ ..] if usize::from(*n) == body.len() => body,
        [0x30, 0x82, hi @ 1..=255, lo, body @ ..] if usize::from(u16::from_be_bytes([*hi, *lo])) == body.len() => body,
        _ => return None,
    };
    if remaining.len() < 3 {
        return None;
    }
    Some((format!("{head}\n{}\n{tail}\n", body.join("\n")), der))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicBool, Ordering};

    use serde_json::{Value, json};
    use xsecure_core::links::openvpn_endpoint;

    use super::*;
    use crate::sources::{HttpResponse, SourceHost};

    const IP: &str = "45.67.89.123";
    const DER_B64: &str = "MAMCAQE=";

    fn root() -> String {
        format!("{:x}", Sha256::digest(decode_standard_base64(DER_B64).unwrap()))
    }

    fn config(ip: &str) -> String {
        format!(
            "client\r\ndev tun\r\nproto tcp\r\nremote {ip} 443\r\ncipher AES-128-CBC\r\nauth SHA1\r\n\
            <ca>\r\n-----BEGIN CERTIFICATE-----\r\n{DER_B64}\r\n-----END CERTIFICATE-----\r\n\r\n</ca>\r\n\
            <cert>\r\n-----BEGIN CERTIFICATE-----\r\n{DER_B64}\r\n-----END CERTIFICATE-----\r\n\r\n</cert>\r\n\
            <key>\r\n-----BEGIN PRIVATE KEY-----\r\n{DER_B64}\r\n-----END PRIVATE KEY-----\r\n\r\n</key>\r\n"
        )
    }

    fn fixture_base64(input: &[u8]) -> String {
        const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut data = String::new();
        for bytes in input.chunks(3) {
            let a = usize::from(bytes[0]);
            let b = usize::from(*bytes.get(1).unwrap_or(&0));
            let c = usize::from(*bytes.get(2).unwrap_or(&0));
            data.push(char::from(BASE64[a >> 2]));
            data.push(char::from(BASE64[(a & 3) << 4 | b >> 4]));
            data.push(if bytes.len() > 1 { char::from(BASE64[(b & 15) << 2 | c >> 6]) } else { '=' });
            data.push(if bytes.len() > 2 { char::from(BASE64[c & 63]) } else { '=' });
        }
        data
    }

    fn row(ip: &str, operator: &str, text: &str) -> String {
        let data = fixture_base64(text.as_bytes());
        format!("vpn-test,{ip},100,40,10000000,Japan,JP,3,2000,4,50,2weeks,{operator},,{data}")
    }

    fn list(rows: &[String]) -> Vec<u8> {
        format!("*vpn_servers\r\n{HEADER}\r\n{}\r\n*\r\n", rows.join("\r\n")).into_bytes()
    }

    #[derive(Default)]
    struct FakeHost {
        data: RefCell<Option<Value>>,
        response: RefCell<Vec<u8>>,
        status: Cell<u32>,
        fetches: Cell<u32>,
        puts: Cell<u32>,
        servers: RefCell<BTreeMap<String, Profile>>,
        cancel: AtomicBool,
        cancel_on_fetch: Cell<bool>,
    }

    impl SourceHost for FakeHost {
        fn data(&self, _: ProviderId) -> Option<Value> {
            self.data.borrow().clone()
        }

        fn save_data(&self, id: ProviderId, value: Value) -> Result<(), SourceError> {
            assert_eq!(id, VpnGate::ID);
            assert!(value.to_string().len() <= MAX_DATA);
            *self.data.borrow_mut() = Some(value);
            Ok(())
        }

        fn server_id(&self, _: ProviderId, key: &str) -> Option<String> {
            self.servers.borrow().contains_key(key).then(|| "id".into())
        }

        fn put_server(&self, id: ProviderId, key: &str, profile: Profile) -> Result<String, SourceError> {
            assert_eq!(id, VpnGate::ID);
            self.puts.set(self.puts.get() + 1);
            self.servers.borrow_mut().insert(key.into(), profile);
            Ok("id".into())
        }

        fn remove_server(&self, _: ProviderId, _: &str) -> Result<(), SourceError> {
            unreachable!()
        }

        fn fetch(&self, request: &HttpRequest, _: &AtomicBool) -> Result<HttpResponse, SourceError> {
            assert_eq!(request.host, "www.vpngate.net");
            assert_eq!(request.path, "/api/iphone/");
            assert_eq!(request.verb, Verb::Get);
            assert_eq!(request.max_bytes, MAX_INPUT);
            assert!(request.headers.is_empty() && request.body.is_empty());
            self.fetches.set(self.fetches.get() + 1);
            if self.cancel_on_fetch.get() {
                self.cancel.store(true, Ordering::SeqCst);
            }
            Ok(HttpResponse { status: self.status.get(), body: self.response.borrow().clone() })
        }
    }

    #[test]
    fn consent_refresh_and_explicit_add_are_distinct() {
        let host = FakeHost::default();
        let view = ViewCx::new(VpnGate::ID, &host);
        let cx = SourceCx::new(view, &host.cancel);
        assert!(VpnGate::due(&view, u64::MAX).is_none());
        assert!(VpnGate::run(&cx, ipc::Action::Refresh).is_err());
        assert_eq!(host.fetches.get(), 0);
        VpnGate::run(&cx, ipc::Action::AcceptConsent).unwrap();
        assert_eq!(host.fetches.get(), 0);

        host.status.set(200);
        *host.response.borrow_mut() = list(&[row(IP, "\"operator, quoted\"", &config(IP))]);
        assert!(VpnGate::run(&cx, ipc::Action::Refresh).is_err(), "the test certificate is not ISRG Root X1");
        refresh(&cx, &root()).unwrap();
        assert_eq!(host.puts.get(), 0);
        let result = VpnGate::state(&view).unwrap();
        assert_eq!(result.relays.len(), 1);
        assert!(!serde_json::to_string(&result).unwrap().contains(DER_B64));
        let key = result.relays[0].key.clone();
        let add = ipc::Action::AddRelay { key: key.clone() };
        VpnGate::run(&cx, add.clone()).unwrap();
        VpnGate::run(&cx, add).unwrap();
        assert_eq!(host.puts.get(), 1);
        assert!(VpnGate::state(&view).unwrap().relays[0].saved);
        let servers = host.servers.borrow();
        let profile = servers.get(&key).unwrap();
        assert!(profile.name.starts_with("VPN Gate "));
        let other_ip = "45.67.89.124";
        host.status.set(200);
        *host.response.borrow_mut() = list(&[row(other_ip, "", &config(other_ip))]);
        refresh(&cx, &root()).unwrap();
        assert_eq!(host.puts.get(), 1, "refresh must leave saved profiles, including active and entry profiles, alone");
        assert_ne!(
            parse_row(&row(other_ip, "", &config(other_ip)), &root()).unwrap().profile().unwrap().name,
            profile.name
        );
        xsecure_core::links::validate_edit(profile).unwrap();
        let endpoint = openvpn_endpoint(profile, "proxy").unwrap();
        assert_eq!(endpoint["servers"], json!([{ "server": IP, "server_port": 443, "network": "tcp" }]));
        assert_eq!(endpoint["route_no_pull"], true);
        assert_eq!(endpoint["tls"]["remote_certificate_tls"], "server");
    }

    #[test]
    fn failed_or_cancelled_refresh_keeps_the_cache() {
        let host = FakeHost::default();
        let view = ViewCx::new(VpnGate::ID, &host);
        let cx = SourceCx::new(view, &host.cancel);
        VpnGate::run(&cx, ipc::Action::AcceptConsent).unwrap();
        *host.response.borrow_mut() = list(&[row(IP, "", &config(IP))]);
        host.status.set(200);
        refresh(&cx, &root()).unwrap();
        let before = host.data(VpnGate::ID);
        host.status.set(302);
        assert!(refresh(&cx, &root()).is_err());
        host.status.set(200);
        host.cancel_on_fetch.set(true);
        assert!(matches!(refresh(&cx, &root()), Err(SourceError::Cancelled)));
        assert_eq!(host.data(VpnGate::ID), before);
        assert_eq!(host.puts.get(), 0);
    }

    #[test]
    fn canonical_relay_passes_sing_box_check() {
        let Some(bin) = std::env::var_os("XSECURE_SINGBOX") else {
            let required = std::env::var("XSECURE_REQUIRE_E2E").as_deref() == Ok("1")
                || (std::env::var("CI").as_deref() == Ok("true") && std::env::var("XSECURE_E2E").as_deref() == Ok("1"));
            assert!(!required, "required prerequisite missing in CI: XSECURE_SINGBOX not set");
            println!("SKIP: XSECURE_SINGBOX not set (VPN Gate sing-box check skipped)");
            return;
        };
        let fixture = include_str!("../../tests/fixtures/vpngate-test.ovpn");
        let base64: String = fixture
            .lines()
            .skip_while(|line| *line != "-----BEGIN CERTIFICATE-----")
            .skip(1)
            .take_while(|line| *line != "-----END CERTIFICATE-----")
            .collect();
        let pin = format!("{:x}", Sha256::digest(decode_standard_base64(&base64).unwrap()));
        let relay = parse_row(&row(IP, "", fixture), &pin).unwrap();
        let endpoint = openvpn_endpoint(&relay.profile().unwrap(), "proxy").unwrap();
        let path = std::env::temp_dir().join(format!("xsecure-vpngate-check-{}.json", crate::store::new_id()));
        std::fs::write(&path, serde_json::to_vec(&json!({ "endpoints": [endpoint] })).unwrap()).unwrap();
        let result = std::process::Command::new(bin).arg("check").arg("-c").arg(&path).output();
        std::fs::remove_file(path).unwrap();
        let output = result.unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }

    #[test]
    fn rejects_hostile_rows_and_invalid_lists() {
        let root = root();
        let original = config(IP);
        for text in [
            config("127.0.0.1"),
            config("relay.example.org"),
            original.replace("443", "0"),
            format!("{original}\nremote {IP} 1194"),
            format!("{original}\nplugin attacker"),
            format!("{original}\nup attacker"),
            format!("{original}\ncompress lz4"),
            original.replace(DER_B64, "invalid"),
        ] {
            assert!(parse_row(&row(IP, "", &text), &root).is_none());
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.1.1.1",
            "240.0.0.1",
            "::1",
            "045.67.89.123",
        ] {
            assert!(parse_row(&row(ip, "", &config(ip)), &root).is_none(), "{ip}");
        }
        assert!(parse_row(&row(IP, "ACADEMIC-use only", &original), &root).is_none());
        let ordinary = row(IP, "", &original);
        assert!(parse_row(&ordinary.replace("vpn-test", "public-vpn-4"), &root).is_none());
        assert!(parse_row(&format!("{ordinary},extra"), &root).is_none());
        assert!(parse_row(ordinary.rsplit_once(',').unwrap().0, &root).is_none());
        assert!(parse_row(&format!("{ordinary}{}", "x".repeat(MAX_ROW)), &root).is_none());
        assert!(parse_list(&vec![0; MAX_INPUT + 1], &root).is_err());
        assert!(parse_list(&list(&vec![ordinary.clone(); MAX_ROWS + 1]), &root).is_err());
        let (relays, truncated) = parse_list(&list(&[ordinary.clone(), ordinary]), &root).unwrap();
        assert_eq!(relays.len(), 1);
        assert!(!truncated);
    }

    #[test]
    fn caps_cached_relays_by_count_and_serialized_bytes() {
        let mut rows: Vec<_> = (1..=70)
            .map(|i| {
                let ip = format!("45.67.89.{i}");
                row(&ip, "", &config(&ip))
            })
            .collect();
        let pin = root();
        rows[69] = rows[69].replace(",100,", ",1,").replace(",Japan,JP,", ",United States,US,");
        let (relays, truncated) = parse_list(&list(&rows), &pin).unwrap();
        assert_eq!(relays.len(), MAX_PROVIDER_SERVERS);
        assert!(truncated);
        assert!(relays.iter().any(|relay| relay.relay.country == "US"));

        // A syntactically valid PEM envelope with a long body for the client cert and key.
        let mut der = vec![0x30, 0x82, 0x0b, 0x54];
        der.resize(2904, 1);
        let encoded = fixture_base64(&der);
        let pem_body = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        let rows: Vec<_> = (1..=70)
            .map(|i| {
                let ip = format!("45.67.89.{i}");
                let text = config(&ip);
                let (ca, client) = text.split_once("</ca>").unwrap();
                row(&ip, "", &format!("{ca}</ca>{}", client.replace(DER_B64, &pem_body)))
            })
            .collect();
        let (relays, truncated) = parse_list(&list(&rows), &pin).unwrap();
        assert!(!relays.is_empty());
        assert!(relays.len() < MAX_PROVIDER_SERVERS);
        assert!(truncated);
        assert!(serde_json::to_vec(&Data { consented: true, truncated, relays }).unwrap().len() <= MAX_DATA);
    }
}
