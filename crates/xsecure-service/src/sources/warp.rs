// SPDX-License-Identifier: GPL-2.0-or-later

//! Cloudflare WARP over WireGuard. An identity is registered with Cloudflare or brought by the user,
//! and becomes a WireGuard server this provider owns: `main`, and `outer` for WARP-in-WARP. Keys,
//! token and licence stay in the encrypted state; everyone who uses this PC shares them.
//!
//! Nothing contacts Cloudflare until the user asks. The API shape follows the MIT-licensed
//! description in ViRb3/wgcf 2.3.1.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xsecure_core::{Profile, Protocol, decode_wireguard_bytes, encode_wireguard_bytes, parse_many};
use xsecure_ipc::providers::{ProviderId, warp as ipc};

use super::{HttpRequest, HttpResponse, Source, SourceCx, SourceError, Verb, ViewCx};
use crate::x25519;

pub(crate) struct Warp;

const API_HOST: &str = "api.cloudflareclient.com";
const API_VERSION: &str = "v0a5641";
/// The API version header the registration endpoints expect.
const CLIENT_VERSION: &str = "a-6.38.9-5641";
const DEFAULT_MTU: u16 = 1280;
/// Extra room the outer hop needs to carry the inner one.
const NESTING: u16 = 80;
const MAX_MTU: u16 = 1420;
/// Cloudflare's documented WireGuard ports, used when a response lists none.
const PORTS: [u16; 4] = [2408, 500, 1701, 4500];
const MAX_CANDIDATES: usize = 12;
const MAX_IMPORT: usize = 16 * 1024;

/// Stored data. No `Debug`: it holds secrets.
#[derive(Default, Serialize, Deserialize)]
struct Data {
    #[serde(default)]
    main: Option<Stored>,
    #[serde(default)]
    outer: Option<Stored>,
    #[serde(default)]
    options: ipc::Options,
    #[serde(default)]
    scan: Option<ipc::Scan>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    origin: ipc::Origin,
    private_key: String,
    peer_public_key: String,
    #[serde(default)]
    pre_shared_key: Option<String>,
    addresses: Vec<String>,
    /// `host:port`.
    endpoint: String,
    #[serde(default)]
    v4: Option<String>,
    #[serde(default)]
    v6: Option<String>,
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    reserved: Option<[u8; 3]>,
    #[serde(default)]
    mtu: Option<u16>,
    /// From an imported file or link; the option overrides it.
    #[serde(default)]
    keepalive: Option<u16>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    account_type: Option<String>,
    #[serde(default)]
    warp_plus: Option<bool>,
    #[serde(default)]
    premium_data: Option<u64>,
}

fn key(outer: bool) -> &'static str {
    if outer { "outer" } else { "main" }
}

fn refused<T>(why: &'static str) -> Result<T, SourceError> {
    Err(SourceError::Refused(why))
}

/// `host:port`, with an IPv6 host in brackets. Only characters a host name or address has.
fn split_endpoint(endpoint: &str) -> Option<(&str, u16)> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let port = port.parse().ok().filter(|p| *p != 0)?;
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<std::net::Ipv6Addr>().ok().map(|_| (v6, port));
    }
    let named =
        (1..=253).contains(&host.len()) && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    named.then_some((host, port))
}

fn join_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// What to dial: the manual endpoint, else the one the identity came with in the chosen family.
fn endpoint_of(identity: &Stored, options: &ipc::Options, outer: bool) -> Result<(String, u16), SourceError> {
    let manual = if outer { &options.outer_endpoint } else { &options.endpoint };
    if let Some(manual) = manual {
        let Some((host, port)) = split_endpoint(manual) else { return refused("the endpoint must be host:port") };
        return Ok((host.into(), port));
    }
    let Some((host, port)) = split_endpoint(&identity.endpoint) else {
        return refused("the identity has no usable endpoint");
    };
    // A preference: an identity without an address of that family keeps its own endpoint.
    let host = family_address(identity, options.endpoint_family).unwrap_or(host);
    Ok((host.into(), port))
}

fn family_address(identity: &Stored, family: ipc::EndpointFamily) -> Option<&str> {
    match family {
        ipc::EndpointFamily::Auto => None,
        ipc::EndpointFamily::Ipv4 => identity.v4.as_deref(),
        ipc::EndpointFamily::Ipv6 => identity.v6.as_deref(),
    }
}

fn in_family(address: &str, family: ipc::TunnelFamily) -> bool {
    let v6 = address.contains(':');
    match family {
        ipc::TunnelFamily::Both => true,
        ipc::TunnelFamily::Ipv4 => !v6,
        ipc::TunnelFamily::Ipv6 => v6,
    }
}

/// Refuses a family the user picks now and this identity cannot give.
fn check_families(identity: &Stored, old: &ipc::Options, new: &ipc::Options, outer: bool) -> Result<(), SourceError> {
    let manual = if outer { &new.outer_endpoint } else { &new.endpoint };
    if new.endpoint_family != old.endpoint_family
        && new.endpoint_family != ipc::EndpointFamily::Auto
        && manual.is_none()
        && family_address(identity, new.endpoint_family).is_none()
    {
        return refused("this identity has no endpoint address of that family; set an endpoint by hand");
    }
    if new.tunnel_family != old.tunnel_family && !identity.addresses.iter().any(|a| in_family(a, new.tunnel_family)) {
        return refused("this identity has no tunnel address of that family");
    }
    Ok(())
}

fn profile_of(identity: &Stored, options: &ipc::Options, outer: bool) -> Result<Profile, SourceError> {
    let (server, port) = endpoint_of(identity, options, outer)?;
    let mtu = options.mtu.or(identity.mtu).unwrap_or(DEFAULT_MTU);
    // A long-hand IPv6 address does not survive the round trip through a link.
    let server = server.parse::<Ipv6Addr>().map_or(server, |ip| ip.to_string());
    let mut local_addresses: Vec<String> =
        identity.addresses.iter().filter(|a| in_family(a, options.tunnel_family)).cloned().collect();
    // As with the endpoint, a preference this identity cannot meet does not make it unusable.
    if local_addresses.is_empty() {
        local_addresses.clone_from(&identity.addresses);
    }
    let name = match (outer, identity.warp_plus) {
        (true, _) => "Cloudflare WARP (outer)",
        (false, Some(true)) => "Cloudflare WARP+",
        (false, _) => "Cloudflare WARP",
    };
    Ok(Profile {
        name: name.into(),
        server,
        port,
        protocol: Protocol::WireGuard {
            private_key: identity.private_key.clone(),
            peer_public_key: identity.peer_public_key.clone(),
            pre_shared_key: identity.pre_shared_key.clone(),
            local_addresses,
            mtu: Some(if outer { (mtu + NESTING).min(MAX_MTU) } else { mtu }),
            reserved: options.reserved.filter(|_| !outer).or(identity.reserved),
            keepalive: options.keepalive.or(identity.keepalive),
        },
    })
}

fn check_options(options: &ipc::Options) -> Result<(), SourceError> {
    for endpoint in [&options.endpoint, &options.outer_endpoint].into_iter().flatten() {
        if split_endpoint(endpoint).is_none() {
            return refused("the endpoint must be host:port");
        }
    }
    if options.mtu.is_some_and(|m| !(576..=MAX_MTU).contains(&m)) {
        return refused("the MTU must be between 576 and 1420");
    }
    // IPv6 does not work below 1280.
    if options.mtu.is_some_and(|m| m < 1280) && options.tunnel_family != ipc::TunnelFamily::Ipv4 {
        return refused("an MTU below 1280 works only with an IPv4-only tunnel");
    }
    if options.keepalive.is_some_and(|k| !(1..=600).contains(&k)) {
        return refused("the keepalive must be between 1 and 600 seconds");
    }
    Ok(())
}

/// Stores the data and the servers made from it in one step, so a server that cannot be built or
/// saved leaves the working identity as it was.
fn save(cx: &SourceCx<'_>, data: &Data) -> Result<(), SourceError> {
    let mut servers = Vec::new();
    for (outer, identity) in [(false, &data.main), (true, &data.outer)] {
        let profile = identity.as_ref().map(|i| profile_of(i, &data.options, outer)).transpose()?;
        servers.push((key(outer), profile));
    }
    cx.commit(data, servers)
}

/// Replaces one identity.
fn keep(cx: &SourceCx<'_>, outer: bool, identity: Stored) -> Result<(), SourceError> {
    let mut data: Data = cx.view().load()?;
    if outer {
        data.outer = Some(identity);
    } else {
        data.main = Some(identity);
        data.scan = None;
    }
    save(cx, &data)
}

/// A key as the engine reads it: plain base64, nothing around it.
fn base64_key(text: &str) -> Option<String> {
    decode_wireguard_bytes::<32>(text).map(|key| encode_wireguard_bytes(&key))
}

/// Tunnel addresses as the engine reads them: `ip/bits` without leading zeros or a sign, and each
/// address once. A bare address stands for that one host.
fn addresses(texts: &[String]) -> Option<Vec<String>> {
    let mut out: Vec<(IpAddr, u8)> = Vec::new();
    for text in texts {
        let (ip, prefix) = text.split_once('/').map_or((text.as_str(), None), |(ip, prefix)| (ip, Some(prefix)));
        let ip: IpAddr = ip.parse().ok()?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.map_or(Some(bits), |p| p.parse().ok().filter(|p| *p <= bits))?;
        if !out.iter().any(|(seen, _)| *seen == ip) {
            out.push((ip, prefix));
        }
    }
    (!out.is_empty()).then(|| out.iter().map(|(ip, prefix)| format!("{ip}/{prefix}")).collect())
}

/// An address field of an API answer: absent, or an address of the family the field is for.
fn api_address<T: std::str::FromStr>(value: &Value) -> Option<Option<T>> {
    match value {
        Value::Null => Some(None),
        _ => value.as_str()?.parse().ok().map(Some),
    }
}

fn import(cx: &SourceCx<'_>, text: &str, outer: bool) -> Result<(), SourceError> {
    const BAD: &str = "this is not a WireGuard identity: paste one .conf file or wireguard:// link";
    if text.len() > MAX_IMPORT {
        return refused(BAD);
    }
    // The parser's errors can quote the input, so they are not passed on.
    let (mut profiles, errors) = parse_many(text);
    if profiles.len() != 1 || !errors.is_empty() {
        return refused(BAD);
    }
    let Some(Profile { server, port, protocol, .. }) = profiles.pop() else { return refused(BAD) };
    let Protocol::WireGuard { private_key, peer_public_key, pre_shared_key, local_addresses, mtu, reserved, keepalive } =
        protocol
    else {
        return refused(BAD);
    };
    let endpoint = join_endpoint(server.trim_matches(['[', ']']), port);
    // The engine is stricter than the parsers, and it only says so once this has replaced a working
    // identity, so everything is stored in the one form it accepts.
    let (Some(private_key), Some(peer_public_key), Some(addresses), Some(_)) = (
        base64_key(&private_key),
        base64_key(&peer_public_key),
        addresses(&local_addresses),
        split_endpoint(&endpoint),
    ) else {
        return refused(BAD);
    };
    let pre_shared_key = match pre_shared_key.map(|k| base64_key(&k)) {
        Some(None) => return refused(BAD),
        key => key.flatten(),
    };
    keep(
        cx,
        outer,
        Stored {
            origin: ipc::Origin::Imported,
            private_key,
            peer_public_key,
            pre_shared_key,
            addresses,
            endpoint,
            v4: None,
            v6: None,
            ports: Vec::new(),
            reserved,
            mtu: mtu.filter(|m| (576..=MAX_MTU).contains(m)),
            keepalive: keepalive.filter(|k| *k > 0),
            device_id: None,
            token: None,
            license: None,
            account_type: None,
            warp_plus: None,
            premium_data: None,
        },
    )
}

/// One API call. Errors are fixed texts: what Cloudflare answered may hold secrets.
fn call(
    cx: &SourceCx<'_>,
    verb: Verb,
    path: String,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<Value, SourceError> {
    let mut headers = vec![("CF-Client-Version", CLIENT_VERSION.to_string())];
    if let Some(token) = token {
        headers.push(("Authorization", format!("Bearer {token}")));
    }
    let body = match body {
        Some(body) => {
            headers.push(("Content-Type", "application/json; charset=UTF-8".to_string()));
            body.to_string().into_bytes()
        }
        None => Vec::new(),
    };
    let HttpResponse { status, body } = cx.fetch(&HttpRequest {
        verb,
        host: API_HOST,
        path,
        user_agent: concat!("xsecure/", env!("CARGO_PKG_VERSION")),
        headers,
        body,
        timeout: Duration::from_secs(20),
        max_bytes: 256 * 1024,
    })?;
    match status {
        204 => Ok(Value::Null),
        200..=299 => {
            serde_json::from_slice(&body).map_err(|_| SourceError::Refused("Cloudflare's answer could not be read"))
        }
        429 => refused("Cloudflare is limiting requests; try again later"),
        401 | 403 => refused("Cloudflare refused the request"),
        _ => refused("Cloudflare returned an error"),
    }
}

/// A device id or token: it goes into a path or a header.
fn id_text(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    let fits = (1..=128).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    fits.then(|| text.to_string())
}

fn license_text(text: &str) -> bool {
    (8..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Reads the plan from an account object, leaving what it does not mention.
fn read_account(identity: &mut Stored, account: &Value) {
    if let Some(kind) = account["account_type"].as_str()
        && matches!(kind, "free" | "limited" | "unlimited" | "team")
    {
        identity.account_type = Some(kind.into());
    }
    if let Some(plus) = account["warp_plus"].as_bool() {
        identity.warp_plus = Some(plus);
    }
    if let Some(data) = account["premium_data"].as_u64() {
        identity.premium_data = Some(data);
    }
}

fn parse_registration(private_key: String, reply: &Value) -> Option<Stored> {
    let config = &reply["config"];
    let peer = &config["peers"][0];
    let peer_public_key = peer["public_key"].as_str().and_then(base64_key)?;
    let interface = &config["interface"]["addresses"];
    let v4 = api_address::<Ipv4Addr>(&interface["v4"])?.map(|ip| format!("{ip}/32"));
    let v6 = api_address::<Ipv6Addr>(&interface["v6"])?.map(|ip| format!("{ip}/128"));
    let addresses: Vec<String> = v4.into_iter().chain(v6).collect();
    if addresses.is_empty() {
        return None;
    }
    let endpoint = &peer["endpoint"];
    // `v4` and `v6` come with a port of 0.
    let ip = |family: &str| {
        let text = endpoint[family].as_str()?;
        let host = text.rsplit_once(':').map_or(text, |(host, _)| host).trim_matches(['[', ']']);
        host.parse::<IpAddr>().ok()
    };
    let v4 = ip("v4").filter(IpAddr::is_ipv4).map(|ip| ip.to_string());
    let v6 = ip("v6").filter(IpAddr::is_ipv6).map(|ip| ip.to_string());
    let mut ports: Vec<u16> = endpoint["ports"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0))
        .take(8)
        .collect();
    if ports.is_empty() {
        ports = PORTS.to_vec();
    }
    let endpoint = match endpoint["host"].as_str().filter(|h| split_endpoint(h).is_some()) {
        Some(host) => host.to_string(),
        None => join_endpoint(v4.as_deref().or(v6.as_deref())?, ports[0]),
    };
    let reserved = config["client_id"].as_str().and_then(decode_wireguard_bytes::<3>);
    let mut identity = Stored {
        origin: ipc::Origin::Registered,
        private_key,
        peer_public_key,
        pre_shared_key: None,
        addresses,
        endpoint,
        v4,
        v6,
        ports,
        reserved,
        mtu: None,
        keepalive: None,
        device_id: Some(id_text(&reply["id"])?),
        token: Some(id_text(&reply["token"])?),
        license: None,
        account_type: None,
        warp_plus: None,
        premium_data: None,
    };
    read_account(&mut identity, &reply["account"]);
    Some(identity)
}

/// `1970-01-01T00:00:00Z` form, for the moment the terms were accepted.
fn timestamp(unix: u64) -> String {
    let (days, seconds) = ((unix / 86_400) as i64, unix % 86_400);
    // Howard Hinnant's days-to-civil algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

fn register(cx: &SourceCx<'_>, outer: bool) -> Result<(), SourceError> {
    // Data a newer version saved must not cost a registration.
    cx.view().load::<Data>()?;
    let Some((private, public)) = x25519::generate() else { return refused("Windows could not create a key") };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let reply = call(
        cx,
        Verb::Post,
        format!("/{API_VERSION}/reg"),
        None,
        Some(json!({
            "key": encode_wireguard_bytes(&public),
            "install_id": "",
            "fcm_token": "",
            "serial_number": "",
            "locale": "en_US",
            "model": "PC",
            "tos": timestamp(now),
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
        })),
    )?;
    let Some(identity) = parse_registration(encode_wireguard_bytes(&private), &reply) else {
        return refused("Cloudflare's answer did not describe a device");
    };
    keep(cx, outer, identity)
}

/// The registered main identity, with what an API call for it needs.
fn registered(cx: &SourceCx<'_>) -> Result<(Stored, String, String), SourceError> {
    let Some(identity) = cx.view().load::<Data>()?.main else { return refused("there is no WARP identity yet") };
    let (Some(device), Some(token)) = (identity.device_id.clone(), identity.token.clone()) else {
        return refused("an imported identity has no Cloudflare account to manage");
    };
    Ok((identity, device, token))
}

fn refresh(cx: &SourceCx<'_>, license: Option<String>) -> Result<(), SourceError> {
    let (mut identity, device, token) = registered(cx)?;
    let path = format!("/{API_VERSION}/reg/{device}/account");
    if let Some(license) = license {
        cx.check_cancelled()?;
        call(cx, Verb::Put, path.clone(), Some(&token), Some(json!({ "license": license })))?;
        identity.license = Some(license);
        let bound = identity.clone();
        cx.update(|d: &mut Data| d.main = Some(bound))?;
    }
    let account = call(cx, Verb::Get, path, Some(&token), None)?;
    read_account(&mut identity, &account);
    let mut data: Data = cx.view().load()?;
    data.main = Some(identity);
    save(cx, &data)
}

/// Endpoints Cloudflare gave for this device, on each of its ports.
fn candidates(identity: &Stored, options: &ipc::Options) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut ports = identity.ports.clone();
    if ports.is_empty() {
        ports = PORTS.to_vec();
    }
    if let Some((host, port)) = split_endpoint(&identity.endpoint) {
        if options.endpoint_family == ipc::EndpointFamily::Auto {
            hosts.push(host.to_string());
        }
        if !ports.contains(&port) {
            ports.insert(0, port);
        }
    }
    if options.endpoint_family != ipc::EndpointFamily::Ipv6 {
        hosts.extend(identity.v4.clone());
    }
    if options.endpoint_family != ipc::EndpointFamily::Ipv4 {
        hosts.extend(identity.v6.clone());
    }
    hosts.dedup();
    // Every host on the first port comes before any host on the second.
    let mut out: Vec<String> = Vec::new();
    for port in ports {
        for host in &hosts {
            let endpoint = join_endpoint(host, port);
            if !out.contains(&endpoint) {
                out.push(endpoint);
            }
        }
    }
    out.truncate(MAX_CANDIDATES);
    out
}

fn scan(cx: &SourceCx<'_>) -> Result<(), SourceError> {
    let data: Data = cx.view().load()?;
    let Some(identity) = &data.main else { return refused("there is no WARP identity yet") };
    let (mut tested, mut working, mut best) = (0, 0, None::<(u32, String)>);
    // One at a time: the same key in two tunnels at once would upset both.
    for endpoint in candidates(identity, &data.options) {
        cx.check_cancelled()?;
        let options = ipc::Options { endpoint: Some(endpoint.clone()), ..data.options.clone() };
        let delay = cx.probe(&profile_of(identity, &options, false)?)?;
        tested += 1;
        if let Some(delay) = delay {
            working += 1;
            if best.as_ref().is_none_or(|(fastest, _)| delay < *fastest) {
                best = Some((delay, endpoint));
            }
        }
    }
    cx.check_cancelled()?;
    let (delay_ms, endpoint) = best.map_or((None, None), |(delay, endpoint)| (Some(delay), Some(endpoint)));
    let scan = Some(ipc::Scan { tested, working, endpoint: endpoint.clone(), delay_ms });
    if endpoint.is_none() {
        cx.update(|d: &mut Data| d.scan = scan)?;
        return refused("no endpoint carried traffic on this network");
    }
    let mut data: Data = cx.view().load()?;
    data.options.endpoint = endpoint;
    data.scan = scan;
    save(cx, &data)
}

fn view(cx: &ViewCx<'_>, identity: &Stored, outer: bool) -> ipc::Identity {
    ipc::Identity {
        origin: identity.origin,
        server_id: cx.server_id(key(outer)),
        endpoint: identity.endpoint.clone(),
        account_type: identity.account_type.clone(),
        warp_plus: identity.warp_plus,
        premium_data: identity.premium_data,
        has_license: identity.license.is_some(),
    }
}

impl Source for Warp {
    type Action = ipc::Action;
    type State = ipc::State;

    const ID: ProviderId = ProviderId::Warp;
    const AVAILABLE: bool = true;

    fn state(cx: &ViewCx<'_>) -> Result<Self::State, SourceError> {
        let data: Data = cx.load()?;
        Ok(ipc::State {
            main: data.main.as_ref().map(|i| view(cx, i, false)),
            outer: data.outer.as_ref().map(|i| view(cx, i, true)),
            options: data.options,
            scan: data.scan,
        })
    }

    fn run(cx: &SourceCx<'_>, action: Self::Action) -> Result<(), SourceError> {
        match action {
            ipc::Action::Register { accept_terms, outer } => {
                if !accept_terms {
                    return refused("accept Cloudflare's terms to register");
                }
                register(cx, outer)
            }
            ipc::Action::Import { text, outer } => import(cx, &text, outer),
            ipc::Action::SetLicense { key } => {
                let key = key.trim().to_string();
                if !license_text(&key) {
                    return refused("that is not a WARP+ licence key");
                }
                refresh(cx, Some(key))
            }
            ipc::Action::Refresh => refresh(cx, None),
            ipc::Action::SetOptions { options } => {
                check_options(&options)?;
                let mut data: Data = cx.view().load()?;
                for (outer, identity) in [(false, &data.main), (true, &data.outer)] {
                    if let Some(identity) = identity {
                        check_families(identity, &data.options, &options, outer)?;
                    }
                }
                data.options = options;
                save(cx, &data)
            }
            ipc::Action::Scan => scan(cx),
            ipc::Action::Remove { outer } => {
                cx.check_cancelled()?;
                let mut data: Data = cx.view().load()?;
                if outer {
                    data.outer = None;
                    data.options.outer_endpoint = None;
                } else {
                    data.main = None;
                    data.scan = None;
                    data.options.endpoint = None;
                    data.options.reserved = None;
                }
                save(cx, &data)
            }
        }
    }

    /// Nothing is ever fetched on its own.
    fn due(_: &ViewCx<'_>, _: u64) -> Option<Self::Action> {
        None
    }
}

#[cfg(test)]
#[path = "warp_tests.rs"]
mod tests;
