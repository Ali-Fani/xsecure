// SPDX-License-Identifier: GPL-2.0-or-later

//! A fake host and made-up answers: nothing here reaches Cloudflare.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::sources::SourceHost;

const PEER: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const TOKEN: &str = "11111111-aaaa-4bbb-8ccc-222222222222";
const DEVICE: &str = "33333333-dddd-4eee-8fff-444444444444";
const LICENSE: &str = "abcd1234-efgh5678-ijkl9012";

struct Sent {
    verb: Verb,
    path: String,
    headers: Vec<(&'static str, String)>,
    body: Value,
}

#[derive(Default)]
struct Fake {
    data: Mutex<Option<Value>>,
    servers: Mutex<BTreeMap<String, Profile>>,
    replies: Mutex<VecDeque<(u32, String)>>,
    sent: Mutex<Vec<Sent>>,
    /// Endpoint (`host:port`) to delay; anything else does not answer.
    delays: BTreeMap<String, u32>,
    probed: Mutex<Vec<String>>,
    /// The service cannot save a server.
    reject: AtomicBool,
}

impl SourceHost for Fake {
    fn data(&self, _: ProviderId) -> Option<Value> {
        self.data.lock().unwrap().clone()
    }
    fn save_data(&self, _: ProviderId, data: Value) -> Result<(), SourceError> {
        *self.data.lock().unwrap() = Some(data);
        Ok(())
    }
    fn server_id(&self, _: ProviderId, key: &str) -> Option<String> {
        self.servers.lock().unwrap().contains_key(key).then(|| format!("id-{key}"))
    }
    fn put_server(&self, _: ProviderId, key: &str, profile: Profile) -> Result<String, SourceError> {
        // What the service does before storing it.
        let profile = xsecure_core::links::validate_edit(&profile).map_err(|e| SourceError::Host(e.to_string()))?;
        if self.reject.load(Ordering::SeqCst) {
            return Err(SourceError::Host("storage error".into()));
        }
        self.servers.lock().unwrap().insert(key.into(), profile);
        Ok(format!("id-{key}"))
    }
    fn remove_server(&self, _: ProviderId, key: &str) -> Result<(), SourceError> {
        self.servers.lock().unwrap().remove(key);
        Ok(())
    }
    fn commit(
        &self,
        _: ProviderId,
        data: Value,
        servers: Vec<(&'static str, Option<Profile>)>,
        _: &AtomicBool,
    ) -> Result<(), SourceError> {
        if self.reject.load(Ordering::SeqCst) {
            return Err(SourceError::Host("storage error".into()));
        }
        let mut stored = self.servers.lock().unwrap().clone();
        for (key, profile) in servers {
            match profile {
                Some(p) => {
                    let p = xsecure_core::links::validate_edit(&p).map_err(|e| SourceError::Host(e.to_string()))?;
                    stored.insert(key.into(), p);
                }
                None => drop(stored.remove(key)),
            }
        }
        *self.servers.lock().unwrap() = stored;
        *self.data.lock().unwrap() = Some(data);
        Ok(())
    }
    fn fetch(&self, request: &HttpRequest, _: &AtomicBool) -> Result<HttpResponse, SourceError> {
        assert_eq!(request.host, "api.cloudflareclient.com");
        self.sent.lock().unwrap().push(Sent {
            verb: request.verb,
            path: request.path.clone(),
            headers: request.headers.clone(),
            body: serde_json::from_slice(&request.body).unwrap_or(Value::Null),
        });
        let (status, body) = self.replies.lock().unwrap().pop_front().expect("no request expected");
        Ok(HttpResponse { status, body: body.into_bytes() })
    }
    fn probe(&self, profile: &Profile, _: &AtomicBool) -> Result<Option<u32>, SourceError> {
        let endpoint = join_endpoint(&profile.server, profile.port);
        self.probed.lock().unwrap().push(endpoint.clone());
        Ok(self.delays.get(&endpoint).copied())
    }
}

impl Fake {
    fn reply(&self, status: u32, body: Value) {
        self.replies.lock().unwrap().push_back((status, body.to_string()));
    }
    fn run(&self, action: ipc::Action) -> Result<(), SourceError> {
        let cancel = AtomicBool::new(false);
        Warp::run(&SourceCx::new(ViewCx::new(ProviderId::Warp, self), &cancel), action)
    }
    fn state(&self) -> ipc::State {
        Warp::state(&ViewCx::new(ProviderId::Warp, self)).unwrap()
    }
    fn server(&self, key: &str) -> Profile {
        self.servers.lock().unwrap()[key].clone()
    }
    fn refusal(&self, action: ipc::Action) -> String {
        self.run(action).expect_err("must be refused").to_string()
    }
}

struct WireGuard {
    private_key: String,
    local_addresses: Vec<String>,
    mtu: Option<u16>,
    reserved: Option<[u8; 3]>,
    keepalive: Option<u16>,
}

fn wireguard(profile: &Profile) -> WireGuard {
    match profile.protocol.clone() {
        Protocol::WireGuard { private_key, local_addresses, mtu, reserved, keepalive, .. } => {
            WireGuard { private_key, local_addresses, mtu, reserved, keepalive }
        }
        _ => panic!("not WireGuard"),
    }
}

fn registration() -> Value {
    json!({
        "id": DEVICE,
        "token": TOKEN,
        "account": { "id": "a", "account_type": "free", "warp_plus": false, "premium_data": 0, "license": LICENSE },
        "config": {
            "client_id": "AQID",
            "interface": { "addresses": { "v4": "172.16.0.2", "v6": "2606:4700:110:8a1b::2" } },
            "peers": [{
                "public_key": PEER,
                "endpoint": {
                    "host": "engage.cloudflareclient.com:2408",
                    "v4": "162.159.192.9:0",
                    "v6": "[2606:4700:d0::a29f:c009]:0",
                    "ports": [2408, 500]
                }
            }]
        }
    })
}

fn register_action(outer: bool) -> ipc::Action {
    ipc::Action::Register { accept_terms: true, outer }
}

fn registered() -> Fake {
    let fake = Fake::default();
    fake.reply(200, registration());
    fake.run(register_action(false)).unwrap();
    fake
}

fn options(change: impl FnOnce(&mut ipc::Options)) -> ipc::Action {
    let mut options = ipc::Options::default();
    change(&mut options);
    ipc::Action::SetOptions { options }
}

#[test]
fn nothing_is_sent_until_the_terms_are_accepted() {
    let fake = Fake::default();
    assert!(fake.refusal(ipc::Action::Register { accept_terms: false, outer: false }).contains("terms"));
    assert!(fake.sent.lock().unwrap().is_empty());
    assert_eq!(fake.state(), ipc::State::default());
    assert!(Warp::due(&ViewCx::new(ProviderId::Warp, &fake), u64::MAX).is_none());
}

#[test]
fn registration_makes_a_wireguard_server_and_keeps_the_secrets() {
    let fake = registered();
    let profile = fake.server("main");
    assert_eq!(
        (profile.name.as_str(), profile.server.as_str(), profile.port),
        ("Cloudflare WARP", "engage.cloudflareclient.com", 2408)
    );
    let wg = wireguard(&profile);
    assert_eq!(wg.local_addresses, ["172.16.0.2/32", "2606:4700:110:8a1b::2/128"]);
    assert_eq!((wg.mtu, wg.reserved, wg.keepalive), (Some(1280), Some([1, 2, 3]), None));

    let sent = fake.sent.lock().unwrap();
    assert_eq!((sent.len(), sent[0].verb, sent[0].path.as_str()), (1, Verb::Post, "/v0a5641/reg"));
    assert!(sent[0].headers.iter().any(|(name, value)| *name == "CF-Client-Version" && value == CLIENT_VERSION));
    // The key sent is the public half of the one kept.
    let private = decode_wireguard_bytes::<32>(&wg.private_key).unwrap();
    assert_eq!(sent[0].body["key"], encode_wireguard_bytes(&x25519::public_key(&private).unwrap()));
    assert!(!sent[0].body.to_string().contains(&wg.private_key));

    let state = fake.state();
    let main = state.main.as_ref().unwrap();
    assert_eq!(
        (main.origin, main.server_id.as_deref(), main.has_license),
        (ipc::Origin::Registered, Some("id-main"), false)
    );
    let wire = serde_json::to_string(&state).unwrap();
    for secret in [wg.private_key.as_str(), TOKEN, DEVICE, LICENSE] {
        assert!(!wire.contains(secret), "{wire}");
    }
}

#[test]
fn a_failed_registration_keeps_the_working_identity() {
    let fake = registered();
    let before = fake.data.lock().unwrap().clone();
    for (status, body) in [(429, json!({})), (403, json!({ "secret": TOKEN })), (200, json!({ "id": "x" }))] {
        fake.reply(status, body);
        let why = fake.refusal(register_action(false));
        assert!(!why.contains(TOKEN), "{why}");
    }
    assert_eq!(*fake.data.lock().unwrap(), before);

    // An id that could leave its place in a path or header is not accepted.
    let mut hostile = registration();
    hostile["id"] = json!("../x");
    fake.reply(200, hostile);
    fake.refusal(register_action(false));
    assert_eq!(*fake.data.lock().unwrap(), before);
}

#[test]
fn data_from_a_newer_version_costs_no_registration() {
    let fake = Fake::default();
    *fake.data.lock().unwrap() = Some(json!({ "main": { "shape": 2 } }));
    assert!(matches!(fake.run(register_action(false)), Err(SourceError::Unreadable)));
    assert!(fake.sent.lock().unwrap().is_empty());
}

#[test]
fn a_license_is_bound_and_read_back() {
    let fake = registered();
    assert!(fake.refusal(ipc::Action::SetLicense { key: "short".into() }).contains("licence"));
    fake.reply(204, Value::Null);
    fake.reply(200, json!({ "account_type": "unlimited", "warp_plus": true, "premium_data": 7 }));
    fake.run(ipc::Action::SetLicense { key: format!(" {LICENSE} ") }).unwrap();

    let sent = fake.sent.lock().unwrap();
    let path = format!("/v0a5641/reg/{DEVICE}/account");
    assert_eq!((sent[1].verb, &sent[1].path, &sent[1].body), (Verb::Put, &path, &json!({ "license": LICENSE })));
    assert_eq!((sent[2].verb, &sent[2].path), (Verb::Get, &path));
    let bearer = format!("Bearer {TOKEN}");
    assert!(sent[2].headers.iter().any(|(name, value)| *name == "Authorization" && *value == bearer));
    let main = fake.state().main.unwrap();
    assert_eq!((main.has_license, main.warp_plus, main.premium_data), (true, Some(true), Some(7)));
    assert_eq!(fake.server("main").name, "Cloudflare WARP+");
}

#[test]
fn the_users_own_identity_is_used_as_it_is() {
    let fake = Fake::default();
    let conf = format!(
        "[Interface]\nPrivateKey = {PEER}\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\nMTU = 1360\n\
         [Peer]\nPublicKey = {PEER}\nEndpoint = 162.159.192.1:2408\nReserved = 9,8,7\n"
    );
    fake.run(ipc::Action::Import { text: conf, outer: false }).unwrap();
    let profile = fake.server("main");
    assert_eq!((profile.server.as_str(), profile.port), ("162.159.192.1", 2408));
    let wg = wireguard(&profile);
    assert_eq!((wg.private_key.as_str(), wg.mtu, wg.reserved), (PEER, Some(1360), Some([9, 8, 7])));
    assert!(fake.sent.lock().unwrap().is_empty(), "importing contacts nobody");
    assert_eq!(fake.state().main.unwrap().origin, ipc::Origin::Imported);
    assert!(fake.refusal(ipc::Action::Refresh).contains("imported"));

    for text in [
        "vless://secret-uuid@example.com:443",
        "[Interface]\nPrivateKey = secret-short-key\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = x\nEndpoint = a:1\n",
        "",
    ] {
        let why = fake.refusal(ipc::Action::Import { text: text.into(), outer: false });
        assert!(!why.contains("secret"), "{why}");
    }
    assert_eq!(wireguard(&fake.server("main")).private_key, PEER);
}

#[test]
fn options_change_the_server() {
    let fake = registered();
    fake.run(options(|o| {
        o.endpoint_family = ipc::EndpointFamily::Ipv6;
        o.tunnel_family = ipc::TunnelFamily::Ipv4;
        o.mtu = Some(1200);
        o.keepalive = Some(25);
        o.reserved = Some([4, 5, 6]);
    }))
    .unwrap();
    let profile = fake.server("main");
    assert_eq!((profile.server.as_str(), profile.port), ("2606:4700:d0::a29f:c009", 2408));
    let wg = wireguard(&profile);
    assert_eq!(wg.local_addresses, ["172.16.0.2/32"]);
    assert_eq!((wg.mtu, wg.keepalive, wg.reserved), (Some(1200), Some(25), Some([4, 5, 6])));

    fake.run(options(|o| o.endpoint = Some("162.159.193.5:500".into()))).unwrap();
    let profile = fake.server("main");
    assert_eq!((profile.server.as_str(), profile.port), ("162.159.193.5", 500));

    for bad in [
        options(|o| o.endpoint = Some("no-port".into())),
        options(|o| o.endpoint = Some("a b:1".into())),
        options(|o| o.mtu = Some(9000)),
        options(|o| o.mtu = Some(1200)),
        options(|o| o.keepalive = Some(0)),
    ] {
        fake.refusal(bad);
    }
    assert_eq!(fake.server("main"), profile);
}

#[test]
fn warp_in_warp_gives_the_outer_hop_room() {
    let fake = registered();
    fake.reply(200, registration());
    fake.run(register_action(true)).unwrap();
    let (main, outer) = (wireguard(&fake.server("main")), wireguard(&fake.server("outer")));
    assert_eq!((main.mtu, outer.mtu), (Some(1280), Some(1360)));
    assert_ne!(main.private_key, outer.private_key);
    assert_eq!(fake.server("outer").name, "Cloudflare WARP (outer)");
    xsecure_core::validate_chain(&fake.server("main"), &fake.server("outer")).unwrap();

    fake.run(ipc::Action::Remove { outer: true }).unwrap();
    assert!(fake.state().outer.is_none() && fake.state().main.is_some());
    fake.run(ipc::Action::Remove { outer: false }).unwrap();
    assert!(fake.servers.lock().unwrap().is_empty());
    assert_eq!(fake.state(), ipc::State::default());
}

#[test]
fn a_scan_keeps_the_fastest_endpoint_that_carries_traffic() {
    let mut fake = registered();
    let before = fake.server("main");
    assert!(fake.refusal(ipc::Action::Scan).contains("no endpoint"));
    assert_eq!(fake.server("main"), before);
    let scan = fake.state().scan.unwrap();
    assert_eq!((scan.tested, scan.working, scan.endpoint), (6, 0, None));

    fake.probed.lock().unwrap().clear();
    fake.delays = [("162.159.192.9:2408".to_string(), 90), ("engage.cloudflareclient.com:500".to_string(), 40)].into();
    fake.run(ipc::Action::Scan).unwrap();
    assert_eq!(
        *fake.probed.lock().unwrap(),
        [
            "engage.cloudflareclient.com:2408",
            "162.159.192.9:2408",
            "[2606:4700:d0::a29f:c009]:2408",
            "engage.cloudflareclient.com:500",
            "162.159.192.9:500",
            "[2606:4700:d0::a29f:c009]:500",
        ]
    );
    let state = fake.state();
    assert_eq!(state.options.endpoint.as_deref(), Some("engage.cloudflareclient.com:500"));
    let scan = state.scan.unwrap();
    assert_eq!((scan.working, scan.delay_ms), (2, Some(40)));
    assert_eq!(fake.server("main").port, 500);

    // A cancelled scan tests nothing and changes nothing.
    fake.probed.lock().unwrap().clear();
    let cancel = AtomicBool::new(false);
    cancel.store(true, Ordering::SeqCst);
    let cx = SourceCx::new(ViewCx::new(ProviderId::Warp, &fake), &cancel);
    assert!(matches!(Warp::run(&cx, ipc::Action::Scan), Err(SourceError::Cancelled)));
    assert!(fake.probed.lock().unwrap().is_empty());
}

#[test]
fn the_terms_date_is_rfc_3339() {
    assert_eq!(timestamp(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(timestamp(1_709_251_199), "2024-02-29T23:59:59.000Z");
    assert_eq!(timestamp(1_798_761_600), "2027-01-01T00:00:00.000Z");
}

fn conf(address: &str, extra: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {PEER}\nAddress = {address}\n\
         [Peer]\nPublicKey = {PEER}\nEndpoint = 162.159.192.1:2408\n{extra}"
    )
}

fn import_action(text: String) -> ipc::Action {
    ipc::Action::Import { text, outer: false }
}

#[test]
fn a_server_that_cannot_be_saved_changes_nothing() {
    let mut fake = registered();
    fake.delays = [("162.159.192.9:2408".to_string(), 90)].into();
    let (data, servers) = (fake.data.lock().unwrap().clone(), fake.servers.lock().unwrap().clone());
    fake.reject.store(true, Ordering::SeqCst);
    fake.reply(200, registration());
    for action in [
        register_action(false),
        import_action(conf("10.0.0.2/32", "")),
        options(|o| o.keepalive = Some(25)),
        ipc::Action::Scan,
        ipc::Action::Remove { outer: false },
    ] {
        fake.refusal(action);
        assert_eq!(*fake.data.lock().unwrap(), data);
        assert_eq!(*fake.servers.lock().unwrap(), servers);
    }
}

#[test]
fn removing_the_main_identity_leaves_the_outer_one_and_imports_working() {
    let fake = registered();
    fake.reply(200, registration());
    fake.run(register_action(true)).unwrap();
    fake.run(options(|o| {
        o.endpoint_family = ipc::EndpointFamily::Ipv4;
        o.tunnel_family = ipc::TunnelFamily::Ipv6;
    }))
    .unwrap();
    fake.run(ipc::Action::Remove { outer: false }).unwrap();
    assert!(fake.state().outer.is_some() && fake.servers.lock().unwrap().contains_key("outer"));

    // An imported identity has no endpoint addresses by family, and this one has no IPv6.
    fake.run(import_action(conf("10.0.0.2/32", ""))).unwrap();
    let profile = fake.server("main");
    assert_eq!(profile.server, "162.159.192.1");
    assert_eq!(wireguard(&profile).local_addresses, ["10.0.0.2/32"]);
    // Picking such a family now is still refused.
    fake.run(options(|_| {})).unwrap();
    assert!(fake.refusal(options(|o| o.endpoint_family = ipc::EndpointFamily::Ipv6)).contains("family"));

    fake.run(ipc::Action::Remove { outer: true }).unwrap();
    assert!(!fake.servers.lock().unwrap().contains_key("outer"));
}

#[test]
fn an_imported_keepalive_is_kept_unless_the_user_sets_one() {
    let key = PEER.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
    let link = format!("wireguard://{key}@162.159.192.1:2408?publickey={key}&address=10.0.0.2/32&keepalive=17");
    for text in [conf("10.0.0.2/32", "PersistentKeepalive = 17\n"), link] {
        let fake = Fake::default();
        fake.run(import_action(text)).unwrap();
        assert_eq!(wireguard(&fake.server("main")).keepalive, Some(17));
        fake.run(options(|o| o.keepalive = Some(40))).unwrap();
        assert_eq!(wireguard(&fake.server("main")).keepalive, Some(40));
        fake.run(options(|_| {})).unwrap();
        assert_eq!(wireguard(&fake.server("main")).keepalive, Some(17));
    }
}

#[test]
fn addresses_must_fit_their_family() {
    let fake = Fake::default();
    for bad in ["10.0.0.2/128", "10.0.0.2/33", "fd00::2/129", "10.0.0.2/x", "10.0.0.2/"] {
        fake.refusal(import_action(conf(bad, "")));
    }
    for (field, address) in [("v6", "172.16.0.2"), ("v4", "fd00::2"), ("v4", "")] {
        let mut reply = registration();
        reply["config"]["interface"]["addresses"][field] = json!(address);
        fake.reply(200, reply);
        assert!(fake.refusal(register_action(false)).contains("did not describe"), "{field} {address}");
    }
    assert!(fake.servers.lock().unwrap().is_empty());
    assert_eq!(fake.state(), ipc::State::default());
}

#[test]
fn a_long_hand_ipv6_endpoint_is_usable() {
    let fake = registered();
    fake.run(options(|o| o.endpoint = Some("[2606:4700:00d0:0000:0000:0000:a29f:c009]:2408".into()))).unwrap();
    assert_eq!(fake.server("main").server, "2606:4700:d0::a29f:c009");
}

#[test]
fn an_imported_identity_is_stored_in_the_form_the_engine_accepts() {
    for (written, stored) in [
        ("10.0.0.1", &["10.0.0.1/32"][..]),
        ("10.0.0.1/032", &["10.0.0.1/32"]),
        ("10.0.0.1/+32", &["10.0.0.1/32"]),
        ("10.0.0.1/24", &["10.0.0.1/24"]),
        ("FD00:0:0::0001", &["fd00::1/128"]),
        ("10.0.0.1, fd00::1/064", &["10.0.0.1/32", "fd00::1/64"]),
        // The engine refuses the same address twice, whatever its prefix.
        ("10.0.0.1/32, 10.0.0.1, 10.0.0.1/24, 10.0.0.2", &["10.0.0.1/32", "10.0.0.2/32"]),
    ] {
        let fake = Fake::default();
        fake.run(import_action(conf(written, ""))).unwrap();
        assert_eq!(wireguard(&fake.server("main")).local_addresses, stored, "{written}");
    }

    let key = PEER.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
    let fake = Fake::default();
    fake.run(import_action(format!("wireguard://%20{key}@162.159.192.1:2408?publickey={key}&address=10.0.0.1/%2B32"))).unwrap();
    let wg = wireguard(&fake.server("main"));
    assert_eq!((wg.private_key.as_str(), wg.local_addresses), (PEER, vec!["10.0.0.1/32".to_string()]));
}
