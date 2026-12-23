// SPDX-License-Identifier: GPL-2.0-or-later

//! Characterization baseline for the provider-layer work (package 0A). It records what
//! `xsecure-core` does today, oddities included; a port must not change these files.
//!
//! - Inputs (hand-written saved profiles, never rewritten by a test):
//!   `golden/baseline_profiles.json`, `golden/baseline_openvpn_profiles.json`.
//! - Outputs (`UPDATE_GOLDEN=1` rewrites them): `golden/baseline.json` and, for everything that
//!   involves OpenVPN, `golden/baseline_openvpn.json`. Each has its own test, so
//!   `cargo test -p xsecure-core --test baseline openvpn` regenerates the OpenVPN file alone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use xsecure_core::links::validate_edit;
use xsecure_core::sidecar::xray::build_xray_chain_hub_config;
use xsecure_core::singbox::{add_proxy_inbound, build_selector_config, validate_chain_hop};
use xsecure_core::split_tunnel::{AppMatch, DomainMatch, SplitMode, SplitTunnel};
use xsecure_core::*;

type Cases = BTreeMap<String, Profile>;

fn golden_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(file)
}

fn read_json(file: &str) -> Value {
    let path = golden_path(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"))
}

fn load(file: &str) -> Cases {
    serde_json::from_value(read_json(file)).unwrap_or_else(|e| panic!("saved profiles in {file} no longer load: {e}"))
}

fn main_cases() -> Cases {
    load("baseline_profiles.json")
}

fn openvpn_cases() -> Cases {
    load("baseline_openvpn_profiles.json")
}

fn opts(mode: ConnectMode) -> BuildOptions {
    BuildOptions {
        mode,
        clash_api_port: 9090,
        clash_api_secret: "synthetic-secret".into(),
        mixed_port: 7890,
        log_path: r"C:\ProgramData\xsecure\sing-box.log".into(),
        sidecar: None,
        sidecar_binaries: vec![],
        remote_dns: "https://1.1.1.1/dns-query".into(),
        local_dns: None,
        rule_set_base_url: RuleSetUrls::default(),
        tun_ipv6: true,
        tun_name: None,
        tun_stack: TunStack::Mixed,
        cache_path: None,
        user_rule_set_paths: None,
    }
}

fn split(mode: SplitMode) -> SplitTunnel {
    SplitTunnel {
        mode,
        apps: vec![],
        ips: vec![],
        domains: vec![],
        geoip: vec![],
        geosite: vec![],
        app_routes: vec![],
        rule_groups: Default::default(),
        groups: vec![],
    }
}

fn busy_split(mode: SplitMode) -> SplitTunnel {
    SplitTunnel {
        apps: vec![AppMatch::Name("app.exe".into())],
        ips: vec!["192.0.2.0/24".into()],
        domains: vec![DomainMatch::Suffix("example.net".into())],
        geoip: vec!["ir".into()],
        ..split(mode)
    }
}

fn endpoint(port: u16) -> SidecarEndpoint {
    SidecarEndpoint { port, username: Some("socks-user".into()), password: Some("socks-pass".into()), udp: true }
}

/// One fixed loopback endpoint for every sidecar profile.
fn endpoints(cases: &Cases) -> BTreeMap<String, SidecarEndpoint> {
    cases
        .iter()
        .filter(|(_, p)| p.kind() == ProtocolKind::Sidecar)
        .zip(20000u16..)
        .map(|((id, _), port)| (id.clone(), endpoint(port)))
        .collect()
}

fn result<E: std::fmt::Display>(r: Result<Value, E>) -> Value {
    match r {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "error": e.to_string() }),
    }
}

/// The single-server config, as the service builds it (sidecars on a fixed endpoint).
fn single(p: &Profile, split: &SplitTunnel, mode: ConnectMode) -> Result<Value, BuildError> {
    let mut o = opts(mode);
    if p.kind() == ProtocolKind::Sidecar {
        o.sidecar = Some(endpoint(10808));
    }
    build_config(p, split, &o)
}

fn sidecar_files(p: &Profile) -> Value {
    const DATA: &str = r"C:\ProgramData\xsecure\sidecar\data";
    const NETWORK: &[u8] = br#"{"PropagationChannelId":"FILECHANNEL","SponsorId":"FILESPONSOR","TargetServerEntry":"synthetic-entry","DataRootDirectory":"ignored"}"#;
    let files = |r: Result<SidecarFiles, SidecarConfigError>| {
        result(r.map(|f| {
            let mut out = Map::new();
            for (name, bytes) in f.files {
                let text = String::from_utf8(bytes).expect("utf-8 sidecar file");
                let body = serde_json::from_str(&text).unwrap_or_else(|_| json!(text.lines().collect::<Vec<_>>()));
                out.insert(name, body);
            }
            Value::Object(out)
        }))
    };
    match p.engine() {
        EngineKind::Sidecar(SidecarKind::Xray) => files(build_xray_config(p, 10808, "socks-user", "socks-pass")),
        EngineKind::Sidecar(SidecarKind::Tor) => json!({
            "plain": files(build_tor_config(p, 10808, DATA, None, None)),
            "with_transports": files(build_tor_config(
                p, 10808, DATA,
                Some(r"C:\xsecure\engines\lyrebird.exe"),
                Some(r"C:\xsecure\engines\conjure-client.exe"),
            )),
        }),
        EngineKind::Sidecar(SidecarKind::Psiphon) => json!({
            "with_network": files(build_psiphon_config(p, 10808, DATA, NETWORK)),
            "empty_network": files(build_psiphon_config(p, 10808, DATA, b"{}")),
        }),
        EngineKind::Sidecar(SidecarKind::AmneziaWg) => files(build_awg_config(p, 10808, "socks-user", "socks-pass")),
        EngineKind::SingBox | EngineKind::KernelTunnel => Value::Null,
    }
}

fn parsed(r: Result<Profile, LinkError>, original: &Profile) -> Value {
    match r {
        Ok(q) if q == *original => json!("same"),
        Ok(q) => json!({ "changed": q }),
        Err(e) => json!({ "error": e.to_string() }),
    }
}

fn hop(p: &Profile, entry: bool) -> String {
    validate_chain_hop(p, entry).map_or_else(|e| e.to_string(), |()| "ok".into())
}

fn describe(p: &Profile) -> Value {
    let link = to_link(p);
    let mut out = json!({
        "engine": format!("{:?}", p.engine()),
        "kind": format!("{:?}", p.kind()),
        "engine_name": p.engine_name(),
        "protocol_name": p.protocol_name(),
        "supports_udp": p.supports_udp(),
        "logs_in_on_start": p.logs_in_on_start(),
        "config": result(single(p, &split(SplitMode::Off), ConnectMode::Tun)),
        "sidecar_files": sidecar_files(p),
        "link": link,
        "parse_link": parsed(parse_link(&link), p),
        "validate_edit": parsed(validate_edit(p), p),
        "as_entry": hop(p, true),
        "as_exit": hop(p, false),
    });
    if p.kind() == ProtocolKind::Sidecar {
        out["config_without_sidecar"] = result(build_config(p, &split(SplitMode::Off), &opts(ConnectMode::Tun)));
    }
    out
}

/// What core says about `exit` reached through `entry`, including whether the config then builds.
fn pair(exit_id: &str, exit: &Profile, entry_id: &str, entry: &Profile) -> String {
    if let Err(e) = validate_chain(exit, entry) {
        return e.to_string();
    }
    let mut out = String::from(if chain_supports_udp(exit, entry) { "ok udp" } else { "ok tcp-only" });
    if exit.kind() == ProtocolKind::SingBox && entry.kind() == ProtocolKind::SingBox
        && let Err(e) = build_config_via(exit, entry, &split(SplitMode::Off), &opts(ConnectMode::Tun))
    {
        out += &format!("; build_config_via: {e}");
    }
    // Ids differ even for a server paired with itself, to reach past the same-id refusal.
    let exit_key = format!("exit-{exit_id}");
    let hop = FirstHop { id: format!("entry-{entry_id}"), profile: entry.clone() };
    let sidecars = BTreeMap::from([(exit_key.clone(), endpoint(20001)), (hop.id.clone(), endpoint(20002))]);
    let selector = build_selector_config_with(
        &[(&exit_key, exit)],
        &exit_key,
        &split(SplitMode::Off),
        &opts(ConnectMode::Tun),
        &sidecars,
        Some(&hop),
    );
    if let Err(e) = selector {
        out += &format!("; selector: {e}");
    }
    out
}

/// `exit -> outcome -> entries`, for the pairs `keep` selects.
fn matrix(all: &Cases, keep: impl Fn(&str, &str) -> bool) -> Value {
    let mut out = Map::new();
    for (exit_id, exit) in all {
        let mut by_outcome: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for (entry_id, entry) in all.iter().filter(|(entry_id, _)| keep(exit_id, entry_id)) {
            by_outcome.entry(pair(exit_id, exit, entry_id, entry)).or_default().push(entry_id);
        }
        if !by_outcome.is_empty() {
            out.insert(exit_id.clone(), json!(by_outcome));
        }
    }
    Value::Object(out)
}

fn members<'a>(all: &'a Cases, ids: &[&'a str]) -> Vec<(&'a str, &'a Profile)> {
    ids.iter().map(|&id| (id, all.get(id).unwrap_or_else(|| panic!("no case {id}")))).collect()
}

fn selector(all: &Cases, ids: &[&str], default: &str, mode: SplitMode, entry: Option<&str>) -> Value {
    let hop = entry.map(|id| FirstHop { id: id.into(), profile: all[id].clone() });
    result(build_selector_config_with(
        &members(all, ids),
        default,
        &busy_split(mode),
        &opts(ConnectMode::Tun),
        &endpoints(all),
        hop.as_ref(),
    ))
}

fn url_test(all: &Cases, ids: &[&str], entry: Option<&str>) -> Value {
    let hop = entry.map(|id| FirstHop { id: id.into(), profile: all[id].clone() });
    result(build_urltest_config_with_via(
        &members(all, ids),
        9091,
        "synthetic-secret",
        "urltest.log",
        &endpoints(all),
        hop.as_ref(),
        "https://1.1.1.1/dns-query",
    ))
}

fn auto(all: &Cases, ids: &[&str]) -> Value {
    let list: Vec<&Profile> = members(all, ids).into_iter().map(|(_, p)| p).collect();
    result(build_group_config(&list, &split(SplitMode::Off), &opts(ConnectMode::Tun)))
}

fn chain(all: &Cases, exit: &str, entry: &str) -> Value {
    result(build_config_via(&all[exit], &all[entry], &busy_split(SplitMode::Exclude), &opts(ConnectMode::Tun)))
}

fn main_groups(all: &Cases) -> Value {
    const MIXED: &[&str] =
        &["vless-reality", "hy2", "wg-full", "socks-auth", "vless-xhttp", "tor-direct", "awg-full"];
    let mut probe_inbound = build_selector_config(
        &members(all, &["vless-tcp", "wg-full"]),
        "vless-tcp",
        &split(SplitMode::Off),
        &opts(ConnectMode::Tun),
    )
    .unwrap();
    add_proxy_inbound(&mut probe_inbound, "probe", "p-vless-tcp", &endpoint(10900), Some(("udp://9.9.9.9", false)))
        .unwrap();
    let probe = |ids: &[&str]| {
        let targets: Vec<ProbeInbound<'_>> = members(all, ids)
            .into_iter()
            .zip(30000u16..)
            .map(|((id, profile), port)| ProbeInbound { id, profile, port })
            .collect();
        result(build_probe_config(
            &targets, "probe-user", "probe-pass", "https://1.1.1.1/dns-query", 9092, "synthetic-secret", "probe.log",
        ))
    };
    let link = |mode, ipv6| {
        let ips = vec!["203.0.113.200".to_string(), "2001:db8::200".to_string(), "not-an-ip".to_string()];
        result(build_link_config("ike.example.test", &ips, "xsecure-ike", ipv6, &busy_split(SplitMode::Exclude), &opts(mode)))
    };
    let hub: Vec<(&Profile, u16)> =
        vec![(&all["vless-xhttp"], 11001), (&all["trojan-fragment"], 11002), (&all["vmess-fragment"], 11003)];
    let chained: Vec<(&Profile, u16, bool)> =
        vec![(&all["vless-xhttp"], 11001, false), (&all["trojan-fragment"], 11002, true), (&all["vmess-xhttp"], 11003, true)];
    let bytes = |r: Result<SidecarFiles, SidecarConfigError>| {
        result(r.map(|f| serde_json::from_slice::<Value>(&f.files[0].1).unwrap()))
    };

    json!({
        "auto_single": auto(all, &["vless-tcp"]),
        "auto_three": auto(all, &["vless-tcp", "hy2", "wg-full"]),
        // Core does not refuse login-on-start servers in Auto; that is left to the service.
        "auto_openconnect": auto(all, &["vless-tcp", "openconnect-anyconnect"]),
        "auto_sidecar_member": auto(all, &["vless-tcp", "tor-direct"]),
        "auto_empty": auto(all, &[]),
        "selector_mixed_off": selector(all, MIXED, "vless-reality", SplitMode::Off, None),
        "selector_mixed_include": selector(all, MIXED, "tor-direct", SplitMode::Include, None),
        "selector_tcp_only": selector(all, &["http-plain", "ssh-password"], "http-plain", SplitMode::Exclude, None),
        "selector_via_singbox": selector(all, &["vless-reality", "wg-minimal", "hy2", "vless-xhttp"], "hy2", SplitMode::Exclude, Some("trojan-tls")),
        "selector_via_xray": selector(all, &["vless-reality", "socks-auth"], "vless-reality", SplitMode::Exclude, Some("vless-xhttp")),
        "selector_via_tcp_only_entry": selector(all, &["socks-auth", "ss-plain", "vless-tcp"], "vless-tcp", SplitMode::Off, Some("ssh-password")),
        "selector_entry_is_member": selector(all, &["vless-tcp", "trojan-tls"], "vless-tcp", SplitMode::Off, Some("trojan-tls")),
        "selector_kernel_member": selector(all, &["vless-tcp", "ikev2-eap"], "vless-tcp", SplitMode::Off, None),
        "selector_unsupported_member": selector(all, &["vless-tcp", "naive-https"], "vless-tcp", SplitMode::Off, None),
        "selector_missing_default": selector(all, &["vless-tcp"], "trojan-tls", SplitMode::Off, None),
        "selector_no_sidecar_endpoint": result(build_selector_config(
            &members(all, &["vless-xhttp"]), "vless-xhttp", &split(SplitMode::Off), &opts(ConnectMode::Tun),
        )),
        "urltest_mixed": url_test(all, MIXED, None),
        "urltest_openconnect": url_test(all, &["openconnect-anyconnect", "openconnect-gp"], None),
        "urltest_via_singbox": url_test(all, &["vless-reality", "wg-minimal", "vless-xhttp"], Some("trojan-tls")),
        "urltest_via_xray": url_test(all, &["vless-reality"], Some("vless-xhttp")),
        "probe_singbox": probe(&["vless-tcp", "wg-full"]),
        "probe_sidecar": probe(&["vless-tcp", "vless-xhttp"]),
        "add_proxy_inbound": probe_inbound,
        "link_tun_v4": link(ConnectMode::Tun, false),
        "link_system_proxy_v6": link(ConnectMode::SystemProxy, true),
        "chain_ss_over_http": chain(all, "ss-plain", "http-plain"),
        "chain_socks_over_ssh": chain(all, "socks-auth", "ssh-password"),
        "chain_vless_over_hy2": chain(all, "vless-tcp", "hy2"),
        "chain_wg_hostname_over_vless": chain(all, "wg-minimal", "vless-tcp"),
        "chain_openconnect_over_ss": chain(all, "openconnect-anyconnect", "ss-plain"),
        "chain_vless_over_wg": chain(all, "vless-tcp", "wg-full"),
        "chain_hy2_over_http": chain(all, "hy2", "http-plain"),
        "xray_hub": bytes(build_xray_hub_config(&hub, "socks-user", "socks-pass")),
        "xray_hub_chained": bytes(build_xray_chain_hub_config(&chained, "socks-user", "socks-pass", Some(&endpoint(10950)))),
        "xray_hub_no_bridge": bytes(build_xray_chain_hub_config(&chained, "socks-user", "socks-pass", None)),
        "xray_hub_wrong_engine": bytes(build_xray_hub_config(&[(&all["vless-tcp"], 11001)], "socks-user", "socks-pass")),
    })
}

/// Modes that change the route rules, for one server per engine branch and UDP class.
fn split_modes(all: &Cases) -> Value {
    let mut out = Map::new();
    for id in ["vless-tcp", "http-plain", "wg-full", "openconnect-anyconnect", "vless-xhttp", "tor-direct", "awg-full"] {
        for (name, mode, connect) in [
            ("include_tun", SplitMode::Include, ConnectMode::Tun),
            ("exclude_tun", SplitMode::Exclude, ConnectMode::Tun),
            ("off_system_proxy", SplitMode::Off, ConnectMode::SystemProxy),
        ] {
            // Only `route`, `dns` and the outbounds differ between servers.
            let cfg = single(&all[id], &busy_split(mode), connect)
                .map(|c| json!({ "route": c["route"]["rules"], "final": c["route"]["final"], "dns": c["dns"] }));
            out.insert(format!("{id} {name}"), result(cfg));
        }
    }
    Value::Object(out)
}

fn text_inputs(inputs: &[(&str, &str)]) -> Value {
    let mut out = Map::new();
    for (name, text) in inputs {
        let (ok, errors) = parse_many(text);
        let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
        out.insert((*name).into(), json!({ "profiles": ok, "errors": errors }));
    }
    Value::Object(out)
}

fn main_inputs() -> Value {
    const WG: &str = "[Interface]\nPrivateKey = AQEB\nAddress = 10.0.0.2/32, fd00::2/128\nMTU = 1280\n\
        [Peer]\nPublicKey = AgIC\nEndpoint = [2001:db8::1]:51820\n# see https://example.test/help\n";
    let awg = WG.replace("MTU = 1280\n", "Jc = 4\nDNS = 192.0.2.53\n");
    // base64 of "trojan://pw@b64.example.test:443#one\nsocks5://b64.example.test:1080#two"
    let list = "dHJvamFuOi8vcHdAYjY0LmV4YW1wbGUudGVzdDo0NDMjb25lCnNvY2tzNTovL2I2NC5leGFtcGxlLnRlc3Q6MTA4MCN0d28=";
    let vpn = "vpn://eyJjb250YWluZXJzIjpbeyJhd2ciOnsibGFzdF9jb25maWciOiJbSW50ZXJmYWNlXVxuUHJpdmF0ZUtleT1BUUVCXG5KYz00XG5bUGVlcl1cblB1YmxpY0tleT1BZ0lDXG5FbmRwb2ludD0xOTIuMC4yLjk6NTE4MjAifX1dLCJkZXNjcmlwdGlvbiI6InZwbiBzYW1wbGUifQ";
    text_inputs(&[
        ("wireguard_conf", WG),
        ("amneziawg_conf", &awg),
        ("base64_list", list),
        ("vpn_link", vpn),
        ("vpn_link_compressed", "vpn://AAAAAAAA"),
        ("aliases", "hy2://pw@a.example.test:443\nsocks://YWxpY2U6cHc=@a.example.test:1080\nwg://AQEB@a.example.test:51820?publickey=AgIC\nhttps://a.example.test\nssh://bob@a.example.test"),
        ("raw_bridges", "Bridge obfs4 192.0.2.1:443 AAAA cert=x\nobfs4 192.0.2.2:443 BBBB cert=y\n"),
        ("mixed_garbage", "trojan://pw@a.example.test:443#ok\nnope://x\nvless://@a.example.test:443\njust words"),
        ("empty", "  \n"),
    ])
}

/// JSON on one line when short, so the golden files stay readable and diff well.
fn render(v: &Value, indent: usize) -> String {
    let compact = serde_json::to_string(v).unwrap();
    if compact.len() + indent <= 110 {
        return compact;
    }
    let pad = " ".repeat(indent + 1);
    let end = " ".repeat(indent);
    match v {
        Value::Object(m) => {
            let body: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{pad}{}: {}", json!(k), render(v, indent + 1)))
                .collect();
            format!("{{\n{}\n{end}}}", body.join(",\n"))
        }
        Value::Array(a) if a.iter().all(Value::is_string) => {
            let mut lines = vec![String::new()];
            for item in a {
                let item = item.to_string();
                let line = lines.last_mut().unwrap();
                if !line.is_empty() && line.len() + item.len() + indent > 108 {
                    line.push(',');
                    lines.push(item);
                } else {
                    if !line.is_empty() {
                        line.push(',');
                    }
                    line.push_str(&item);
                }
            }
            format!("[\n{pad}{}\n{end}]", lines.join(&format!("\n{pad}")))
        }
        Value::Array(a) => {
            let body: Vec<String> = a.iter().map(|v| format!("{pad}{}", render(v, indent + 1))).collect();
            format!("[\n{}\n{end}]", body.join(",\n"))
        }
        _ => compact,
    }
}

fn differences(path: &str, want: &Value, got: &Value, out: &mut Vec<String>) {
    match (want, got) {
        _ if want == got || out.len() >= 10 => {}
        (Value::Object(a), Value::Object(b)) => {
            for k in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
                let null = Value::Null;
                differences(&format!("{path}/{k}"), a.get(k).unwrap_or(&null), b.get(k).unwrap_or(&null), out);
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (i, (a, b)) in a.iter().zip(b).enumerate() {
                differences(&format!("{path}/{i}"), a, b, out);
            }
        }
        _ => out.push(format!("{path}\n  golden: {want}\n  now:    {got}")),
    }
}

fn check_golden(file: &str, got: &Value) {
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(golden_path(file), render(got, 0) + "\n").unwrap();
        return;
    }
    let mut diff = Vec::new();
    differences("", &read_json(file), got, &mut diff);
    assert!(diff.is_empty(), "{file} differs (UPDATE_GOLDEN=1 to rewrite):\n{}", diff.join("\n"));
}

#[test]
fn baseline_without_openvpn() {
    let all = main_cases();
    let cases: Map<String, Value> = all.iter().map(|(id, p)| (id.clone(), describe(p))).collect();
    check_golden(
        "baseline.json",
        &json!({
            "cases": cases,
            "chain_matrix": matrix(&all, |_, _| true),
            "groups": main_groups(&all),
            "split_modes": split_modes(&all),
            "parse_many": main_inputs(),
        }),
    );
}

#[test]
fn baseline_openvpn() {
    let ovpn = openvpn_cases();
    let mut all = main_cases();
    all.extend(ovpn.clone());
    let cases: Map<String, Value> = ovpn.iter().map(|(id, p)| (id.clone(), describe(p))).collect();
    let mut modes = Map::new();
    for id in ["ovpn-udp", "ovpn-route-nopull", "ovpn-mixed-remotes"] {
        for (name, mode, connect) in [
            ("include_tun", SplitMode::Include, ConnectMode::Tun),
            ("off_system_proxy", SplitMode::Off, ConnectMode::SystemProxy),
        ] {
            let cfg = single(&all[id], &busy_split(mode), connect)
                .map(|c| json!({ "route": c["route"]["rules"], "final": c["route"]["final"], "dns": c["dns"] }));
            modes.insert(format!("{id} {name}"), result(cfg));
        }
    }
    const CONF: &str = "client\ndev tun\nproto tcp\nremote conf.example.test 443\n# https://example.test/help\n\
        <ca>\nQ0E=\n</ca>\n<auth-user-pass>\nalice\nsynthetic-pw\n</auth-user-pass>\n";
    check_golden(
        "baseline_openvpn.json",
        &json!({
            "cases": cases,
            "chain_matrix": matrix(&all, |exit, entry| ovpn.contains_key(exit) || ovpn.contains_key(entry)),
            "split_modes": modes,
            "groups": {
                // Core builds these although each member logs in on start; the service must not ask.
                "auto": auto(&all, &["ovpn-udp", "ovpn-auth"]),
                "urltest": url_test(&all, &["ovpn-udp", "ovpn-tcp", "ovpn-mixed-remotes"], None),
                "urltest_via": url_test(&all, &["ovpn-udp", "ovpn-mixed-remotes"], Some("vless-tcp")),
                "selector": selector(&all, &["vless-tcp", "ovpn-udp", "ovpn-mixed-remotes"], "ovpn-udp", SplitMode::Off, None),
                "selector_via_singbox": selector(&all, &["ovpn-udp", "ovpn-mixed-remotes"], "ovpn-udp", SplitMode::Exclude, Some("vless-tcp")),
                "selector_via_openvpn": selector(&all, &["vless-tcp", "wg-minimal"], "vless-tcp", SplitMode::Exclude, Some("ovpn-mixed-remotes")),
                "chain_over_vless": chain(&all, "ovpn-mixed-remotes", "vless-tcp"),
                "chain_over_http": chain(&all, "ovpn-tcp", "http-plain"),
                "chain_as_entry": chain(&all, "wg-minimal", "ovpn-udp"),
            },
            "parse_many": text_inputs(&[
                ("ovpn_text", CONF),
                ("openvpn_link", "openvpn://alice:pw@link.example.test:443?proto=tcp&dco=0#linked"),
                ("openvpn_link_minimal", "openvpn://link.example.test"),
            ]),
        }),
    );
}

/// The name of each variant; a new one fails to compile here until it gets a saved-profile fixture.
fn variant(p: &Protocol) -> &'static str {
    match p {
        Protocol::Vless { .. } => "Vless",
        Protocol::Vmess { .. } => "Vmess",
        Protocol::Trojan { .. } => "Trojan",
        Protocol::Shadowsocks { .. } => "Shadowsocks",
        Protocol::Hysteria2 { .. } => "Hysteria2",
        Protocol::Hysteria { .. } => "Hysteria",
        Protocol::Tuic { .. } => "Tuic",
        Protocol::WireGuard { .. } => "WireGuard",
        Protocol::Ssh { .. } => "Ssh",
        Protocol::AnyTls { .. } => "AnyTls",
        Protocol::ShadowTls { .. } => "ShadowTls",
        Protocol::Naive { .. } => "Naive",
        Protocol::Socks { .. } => "Socks",
        Protocol::Http { .. } => "Http",
        Protocol::Tor { .. } => "Tor",
        Protocol::Psiphon { .. } => "Psiphon",
        Protocol::AmneziaWg { .. } => "AmneziaWg",
        Protocol::OpenConnect { .. } => "OpenConnect",
        Protocol::OpenVpn { .. } => "OpenVpn",
        Protocol::IkeV2 { .. } => "IkeV2",
    }
}

/// Every key of `saved` is still there with the same value; fields added since are allowed.
fn contains(now: &Value, saved: &Value) -> bool {
    match (now, saved) {
        (Value::Object(now), Value::Object(saved)) => {
            saved.iter().all(|(k, v)| now.get(k).is_some_and(|n| contains(n, v)))
        }
        _ => now == saved,
    }
}

fn check_saved(file: &str) -> BTreeSet<&'static str> {
    let saved = read_json(file);
    let mut seen = BTreeSet::new();
    for (id, p) in load(file) {
        let now = serde_json::to_value(&p).unwrap();
        assert!(contains(&now, &saved[&id]), "{id}: saved fields changed or were dropped\n{now}");
        assert_eq!(serde_json::from_value::<Profile>(now).unwrap(), p, "{id} does not round-trip");
        seen.insert(variant(&p.protocol));
    }
    seen
}

#[test]
fn saved_profiles_still_load() {
    assert_eq!(check_saved("baseline_profiles.json").len(), 19, "every variant but OpenVpn");
}

#[test]
fn saved_openvpn_profiles_still_load() {
    assert_eq!(check_saved("baseline_openvpn_profiles.json"), BTreeSet::from(["OpenVpn"]));
}

/// Configs that `sing-box check` refuses today. Runs only with `XSECURE_SINGBOX` set (the rules of
/// docs/testing.md); OpenVPN and OpenConnect are left out because their keys here are fake.
#[test]
fn singbox_check_refusals() {
    let Some(bin) = std::env::var_os("XSECURE_SINGBOX") else {
        assert!(
            std::env::var("XSECURE_REQUIRE_E2E").as_deref() != Ok("1"),
            "required prerequisite missing in CI: XSECURE_SINGBOX"
        );
        eprintln!("SKIP: XSECURE_SINGBOX not set (sing-box check skipped)");
        return;
    };
    let tmp = std::env::temp_dir().join(format!("xsecure-baseline-{}.json", std::process::id()));
    let mut refused = Vec::new();
    for (id, p) in main_cases() {
        let Ok(cfg) = single(&p, &split(SplitMode::Off), ConnectMode::Tun) else { continue };
        std::fs::write(&tmp, cfg.to_string()).unwrap();
        let out = std::process::Command::new(&bin).arg("check").arg("-c").arg(&tmp).output().unwrap();
        if !out.status.success() {
            eprintln!("{id}: {}", String::from_utf8_lossy(&out.stderr));
            refused.push(id);
        }
    }
    let _ = std::fs::remove_file(&tmp);
    // Both only because their synthetic fingerprint and private key are not real ones.
    assert_eq!(refused, ["openconnect-anyconnect", "ssh-key"]);
}
