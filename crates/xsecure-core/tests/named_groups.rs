// SPDX-License-Identifier: GPL-2.0-or-later

//! Named split-tunnel groups: config stability, `match_host`, and (with `XSECURE_SINGBOX`) the
//! generated rules as the real engine evaluates them.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use xsecure_core::*;

use RouteTarget::{Direct, Proxy};

fn group(id: &str, target: RouteTarget, domains: Vec<DomainMatch>, ips: &[&str]) -> NamedGroup {
    NamedGroup {
        id: id.into(),
        name: format!("name-of-{id}"),
        enabled: true,
        target,
        domains,
        ips: ips.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn suffix(v: &str) -> DomainMatch {
    DomainMatch::Suffix(v.into())
}

fn base(mode: SplitMode) -> SplitTunnel {
    SplitTunnel {
        mode,
        domains: vec![suffix("ir"), DomainMatch::Keyword("cdn".into())],
        ips: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
        rule_groups: RuleGroups {
            domains: RuleGroup { enabled: true, target: Some(Direct) },
            ips: RuleGroup { enabled: true, target: Some(Direct) },
            ..RuleGroups::default()
        },
        ..SplitTunnel::default()
    }
}

fn grouped(mode: SplitMode) -> SplitTunnel {
    let mut split = base(mode);
    split.groups = vec![
        group(
            "video",
            Proxy,
            vec![suffix("aparat.ir"), DomainMatch::Exact("one.example".into()), DomainMatch::Keyword("tube".into())],
            &["203.0.113.128/25", "2001:db8:1::/48", "198.51.100.0/24"],
        ),
        group(
            "work",
            Direct,
            vec![suffix("live.aparat.ir"), suffix("one.example"), DomainMatch::Regex("^intra[0-9]+\\.".into())],
            &["203.0.113.192/26", "198.51.100.7"],
        ),
    ];
    split
}

/// Host, the target that must win (`None`: no entry), and the deciding group.
const TABLE: &[(&str, Option<RouteTarget>, Option<&str>)] = &[
    ("foo.ir", Some(Direct), None),
    ("aparat.ir", Some(Proxy), Some("video")),
    ("x.aparat.ir", Some(Proxy), Some("video")),
    ("live.aparat.ir", Some(Direct), Some("work")),
    ("a.live.aparat.ir", Some(Direct), Some("work")),
    ("one.example", Some(Proxy), Some("video")),
    ("sub.one.example", Some(Direct), Some("work")),
    ("tube.example", Some(Proxy), Some("video")),
    ("cdn.tube.example", Some(Direct), None),
    ("cdn.aparat.ir", Some(Proxy), Some("video")),
    ("intra1.example", Some(Direct), Some("work")),
    ("intra1.aparat.ir", Some(Proxy), Some("video")),
    ("other.example", None, None),
    ("203.0.113.1", Some(Direct), None),
    ("203.0.113.129", Some(Proxy), Some("video")),
    ("203.0.113.200", Some(Direct), Some("work")),
    ("198.51.100.1", Some(Proxy), Some("video")),
    ("198.51.100.7", Some(Direct), Some("work")),
    ("192.0.2.1", None, None),
    ("2001:db8::1", Some(Direct), None),
    ("2001:db8:1::1", Some(Proxy), Some("video")),
    ("2001:db9::1", None, None),
];

fn outbound(target: Option<RouteTarget>, mode: SplitMode) -> &'static str {
    match target {
        Some(Proxy) => "proxy",
        Some(Direct) => "direct",
        None if mode == SplitMode::Exclude => "proxy",
        None => "direct",
    }
}

fn opts() -> BuildOptions {
    BuildOptions {
        mode: ConnectMode::SystemProxy,
        clash_api_port: 9090,
        clash_api_secret: "secret".into(),
        mixed_port: 7890,
        log_path: "sing-box.log".into(),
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

fn profile() -> Profile {
    let protocol = Protocol::Trojan {
        password: "pw".into(),
        security: Security::Tls { sni: None, alpn: vec![], fingerprint: None, insecure: false },
        transport: Transport::Tcp,
        mux: false,
        fragment: None,
    };
    Profile { name: "n".into(), server: "proxy.invalid".into(), port: 443, protocol }
}

fn generated(split: &SplitTunnel) -> String {
    let (direct, proxy) = build_user_rule_sets(split).unwrap();
    let mut live = opts();
    live.user_rule_set_paths = Some(("d.json".into(), "p.json".into()));
    let a = build_config(&profile(), split, &opts()).unwrap();
    let b = build_config(&profile(), split, &live).unwrap();
    format!("{direct}{proxy}{a}{b}")
}

#[test]
fn inactive_groups_change_nothing() {
    for mode in [SplitMode::Off, SplitMode::Include, SplitMode::Exclude] {
        let plain = base(mode);
        let mut split = grouped(mode);
        if mode != SplitMode::Off {
            for g in &mut split.groups {
                g.enabled = false;
            }
        }
        split.groups.push(group("empty", Proxy, vec![], &[]));
        assert_eq!(generated(&plain), generated(&split), "{mode:?}");
        for (host, ..) in TABLE {
            assert_eq!(match_host(&plain, host), match_host(&split, host), "{mode:?} {host}");
        }
    }
}

#[test]
fn match_host_follows_precedence_and_names_the_group() {
    for mode in [SplitMode::Include, SplitMode::Exclude] {
        let split = grouped(mode);
        for &(host, target, group) in TABLE {
            let m = match_host(&split, host);
            // `192.0.2.1` and friends are public test ranges, so no private rule applies.
            assert_eq!(m.outbound, outbound(target, mode), "{mode:?} {host}: {m:?}");
            assert_eq!(m.group, group.map(|g| format!("name-of-{g}")), "{mode:?} {host}: {m:?}");
        }
    }
}

#[test]
fn group_entries_are_validated_and_names_stay_out_of_the_config() {
    let split = grouped(SplitMode::Exclude);
    let text = generated(&split);
    assert!(!text.contains("name-of-") && !text.contains("\"video\""), "{text}");

    let with = |g: NamedGroup| {
        let mut s = base(SplitMode::Exclude);
        s.groups = vec![g];
        validate_split(&s)
    };
    assert!(matches!(with(group("g", Proxy, vec![], &["1.2.3.4/40"])), Err(BuildError::BadIp(_))));
    assert!(matches!(with(group("g", Proxy, vec![suffix(" ")], &[])), Err(BuildError::Empty(_))));
    assert!(matches!(
        with(group("g", Proxy, vec![DomainMatch::Exact(".a.com".into())], &[])),
        Err(BuildError::LeadingDotExact(_))
    ));
    assert!(matches!(with(group("g", Proxy, vec![DomainMatch::Regex("(".into())], &[])), Err(BuildError::BadRegex(_))));
    // Disabled groups are not checked, as disabled base lists are not.
    let mut off = group("g", Proxy, vec![], &["nonsense"]);
    off.enabled = false;
    assert!(with(off).is_ok());
    // Too many holes is an error when saving, not at connect time.
    let holes: Vec<String> = (0..1_000).map(|i| format!("2001:db8:{i:x}::1")).collect();
    let holes: Vec<&str> = holes.iter().map(String::as_str).collect();
    let mut s = base(SplitMode::Exclude);
    s.ips = vec!["::/0".into()];
    s.groups = vec![group("g", Proxy, vec![], &holes)];
    assert_eq!(validate_split(&s), Err(BuildError::TooManyRanges(MAX_CARVED_EXTRA)));
}

fn singbox() -> Option<PathBuf> {
    let bin = std::env::var_os("XSECURE_SINGBOX").map(PathBuf::from);
    if bin.is_none() {
        assert!(std::env::var("XSECURE_REQUIRE_E2E").as_deref() != Ok("1"), "XSECURE_SINGBOX not set");
        eprintln!("SKIP: XSECURE_SINGBOX not set");
    }
    bin
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let d = std::env::temp_dir().join(format!("xsecure-groups-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_rule_sets(dir: &Path, split: &SplitTunnel) -> (PathBuf, PathBuf) {
    let (direct, proxy) = build_user_rule_sets(split).unwrap();
    let paths = (dir.join("user-direct.json"), dir.join("user-proxy.json"));
    std::fs::write(&paths.0, direct.to_string()).unwrap();
    std::fs::write(&paths.1, proxy.to_string()).unwrap();
    paths
}

/// `sing-box rule-set match` over both files, direct first, gives the same answers as the table.
#[test]
fn singbox_matches_the_generated_rule_sets() {
    let Some(bin) = singbox() else { return };
    let dir = Dir::new("match");
    for mode in [SplitMode::Include, SplitMode::Exclude] {
        let (direct, proxy) = write_rule_sets(&dir.0, &grouped(mode));
        let matches = |path: &Path, host: &str| {
            let out = Command::new(&bin).args(["rule-set", "match", "-f", "source"]).arg(path).arg(host).output().unwrap();
            let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(out.status.success(), "{text}");
            text.contains("match rules.")
        };
        for &(host, target, _) in TABLE {
            let got = if matches(&direct, host) {
                Some(Direct)
            } else if matches(&proxy, host) {
                Some(Proxy)
            } else {
                None
            };
            assert_eq!(got, target, "{mode:?} {host}");
        }
    }
}

struct Engine(Child);

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Answers every A query with `127.0.0.<last>`; other types get an empty answer.
fn fake_dns(last: u8) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let mut end = 12;
            while end < n && buf[end] != 0 {
                end += usize::from(buf[end]) + 1;
            }
            end += 5; // root label, type, class
            if end > n {
                continue;
            }
            let a = buf[end - 4..end - 2] == [0, 1];
            let mut reply = buf[..end].to_vec();
            reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
            if a {
                reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, last]);
            }
            let _ = socket.send_to(&reply, from);
        }
    });
    port
}

fn read_n(s: &mut TcpStream, n: usize) -> std::io::Result<Vec<u8>> {
    let mut v = vec![0; n];
    s.read_exact(&mut v)?;
    Ok(v)
}

/// The fake upstream proxy: a SOCKS5 server that reports each requested destination.
fn fake_proxy() -> (u16, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let serve = |s: &mut TcpStream| -> std::io::Result<String> {
                let hello = read_n(s, 2)?;
                read_n(s, usize::from(hello[1]))?;
                s.write_all(&[5, 0])?;
                let head = read_n(s, 4)?;
                let host = match head[3] {
                    1 => IpAddr::from(<[u8; 4]>::try_from(read_n(s, 4)?).unwrap()).to_string(),
                    4 => IpAddr::from(<[u8; 16]>::try_from(read_n(s, 16)?).unwrap()).to_string(),
                    _ => {
                        let len = read_n(s, 1)?[0];
                        String::from_utf8_lossy(&read_n(s, usize::from(len))?).into_owned()
                    }
                };
                read_n(s, 2)?;
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
                Ok(host)
            };
            if let Ok(host) = serve(&mut s) {
                let _ = tx.send(host);
            }
        }
    });
    (port, rx)
}

/// Where direct connections to a domain end up once the local resolver answers `127.0.0.1`.
fn direct_sink() -> (u16, Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let _ = tx.send(());
            drop(s);
        }
    });
    (port, rx)
}

struct Net {
    mixed: u16,
    dns: u16,
    sink_port: u16,
    proxied: Receiver<String>,
    direct: Receiver<()>,
}

impl Net {
    /// Opens a connection to `host` through the engine and reports where it went.
    fn route(&self, host: &str) -> RouteTarget {
        while self.proxied.try_recv().is_ok() {}
        while self.direct.try_recv().is_ok() {}
        let mut s = TcpStream::connect(("127.0.0.1", self.mixed)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        read_n(&mut s, 2).unwrap();
        let mut req = vec![5, 1, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => {
                req.push(1);
                req.extend(a.octets());
            }
            _ => {
                req.extend([3, host.len() as u8]);
                req.extend(host.as_bytes());
            }
        }
        req.extend(self.sink_port.to_be_bytes());
        s.write_all(&req).unwrap();
        let _ = s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes());
        // A direct connection to a documentation-range IP never completes; silence means direct.
        let wait = Duration::from_millis(if host.parse::<IpAddr>().is_ok() { 1_200 } else { 5_000 });
        let t0 = Instant::now();
        while t0.elapsed() < wait {
            if let Ok(seen) = self.proxied.try_recv() {
                assert_eq!(seen, host);
                return Proxy;
            }
            if self.direct.try_recv().is_ok() {
                return Direct;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(host.parse::<IpAddr>().is_ok(), "{host} reached neither side");
        Direct
    }

    /// Which DNS server answered an A query for `name`.
    fn resolve(&self, name: &str) -> RouteTarget {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend(label.as_bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        s.send_to(&q, ("127.0.0.1", self.dns)).unwrap();
        let mut buf = [0u8; 1500];
        let n = s.recv(&mut buf).unwrap_or_else(|e| panic!("no DNS answer for {name}: {e}"));
        match buf[n - 4..n] {
            [127, 0, 0, 1] => Direct,
            [127, 0, 0, 2] => Proxy,
            _ => panic!("unexpected DNS answer for {name}: {:?}", &buf[..n]),
        }
    }
}

/// Starts sing-box on the generated config, with the proxy outbound and both DNS servers faked.
fn start_engine(bin: &Path, dir: &Path, split: &SplitTunnel, live: bool) -> (Engine, Net) {
    let (proxy_port, proxied) = fake_proxy();
    let (sink_port, direct) = direct_sink();
    let (local, remote) = (fake_dns(1), fake_dns(2));
    let mut o = opts();
    o.mixed_port = free_port();
    o.clash_api_port = free_port();
    o.log_path = dir.join("sing-box.log").to_string_lossy().into_owned();
    o.local_dns = Some(format!("udp://127.0.0.1:{local}"));
    o.remote_dns = format!("udp://127.0.0.1:{remote}");
    if live {
        let (d, p) = write_rule_sets(dir, split);
        o.user_rule_set_paths = Some((d.to_string_lossy().into_owned(), p.to_string_lossy().into_owned()));
    }
    let mut cfg: Value = build_config(&profile(), split, &o).unwrap();
    let dns = free_port();
    cfg["inbounds"].as_array_mut().unwrap().push(json!({
        "type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": dns, "network": "udp"
    }));
    cfg["outbounds"][0] =
        json!({"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": proxy_port});
    cfg["dns"]["servers"][0].as_object_mut().unwrap().remove("detour");
    cfg["dns"]["disable_cache"] = json!(true);
    let path = dir.join("config.json");
    std::fs::write(&path, cfg.to_string()).unwrap();
    let engine = Engine(Command::new(bin).arg("run").arg("-c").arg(&path).arg("-D").arg(dir).spawn().unwrap());
    let t0 = Instant::now();
    while TcpStream::connect(("127.0.0.1", o.mixed_port)).is_err() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "sing-box did not start: {}",
            std::fs::read_to_string(dir.join("sing-box.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    (engine, Net { mixed: o.mixed_port, dns, sink_port, proxied, direct })
}

#[test]
fn singbox_routes_and_resolves_as_specified() {
    let Some(bin) = singbox() else { return };
    if std::env::var("XSECURE_E2E").as_deref() != Ok("1") {
        eprintln!("SKIP: XSECURE_E2E!=1");
        return;
    }
    let mut failures = Vec::new();
    for mode in [SplitMode::Include, SplitMode::Exclude] {
        for live in [true, false] {
            let dir = Dir::new("run");
            let split = grouped(mode);
            let (_engine, net) = start_engine(&bin, &dir.0, &split, live);
            // IPv6 literals are covered by `rule-set match`.
            for &(host, target, _) in TABLE.iter().filter(|t| !t.0.contains(':')) {
                let want = outbound(target, mode) == "proxy";
                let got = net.route(host) == Proxy;
                if got != want {
                    failures.push(format!("route {mode:?} live={live} {host}: proxy={got}, want {want}"));
                }
                if host.parse::<IpAddr>().is_err() {
                    let got = net.resolve(host) == Proxy;
                    if got != want {
                        failures.push(format!("dns {mode:?} live={live} {host}: remote={got}, want {want}"));
                    }
                }
            }
            if live {
                // Retargeting a group reloads without a restart.
                let mut changed = split.clone();
                changed.groups[0].target = Direct;
                write_rule_sets(&dir.0, &changed);
                let t0 = Instant::now();
                while net.route("x.aparat.ir") != Direct || net.resolve("x.aparat.ir") != Direct {
                    assert!(t0.elapsed() < Duration::from_secs(10), "rule-set was not reloaded");
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
