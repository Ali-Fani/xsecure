// SPDX-License-Identifier: GPL-2.0-or-later

//! `xsecure` command-line client: talks to the service over `\\.\pipe\xsecure`, hello first.

#[cfg(not(windows))]
fn main() {
    eprintln!("xsecure: only the Windows named-pipe transport exists so far");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(windows)]
const USAGE: &str = "usage: xsecure status | list | import <file> | export <id> | remove <id> | connect <id|auto> [--tun] | disconnect | watch
       xsecure add-tor [--name <n>] [--bridge <line>...] | add-psiphon [--name <n>] [--region <CC>]
       xsecure add-openconnect <host[:port]> [--protocol anyconnect|gp|fortinet|pulse|nc|f5|array] [--user <u>] [--pass <p>] [--authgroup <g>] [--servercert <pin>] [--name <n>]
       xsecure subs add <name> <url> [user-agent] | subs list | subs remove <id> | subs refresh [id]
       xsecure ping [id...] | urltest [id...] | killswitch on|off|status | proxy-port [auto|<1024-65535>]
       xsecure tun-stack [mixed|system|gvisor] | tun-ipv6 [on|off]
       xsecure match <host> | route-add <exact|suffix|keyword> <domain> | connections | logs [limit]
       xsecure version | --version | -V";

#[cfg(windows)]
struct Client {
    io: std::io::BufReader<std::fs::File>,
    next: u64,
}

#[cfg(windows)]
impl Client {
    fn open() -> Result<Self, String> {
        use std::io::BufReader;
        use std::os::windows::fs::OpenOptionsExt;
        let pipe = r"\\.\pipe\xsecure";
        let mut tries = 0;
        let file = loop {
            // Exactly FILE_READ_DATA | FILE_WRITE_DATA: GENERIC_WRITE would include FILE_APPEND_DATA,
            // which the pipe ACL denies to interactive users.
            match std::fs::OpenOptions::new().access_mode(0x1 | 0x2).open(pipe) {
                Ok(f) => break f,
                // ERROR_PIPE_BUSY: all instances momentarily taken.
                Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(e) => return Err(format!("cannot connect to the xsecure service: {e}")),
            }
        };
        let mut c = Self { io: BufReader::new(file), next: 1 };
        let hello = ipc::HelloParams { protocol_version: ipc::PROTOCOL_VERSION };
        c.call("hello", serde_json::to_value(hello).unwrap())?;
        Ok(c)
    }

    /// Send one request and wait for its response (events in between are ignored).
    fn call(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
        use std::io::Write;
        let id = self.next;
        self.next += 1;
        let req = ipc::Request { id, method: method.into(), params };
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        self.io.get_mut().write_all(line.as_bytes()).map_err(|e| format!("write: {e}"))?;
        loop {
            let v = self.read_value()?.ok_or("service closed the connection")?;
            if v.get("event").is_some() {
                continue;
            }
            let resp: ipc::Response = serde_json::from_value(v).map_err(|e| e.to_string())?;
            if resp.id != id {
                continue;
            }
            return match resp.error {
                Some(e) => Err(e),
                None => Ok(resp.result.unwrap_or_default()),
            };
        }
    }

    fn read_value(&mut self) -> Result<Option<serde_json::Value>, String> {
        use std::io::BufRead;
        let mut s = String::new();
        match self.io.read_line(&mut s) {
            Ok(0) | Err(_) => Ok(None),
            Ok(_) => serde_json::from_str(&s).map(Some).map_err(|e| e.to_string()),
        }
    }
}

#[cfg(windows)]
use xsecure_ipc as ipc;

#[cfg(windows)]
fn parse<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|e| format!("unexpected reply: {e}"))
}

#[cfg(windows)]
fn probe_profiles(method: &str, ids: &[&str], chunk_size: usize) -> Result<(), String> {
    let mut c = Client::open()?;
    let ids: Vec<String> = if ids.is_empty() {
        let list: Vec<ipc::ProfileSummary> = parse(c.call("profiles.list", serde_json::json!({}))?)?;
        list.into_iter().map(|p| p.id).collect()
    } else {
        ids.iter().map(|s| s.to_string()).collect()
    };
    for chunk in ids.chunks(chunk_size) {
        let r: Vec<ipc::PingEntry> = parse(c.call(method, serde_json::json!({ "ids": chunk }))?)?;
        for e in r {
            match (e.ms, e.error) {
                (Some(ms), _) => println!("{}  {ms} ms", e.id),
                (None, err) => println!("{}  {}", e.id, err.unwrap_or_default()),
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn show_status(s: &ipc::Status) {
    let state = serde_json::to_value(s.state).unwrap();
    let mode = s
        .mode
        .map(|m| match m {
            ipc::Mode::Tun => " mode=tun",
            ipc::Mode::SystemProxy => " mode=system_proxy",
        })
        .unwrap_or("");
    let engine = s
        .engine
        .as_deref()
        .filter(|&e| !e.is_empty() && e != "sing-box")
        .map(|e| format!(" engine={e}"))
        .unwrap_or_default();
    let tcp_only = if s.tcp_only { " [TCP only]" } else { "" };
    let proxy = s.proxy_port.map(|p| format!(" proxy=127.0.0.1:{p}")).unwrap_or_default();
    let delay = s.delay_ms.map(|d| format!(" delay={d}ms")).unwrap_or_default();
    let detail = if s.detail.is_empty() { String::new() } else { format!(" ({})", s.detail) };
    let warning = s.warning.as_deref().map(|w| format!(" [warning: {w}]")).unwrap_or_default();
    println!("state: {}{mode}{engine}{tcp_only}{proxy}{delay}{detail}{warning}", state.as_str().unwrap_or("?"));
}

#[cfg(windows)]
fn import_text(text: &str) -> Result<(), String> {
    let r: ipc::ImportResult = parse(Client::open()?.call("profiles.import", serde_json::json!({ "text": text }))?)?;
    for id in &r.added {
        println!("added {id}");
    }
    if r.duplicates > 0 {
        println!("skipped {} duplicate(s)", r.duplicates);
    }
    for e in &r.errors {
        println!("rejected: {e}");
    }
    Ok(())
}

#[cfg(windows)]
fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(windows)]
fn validate_tor_value(s: &str, what: &str) -> Result<(), String> {
    if s.trim().is_empty()
        || s.chars().any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"' | '\'' | '\\'))
    {
        return Err(format!("invalid {what}"));
    }
    Ok(())
}

#[cfg(windows)]
fn build_tor_uri(args: &[&str]) -> Result<String, String> {
    let mut name: Option<String> = None;
    let mut bridges: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--name" => {
                let val = args.get(i + 1).ok_or("--name requires a value")?;
                let trimmed = val.trim();
                if trimmed.chars().any(char::is_control) {
                    return Err("invalid profile name".into());
                }
                if !trimmed.is_empty() {
                    name = Some(trimmed.to_string());
                }
                i += 2;
            }
            "--bridge" => {
                let val = args.get(i + 1).ok_or("--bridge requires a value")?;
                validate_tor_value(val, "tor bridge")?;
                let trimmed = val.trim();
                let stripped = trimmed
                    .strip_prefix("Bridge ")
                    .or_else(|| trimmed.strip_prefix("bridge "))
                    .unwrap_or(trimmed)
                    .trim();
                if stripped.is_empty() {
                    return Err("invalid tor bridge".into());
                }
                bridges.push(stripped.to_string());
                i += 2;
            }
            other => return Err(format!("unknown add-tor option: {other}")),
        }
    }
    let mut uri = if bridges.is_empty() {
        "tor://direct".to_string()
    } else {
        let q: Vec<String> = bridges.iter().map(|b| format!("bridge={}", pct_encode(b))).collect();
        format!("tor://bridges?{}", q.join("&"))
    };
    if let Some(n) = name {
        uri.push('#');
        uri.push_str(&pct_encode(&n));
    }
    Ok(uri)
}

#[cfg(windows)]
fn build_psiphon_uri(args: &[&str]) -> Result<String, String> {
    let mut name: Option<String> = None;
    let mut region: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--name" => {
                let val = args.get(i + 1).ok_or("--name requires a value")?;
                let trimmed = val.trim();
                if trimmed.chars().any(char::is_control) {
                    return Err("invalid profile name".into());
                }
                if !trimmed.is_empty() {
                    name = Some(trimmed.to_string());
                }
                i += 2;
            }
            "--region" => {
                let val = args.get(i + 1).ok_or("--region requires a value")?.trim();
                if val.is_empty() || val.eq_ignore_ascii_case("auto") {
                    region = None;
                } else {
                    let upper = val.to_ascii_uppercase();
                    if upper.len() != 2 || !upper.bytes().all(|b| b.is_ascii_uppercase()) {
                        return Err("psiphon region must be 'auto' or a 2-letter country code (e.g. DE)".into());
                    }
                    region = Some(upper);
                }
                i += 2;
            }
            other => return Err(format!("unknown add-psiphon option: {other}")),
        }
    }
    let mut uri = format!("psiphon://{}", region.as_deref().unwrap_or("auto"));
    if let Some(n) = name {
        uri.push('#');
        uri.push_str(&pct_encode(&n));
    }
    Ok(uri)
}

#[cfg(windows)]
fn validate_openconnect_host(host: &str) -> Result<(), String> {
    if host.is_empty()
        || host.starts_with('-')
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '/' | '@' | '?' | '#' | '\\'))
    {
        return Err("invalid openconnect host".into());
    }
    Ok(())
}

#[cfg(windows)]
fn parse_openconnect_host_port(raw: &str) -> Result<(String, u16, bool), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("openconnect host is required".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or("invalid bracketed IPv6 host")?;
        validate_openconnect_host(host)?;
        if host.contains('[') {
            return Err("invalid bracketed IPv6 host".into());
        }
        let port = if tail.is_empty() {
            443
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or("openconnect port must be 1-65535")?
        } else {
            return Err("invalid openconnect host:port".into());
        };
        return Ok((host.to_string(), port, true));
    }
    if let Some((host, p)) = s.rsplit_once(':') {
        if host.contains(':') {
            return Err("bracket IPv6 addresses as [addr]:port".into());
        }
        validate_openconnect_host(host)?;
        let port = p
            .parse::<u16>()
            .ok()
            .filter(|&n| n >= 1)
            .ok_or("openconnect port must be 1-65535")?;
        return Ok((host.to_string(), port, false));
    }
    validate_openconnect_host(s)?;
    Ok((s.to_string(), 443, false))
}

#[cfg(windows)]
fn validate_openconnect_field(val: &str, what: &str) -> Result<String, String> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err(format!("invalid openconnect {what}"));
    }
    Ok(trimmed.to_string())
}

#[cfg(windows)]
fn build_openconnect_uri(args: &[&str]) -> Result<String, String> {
    let raw_host = args.first().ok_or("usage: xsecure add-openconnect <host[:port]> [options]")?;
    let (host, port, is_v6) = parse_openconnect_host_port(raw_host)?;

    let mut protocol: Option<String> = None;
    let mut user: Option<String> = None;
    let mut pass: Option<String> = None;
    let mut authgroup: Option<String> = None;
    let mut servercert: Option<String> = None;
    let mut name: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "--protocol" => {
                let val = args.get(i + 1).ok_or("--protocol requires a value")?.trim();
                let lower = val.to_ascii_lowercase();
                if !matches!(lower.as_str(), "anyconnect" | "gp" | "fortinet" | "pulse" | "nc" | "f5" | "array") {
                    return Err("openconnect --protocol must be one of: anyconnect, gp, fortinet, pulse, nc, f5, array".into());
                }
                protocol = Some(lower);
                i += 2;
            }
            "--user" => {
                let val = args.get(i + 1).ok_or("--user requires a value")?;
                user = Some(validate_openconnect_field(val, "user")?);
                i += 2;
            }
            "--pass" => {
                let val = args.get(i + 1).ok_or("--pass requires a value")?;
                if val.chars().any(char::is_control) {
                    return Err("invalid openconnect password".into());
                }
                pass = Some((*val).to_string());
                i += 2;
            }
            "--authgroup" => {
                let val = args.get(i + 1).ok_or("--authgroup requires a value")?;
                authgroup = Some(validate_openconnect_field(val, "authgroup")?);
                i += 2;
            }
            "--servercert" => {
                let val = args.get(i + 1).ok_or("--servercert requires a value")?;
                servercert = Some(validate_openconnect_field(val, "servercert")?);
                i += 2;
            }
            "--name" => {
                let val = args.get(i + 1).ok_or("--name requires a value")?;
                let trimmed = val.trim();
                if trimmed.chars().any(char::is_control) {
                    return Err("invalid profile name".into());
                }
                if !trimmed.is_empty() {
                    name = Some(trimmed.to_string());
                }
                i += 2;
            }
            other => return Err(format!("unknown add-openconnect option: {other}")),
        }
    }

    let mut uri = String::from("openconnect://");
    match (user.as_deref(), pass.as_deref()) {
        (Some(u), Some(p)) => {
            uri.push_str(&pct_encode(u));
            uri.push(':');
            uri.push_str(&pct_encode(p));
            uri.push('@');
        }
        (Some(u), None) => {
            uri.push_str(&pct_encode(u));
            uri.push('@');
        }
        (None, Some(p)) => {
            uri.push(':');
            uri.push_str(&pct_encode(p));
            uri.push('@');
        }
        (None, None) => {}
    }

    if is_v6 {
        uri.push('[');
        uri.push_str(&host);
        uri.push(']');
    } else {
        uri.push_str(&pct_encode(&host));
    }
    uri.push(':');
    uri.push_str(&port.to_string());

    let mut query: Vec<String> = Vec::new();
    if let Some(p) = protocol {
        query.push(format!("protocol={p}"));
    }
    if let Some(g) = authgroup {
        query.push(format!("authgroup={}", pct_encode(&g)));
    }
    if let Some(cert) = servercert {
        query.push(format!("servercert={}", pct_encode(&cert)));
    }
    if !query.is_empty() {
        uri.push('?');
        uri.push_str(&query.join("&"));
    }
    if let Some(n) = name {
        uri.push('#');
        uri.push_str(&pct_encode(&n));
    }
    Ok(uri)
}

#[cfg(windows)]
fn human(b: u64) -> String {
    match b {
        0..1024 => format!("{b} B"),
        1024..1_048_576 => format!("{:.1} KiB", b as f64 / 1024.0),
        _ => format!("{:.1} MiB", b as f64 / 1_048_576.0),
    }
}

#[cfg(windows)]
fn run(args: &[String]) -> Result<(), String> {
    use serde_json::json;
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["--version"] | ["-V"] | ["version"] => {
            println!("xsecure {}", env!("CARGO_PKG_VERSION"));
        }
        ["status"] => show_status(&parse(Client::open()?.call("status", json!({}))?)?),
        ["list"] => {
            let list: Vec<ipc::ProfileSummary> = parse(Client::open()?.call("profiles.list", json!({}))?)?;
            for p in list {
                let grp = p.group.as_deref().map(|g| format!(" [{g}]")).unwrap_or_default();
                let eng = p
                    .engine
                    .as_deref()
                    .filter(|&e| !e.is_empty() && e != "sing-box")
                    .map(|e| format!(" [{e}]"))
                    .unwrap_or_default();
                let tcp = if p.tcp_only { " [TCP only]" } else { "" };
                println!("{}  {:<11} {}:{}  {}{grp}{eng}{tcp}", p.id, p.protocol, p.server, p.port, p.name);
            }
        }
        ["import", file] => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("read {file}: {e}"))?;
            import_text(&text)?;
        }
        ["add-tor", rest @ ..] => {
            let uri = build_tor_uri(rest)?;
            import_text(&uri)?;
        }
        ["add-psiphon", rest @ ..] => {
            let uri = build_psiphon_uri(rest)?;
            import_text(&uri)?;
        }
        ["add-openconnect", rest @ ..] => {
            let uri = build_openconnect_uri(rest)?;
            import_text(&uri)?;
        }
        ["export", id] => {
            let r: ipc::ExportResult = parse(Client::open()?.call("profiles.export", json!({ "id": id }))?)?;
            println!("{}", r.link);
        }
        ["remove", id] => {
            Client::open()?.call("profiles.remove", json!({ "id": id }))?;
            println!("removed");
        }
        ["connect", id, rest @ ..] if rest.is_empty() || rest == ["--tun"] => {
            let mode = if rest.is_empty() { "system_proxy" } else { "tun" };
            let profile_id = if *id == "auto" { "__auto__" } else { *id };
            let mut c = Client::open()?;
            c.call("connect", json!({ "profile_id": profile_id, "mode": mode }))?;
            show_status(&parse(c.call("status", json!({}))?)?);
        }
        ["disconnect"] => {
            Client::open()?.call("disconnect", json!({}))?;
            println!("state: stopped");
        }
        ["subs", "add", name, url] => {
            let r: ipc::IdParams = parse(Client::open()?.call("subscriptions.add", json!({ "name": name, "url": url }))?)?;
            println!("added {}", r.id);
        }
        ["subs", "add", name, url, ua] => {
            let r: ipc::IdParams =
                parse(Client::open()?.call("subscriptions.add", json!({ "name": name, "url": url, "user_agent": ua }))?)?;
            println!("added {}", r.id);
        }
        ["subs", "list"] => {
            let list: Vec<ipc::SubscriptionSummary> = parse(Client::open()?.call("subscriptions.list", json!({}))?)?;
            for s in list {
                let when = s.last_updated_unix.map_or("never".to_string(), |t| format!("unix {t}"));
                let err = s.last_error.map(|e| format!("  error: {e}")).unwrap_or_default();
                println!("{}  {:<16} {}  {} profiles, updated {when}{err}", s.id, s.name, s.host, s.profile_count);
            }
        }
        ["subs", "remove", id] => {
            Client::open()?.call("subscriptions.remove", json!({ "id": id }))?;
            println!("removed");
        }
        ["subs", "refresh", rest @ ..] if rest.len() <= 1 => {
            let params = rest.first().map_or(json!({}), |id| json!({ "id": id }));
            let r: Vec<ipc::RefreshItem> = parse(Client::open()?.call("subscriptions.refresh", params)?)?;
            for i in r {
                match i.error {
                    Some(e) => println!("{}  failed: {e} (kept {} profiles)", i.id, i.profiles),
                    None => println!("{}  ok, {} profiles", i.id, i.profiles),
                }
            }
        }
        ["ping", ids @ ..] => probe_profiles("profiles.ping", ids, 200)?,
        ["urltest", ids @ ..] => probe_profiles("profiles.urltest", ids, 50)?,
        ["killswitch", "status"] => {
            let s: ipc::Settings = parse(Client::open()?.call("settings.get", json!({}))?)?;
            println!("kill switch: {}", if s.kill_switch { "on" } else { "off" });
        }
        ["killswitch", v @ ("on" | "off")] => {
            let mut c = Client::open()?;
            let mut s: ipc::Settings = parse(c.call("settings.get", json!({}))?)?;
            s.kill_switch = *v == "on";
            c.call("settings.set", serde_json::to_value(s).unwrap())?;
            println!("kill switch: {v}");
        }
        ["proxy-port"] => {
            let s: ipc::Settings = parse(Client::open()?.call("settings.get", json!({}))?)?;
            match s.proxy_port {
                Some(p) => println!("proxy port: {p}"),
                None => println!("proxy port: auto"),
            }
        }
        ["proxy-port", v] => {
            let port = if *v == "auto" {
                None
            } else {
                let p = v
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p >= 1024)
                    .ok_or("proxy port must be 1024-65535 or 'auto'")?;
                Some(p)
            };
            let mut c = Client::open()?;
            let mut s: ipc::Settings = parse(c.call("settings.get", json!({}))?)?;
            s.proxy_port = port;
            c.call("settings.set", serde_json::to_value(s).unwrap())?;
            match port {
                Some(p) => println!("proxy port: {p}"),
                None => println!("proxy port: auto"),
            }
        }
        ["tun-stack"] => {
            let s: ipc::Settings = parse(Client::open()?.call("settings.get", json!({}))?)?;
            println!("tun stack: {}", s.tun_stack);
        }
        ["tun-stack", v @ ("mixed" | "system" | "gvisor")] => {
            let mut c = Client::open()?;
            let mut s: ipc::Settings = parse(c.call("settings.get", json!({}))?)?;
            s.tun_stack = (*v).to_string();
            c.call("settings.set", serde_json::to_value(s).unwrap())?;
            println!("tun stack: {v}");
        }
        ["tun-stack", other] => {
            return Err(format!("unknown tun stack '{other}': expected 'mixed', 'system', or 'gvisor'"));
        }
        ["tun-ipv6"] => {
            let s: ipc::Settings = parse(Client::open()?.call("settings.get", json!({}))?)?;
            println!("tun ipv6: {}", if s.tun_ipv6 { "on" } else { "off" });
        }
        ["tun-ipv6", v @ ("on" | "off")] => {
            let mut c = Client::open()?;
            let mut s: ipc::Settings = parse(c.call("settings.get", json!({}))?)?;
            s.tun_ipv6 = *v == "on";
            c.call("settings.set", serde_json::to_value(s).unwrap())?;
            println!("tun ipv6: {v}");
        }
        ["tun-ipv6", other] => {
            return Err(format!("unknown tun-ipv6 value '{other}': expected 'on' or 'off'"));
        }
        ["match", host] => {
            let r: ipc::RouteMatchResult = parse(Client::open()?.call("routing.match", json!({ "host": host }))?)?;
            match r.rule {
                Some(rule) => println!("{} ({rule})", r.outbound),
                None => println!("{}", r.outbound),
            }
        }
        ["route-add", kind @ ("exact" | "suffix" | "keyword"), domain] => {
            let entry = match *kind {
                "exact" => json!({ "Exact": domain }),
                "suffix" => json!({ "Suffix": domain }),
                _ => json!({ "Keyword": domain }),
            };
            let r: ipc::ApplyResult =
                parse(Client::open()?.call("routing.add_domains", json!({ "domains": [entry] }))?)?;
            let applied = serde_json::to_value(r.applied).unwrap();
            println!("applied: {}", applied.as_str().unwrap_or("?"));
        }
        ["connections"] => {
            let list: Vec<ipc::ConnectionInfo> = parse(Client::open()?.call("connections.list", json!({}))?)?;
            for c in list {
                let dst = if c.host.is_empty() { c.dst_ip } else { c.host };
                println!(
                    "{}  {}  {}:{}  {}  {}  ↑{} ↓{}",
                    c.network,
                    c.process,
                    dst,
                    c.dst_port,
                    c.rule,
                    c.chains.join("->"),
                    human(c.upload),
                    human(c.download)
                );
            }
        }
        ["logs", rest @ ..] if rest.len() <= 1 => {
            let limit = rest.first().and_then(|s| s.parse::<usize>().ok()).unwrap_or(200);
            let list: Vec<ipc::LogEntry> = parse(Client::open()?.call("logs.tail", json!({ "limit": limit }))?)?;
            for l in list {
                println!("{} {:<5} [{}] {}", l.ts, l.level, l.source, l.message);
            }
        }
        ["watch"] => {
            let mut c = Client::open()?;
            show_status(&parse(c.call("status", json!({}))?)?);
            while let Some(v) = c.read_value()? {
                match v.get("event").and_then(|e| e.as_str()) {
                    Some("state") => show_status(&parse(v["data"].clone())?),
                    Some("traffic") => {
                        let t: ipc::Traffic = parse(v["data"].clone())?;
                        println!("traffic: up {}/s down {}/s (total up {} down {})", human(t.up_bps), human(t.down_bps), human(t.up_total), human(t.down_total));
                    }
                    Some("log") => {
                        let l: ipc::LogEntry = parse(v["data"].clone())?;
                        println!("log: {} {} [{}] {}", l.ts, l.level, l.source, l.message);
                    }
                    _ => {}
                }
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn tor_uri_direct_and_bridges() {
        assert_eq!(build_tor_uri(&[]).unwrap(), "tor://direct");
        assert_eq!(build_tor_uri(&["--name", "My Tor"]).unwrap(), "tor://direct#My%20Tor");
        assert_eq!(
            build_tor_uri(&["--bridge", "Bridge obfs4 1.2.3.4:443 ABC", "--bridge", "obfs4 5.6.7.8:80 DEF"]).unwrap(),
            "tor://bridges?bridge=obfs4%201.2.3.4%3A443%20ABC&bridge=obfs4%205.6.7.8%3A80%20DEF"
        );
        assert!(build_tor_uri(&["--bridge", "bad\nline"]).is_err());
        assert!(build_tor_uri(&["--bridge", "bad\"quote"]).is_err());
    }

    #[test]
    fn psiphon_uri_auto_and_region() {
        assert_eq!(build_psiphon_uri(&[]).unwrap(), "psiphon://auto");
        assert_eq!(build_psiphon_uri(&["--region", "auto"]).unwrap(), "psiphon://auto");
        assert_eq!(build_psiphon_uri(&["--region", "de", "--name", "Psiphon DE"]).unwrap(), "psiphon://DE#Psiphon%20DE");
        assert!(build_psiphon_uri(&["--region", "USA"]).is_err());
    }

    #[test]
    fn openconnect_uri_valid_and_rejections() {
        assert_eq!(
            build_openconnect_uri(&["vpn.example.com"]).unwrap(),
            "openconnect://vpn.example.com:443"
        );
        assert_eq!(
            build_openconnect_uri(&[
                "vpn.example.com:8443",
                "--protocol",
                "gp",
                "--user",
                "alice",
                "--pass",
                "s3cr3t!",
                "--authgroup",
                "staff",
                "--servercert",
                "pin-sha256:abc=",
                "--name",
                "Work VPN",
            ])
            .unwrap(),
            "openconnect://alice:s3cr3t%21@vpn.example.com:8443?protocol=gp&authgroup=staff&servercert=pin-sha256%3Aabc%3D#Work%20VPN"
        );
        assert_eq!(
            build_openconnect_uri(&["[2001:db8::1]:4443", "--protocol", "fortinet"]).unwrap(),
            "openconnect://[2001:db8::1]:4443?protocol=fortinet"
        );
        assert_eq!(
            build_openconnect_uri(&["[2001:db8::1]"]).unwrap(),
            "openconnect://[2001:db8::1]:443"
        );

        // Rejections: missing host, flag injection, control chars, bad port, bad protocol
        assert!(build_openconnect_uri(&[]).is_err());
        assert!(build_openconnect_uri(&["-evil.example.com"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com:0"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com:99999"]).is_err());
        assert!(build_openconnect_uri(&["bad/host"]).is_err());
        assert!(build_openconnect_uri(&["bad@host"]).is_err());
        assert!(build_openconnect_uri(&["bad\"host"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com", "--protocol", "ssh"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com", "--user", "-flag"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com", "--authgroup", "-flag"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com", "--servercert", "-flag"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com", "--user", "bad\nuser"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com", "--pass", "bad\npass"]).is_err());
        assert!(build_openconnect_uri(&["vpn.example.com", "--name", "bad\0name"]).is_err());
    }
}
