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
const USAGE: &str = "usage: xsecure status | list | import <file> | remove <id> | connect <id> [--tun] | disconnect | watch
       xsecure subs add <name> <url> | subs list | subs remove <id> | subs refresh [id]
       xsecure ping [id...] | killswitch on|off|status";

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
fn show_status(s: &ipc::Status) {
    let state = serde_json::to_value(s.state).unwrap();
    let delay = s.delay_ms.map(|d| format!(" delay={d}ms")).unwrap_or_default();
    println!("state: {}{delay}{}", state.as_str().unwrap_or("?"), if s.detail.is_empty() { String::new() } else { format!(" ({})", s.detail) });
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
        ["status"] => show_status(&parse(Client::open()?.call("status", json!({}))?)?),
        ["list"] => {
            let list: Vec<ipc::ProfileSummary> = parse(Client::open()?.call("profiles.list", json!({}))?)?;
            for p in list {
                println!("{}  {:<11} {}:{}  {}", p.id, p.protocol, p.server, p.port, p.name);
            }
        }
        ["import", file] => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("read {file}: {e}"))?;
            let r: ipc::ImportResult = parse(Client::open()?.call("profiles.import", json!({ "text": text }))?)?;
            for id in &r.added {
                println!("added {id}");
            }
            for e in &r.errors {
                println!("rejected: {e}");
            }
        }
        ["remove", id] => {
            Client::open()?.call("profiles.remove", json!({ "id": id }))?;
            println!("removed");
        }
        ["connect", id, rest @ ..] if rest.is_empty() || rest == ["--tun"] => {
            let mode = if rest.is_empty() { "system_proxy" } else { "tun" };
            let mut c = Client::open()?;
            c.call("connect", json!({ "profile_id": id, "mode": mode }))?;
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
        ["ping", ids @ ..] => {
            let mut c = Client::open()?;
            let ids: Vec<String> = if ids.is_empty() {
                let list: Vec<ipc::ProfileSummary> = parse(c.call("profiles.list", json!({}))?)?;
                list.into_iter().map(|p| p.id).collect()
            } else {
                ids.iter().map(|s| s.to_string()).collect()
            };
            // The service caps one request at 200 ids.
            for chunk in ids.chunks(200) {
                let r: Vec<ipc::PingEntry> = parse(c.call("profiles.ping", json!({ "ids": chunk }))?)?;
                for e in r {
                    match (e.ms, e.error) {
                        (Some(ms), _) => println!("{}  {ms} ms", e.id),
                        (None, err) => println!("{}  {}", e.id, err.unwrap_or_default()),
                    }
                }
            }
        }
        ["killswitch", "status"] => {
            let s: ipc::Settings = parse(Client::open()?.call("settings.get", json!({}))?)?;
            println!("kill switch: {}", if s.kill_switch { "on" } else { "off" });
        }
        ["killswitch", v @ ("on" | "off")] => {
            Client::open()?.call("settings.set", json!({ "kill_switch": *v == "on" }))?;
            println!("kill switch: {v}");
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
                    _ => {}
                }
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
