// SPDX-License-Identifier: GPL-2.0-or-later

//! Parser for the sing-box clash API `/connections` response, shared by the traffic loop and
//! `connections.list`, plus the helpers that reduce a process path to what may be stored.

use std::path::Path;

use serde_json::Value;
use xsecure_ipc::ConnectionInfo;

const MAX_APP_NAME: usize = 96;

/// One `/connections` response: cumulative engine totals and the currently open connections.
#[derive(Debug, Clone, Default)]
pub struct Connections {
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: Vec<ConnectionInfo>,
}

/// `None` when `body` is not JSON. Missing fields read as zero or empty.
pub fn parse_connections(body: &str) -> Option<Connections> {
    let v: Value = serde_json::from_str(body).ok()?;
    let connections = v["connections"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            let md = &c["metadata"];
            let text = |v: &Value| v.as_str().unwrap_or("").to_string();
            let process = md["processPath"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| md["process"].as_str())
                .unwrap_or("")
                .to_string();
            ConnectionInfo {
                id: text(&c["id"]),
                host: text(&md["host"]),
                dst_ip: text(&md["destinationIP"]),
                dst_port: text(&md["destinationPort"]),
                network: text(&md["network"]),
                process,
                rule: text(&c["rule"]),
                chains: c["chains"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect(),
                upload: c["upload"].as_u64().unwrap_or(0),
                download: c["download"].as_u64().unwrap_or(0),
            }
        })
        .collect();
    Some(Connections {
        upload_total: v["uploadTotal"].as_u64().unwrap_or(0),
        download_total: v["downloadTotal"].as_u64().unwrap_or(0),
        connections,
    })
}

/// Drops the ` (user)` suffix sing-box may append to a process path, so a user name (which
/// contains path separators) is never mistaken for part of the file name.
fn exe_path(process: &str) -> &str {
    if !process.ends_with(')') {
        return process;
    }
    let lower = process.to_ascii_lowercase();
    match lower.find(".exe (").map(|i| i + 4).or_else(|| lower.find(" (")) {
        Some(end) => &process[..end],
        None => process,
    }
}

/// The only per-application identity ever stored: the lowercase executable file name of a Windows
/// or Unix path, without control characters and bounded in length. `""` = unknown process.
pub fn app_key(process: &str) -> String {
    let name = exe_path(process).rsplit(['\\', '/']).next().unwrap_or("");
    // A bare number is the user id sing-box reports when it could not find the executable.
    if name.bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }
    name.chars()
        .filter(|c| !c.is_control())
        .flat_map(char::to_lowercase)
        .take(MAX_APP_NAME)
        .collect()
}

/// Case-insensitive full-path comparison between a reported process and an executable on disk.
pub fn same_exe(process: &str, exe: &Path) -> bool {
    fn norm(p: &str) -> String {
        p.strip_prefix(r"\\?\").unwrap_or(p).replace('/', "\\").to_lowercase()
    }
    !process.is_empty() && norm(exe_path(process)) == norm(&exe.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_totals_and_connections() {
        let body = r#"{"uploadTotal":79,"downloadTotal":41,"connections":[
            {"id":"a","chains":["p-1","proxy"],"upload":7,"download":9,"rule":"final",
             "metadata":{"host":"h.example","destinationIP":"192.0.2.1","destinationPort":"443",
                         "network":"tcp","processPath":"C:\\Tools\\Curl.exe"}},
            {"id":"b","metadata":{"processPath":"","process":"x.exe"}}]}"#;
        let c = parse_connections(body).unwrap();
        assert_eq!((c.upload_total, c.download_total, c.connections.len()), (79, 41, 2));
        let first = &c.connections[0];
        assert_eq!(first.process, r"C:\Tools\Curl.exe");
        assert_eq!(first.chains, ["p-1", "proxy"]);
        assert_eq!((first.upload, first.download, first.dst_port.as_str()), (7, 9, "443"));
        assert_eq!(c.connections[1].process, "x.exe");
        assert!(c.connections[1].chains.is_empty());

        assert!(parse_connections("nope").is_none());
        assert!(parse_connections(r#"{"connections":null}"#).unwrap().connections.is_empty());
    }

    #[test]
    fn app_key_is_a_bare_lowercase_file_name() {
        assert_eq!(app_key(r"C:\Users\alice\AppData\Chrome.EXE"), "chrome.exe");
        assert_eq!(app_key("/usr/local/bin/Curl"), "curl");
        assert_eq!(app_key(r"C:\a\b.exe (PC\alice)"), "b.exe");
        assert_eq!(app_key(r"C:\a\b.exe (PC\al (work))"), "b.exe");
        assert_eq!(app_key("/usr/bin/wget (alice)"), "wget");
        assert_eq!(app_key(r"C:\Program Files (x86)\App\a.exe"), "a.exe");
        assert_eq!(app_key("bad\u{7}name.exe"), "badname.exe");
        assert_eq!(app_key(&"a".repeat(500)).len(), MAX_APP_NAME);
        assert_eq!(app_key(""), "");
        assert_eq!(app_key("1000"), "");
    }

    #[test]
    fn same_exe_compares_full_paths_ignoring_case() {
        let bin = Path::new(r"C:\Engines\xray.exe");
        assert!(same_exe(r"c:\engines\XRAY.exe", bin));
        assert!(same_exe(r"C:/engines/xray.exe (NT AUTHORITY\SYSTEM)", bin));
        assert!(same_exe(r"C:\Engines\xray.exe", Path::new(r"\\?\C:\Engines\xray.exe")));
        assert!(!same_exe(r"C:\Other\xray.exe", bin));
        assert!(!same_exe("xray.exe", bin));
        assert!(!same_exe("", bin));
    }
}
