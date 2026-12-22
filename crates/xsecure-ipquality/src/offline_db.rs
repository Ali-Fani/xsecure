// SPDX-License-Identifier: GPL-2.0-or-later

//! Optional local datasets: `.mmdb` ASN/country files and CIDR blocklists.
//!
//! Every file is optional. A missing one produces a warning, never an error.
//! DB-IP Lite data is CC-BY 4.0: the UI must credit <https://db-ip.com> when it uses it.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use maxminddb::{Reader, geoip2};

use crate::error::{Error, Result};
use crate::net::http::{Limits, get_via};
use crate::net::{ProxyUrl, Route};
use crate::types::{IpType, PtrClass, unix_now};

const ASN_FILES: [&str; 2] = ["dbip-asn-lite.mmdb", "GeoLite2-ASN.mmdb"];
const COUNTRY_FILES: [&str; 2] = ["dbip-country-lite.mmdb", "GeoLite2-Country.mmdb"];
/// `(list name, file name, download url)`.
const LISTS: [(&str, &str, &str); 3] = [
    (
        "spamhaus_drop",
        "spamhaus_drop.txt",
        "https://www.spamhaus.org/drop/drop.txt",
    ),
    (
        "firehol_level1",
        "firehol_level1.netset",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    ),
    (
        "tor_exit",
        "tor_exit.txt",
        "https://check.torproject.org/torbulkexitlist",
    ),
];
const MAX_LIST: usize = 16 * 1024 * 1024;
const MAX_MMDB: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OfflineInfo {
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub country: Option<String>,
    /// `None` when no blocklist is loaded.
    pub blocklist_hits: Option<Vec<String>>,
}

pub trait OfflineIpLookup: Send + Sync + 'static {
    fn lookup(&self, ip: IpAddr) -> OfflineInfo;

    /// Non-fatal problems, e.g. datasets that are not installed.
    fn warnings(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Prefix table. A lookup costs one hash probe per distinct prefix length (at most 33 / 129).
#[derive(Debug, Default)]
pub struct CidrTable {
    names: Vec<String>,
    v4: BTreeMap<u8, HashMap<u32, u64>>,
    v6: BTreeMap<u8, HashMap<u128, u64>>,
}

fn mask4(addr: u32, len: u8) -> u32 {
    addr & u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

fn mask6(addr: u128, len: u8) -> u128 {
    addr & u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

impl CidrTable {
    /// Add one list in `addr[/len]` per line form; `#` and `;` start comments.
    /// Returns the number of prefixes accepted. At most 64 lists are supported.
    pub fn add_list(&mut self, name: &str, text: &str) -> usize {
        if self.names.len() >= 64 {
            return 0;
        }
        let bit = 1u64 << self.names.len();
        let mut count = 0;
        for line in text.lines() {
            let entry = line.split(['#', ';']).next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            let (addr, len) = match entry.split_once('/') {
                Some((a, l)) => (a.trim(), l.trim().parse::<u8>().ok()),
                None => (entry, Some(u8::MAX)),
            };
            let (Ok(ip), Some(len)) = (addr.parse::<IpAddr>(), len) else {
                continue;
            };
            // A /0 entry would list the whole internet: treat it as corrupt.
            match ip {
                IpAddr::V4(a) => {
                    let len = if len == u8::MAX { 32 } else { len };
                    if !(1..=32).contains(&len) {
                        continue;
                    }
                    *self.v4.entry(len).or_default().entry(mask4(a.to_bits(), len)).or_default() |= bit;
                }
                IpAddr::V6(a) => {
                    let len = if len == u8::MAX { 128 } else { len };
                    if !(1..=128).contains(&len) {
                        continue;
                    }
                    *self.v6.entry(len).or_default().entry(mask6(a.to_bits(), len)).or_default() |= bit;
                }
            }
            count += 1;
        }
        if count > 0 {
            self.names.push(name.to_string());
        }
        count
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Names of every list containing `ip`.
    pub fn matches(&self, ip: IpAddr) -> Vec<String> {
        let bits = match ip.to_canonical() {
            IpAddr::V4(a) => self
                .v4
                .iter()
                .filter_map(|(len, m)| m.get(&mask4(a.to_bits(), *len)))
                .fold(0, |acc, b| acc | b),
            IpAddr::V6(a) => self
                .v6
                .iter()
                .filter_map(|(len, m)| m.get(&mask6(a.to_bits(), *len)))
                .fold(0, |acc, b| acc | b),
        };
        self.names
            .iter()
            .enumerate()
            .filter(|(i, _)| bits & (1u64 << i) != 0)
            .map(|(_, n)| n.clone())
            .collect()
    }
}

/// The datasets found in a data directory.
#[derive(Default)]
pub struct OfflineDb {
    asn: Option<Reader<Vec<u8>>>,
    country: Option<Reader<Vec<u8>>>,
    blocklists: CidrTable,
    warnings: Vec<String>,
}

fn open_first(dir: &Path, names: &[&str], what: &str, warnings: &mut Vec<String>) -> Option<Reader<Vec<u8>>> {
    for name in names {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        match Reader::open_readfile(&path) {
            Ok(r) => return Some(r),
            Err(e) => warnings.push(format!("{name} could not be read: {e}")),
        }
    }
    warnings.push(format!("no {what} database; {what} checks skipped"));
    None
}

impl OfflineDb {
    /// Load whatever is present. Blocking file I/O: call from `spawn_blocking` in async code.
    pub fn load(data_dir: &Path) -> Self {
        let mut warnings = Vec::new();
        let asn = open_first(data_dir, &ASN_FILES, "ASN", &mut warnings);
        let country = open_first(data_dir, &COUNTRY_FILES, "country", &mut warnings);
        let mut blocklists = CidrTable::default();
        for (name, file, _) in LISTS {
            match fs::read_to_string(data_dir.join(file)) {
                Ok(text) => {
                    if blocklists.add_list(name, &text) == 0 {
                        warnings.push(format!("{file} has no usable entries"));
                    }
                }
                Err(_) => warnings.push(format!("blocklist {name} not installed")),
            }
        }
        Self {
            asn,
            country,
            blocklists,
            warnings,
        }
    }
}

impl OfflineIpLookup for OfflineDb {
    fn lookup(&self, ip: IpAddr) -> OfflineInfo {
        let asn = self
            .asn
            .as_ref()
            .and_then(|r| r.lookup::<geoip2::Asn>(ip).ok().flatten());
        let country = self.country.as_ref().and_then(|r| {
            let record = r.lookup::<geoip2::Country>(ip).ok().flatten()?;
            record.country.and_then(|c| c.iso_code).map(str::to_string)
        });
        OfflineInfo {
            asn: asn.as_ref().and_then(|a| a.autonomous_system_number),
            org: asn
                .and_then(|a| a.autonomous_system_organization)
                .map(str::to_string),
            country,
            blocklist_hits: (!self.blocklists.is_empty()).then(|| self.blocklists.matches(ip)),
        }
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }
}

/// Major cloud, CDN and hosting networks.
const DATACENTER_ASNS: &[u32] = &[
    8075, 8100, 8560, 8987, 9009, 12876, 13335, 14061, 14618, 15169, 16276, 16509, 19871, 20473, 21859, 24940, 25820,
    26496, 28753, 29802, 31898, 32244, 35916, 36352, 37963, 40021, 45090, 45102, 46606, 47583, 49981, 51167, 53667,
    55990, 60068, 60781, 62567, 63949, 132203, 136907, 197540, 199524, 202425, 212238, 213230, 396982,
];
const DATACENTER_WORDS: &[&str] = &[
    "hosting",
    "cloud",
    "datacenter",
    "data center",
    "server",
    "vps",
    "colocation",
    "cdn",
    "digitalocean",
    "linode",
    "ovh",
    "hetzner",
    "vultr",
    "leaseweb",
    "contabo",
];
const RESIDENTIAL_WORDS: &[&str] = &[
    "telecom",
    "telekom",
    "broadband",
    "cable",
    "communications",
    "mobile",
    "wireless",
    "comcast",
    "verizon",
    "vodafone",
    "telefonica",
    "fiber",
    "fibre",
];
const BUSINESS_WORDS: &[&str] = &[
    "university",
    "college",
    "government",
    "ministry",
    "bank",
    "hospital",
    "enterprise",
    "business",
    "corporation",
];

/// Combine the ASN list, organisation keywords and the PTR class.
/// Evidence of hosting always outranks evidence of an access network.
pub fn classify_ip(asn: Option<u32>, org: Option<&str>, ptr: PtrClass) -> IpType {
    let org = org.map(str::to_ascii_lowercase);
    let has = |words: &[&str]| org.as_deref().is_some_and(|o| words.iter().any(|w| o.contains(w)));
    if asn.is_some_and(|a| DATACENTER_ASNS.contains(&a)) || has(DATACENTER_WORDS) || ptr == PtrClass::Datacenter {
        IpType::Datacenter
    } else if has(BUSINESS_WORDS) {
        IpType::Business
    } else if ptr == PtrClass::Residential || has(RESIDENTIAL_WORDS) {
        IpType::Residential
    } else {
        IpType::Unknown
    }
}

/// What a refresh did. Individual failures are non-fatal; old files are left in place.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct RefreshReport {
    pub updated: Vec<String>,
    /// `(file, reason)`.
    pub failed: Vec<(String, String)>,
}

/// `(year, month)` for a Unix timestamp (proleptic Gregorian).
pub(crate) fn year_month(secs: u64) -> (u64, u64) {
    let days = secs / 86_400 + 719_468;
    let era = days / 146_097;
    let doe = days % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + u64::from(month <= 2), month)
}

async fn download(route: Route<'_>, url: &str, max: usize) -> Result<Vec<u8>> {
    let limits = Limits {
        timeout: Duration::from_secs(300),
        max_body: max,
    };
    let r = get_via(route, url, Some("*/*"), limits).await?;
    if r.status != 200 {
        return Err(Error::Database(format!("HTTP {}", r.status)));
    }
    if r.truncated {
        return Err(Error::TooLarge(max));
    }
    Ok(r.body)
}

fn replace_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

fn unpack_mmdb(gz: &[u8]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(gz)
        .take(MAX_MMDB as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > MAX_MMDB {
        return Err(Error::TooLarge(MAX_MMDB));
    }
    Reader::from_source(data.as_slice()).map_err(|e| Error::Database(e.to_string()))?;
    Ok(data)
}

async fn refresh_mmdb(route: Route<'_>, data_dir: &Path, kind: &str) -> Result<()> {
    let now = unix_now();
    let mut last = Error::Database("not attempted".into());
    // Early in a month the new file may not be published yet.
    for secs in [now, now.saturating_sub(32 * 86_400)] {
        let (y, m) = year_month(secs);
        let url = format!("https://download.db-ip.com/free/dbip-{kind}-lite-{y}-{m:02}.mmdb.gz");
        match download(route, &url, MAX_MMDB).await {
            Ok(gz) => {
                let data = unpack_mmdb(&gz)?;
                return replace_file(&data_dir.join(format!("dbip-{kind}-lite.mmdb")), &data);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn refresh_list(route: Route<'_>, data_dir: &Path, file: &str, url: &str) -> Result<()> {
    let body = download(route, url, MAX_LIST).await?;
    let text = String::from_utf8(body).map_err(|_| Error::Database("not utf-8".into()))?;
    if CidrTable::default().add_list("check", &text) == 0 {
        return Err(Error::Database("no usable entries".into()));
    }
    replace_file(&data_dir.join(file), text.as_bytes())
}

async fn refresh(route: Route<'_>, data_dir: &Path) -> Result<RefreshReport> {
    fs::create_dir_all(data_dir)?;
    let mut report = RefreshReport::default();
    let mut record = |file: String, result: Result<()>| match result {
        Ok(()) => report.updated.push(file),
        Err(e) => report.failed.push((file, e.to_string())),
    };
    for kind in ["asn", "country"] {
        let result = refresh_mmdb(route, data_dir, kind).await;
        record(format!("dbip-{kind}-lite.mmdb"), result);
    }
    for (_, file, url) in LISTS {
        let result = refresh_list(route, data_dir, file, url).await;
        record(file.to_string(), result);
    }
    Ok(report)
}

/// Download the open datasets over the host network. Errs only if `data_dir` is unusable.
/// Call [`crate::Evaluator::reload_offline`] afterwards.
pub async fn refresh_offline_dbs(data_dir: &Path) -> Result<RefreshReport> {
    refresh(Route::Direct, data_dir).await
}

/// Like [`refresh_offline_dbs`], but through the engine inbound.
pub async fn refresh_offline_dbs_via(data_dir: &Path, proxy: &ProxyUrl) -> Result<RefreshReport> {
    refresh(Route::Proxy(proxy), data_dir).await
}

/// True when a dataset is missing or older than `max_age`; use it to schedule refreshes.
pub fn needs_refresh(data_dir: &Path, max_age: Duration) -> bool {
    let files = ["dbip-asn-lite.mmdb", "dbip-country-lite.mmdb"]
        .into_iter()
        .chain(LISTS.iter().map(|l| l.1));
    files.into_iter().any(|f| {
        fs::metadata(data_dir.join(f))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_none_or(|age| age > max_age)
    })
}
