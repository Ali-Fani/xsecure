// SPDX-License-Identifier: GPL-2.0-or-later

//! Most-specific-wins precedence for named split-tunnel groups, expressed for two ordered
//! sing-box lists: `user-direct` is evaluated before `user-proxy`, so only direct entries have
//! to be carved. Pure: entries in, rule fragments out.
//!
//! Order: exact host > longer suffix > shorter suffix > keyword/regex; for IPs the longest
//! prefix. Exact ties, keyword/regex against keyword/regex, and domain against IP: direct wins.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value, json};

use crate::split_tunnel::{DomainMatch, RouteTarget};

/// Most CIDRs that carving may add on top of the number of entries being carved.
pub const MAX_CARVED_EXTRA: usize = 32_768;

/// Address rules of one split tunnel after carving. Domain values are normalized.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Carved {
    /// Direct domain matchers that have no exceptions (`domain`, `domain_suffix`, ...).
    pub direct_plain: Map<String, Value>,
    /// Direct domain matchers with exceptions, each a logical `and` with an inverted rule.
    pub direct_logical: Vec<Value>,
    pub direct_cidrs: Vec<String>,
    pub proxy_domains: Map<String, Value>,
    pub proxy_cidrs: Vec<String>,
}

impl Carved {
    /// Headless rules for the direct side, domain and IP matchers together (sing-box ORs them).
    pub fn direct_rules(&self) -> Vec<Value> {
        let mut plain = self.direct_plain.clone();
        if !self.direct_cidrs.is_empty() {
            plain.insert("ip_cidr".into(), json!(self.direct_cidrs));
        }
        let mut rules = Vec::with_capacity(self.direct_logical.len() + 1);
        if !plain.is_empty() {
            rules.push(Value::Object(plain));
        }
        rules.extend(self.direct_logical.iter().cloned());
        rules
    }

    /// The direct side's domain matchers only, for DNS rules.
    pub fn direct_domain_rules(&self) -> Vec<Value> {
        let mut rules = Vec::with_capacity(self.direct_logical.len() + 1);
        if !self.direct_plain.is_empty() {
            rules.push(Value::Object(self.direct_plain.clone()));
        }
        rules.extend(self.direct_logical.iter().cloned());
        rules
    }

    pub fn proxy_rule(&self) -> Option<Value> {
        let mut r = self.proxy_domains.clone();
        if !self.proxy_cidrs.is_empty() {
            r.insert("ip_cidr".into(), json!(self.proxy_cidrs));
        }
        (!r.is_empty()).then_some(Value::Object(r))
    }
}

/// Lowercase, without surrounding whitespace and dots: the form `match_host` compares.
fn name_of(v: &str) -> String {
    v.trim().trim_matches('.').to_ascii_lowercase()
}

/// `a.b.c` -> `b.c`, `c`.
fn parents(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('.').map(move |(i, _)| &name[i + 1..])
}

/// Insertion-ordered set, so generated JSON is deterministic.
#[derive(Default)]
struct Names {
    list: Vec<String>,
    set: HashSet<String>,
}

impl Names {
    fn add(&mut self, v: String) {
        if !v.is_empty() && self.set.insert(v.clone()) {
            self.list.push(v);
        }
    }
}

#[derive(Default)]
struct Side {
    exact: Names,
    suffix: Names,
    keyword: Names,
    regex: Names,
}

fn put(m: &mut Map<String, Value>, key: &str, v: &[String]) {
    if !v.is_empty() {
        m.insert(key.into(), json!(v));
    }
}

fn logical_except(matchers: Map<String, Value>, mut except: Map<String, Value>) -> Value {
    except.insert("invert".into(), json!(true));
    json!({"type": "logical", "mode": "and", "rules": [matchers, except]})
}

/// Exceptions of the direct suffixes that sit under the same number of proxy suffixes.
#[derive(Default)]
struct Level {
    exact: Vec<String>,
    suffix: Vec<String>,
}

fn carve_domains(entries: &[(&DomainMatch, RouteTarget)], out: &mut Carved) {
    let (mut direct, mut proxy) = (Side::default(), Side::default());
    for (d, target) in entries {
        let side = if *target == RouteTarget::Direct { &mut direct } else { &mut proxy };
        match d {
            DomainMatch::Exact(v) => side.exact.add(name_of(v)),
            DomainMatch::Suffix(v) => side.suffix.add(name_of(v)),
            DomainMatch::Keyword(v) => side.keyword.add(v.trim().to_ascii_lowercase()),
            DomainMatch::Regex(v) => side.regex.add(v.clone()),
        }
    }

    // A proxy suffix that is also a direct suffix is a tie: direct wins, so it carves nothing.
    let live: HashSet<&str> =
        proxy.suffix.list.iter().map(String::as_str).filter(|s| !direct.suffix.set.contains(*s)).collect();
    let under_live_proxy = |name: &str| parents(name).any(|p| live.contains(p));

    // How many live proxy suffixes are above each direct suffix.
    let depth: HashMap<&str, usize> = direct
        .suffix
        .list
        .iter()
        .map(|s| (s.as_str(), parents(s).filter(|p| live.contains(p)).count()))
        .collect();

    // Walk up from each topmost proxy name. Every direct suffix passed on the way, until the next
    // proxy suffix, has this name as an exception. Those all have the same depth.
    let mut levels: BTreeMap<usize, Level> = BTreeMap::new();
    let mut carved: HashSet<&str> = HashSet::new();
    let proxy_exact = proxy.exact.list.iter().map(|n| (n.as_str(), true));
    let proxy_suffix = proxy.suffix.list.iter().map(|n| (n.as_str(), false));
    for (name, exact) in proxy_exact.chain(proxy_suffix) {
        if !exact && !live.contains(name) {
            continue;
        }
        // An exact host is also under a proxy suffix of the same name; a suffix is not under itself.
        if exact && live.contains(name) {
            continue;
        }
        let own = exact.then_some(name);
        let mut level = None;
        for p in own.into_iter().chain(parents(name)) {
            if live.contains(p) {
                break;
            }
            if let Some((&suffix, &d)) = depth.get_key_value(p) {
                carved.insert(suffix);
                level = Some(d);
            }
        }
        if let Some(d) = level {
            let l = levels.entry(d).or_default();
            if exact { l.exact.push(name.to_string()) } else { l.suffix.push(name.to_string()) }
        }
    }

    let mut with_exceptions: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut plain_suffix = Vec::new();
    for s in &direct.suffix.list {
        if carved.contains(s.as_str()) {
            with_exceptions.entry(depth[s.as_str()]).or_default().push(s.clone());
        } else {
            plain_suffix.push(s.clone());
        }
    }

    // Keyword and regex entries are beaten by every proxy exact or suffix entry.
    let except_exact: Vec<String> =
        proxy.exact.list.iter().filter(|n| !live.contains(n.as_str()) && !under_live_proxy(n)).cloned().collect();
    let except_suffix: Vec<String> = proxy
        .suffix
        .list
        .iter()
        .filter(|n| live.contains(n.as_str()) && !under_live_proxy(n))
        .cloned()
        .collect();
    let fuzzy_carved = !except_exact.is_empty() || !except_suffix.is_empty();

    put(&mut out.direct_plain, "domain", &direct.exact.list);
    put(&mut out.direct_plain, "domain_suffix", &plain_suffix);
    if !fuzzy_carved {
        put(&mut out.direct_plain, "domain_keyword", &direct.keyword.list);
        put(&mut out.direct_plain, "domain_regex", &direct.regex.list);
    }
    for (d, suffixes) in with_exceptions {
        let level = levels.remove(&d).unwrap_or_default();
        let mut matchers = Map::new();
        put(&mut matchers, "domain_suffix", &suffixes);
        let mut except = Map::new();
        put(&mut except, "domain", &level.exact);
        put(&mut except, "domain_suffix", &level.suffix);
        out.direct_logical.push(logical_except(matchers, except));
    }
    if fuzzy_carved && (!direct.keyword.list.is_empty() || !direct.regex.list.is_empty()) {
        let mut matchers = Map::new();
        put(&mut matchers, "domain_keyword", &direct.keyword.list);
        put(&mut matchers, "domain_regex", &direct.regex.list);
        let mut except = Map::new();
        put(&mut except, "domain", &except_exact);
        put(&mut except, "domain_suffix", &except_suffix);
        out.direct_logical.push(logical_except(matchers, except));
    }

    put(&mut out.proxy_domains, "domain", &proxy.exact.list);
    put(&mut out.proxy_domains, "domain_suffix", &proxy.suffix.list);
    put(&mut out.proxy_domains, "domain_keyword", &proxy.keyword.list);
    put(&mut out.proxy_domains, "domain_regex", &proxy.regex.list);
}

/// `(is_v6, network bits right-aligned, prefix length)` with host bits cleared.
pub(crate) fn parse_cidr(s: &str) -> Option<(bool, u128, u8)> {
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (s, None),
    };
    let (v6, bits, width) = match ip.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => (false, u128::from(u32::from(a)), 32u8),
        IpAddr::V6(a) => (true, u128::from(a), 128u8),
    };
    let len = match prefix {
        Some(p) => p.trim().parse::<u8>().ok().filter(|&n| n <= width)?,
        None => width,
    };
    let host = width - len;
    let masked = if host == 128 { 0 } else { (bits >> host) << host };
    Some((v6, masked, len))
}

fn format_cidr(v6: bool, bits: u128, len: u8) -> String {
    let ip = if v6 {
        IpAddr::V6(Ipv6Addr::from(bits))
    } else {
        IpAddr::V4(Ipv4Addr::from(bits as u32))
    };
    format!("{ip}/{len}")
}

struct Walk {
    v6: bool,
    width: u8,
    tie_to_keep: bool,
    limit: usize,
    out: Vec<String>,
}

impl Walk {
    fn emit(&mut self, bits: u128, len: u8) -> Result<(), ()> {
        if self.out.len() >= self.limit {
            return Err(());
        }
        self.out.push(format_cidr(self.v6, bits, len));
        Ok(())
    }

    /// Recursive halving of one block. `entries` are the `(network, prefix, keep)` inside it,
    /// sorted. `Some(kept)` means the whole block has one answer and nothing was emitted.
    fn block(&mut self, base: u128, len: u8, entries: &[(u128, u8, bool)], inherited: bool) -> Result<Option<bool>, ()> {
        let here = entries.iter().take_while(|e| e.1 == len && e.0 == base).count();
        let (at, rest) = entries.split_at(here);
        let keep = at.iter().any(|e| e.2);
        let drop = at.iter().any(|e| !e.2);
        let state = match (keep, drop) {
            (true, true) => self.tie_to_keep,
            (false, false) => inherited,
            _ => keep,
        };
        if rest.is_empty() {
            return Ok(Some(state));
        }
        let child = len + 1;
        let mid = base | (1u128 << (self.width - child));
        let (low, high) = rest.split_at(rest.partition_point(|e| e.0 < mid));
        let a = self.block(base, child, low, state)?;
        let b = self.block(mid, child, high, state)?;
        if a.is_some() && a == b {
            return Ok(a);
        }
        if a == Some(true) {
            self.emit(base, child)?;
        }
        if b == Some(true) {
            self.emit(mid, child)?;
        }
        Ok(None)
    }
}

/// The addresses where a `keep` entry has a longer prefix than every `remove` entry that
/// contains them (equal prefixes: `tie_to_keep`), as a list of CIDRs. With nothing to remove,
/// `keep` is returned unchanged. Unparseable entries are ignored.
///
/// `Err` when the result would exceed `keep.len()` + [`MAX_CARVED_EXTRA`].
pub fn carve_cidrs(keep: &[&str], remove: &[&str], tie_to_keep: bool) -> Result<Vec<String>, crate::BuildError> {
    if keep.is_empty() || remove.is_empty() {
        return Ok(keep.iter().map(|s| (*s).to_string()).collect());
    }
    let mut families: [Vec<(u128, u8, bool)>; 2] = [Vec::new(), Vec::new()];
    for (list, kept) in [(keep, true), (remove, false)] {
        for (v6, bits, len) in list.iter().filter_map(|s| parse_cidr(s)) {
            families[usize::from(v6)].push((bits, len, kept));
        }
    }
    let mut out = Vec::new();
    let limit = keep.len() + MAX_CARVED_EXTRA;
    for (v6, mut entries) in [false, true].into_iter().zip(families) {
        entries.sort_unstable();
        entries.dedup();
        let width = if v6 { 128 } else { 32 };
        let mut walk = Walk { v6, width, tie_to_keep, limit: limit - out.len(), out: Vec::new() };
        let too_many = |()| crate::BuildError::TooManyRanges(MAX_CARVED_EXTRA);
        if walk.block(0, 0, &entries, false).map_err(too_many)? == Some(true) {
            walk.emit(0, 0).map_err(too_many)?;
        }
        out.append(&mut walk.out);
    }
    Ok(out)
}

/// Carve validated entries, each with its final target.
pub(crate) fn carve(
    domains: &[(&DomainMatch, RouteTarget)],
    ips: &[(&str, RouteTarget)],
) -> Result<Carved, crate::BuildError> {
    let mut out = Carved::default();
    carve_domains(domains, &mut out);
    let side = |t: RouteTarget| ips.iter().filter(|e| e.1 == t).map(|e| e.0).collect::<Vec<_>>();
    let (direct, proxy) = (side(RouteTarget::Direct), side(RouteTarget::Proxy));
    out.direct_cidrs = carve_cidrs(&direct, &proxy, true)?;
    out.proxy_cidrs = proxy.iter().map(|s| (*s).to_string()).collect();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use RouteTarget::{Direct, Proxy};

    fn suffix(v: &str) -> DomainMatch {
        DomainMatch::Suffix(v.into())
    }

    fn domains(entries: &[(DomainMatch, RouteTarget)]) -> Carved {
        let refs: Vec<_> = entries.iter().map(|(d, t)| (d, *t)).collect();
        carve(&refs, &[]).unwrap()
    }

    /// Evaluates a generated headless rule against a host, as sing-box does for domain fields.
    fn hit(rule: &Value, host: &str) -> bool {
        if rule["type"] == "logical" {
            return rule["rules"].as_array().unwrap().iter().all(|r| hit(r, host));
        }
        let any = |key: &str, f: &dyn Fn(&str) -> bool| {
            rule[key].as_array().is_some_and(|a| a.iter().any(|v| f(v.as_str().unwrap())))
        };
        let found = any("domain", &|v| host == v)
            || any("domain_suffix", &|v| host == v || host.ends_with(&format!(".{v}")))
            || any("domain_keyword", &|v| host.contains(v))
            || any("domain_regex", &|v| regex::Regex::new(v).unwrap().is_match(host));
        found != (rule["invert"] == true)
    }

    fn route(c: &Carved, host: &str) -> Option<RouteTarget> {
        if c.direct_rules().iter().any(|r| hit(r, host)) {
            Some(Direct)
        } else if c.proxy_rule().is_some_and(|r| hit(&r, host)) {
            Some(Proxy)
        } else {
            None
        }
    }

    /// The specification, computed by brute force.
    fn expected(entries: &[(DomainMatch, RouteTarget)], host: &str) -> Option<RouteTarget> {
        entries
            .iter()
            .filter_map(|(d, t)| {
                let rank = match d {
                    DomainMatch::Exact(v) => (host == v).then_some((3, v.len())),
                    DomainMatch::Suffix(v) => (host == v || host.ends_with(&format!(".{v}"))).then_some((2, v.len())),
                    DomainMatch::Keyword(v) => host.contains(v.as_str()).then_some((1, 0)),
                    DomainMatch::Regex(v) => regex::Regex::new(v).unwrap().is_match(host).then_some((1, 0)),
                }?;
                Some((rank, *t == Direct, *t))
            })
            .max_by_key(|e| (e.0, e.1))
            .map(|e| e.2)
    }

    #[test]
    fn nested_suffixes_from_the_specification() {
        let e = [(suffix("ir"), Direct), (suffix("aparat.ir"), Proxy), (suffix("live.aparat.ir"), Direct)];
        let c = domains(&e);
        assert_eq!(route(&c, "x.aparat.ir"), Some(Proxy));
        assert_eq!(route(&c, "aparat.ir"), Some(Proxy));
        assert_eq!(route(&c, "live.aparat.ir"), Some(Direct));
        assert_eq!(route(&c, "a.live.aparat.ir"), Some(Direct));
        assert_eq!(route(&c, "foo.ir"), Some(Direct));
        assert_eq!(route(&c, "example.com"), None);
        assert_eq!(c.direct_plain["domain_suffix"], json!(["live.aparat.ir"]));
        assert_eq!(
            c.direct_logical,
            [json!({"type": "logical", "mode": "and", "rules": [
                {"domain_suffix": ["ir"]},
                {"domain_suffix": ["aparat.ir"], "invert": true}
            ]})]
        );
    }

    #[test]
    fn exact_under_suffix_ties_and_keywords() {
        let c = domains(&[
            (suffix("a.com"), Direct),
            (DomainMatch::Exact("a.com".into()), Proxy),
            (DomainMatch::Exact("tie.com".into()), Proxy),
            (DomainMatch::Exact("tie.com".into()), Direct),
            (suffix("same.org"), Direct),
            (suffix("same.org"), Proxy),
            (DomainMatch::Keyword("video".into()), Direct),
            (DomainMatch::Keyword("video".into()), Proxy),
            (suffix("cdn.net"), Proxy),
            (DomainMatch::Keyword("ads".into()), Proxy),
            (DomainMatch::Regex("^adsx\\.".into()), Direct),
        ]);
        assert_eq!(route(&c, "a.com"), Some(Proxy));
        assert_eq!(route(&c, "b.a.com"), Some(Direct));
        assert_eq!(route(&c, "tie.com"), Some(Direct));
        assert_eq!(route(&c, "x.same.org"), Some(Direct));
        assert_eq!(route(&c, "video.example"), Some(Direct));
        assert_eq!(route(&c, "video.cdn.net"), Some(Proxy));
        assert_eq!(route(&c, "adsx.example"), Some(Direct));
        assert_eq!(route(&c, "ads.example"), Some(Proxy));
    }

    #[test]
    fn matches_the_specification_on_generated_lists() {
        const NAMES: [&str; 9] = ["c", "b.c", "a.b.c", "z.a.b.c", "y.b.c", "d", "e.d", "f.e.d", "x.c"];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for _ in 0..3_000 {
            let e: Vec<(DomainMatch, RouteTarget)> = (0..1 + next(12))
                .map(|_| {
                    let name = NAMES[next(NAMES.len() as u64) as usize].to_string();
                    let m = match next(8) {
                        0..=2 => DomainMatch::Exact(name),
                        7 => DomainMatch::Keyword(["a.", "e"][next(2) as usize].into()),
                        _ => DomainMatch::Suffix(name),
                    };
                    (m, if next(2) == 0 { Direct } else { Proxy })
                })
                .collect();
            let c = domains(&e);
            for host in NAMES.iter().map(|n| (*n).to_string()).chain(NAMES.iter().map(|n| format!("q.{n}"))) {
                assert_eq!(route(&c, &host), expected(&e, &host), "host {host} entries {e:?}");
            }
        }
    }

    fn contains(cidrs: &[String], ip: &str) -> bool {
        let (v6, bits, _) = parse_cidr(ip).unwrap();
        cidrs.iter().any(|c| {
            let (f, net, len) = parse_cidr(c).unwrap();
            let host = (if f { 128 } else { 32 }) - len;
            f == v6 && (host == 128 || bits >> host == net >> host)
        })
    }

    #[test]
    fn cidr_subtraction_follows_longest_prefix() {
        let direct = ["10.0.0.0/8", "10.1.2.0/24", "2001:db8::/32"];
        let proxy = ["10.1.0.0/16", "2001:db8:1::/48", "0.0.0.0/0"];
        let out = carve_cidrs(&direct, &proxy, true).unwrap();
        for (ip, want) in [
            ("10.0.0.1", true),
            ("10.1.0.1", false),
            ("10.1.2.3", true),
            ("10.1.255.255", false),
            ("10.2.0.1", true),
            ("11.0.0.1", false),
            ("2001:db8::1", true),
            ("2001:db8:1::1", false),
            ("2001:db8:2::1", true),
        ] {
            assert_eq!(contains(&out, ip), want, "{ip} in {out:?}");
        }
        // Equal prefixes follow the tie rule.
        assert_eq!(carve_cidrs(&["1.2.3.4"], &["1.2.3.4/32"], true).unwrap(), ["1.2.3.4/32"]);
        assert!(carve_cidrs(&["1.2.3.4"], &["1.2.3.4/32"], false).unwrap().is_empty());
        assert_eq!(carve_cidrs(&["::/0"], &["1.0.0.0/8"], true).unwrap(), ["::/0"]);
        assert_eq!(carve_cidrs(&["10.1.2.3/8"], &[], true).unwrap(), ["10.1.2.3/8"]);
    }

    #[test]
    fn cidr_expansion_is_bounded() {
        let holes: Vec<String> = (0..1_000).map(|i| format!("2001:db8:{i:x}::1/128")).collect();
        let holes: Vec<&str> = holes.iter().map(String::as_str).collect();
        assert_eq!(
            carve_cidrs(&["::/0"], &holes, true),
            Err(crate::BuildError::TooManyRanges(MAX_CARVED_EXTRA))
        );
    }

    #[test]
    fn ten_thousand_entries_stay_fast() {
        let mut e = Vec::new();
        for i in 0..5_000 {
            e.push((suffix(&format!("h{i}.example.com")), Direct));
            e.push((suffix(&format!("p.h{i}.example.com")), Proxy));
        }
        let ips: Vec<String> = (0..10_000u32).map(|i| format!("{}/32", Ipv4Addr::from(0x0b00_0000 + i * 7))).collect();
        let mut ip_refs: Vec<(&str, RouteTarget)> =
            ips.iter().enumerate().map(|(i, s)| (s.as_str(), if i % 10 == 0 { Proxy } else { Direct })).collect();
        ip_refs.push(("11.0.0.0/8", Direct));
        let refs: Vec<_> = e.iter().map(|(d, t)| (d, *t)).collect();
        let t0 = Instant::now();
        let c = carve(&refs, &ip_refs).unwrap();
        let took = t0.elapsed();
        println!("carve 10k domains + 10k ips: {}ms", took.as_millis());
        // One rule per nesting level, not one per entry.
        assert_eq!(c.direct_logical.len(), 1);
        assert!(took.as_secs() < 3, "{took:?}");
    }
}
