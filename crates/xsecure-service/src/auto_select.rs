// SPDX-License-Identifier: GPL-2.0-or-later

//! Automatic best-server selection: probe history, scoring, switching decisions and probe
//! scheduling. Pure logic with the clock passed in; the thread that drives it is in `ipc_server`.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use xsecure_ipc::ServerQuality;

/// Probes remembered per server.
pub const HISTORY: usize = 10;
/// Largest selector group Auto builds.
pub const MAX_MEMBERS: usize = 64;
/// Added to the score in proportion to the share of failed probes: one failure in ten costs 200 ms.
const FAILURE_PENALTY_MS: u64 = 2000;
/// Consecutive failures of the current server before failing over.
const FAILOVER_AFTER: u32 = 2;
/// An upgrade needs a score at least this much lower (percent of the current score) ...
const UPGRADE_PERCENT: u64 = 25;
/// ... and at least this many milliseconds lower ...
const UPGRADE_MIN_MS: u64 = 40;
/// ... on this many consecutive probes of the other server ...
const UPGRADE_CHECKS: u32 = 3;
/// ... and at least this long after the previous switch.
pub const UPGRADE_HOLD: Duration = Duration::from_secs(5 * 60);

const CHECK_CURRENT: Duration = Duration::from_secs(30);
const CHECK_TOP: Duration = Duration::from_secs(2 * 60);
const CHECK_ALL: Duration = Duration::from_secs(15 * 60);
const RECHECK_AFTER_FAILURE: Duration = Duration::from_secs(3);
const TOP_OTHERS: usize = 5;

#[derive(Debug, Clone, Copy)]
struct Probe {
    at: Instant,
    /// `None` = the probe failed.
    delay_ms: Option<u32>,
}

/// Probe history of every server, kept across connects.
#[derive(Debug, Default)]
pub struct Book {
    servers: HashMap<String, VecDeque<Probe>>,
}

impl Book {
    /// Records one probe. A late result older than what is already known is ignored.
    pub fn record(&mut self, id: &str, at: Instant, delay_ms: Option<u32>) {
        let h = self.servers.entry(id.to_string()).or_default();
        if h.back().is_some_and(|p| p.at > at) {
            return;
        }
        if h.len() >= HISTORY {
            h.pop_front();
        }
        h.push_back(Probe { at, delay_ms });
    }

    /// Drops servers for which `keep` is false (removed profiles).
    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.servers.retain(|id, _| keep(id));
    }

    pub fn known(&self, id: &str) -> bool {
        self.servers.contains_key(id)
    }

    fn last(&self, id: &str) -> Option<Probe> {
        self.servers.get(id)?.back().copied()
    }

    /// True when the latest probe of `id` succeeded.
    pub fn responding(&self, id: &str) -> bool {
        self.last(id).is_some_and(|p| p.delay_ms.is_some())
    }

    pub fn failures_in_a_row(&self, id: &str) -> u32 {
        self.servers.get(id).map_or(0, |h| h.iter().rev().take_while(|p| p.delay_ms.is_none()).count() as u32)
    }

    /// Median delay, jitter (mean absolute difference of consecutive successes) and loss.
    /// `None` until a probe has succeeded.
    pub fn quality(&self, id: &str) -> Option<ServerQuality> {
        let h = self.servers.get(id)?;
        let ok: Vec<u32> = h.iter().filter_map(|p| p.delay_ms).collect();
        if ok.is_empty() {
            return None;
        }
        let mut sorted = ok.clone();
        sorted.sort_unstable();
        let mid = sorted.len() / 2;
        let delay_ms = if sorted.len() % 2 == 1 {
            sorted[mid]
        } else {
            ((u64::from(sorted[mid - 1]) + u64::from(sorted[mid])) / 2) as u32
        };
        let diffs: u64 = ok.windows(2).map(|w| u64::from(w[0].abs_diff(w[1]))).sum();
        let jitter_ms = diffs.checked_div(ok.len() as u64 - 1).unwrap_or(0) as u32;
        let loss_pct = ((h.len() - ok.len()) * 100 / h.len()) as u8;
        Some(ServerQuality { delay_ms, jitter_ms, loss_pct })
    }

    /// Lower is better: `median + 2 x jitter + failure penalty`. `None` = never probed,
    /// `u64::MAX` = every remembered probe failed.
    pub fn score(&self, id: &str) -> Option<u64> {
        let h = self.servers.get(id)?;
        let Some(q) = self.quality(id) else { return Some(u64::MAX) };
        let failed = h.iter().filter(|p| p.delay_ms.is_none()).count() as u64;
        Some(u64::from(q.delay_ms) + 2 * u64::from(q.jitter_ms) + FAILURE_PENALTY_MS * failed / h.len() as u64)
    }

    /// Sort key: measured servers by score, then unprobed ones, then those that only ever failed.
    fn rank(&self, id: &str) -> u64 {
        self.score(id).unwrap_or(u64::MAX - 1)
    }

    /// `ids` best first; equal ranks keep their order.
    pub fn ranked(&self, ids: &[String]) -> Vec<String> {
        let mut out = ids.to_vec();
        out.sort_by_key(|id| self.rank(id));
        out
    }
}

/// A server Auto may use.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub id: String,
    pub tcp_only: bool,
    pub group: Option<String>,
}

/// Members of the Auto selector: the group's servers, without TCP-only ones when others exist (one
/// TCP-only member disables UDP for the whole selector), best cached score first, `prefer` in front,
/// at most [`MAX_MEMBERS`].
pub fn select_members(candidates: &[Candidate], group: Option<&str>, prefer: Option<&str>, book: &Book) -> Vec<String> {
    let in_group: Vec<&Candidate> =
        candidates.iter().filter(|c| group.is_none_or(|g| c.group.as_deref() == Some(g))).collect();
    let has_udp = in_group.iter().any(|c| !c.tcp_only);
    let ids: Vec<String> = in_group.iter().filter(|c| !has_udp || !c.tcp_only).map(|c| c.id.clone()).collect();
    let mut ids = book.ranked(&ids);
    if let Some(i) = ids.iter().position(|id| Some(id.as_str()) == prefer) {
        ids[..=i].rotate_right(1);
    }
    ids.truncate(MAX_MEMBERS);
    ids
}

/// The best server among those whose latest probe (not older than `since`) succeeded.
pub fn best_responding(book: &Book, ids: &[String], since: Instant) -> Option<String> {
    ids.iter()
        .filter(|id| book.last(id).is_some_and(|p| p.delay_ms.is_some() && p.at >= since))
        .min_by_key(|id| book.rank(id))
        .cloned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Stay,
    /// The current server stopped responding: move and drop old connections.
    Failover(String),
    /// Another server is clearly better: move and keep existing connections.
    Better(String),
}

/// Remembers what is needed to decide without flapping.
#[derive(Debug, Clone)]
pub struct Decider {
    last_switch: Instant,
    /// Per server: how many probes in a row it was clearly better, and the last one counted.
    streaks: HashMap<String, (u32, Instant)>,
}

impl Decider {
    pub fn new(now: Instant) -> Self {
        Self { last_switch: now, streaks: HashMap::new() }
    }

    pub fn switched(&mut self, now: Instant) {
        self.last_switch = now;
        self.streaks.clear();
    }

    /// What to do after a probe round, given the current server and the other members.
    pub fn decide(&mut self, book: &Book, current: &str, others: &[String], now: Instant) -> Decision {
        let others = || others.iter().filter(|id| id.as_str() != current);
        if book.failures_in_a_row(current) >= FAILOVER_AFTER {
            // Only a server that answered in the same round or later: when everything fails
            // (local network down) an old success must not cause a switch.
            let since = book.last(current).map_or(now, |p| p.at);
            let ids: Vec<String> = others().cloned().collect();
            return best_responding(book, &ids, since).map_or(Decision::Stay, Decision::Failover);
        }
        let Some(cur) = book.score(current).filter(|_| book.responding(current)) else { return Decision::Stay };
        let clearly_better = |s: u64| {
            s.saturating_mul(100) <= cur.saturating_mul(100 - UPGRADE_PERCENT) && cur.saturating_sub(s) >= UPGRADE_MIN_MS
        };
        let mut best: Option<(u64, &String)> = None;
        for id in others() {
            let (Some(probe), Some(score)) = (book.last(id), book.score(id)) else { continue };
            let better = probe.delay_ms.is_some() && clearly_better(score);
            let entry = self.streaks.entry(id.clone()).or_insert((0, probe.at));
            if !better {
                *entry = (0, probe.at);
                continue;
            }
            if entry.0 == 0 || entry.1 != probe.at {
                *entry = (entry.0 + 1, probe.at);
            }
            if entry.0 >= UPGRADE_CHECKS && best.is_none_or(|(s, _)| score < s) {
                best = Some((score, id));
            }
        }
        match best {
            Some((_, id)) if now.saturating_duration_since(self.last_switch) >= UPGRADE_HOLD => {
                Decision::Better(id.clone())
            }
            _ => Decision::Stay,
        }
    }
}

/// When to probe what: the current server every 30 s, the top 5 others every 2 min, everything
/// every 15 min, and soon again after the current server fails.
#[derive(Debug, Clone)]
pub struct Scheduler {
    current: Instant,
    top: Instant,
    all: Instant,
    /// An early extra round; `true` = all members.
    soon: Option<(Instant, bool)>,
}

impl Scheduler {
    pub fn new(now: Instant) -> Self {
        Self { current: now + CHECK_CURRENT, top: now + CHECK_TOP, all: now + CHECK_ALL, soon: None }
    }

    /// Makes a round over all members due immediately.
    pub fn probe_all_now(&mut self, now: Instant) {
        self.soon = Some((now, true));
    }

    /// The servers to probe now (empty = nothing is due).
    pub fn due(&mut self, book: &Book, current: &str, members: &[String], now: Instant) -> Vec<String> {
        let soon = self.soon.filter(|(at, _)| now >= *at);
        let all = now >= self.all || soon.is_some_and(|(_, all)| all);
        let top = all
            || soon.is_some()
            || now >= self.top
            || (now >= self.current && book.failures_in_a_row(current) > 0);
        if !top && now < self.current {
            return Vec::new();
        }
        self.soon = None;
        self.current = now + CHECK_CURRENT;
        if top {
            self.top = now + CHECK_TOP;
        }
        if all {
            self.all = now + CHECK_ALL;
        }
        let mut out = vec![current.to_string()];
        if top {
            let others = book.ranked(members).into_iter().filter(|id| id != current);
            out.extend(others.take(if all { usize::MAX } else { TOP_OTHERS }));
        }
        out
    }

    /// Schedules the early rechecks: the top others after one failure, everything after two.
    pub fn after_round(&mut self, current_failures: u32, now: Instant) {
        self.soon = match current_failures {
            1 => Some((now + RECHECK_AFTER_FAILURE, false)),
            2 => Some((now + RECHECK_AFTER_FAILURE, true)),
            _ => None,
        };
    }
}

/// True when `new` differs enough from the last reported value to be worth another event.
pub fn quality_changed(old: Option<ServerQuality>, new: Option<ServerQuality>) -> bool {
    match (old, new) {
        (Some(a), Some(b)) => {
            a.delay_ms.abs_diff(b.delay_ms) >= (a.delay_ms / 5).max(20)
                || a.jitter_ms.abs_diff(b.jitter_ms) >= 20
                || a.loss_pct.abs_diff(b.loss_pct) >= 10
        }
        (a, b) => a.is_some() != b.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn feed(book: &mut Book, id: &str, t0: Instant, delays: &[Option<u32>]) {
        for (i, d) in delays.iter().enumerate() {
            book.record(id, t0 + secs(i as u64), *d);
        }
    }

    #[test]
    fn quality_and_score() {
        let t = Instant::now();
        let mut b = Book::default();
        assert_eq!((b.quality("a"), b.score("a")), (None, None));
        feed(&mut b, "a", t, &[Some(100), Some(130), None, Some(110)]);
        assert_eq!(b.quality("a"), Some(ServerQuality { delay_ms: 110, jitter_ms: 25, loss_pct: 25 }));
        assert_eq!(b.score("a"), Some(110 + 50 + 500));
        feed(&mut b, "dead", t, &[None, None]);
        assert_eq!((b.quality("dead"), b.score("dead")), (None, Some(u64::MAX)));
        // A slower but steady server beats a fast flaky one.
        feed(&mut b, "steady", t, &[Some(200); 10]);
        feed(&mut b, "flaky", t, &[Some(50), None, Some(50), Some(50), Some(50), None, Some(50), Some(50), Some(50), Some(50)]);
        assert!(b.score("flaky").unwrap() > b.score("steady").unwrap() + 100);
    }

    #[test]
    fn history_keeps_the_last_ten_and_ignores_stale_results() {
        let t = Instant::now();
        let mut b = Book::default();
        feed(&mut b, "a", t, &[None; 3]);
        feed(&mut b, "a", t + secs(3), &[Some(10); 10]);
        assert_eq!(b.quality("a").unwrap().loss_pct, 0);
        b.record("a", t, None);
        assert!(b.responding("a"));
    }

    #[test]
    fn initial_pick_takes_the_best_of_this_round() {
        let t = Instant::now();
        let mut b = Book::default();
        feed(&mut b, "old", t, &[Some(10)]);
        b.record("slow", t + secs(60), Some(300));
        b.record("fast", t + secs(60), Some(80));
        b.record("down", t + secs(60), None);
        let all = ids(&["old", "slow", "fast", "down"]);
        assert_eq!(best_responding(&b, &all, t + secs(60)), Some("fast".into()));
        assert_eq!(best_responding(&b, &ids(&["old", "down"]), t + secs(60)), None);
    }

    #[test]
    fn failover_needs_two_failures_and_a_fresh_success() {
        let t = Instant::now();
        let mut b = Book::default();
        let mut d = Decider::new(t);
        let others = ids(&["cur", "b", "c"]);
        feed(&mut b, "cur", t, &[Some(50), None]);
        b.record("b", t + secs(1), Some(90));
        assert_eq!(d.decide(&b, "cur", &others, t + secs(1)), Decision::Stay);
        b.record("cur", t + secs(5), None);
        // The only success is older than the latest failure: not proof that the network works.
        assert_eq!(d.decide(&b, "cur", &others, t + secs(5)), Decision::Stay);
        b.record("b", t + secs(5), Some(90));
        b.record("c", t + secs(5), Some(70));
        // Failover ignores the upgrade hold time.
        assert_eq!(d.decide(&b, "cur", &others, t + secs(5)), Decision::Failover("c".into()));
    }

    #[test]
    fn everything_failing_stays() {
        let t = Instant::now();
        let mut b = Book::default();
        let mut d = Decider::new(t);
        for id in ["cur", "b"] {
            feed(&mut b, id, t, &[Some(50)]);
            b.record(id, t + secs(30), None);
            b.record(id, t + secs(33), None);
        }
        assert_eq!(d.decide(&b, "cur", &ids(&["b"]), t + secs(600)), Decision::Stay);
    }

    /// Probes both servers once and decides.
    fn round(b: &mut Book, d: &mut Decider, at: Instant, cur: (&str, u32), other: (&str, u32)) -> Decision {
        b.record(cur.0, at, Some(cur.1));
        b.record(other.0, at, Some(other.1));
        d.decide(b, cur.0, &ids(&[cur.0, other.0]), at)
    }

    #[test]
    fn upgrade_needs_three_checks_and_five_minutes() {
        let t = Instant::now();
        let (mut b, mut d) = (Book::default(), Decider::new(t));
        for i in 1..=2 {
            assert_eq!(round(&mut b, &mut d, t + secs(i * 120), ("a", 200), ("b", 100)), Decision::Stay);
        }
        // Deciding again without a new probe of `b` does not count as another check.
        assert_eq!(d.decide(&b, "a", &ids(&["b"]), t + secs(400)), Decision::Stay);
        assert_eq!(round(&mut b, &mut d, t + secs(360), ("a", 200), ("b", 100)), Decision::Better("b".into()));

        // Three checks within the hold time are not enough.
        let (mut b, mut d) = (Book::default(), Decider::new(t));
        for i in 1..=4 {
            assert_eq!(round(&mut b, &mut d, t + secs(i * 10), ("a", 200), ("b", 100)), Decision::Stay);
        }
        assert_eq!(round(&mut b, &mut d, t + secs(299), ("a", 200), ("b", 100)), Decision::Stay);
        assert_eq!(round(&mut b, &mut d, t + secs(300), ("a", 200), ("b", 100)), Decision::Better("b".into()));
    }

    #[test]
    fn upgrade_thresholds_are_25_percent_and_40_ms() {
        let t = Instant::now();
        // (current, other, switches)
        for (cur, other, want) in [(200, 150, true), (200, 151, false), (100, 61, false), (100, 60, true), (400, 310, false)] {
            let (mut b, mut d) = (Book::default(), Decider::new(t));
            let mut last = Decision::Stay;
            for i in 1..=3 {
                last = round(&mut b, &mut d, t + secs(i * 120), ("a", cur), ("b", other));
            }
            assert_eq!(last != Decision::Stay, want, "{cur} vs {other}");
        }
    }

    #[test]
    fn no_flapping() {
        let t = Instant::now();
        let mut d = Decider::new(t);
        // Alternating winners never build a streak.
        for i in 1..=20 {
            let (a, o) = if i % 2 == 0 { (100, 300) } else { (300, 100) };
            let mut b = Book::default();
            assert_eq!(round(&mut b, &mut d, t + secs(i * 120), ("a", a), ("b", o)), Decision::Stay);
        }
        // Right after a switch the previous server cannot win back for five minutes.
        let now = t + secs(10_000);
        d.switched(now);
        let mut b = Book::default();
        for i in 1..=4 {
            assert_eq!(round(&mut b, &mut d, now + secs(i * 30), ("b", 200), ("a", 100)), Decision::Stay);
        }
    }

    #[test]
    fn scheduler_cadence() {
        let t = Instant::now();
        let b = Book::default();
        let members = ids(&["cur", "1", "2", "3", "4", "5", "6", "7"]);
        let mut s = Scheduler::new(t);
        assert!(s.due(&b, "cur", &members, t + secs(29)).is_empty());
        assert_eq!(s.due(&b, "cur", &members, t + secs(30)), ids(&["cur"]));
        assert!(s.due(&b, "cur", &members, t + secs(31)).is_empty());
        assert_eq!(s.due(&b, "cur", &members, t + secs(120)).len(), 6);
        assert_eq!(s.due(&b, "cur", &members, t + secs(900)).len(), 8);
        s.probe_all_now(t + secs(901));
        assert_eq!(s.due(&b, "cur", &members, t + secs(901)).len(), 8);
    }

    #[test]
    fn scheduler_rechecks_soon_after_a_failure() {
        let t = Instant::now();
        let mut b = Book::default();
        let members = ids(&["cur", "1", "2", "3", "4", "5", "6", "7"]);
        let mut s = Scheduler::new(t);
        assert_eq!(s.due(&b, "cur", &members, t + secs(30)), ids(&["cur"]));
        b.record("cur", t + secs(30), None);
        s.after_round(1, t + secs(31));
        assert!(s.due(&b, "cur", &members, t + secs(33)).is_empty());
        assert_eq!(s.due(&b, "cur", &members, t + secs(34)).len(), 6);
        s.after_round(2, t + secs(34));
        assert_eq!(s.due(&b, "cur", &members, t + secs(37)).len(), 8);
        // Still failing later: no more early rounds, but each check brings the top others along.
        s.after_round(3, t + secs(37));
        assert!(s.due(&b, "cur", &members, t + secs(50)).is_empty());
        assert_eq!(s.due(&b, "cur", &members, t + secs(67)).len(), 6);
    }

    fn cand(id: &str, tcp_only: bool, group: Option<&str>) -> Candidate {
        Candidate { id: id.into(), tcp_only, group: group.map(String::from) }
    }

    #[test]
    fn members_skip_tcp_only_honour_group_and_cached_order() {
        let t = Instant::now();
        let mut b = Book::default();
        b.record("u2", t, Some(10));
        b.record("u3", t, None);
        let c = [cand("t1", true, Some("x")), cand("u1", false, Some("x")), cand("u2", false, Some("x")), cand("u3", false, Some("x")), cand("o", false, None)];
        assert_eq!(select_members(&c, Some("x"), None, &b), ids(&["u2", "u1", "u3"]));
        assert_eq!(select_members(&c, None, Some("u3"), &b), ids(&["u3", "u2", "u1", "o"]));
        // Only TCP-only servers left: use them.
        assert_eq!(select_members(&c[..1], None, None, &b), ids(&["t1"]));
        assert!(select_members(&c, Some("gone"), None, &b).is_empty());
    }

    #[test]
    fn members_are_capped_keeping_the_best() {
        let t = Instant::now();
        let mut b = Book::default();
        let c: Vec<Candidate> = (0..100).map(|i| cand(&format!("s{i}"), false, None)).collect();
        b.record("s99", t, Some(1));
        let m = select_members(&c, None, None, &b);
        assert_eq!((m.len(), m[0].as_str()), (MAX_MEMBERS, "s99"));
    }

    #[test]
    fn removed_profiles_are_pruned() {
        let mut b = Book::default();
        b.record("a", Instant::now(), Some(1));
        b.record("b", Instant::now(), Some(1));
        b.retain(|id| id == "a");
        assert!(b.known("a") && !b.known("b"));
    }

    #[test]
    fn small_quality_wobble_is_not_reported() {
        let q = |delay_ms, loss_pct| Some(ServerQuality { delay_ms, jitter_ms: 5, loss_pct });
        assert!(!quality_changed(q(100, 0), q(115, 0)));
        assert!(quality_changed(q(100, 0), q(120, 0)));
        assert!(quality_changed(q(100, 0), q(100, 10)));
        assert!(quality_changed(None, q(100, 0)));
        assert!(!quality_changed(None, None));
    }
}
