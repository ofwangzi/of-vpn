//! Local usage statistics for the 分析 page (hourly buckets, UTC hours; the UI groups them into
//! local days). Contains node names and byte counts only — no credentials.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const KEEP_HOURS: u64 = 8 * 24;
/// Failovers are kept by AGE, not by a row count: the 分析 page counts “7 天切换 N 次” over a
/// 7-day window, and the old fixed `truncate(20)` silently undercounted it for users who switch
/// often. 8 days > the window, so everything the page can ask for survives; the hard cap below
/// bounds the file when a line flaps.
const FAILOVER_KEEP_MS: u64 = 8 * 86_400_000;
const FAILOVER_MAX: usize = 200;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hour {
    pub h: u64,
    pub up: u64,
    pub down: u64,
    pub lat_sum: u64,
    pub lat_n: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Failover {
    /// unix ms
    pub at: u64,
    pub from: String,
    pub to: String,
    pub why: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Stats {
    pub hours: Vec<Hour>,
    /// group label → connected seconds
    pub group_secs: BTreeMap<String, u64>,
    pub failover: Vec<Failover>,
}

impl Stats {
    pub fn load(path: &Path) -> Stats {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        // Same atomic write as settings: the stats file is saved from the traffic loop while the
        // UI may save settings, and a plain `fs::write` leaves a half-written JSON on a crash.
        crate::settings::write_atomic(path, &serde_json::to_vec(self)?)
    }

    fn hour(&mut self, now_s: u64) -> &mut Hour {
        let h = now_s / 3600;
        if let Some(idx) = self.hours.iter().rposition(|x| x.h == h) {
            return &mut self.hours[idx];
        }
        self.hours.push(Hour { h, ..Default::default() });
        self.hours.retain(|x| x.h.saturating_add(KEEP_HOURS) > h);
        self.hours.last_mut().expect("just pushed")
    }

    pub fn add_traffic(&mut self, now_s: u64, up: u64, down: u64) {
        let b = self.hour(now_s);
        b.up = b.up.saturating_add(up);
        b.down = b.down.saturating_add(down);
    }

    pub fn add_latency(&mut self, now_s: u64, ms: u32) {
        let b = self.hour(now_s);
        b.lat_sum = b.lat_sum.saturating_add(ms as u64);
        b.lat_n = b.lat_n.saturating_add(1);
    }

    pub fn add_group_secs(&mut self, group: &str, secs: u64) {
        let entry = self.group_secs.entry(group.to_string()).or_default();
        *entry = entry.saturating_add(secs);
    }

    pub fn add_failover(&mut self, f: Failover) {
        self.failover.insert(0, f);
        let cutoff = self.failover[0].at.saturating_sub(FAILOVER_KEEP_MS);
        self.failover.retain(|x| x.at >= cutoff);
        self.failover.truncate(FAILOVER_MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn buckets() {
        let mut s = Stats::default();
        s.add_traffic(3600 * 10 + 5, 10, 20);
        s.add_traffic(3600 * 10 + 50, 1, 2);
        s.add_latency(3600 * 11, 40);
        assert_eq!(s.hours.len(), 2);
        assert_eq!(s.hours[0].down, 22);
        s.add_traffic(3600 * (10 + KEEP_HOURS), 1, 1);
        assert_eq!(s.hours.first().unwrap().h, 11);
    }

    #[test]
    fn failover_keeps_the_seven_day_window_and_a_hard_cap() {
        let mut s = Stats::default();
        let now = 1_000_000_000_000u64; // arbitrary unix ms
        // 25 switches spread over the last 6 days: the old truncate(20) undercounted these.
        for i in 0..25u64 {
            s.add_failover(Failover { at: now - i * 6 * 3_600_000, from: "a".into(), to: "b".into(), why: "t".into() });
        }
        let week = s.failover.iter().filter(|f| f.at >= now - 7 * 86_400_000).count();
        assert_eq!(week, 25, "the 7-day count must not be capped at 20 rows");

        // rows older than the keep window are pruned on the next switch
        s.add_failover(Failover { at: now, from: "a".into(), to: "b".into(), why: "t".into() });
        assert!(s.failover.iter().all(|f| f.at >= now - FAILOVER_KEEP_MS), "stale rows must be pruned");

        // a hard cap bounds a flapping line
        for i in 0..300u64 {
            s.add_failover(Failover { at: now + i, from: "a".into(), to: "b".into(), why: "t".into() });
        }
        assert_eq!(s.failover.len(), FAILOVER_MAX);
    }

    #[test]
    fn backward_clock_jump_reuses_existing_hour_bucket_and_avoids_overflow() {
        let mut s = Stats::default();
        s.hours.push(Hour { h: u64::MAX, ..Default::default() });
        s.add_traffic(100 * 3600, 10, 20);
        s.add_traffic(101 * 3600, 30, 40);
        // Simulate NTP stepping the clock back into hour 100
        s.add_traffic(100 * 3600 + 120, 5, 6);
        let h100: Vec<&Hour> = s.hours.iter().filter(|x| x.h == 100).collect();
        assert_eq!(h100.len(), 1, "must not create duplicate bucket for the same hour");
        assert_eq!((h100[0].up, h100[0].down), (15, 26));
    }
}
