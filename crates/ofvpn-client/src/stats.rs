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
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub down: u64,
    #[serde(default)]
    pub lat_sum: u64,
    #[serde(default)]
    pub lat_n: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Failover {
    /// unix ms
    pub at: u64,
    pub from: String,
    pub to: String,
    #[serde(default)]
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
        let raw = crate::settings::read_json_object(path);
        let mut stats = Stats::default();
        if let Some(hours) = raw["hours"].as_array() {
            // Merge repeated buckets, even if the file was out of order. Never
            // default a missing timestamp to the Unix epoch.
            for row in hours.iter().filter(|row| row.is_object()) {
                let Ok(hour) = Hour::deserialize(row) else { continue };
                if hour.h > u64::MAX / 3600 {
                    continue;
                }
                if let Some(bucket) = stats.hour(hour.h) {
                    bucket.up = bucket.up.saturating_add(hour.up);
                    bucket.down = bucket.down.saturating_add(hour.down);
                    if hour.lat_n > 0 && row.get("latSum").is_some() {
                        bucket.lat_sum = bucket.lat_sum.saturating_add(hour.lat_sum);
                        bucket.lat_n = bucket.lat_n.saturating_add(hour.lat_n);
                    }
                }
            }
        }
        if let Some(groups) = raw["groupSecs"].as_object() {
            for (name, value) in groups {
                if let Some(secs) = value.as_u64() {
                    stats.group_secs.insert(name.clone(), secs);
                }
            }
        }
        if let Some(rows) = raw["failover"].as_array() {
            stats.failover =
                rows.iter().filter(|row| row.is_object()).filter_map(|row| Failover::deserialize(row).ok()).collect();
            stats.prune_failovers();
        }
        stats
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        // Same atomic write as settings: the stats file is saved from the traffic loop while the
        // UI may save settings, and a plain `fs::write` leaves a half-written JSON on a crash.
        crate::settings::write_atomic(path, &serde_json::to_vec(self)?)
    }

    /// Keep a window ending at the newest observed hour. A late sample must
    /// neither resurrect an expired bucket nor push the newest one out.
    fn hour(&mut self, h: u64) -> Option<&mut Hour> {
        self.hours.retain(|b| b.h <= u64::MAX / 3600);
        let newest = self.hours.last().map_or(h, |last| last.h.max(h));
        let first = newest.saturating_sub(KEEP_HOURS - 1);
        let expired = self.hours.partition_point(|b| b.h < first);
        self.hours.drain(..expired);
        if h < first {
            return None;
        }
        let i = self.hours.binary_search_by_key(&h, |b| b.h).unwrap_or_else(|i| {
            self.hours.insert(i, Hour { h, ..Default::default() });
            i
        });
        Some(&mut self.hours[i])
    }

    pub fn add_traffic(&mut self, now_s: u64, up: u64, down: u64) {
        let Some(b) = self.hour(now_s / 3600) else { return };
        b.up = b.up.saturating_add(up);
        b.down = b.down.saturating_add(down);
    }

    pub fn add_latency(&mut self, now_s: u64, ms: u32) {
        let Some(b) = self.hour(now_s / 3600) else { return };
        b.lat_sum = b.lat_sum.saturating_add(ms as u64);
        b.lat_n = b.lat_n.saturating_add(1);
    }

    pub fn add_group_secs(&mut self, group: &str, secs: u64) {
        let entry = self.group_secs.entry(group.to_string()).or_default();
        *entry = entry.saturating_add(secs);
    }

    pub fn add_failover(&mut self, f: Failover) {
        self.failover.insert(0, f);
        self.prune_failovers();
    }

    fn prune_failovers(&mut self) {
        self.failover.sort_by_key(|f| std::cmp::Reverse(f.at));
        let Some(latest) = self.failover.first() else { return };
        let cutoff = latest.at.saturating_sub(FAILOVER_KEEP_MS);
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
    fn late_samples_are_ordered_and_cannot_reopen_expired_hours() {
        let mut stats = Stats::default();
        stats.add_traffic(KEEP_HOURS * 3600, 1, 2);
        stats.add_traffic(3600, 2, 3);
        stats.add_latency(0, 10);
        stats.add_traffic(3599, 4, 5);
        stats.add_latency(7200, 20);
        assert_eq!(stats.hours.iter().map(|b| b.h).collect::<Vec<_>>(), [1, 2, KEEP_HOURS]);
        stats.add_traffic(u64::MAX, 3, 4);
        stats.add_latency(u64::MAX, 5);
        assert_eq!(stats.hours.len(), 1);
        assert_eq!(stats.hours[0].h, u64::MAX / 3600);
        assert_eq!(stats.hours[0].lat_sum, 5);
    }

    fn event(at: u64) -> Failover {
        Failover { at, from: "first".into(), to: "next".into(), why: "demo".into() }
    }

    #[test]
    fn failover_retention_uses_newest_timestamp_before_applying_cap() {
        let mut stats = Stats::default();
        let cutoff = u64::MAX - FAILOVER_KEEP_MS;
        for at in [u64::MAX, cutoff - 1, cutoff, u64::MAX - 1] {
            stats.add_failover(event(at));
        }
        assert_eq!(stats.failover.iter().map(|f| f.at).collect::<Vec<_>>(), [u64::MAX, u64::MAX - 1, cutoff]);
        for offset in 2..=FAILOVER_MAX as u64 {
            stats.add_failover(event(u64::MAX - offset));
        }
        assert_eq!(stats.failover.len(), FAILOVER_MAX);
        assert_eq!(stats.failover[0].at, u64::MAX);
        assert_eq!(stats.failover.last().unwrap().at, u64::MAX - (FAILOVER_MAX as u64 - 1));
    }

    #[test]
    fn load_salvages_independent_rows_and_saturates_duplicate_buckets() {
        let dir = std::env::temp_dir().join(format!("ofvpn-stats-{}", std::process::id()));
        let path = dir.join("stats.json");
        let raw = serde_json::json!({
            "hours": [
                {"h": 4, "up": u64::MAX, "latSum": u64::MAX, "latN": u32::MAX},
                null, {"h": -1}, {"up": 1}, {"h": u64::MAX},
                {"h": 2, "down": 5}, {"h": 4, "up": 1, "down": u64::MAX, "latN": 1, "latSum": 1}
            ],
            "groupSecs": {"demo": u64::MAX, "bad": -5},
            "failover": [
                {"at": 2, "from": "first", "to": "next"},
                {"from": "bad"}, {"at": 3, "from": "next", "to": "last"}
            ]
        });
        crate::settings::write_atomic(&path, &serde_json::to_vec(&raw).unwrap()).unwrap();
        let mut stats = Stats::load(&path);
        assert_eq!(stats.hours.len(), 2);
        assert_eq!(stats.hours[0].down, 5);
        assert_eq!(stats.failover.len(), 2);
        assert_eq!(stats.failover[0].at, 3);
        stats.add_group_secs("demo", 1);
        assert_eq!(stats.group_secs.len(), 1);
        assert_eq!(stats.group_secs["demo"], u64::MAX);
        stats.add_traffic(4 * 3600, 1, 2);
        stats.add_latency(4 * 3600, 10);
        let h = &stats.hours[1];
        assert_eq!((h.up, h.down, h.lat_sum, h.lat_n), (u64::MAX, u64::MAX, u64::MAX, u32::MAX));
        stats.save(&path).unwrap();
        assert_eq!(serde_json::to_value(&stats).unwrap(), serde_json::to_value(Stats::load(&path)).unwrap());
        std::fs::write(&path, r#"{"groupSecs":{"demo":4},"hours":[{"h":"#).unwrap();
        assert_eq!(Stats::load(&path).group_secs["demo"], 4);
        std::fs::write(&path, "invalid").unwrap();
        assert!(Stats::load(&path).group_secs.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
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
