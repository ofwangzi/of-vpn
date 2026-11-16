//! Local usage statistics for the 分析 page (hourly buckets, UTC hours; the UI groups them into
//! local days). Contains node names and byte counts only — no credentials.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const KEEP_HOURS: u64 = 8 * 24;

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
        if self.hours.last().map(|x| x.h) != Some(h) {
            self.hours.push(Hour { h, ..Default::default() });
            self.hours.retain(|x| x.h + KEEP_HOURS > h);
        }
        self.hours.last_mut().expect("just pushed")
    }

    pub fn add_traffic(&mut self, now_s: u64, up: u64, down: u64) {
        let b = self.hour(now_s);
        b.up += up;
        b.down += down;
    }

    pub fn add_latency(&mut self, now_s: u64, ms: u32) {
        let b = self.hour(now_s);
        b.lat_sum += ms as u64;
        b.lat_n += 1;
    }

    pub fn add_group_secs(&mut self, group: &str, secs: u64) {
        *self.group_secs.entry(group.to_string()).or_default() += secs;
    }

    pub fn add_failover(&mut self, f: Failover) {
        self.failover.insert(0, f);
        self.failover.truncate(20);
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
}
