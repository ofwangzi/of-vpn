//! 配置备份 / 恢复: one JSON file that carries the whole setup (settings, sources, saved
//! profiles) so a reinstall or a second machine does not start from zero.
//!
//! Two things are deliberately not symmetric with `settings.json`:
//!
//! * **Secrets are opt-in.** Subscription URLs (they embed the user's token), inline link lists,
//!   the upload key and the ISP password are only written when the user asks for it, and the file
//!   then holds them in clear text — it is a backup the user owns and moves around, not something
//!   that can be protected by DPAPI (which would tie it to one Windows account on one machine).
//!   Without them the file is safe to keep in a synced folder, and a source that came back without
//!   its URL is restored **disabled** with an explanation instead of silently failing on refresh.
//! * **Validation is strict, not forgiving.** `Settings::from_value` silently drops a broken
//!   `traffic` / `dns` section, which is right for a file on disk (keep whatever still works) and
//!   wrong for a restore: the user picked this file, so a bad section is reported instead of
//!   half-applied.
//!
//! Versioned: `version` is bumped when the shape changes incompatibly, and a file from a newer
//! build is refused by name rather than partially understood.

use crate::settings::Settings;
use ofvpn_core::rules::Routing;
use ofvpn_core::traffic::{DnsSettings, TrafficSettings};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const BACKUP_FORMAT: &str = "ofvpn-backup";
/// Bumped only for a change a reader of the previous version could not handle.
pub const BACKUP_VERSION: u32 = 1;

/// The parts of the setup that live in the secret store rather than in `settings.json`.
///
/// Empty when the user exported a backup without secrets — which is the default.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct BackupSecrets {
    /// source id -> subscription URL (only sources whose `origin` is `url`)
    pub urls: BTreeMap<String, String>,
    /// source id -> pasted link list / Clash YAML (only sources whose `origin` is `inline`).
    /// A URL source's cached body is not included: it can be fetched again.
    pub bodies: BTreeMap<String, String>,
    pub upload_key: Option<String>,
    pub isp_password: Option<String>,
}

impl BackupSecrets {
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty() && self.bodies.is_empty() && self.upload_key.is_none() && self.isp_password.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Backup {
    pub format: String,
    pub version: u32,
    /// build that wrote the file — shown when a restore goes wrong, never used for decisions
    pub app: String,
    /// unix seconds
    pub at: u64,
    pub settings: Settings,
    #[serde(default)]
    pub secrets: BackupSecrets,
}

/// What a restore did, so the UI can say it instead of "导入成功".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub sources: usize,
    pub profiles: usize,
    /// subscription URLs / inline lists actually restored
    pub restored_secrets: usize,
    /// sources that came back without a URL and were left disabled
    pub missing_urls: usize,
}

/// What an export wrote.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ExportReport {
    pub path: String,
    pub bytes: u64,
    pub sources: usize,
    pub profiles: usize,
    pub with_secrets: bool,
}

impl Backup {
    pub fn new(settings: Settings, secrets: BackupSecrets) -> Backup {
        Backup {
            format: BACKUP_FORMAT.into(),
            version: BACKUP_VERSION,
            app: env!("CARGO_PKG_VERSION").into(),
            at: crate::ctl::now_s(),
            settings,
            secrets,
        }
    }

    pub fn to_json(&self) -> String {
        // pretty: a backup is something the user may open, diff or hand-edit
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }

    /// Parses and validates a backup file.
    ///
    /// The error strings are shown to the user as-is, so they say what is wrong with *their* file
    /// ("不是 ofVPN 的备份文件", "来自更新的版本", "第 3 条规则 ...") instead of a serde message.
    pub fn parse(text: &str) -> Result<Backup, String> {
        if text.len() > 8 * 1024 * 1024 {
            return Err("备份文件超过 8 MB".into());
        }
        let v: Value = serde_json::from_str(text).map_err(|_| "这不是一个有效的 JSON 文件".to_string())?;
        let obj = v.as_object().ok_or_else(|| "不是 ofVPN 的备份文件".to_string())?;
        if obj.get("format").and_then(Value::as_str) != Some(BACKUP_FORMAT) {
            return Err("不是 ofVPN 的备份文件".into());
        }
        let version = obj.get("version").and_then(Value::as_u64).unwrap_or(0);
        if version == 0 {
            return Err("备份文件缺少版本号".into());
        }
        if version > BACKUP_VERSION as u64 {
            return Err(format!("这个备份来自更新的 ofVPN（备份格式 v{version}），当前版本读不了"));
        }
        let raw = obj.get("settings").cloned().unwrap_or(Value::Null);
        if !raw.is_object() {
            return Err("备份内容不完整：没有设置".into());
        }
        // Section by section first: these are the parts a user can plausibly break by hand, and a
        // fixed sentence ("备份内容不完整") would hide which one it was.
        if let Some(t) = raw.get("traffic") {
            let t: TrafficSettings = serde_json::from_value(t.clone()).map_err(|_| "接管方式无效：认不出这个值".to_string())?;
            ofvpn_core::traffic::validate_traffic(&t).map_err(|e| format!("接管方式无效：{e}"))?;
        }
        if let Some(d) = raw.get("dns") {
            let d: DnsSettings = serde_json::from_value(d.clone()).map_err(|_| "DNS 设置无效：认不出这个值".to_string())?;
            ofvpn_core::traffic::validate_dns(&d).map_err(|e| format!("DNS 设置无效：{e}"))?;
        }
        if let Some(r) = raw.get("routing") {
            let r: Routing = serde_json::from_value(r.clone()).map_err(|_| "分流规则无效：认不出这个表".to_string())?;
            ofvpn_core::rules::validate(&r).map_err(|e| format!("分流规则无效：{e}"))?;
        }
        let mut settings: Settings = serde_json::from_value(raw).map_err(|e| {
            // the rest of the shape is not user-editable; keep the technical text in the log
            log::warn!("backup settings could not be read: {e}");
            "备份内容不完整，可能有字段被改坏了".to_string()
        })?;
        settings.normalize();
        settings = settings.patched(&serde_json::json!({})).map_err(|_| "备份设置包含无效的选项".to_string())?;
        let valid_id = |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'));
        let mut ids = std::collections::HashSet::new();
        if settings.sources.len() > 200 || settings.sources.iter().any(|m| !valid_id(&m.id) || !ids.insert(m.id.clone()) || !matches!(m.origin.as_str(), "url" | "inline")) {
            return Err("备份的订阅编号、类型或数量无效".into());
        }
        ids.clear();
        if settings.profiles.len() > crate::settings::MAX_PROFILES {
            return Err("备份里的配置方案太多".into());
        }
        for p in &mut settings.profiles {
            if !valid_id(&p.id) || !ids.insert(p.id.clone()) || p.name.trim().is_empty() || p.name.chars().count() > crate::settings::MAX_PROFILE_NAME {
                return Err("备份的配置方案编号或名称无效".into());
            }
            ofvpn_core::traffic::validate_traffic(&p.traffic).map_err(|_| "备份的配置方案接管方式无效".to_string())?;
            ofvpn_core::traffic::validate_dns(&p.dns).map_err(|_| "备份的配置方案 DNS 无效".to_string())?;
            ofvpn_core::traffic::validate_split_dns(&p.traffic, &p.dns)?;
            p.traffic.split_tunnel = p.traffic.split_tunnel.take().map(|split| split.normalized()).transpose()?;
            p.dns.real_ip_domains = ofvpn_core::traffic::normalize_real_ip_domains(&p.dns.real_ip_domains)
                .map_err(|_| "备份的配置方案真实 IP 域名无效".to_string())?;
            p.routing = ofvpn_core::rules::validate(&p.routing).map_err(|_| "备份的配置方案分流规则无效".to_string())?;
        }
        // 本机运行时状态不随备份迁移：旧内核监听端口、剪贴板去重哈希、上次连接线路与更新检查时间戳。
        settings.last_listen = None;
        settings.clipboard_seen = None;
        settings.last_connected_line = None;
        settings.last_update_check_at = None;
        // 笼端口是本机 loopback 分配结果：换机器后重新分配，避免把别的机器上的端口带过来。
        settings.cage_ports.clear();
        settings.cage_probe_port = None;
        let mut secrets: BackupSecrets = match obj.get("secrets") {
            None => BackupSecrets::default(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| "备份密钥段损坏，未恢复任何内容".to_string())?,
        };
        for (id, url) in &secrets.urls {
            if !settings.sources.iter().any(|s| &s.id == id && s.origin == "url")
                || url.len() > 2560
                || url.trim() != url
                || url.chars().any(char::is_control)
                || url::Url::parse(url).ok().is_none_or(|u| u.scheme() != "https" || u.host_str().is_none()) {
                return Err("备份中的订阅链接无效或没有对应的订阅".into());
            }
        }
        for (id, body) in &secrets.bodies {
            if !settings.sources.iter().any(|s| &s.id == id && s.origin == "inline") || body.len() > crate::ctl::MAX_IMPORT {
                return Err("备份中的线路正文太大或没有对应的订阅".into());
            }
            if ofvpn_core::subscription::parse_any(body).map_or(true, |(_, r)| r.nodes.is_empty()) {
                return Err("备份中的线路正文无法读取".into());
            }
        }
        if secrets.upload_key.as_ref().is_some_and(|s| s.trim().is_empty()) {
            secrets.upload_key = None;
        }
        if secrets.isp_password.as_ref().is_some_and(String::is_empty) {
            secrets.isp_password = None;
        }
        if secrets.upload_key.as_ref().is_some_and(|s| s.len() > 2560) || secrets.isp_password.as_ref().is_some_and(|s| s.len() > 2560) {
            return Err("备份里的密钥超过凭据存储上限".into());
        }
        Ok(Backup {
            format: BACKUP_FORMAT.into(),
            version: BACKUP_VERSION,
            app: obj.get("app").and_then(Value::as_str).unwrap_or_default().to_string(),
            at: obj.get("at").and_then(Value::as_u64).unwrap_or(0),
            settings,
            secrets,
        })
    }
}

/// `20261115-1146` from unix seconds, in UTC. Hand-rolled to keep the dependency list short (the
/// only other date handling in the app is the UI's relative "3 分钟前").
pub fn stamp(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let (h, mi) = (rem / 3600, (rem % 3600) / 60);
    // civil-from-days (Howard Hinnant), valid for any date after 1970
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}-{h:02}{mi:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Profile, SourceMeta, OWN};

    #[test]
    fn malformed_secrets_or_profile_sections_are_refused_before_restore() {
        let mut v = serde_json::to_value(Backup::new(sample(), BackupSecrets::default())).unwrap();
        v["secrets"] = serde_json::json!({"urls":["broken"]});
        assert!(Backup::parse(&v.to_string()).unwrap_err().contains("密钥段损坏"));
        v["secrets"] = Value::Null;
        assert!(Backup::parse(&v.to_string()).is_err());
        v["secrets"] = serde_json::json!({});
        v["settings"]["profiles"][0]["traffic"] = serde_json::json!({"mode":"proxy","proxyPort":1});
        assert!(Backup::parse(&v.to_string()).is_err());
        v["settings"]["profiles"] = serde_json::json!([]);
        v["secrets"] = serde_json::json!({"urls":{"unrelated":"https://example.com/"}});
        assert!(Backup::parse(&v.to_string()).is_err());
    }

    fn sample() -> Settings {
        let mut s = Settings { theme: "dark".into(), ..Settings::default() };
        s.sources.push(SourceMeta { id: OWN.into(), name: "我的订阅".into(), origin: "url".into(), ..Default::default() });
        s.sources.push(SourceMeta { id: "t1".into(), name: "朋友的".into(), origin: "inline".into(), format: "links".into(), ..Default::default() });
        s.profiles.push(Profile { id: "p1".into(), name: "家里".into(), created_at: 5, ..Default::default() });
        s.last_listen = Some("127.0.0.1:51234".into());
        s.last_connected_line = Some("东京 REALITY".into());
        s.last_update_check_at = Some(1_794_743_160);
        s
    }

    #[test]
    fn a_backup_round_trips_without_secrets() {
        let b = Backup::new(sample(), BackupSecrets::default());
        let text = b.to_json();
        // The latency-test fallback target is a public probe URL, not a secret; anything else
        // that looks like a URL would mean a subscription/token leaked into the backup.
        assert!(!text.replace(crate::settings::DEFAULT_NODE_TEST_FALLBACK, "").contains("http"),
                "no URL other than the probe target may appear in a secret-less backup");
        let back = Backup::parse(&text).unwrap();
        assert_eq!(back.settings.theme, "dark");
        assert_eq!(back.settings.sources.len(), 2);
        assert_eq!(back.settings.profiles[0].name, "家里");
        assert!(back.secrets.is_empty());
        assert_eq!(back.format, BACKUP_FORMAT);
        assert_eq!(back.version, BACKUP_VERSION);
    }

    #[test]
    fn a_backup_carries_secrets_when_asked() {
        let secrets = BackupSecrets {
            urls: BTreeMap::from([(OWN.to_string(), "https://sub.example/api?token=abc".into())]),
            bodies: BTreeMap::from([("t1".to_string(), "trojan://dummy@1.2.3.4:443#line".into())]),
            upload_key: Some("k".repeat(64)),
            isp_password: Some("pw".into()),
        };
        let back = Backup::parse(&Backup::new(sample(), secrets.clone()).to_json()).unwrap();
        assert_eq!(back.secrets, secrets);
        assert!(!back.secrets.is_empty());
    }

    /// Runtime state must not travel: a restored `last_listen` would point at a core that is not
    /// running here, and the UI would try to re-attach to it.
    #[test]
    fn runtime_state_is_not_restored() {
        let back = Backup::parse(&Backup::new(sample(), BackupSecrets::default()).to_json()).unwrap();
        assert_eq!(back.settings.last_listen, None);
        assert_eq!(back.settings.clipboard_seen, None);
        assert_eq!(back.settings.last_connected_line, None);
        assert_eq!(back.settings.last_update_check_at, None);
    }

    #[test]
    fn foreign_and_future_files_are_refused_by_name() {
        assert_eq!(Backup::parse("not json").unwrap_err(), "这不是一个有效的 JSON 文件");
        assert_eq!(Backup::parse(r#"{"theme":"dark"}"#).unwrap_err(), "不是 ofVPN 的备份文件");
        assert_eq!(Backup::parse(r#"{"format":"ofvpn-backup"}"#).unwrap_err(), "备份文件缺少版本号");
        let future = r#"{"format":"ofvpn-backup","version":99,"settings":{}}"#;
        assert!(Backup::parse(future).unwrap_err().contains("更新的 ofVPN"));
        // a settings.json is not a backup, even though its contents are a subset
        let settings_json = serde_json::to_string(&sample()).unwrap();
        assert!(Backup::parse(&settings_json).is_err());
    }

    /// Unlike `Settings::load`, a restore never half-applies: the user picked this file.
    #[test]
    fn a_broken_section_fails_the_whole_restore() {
        let bad = r#"{"format":"ofvpn-backup","version":1,"settings":{
            "traffic":{"mode":"wfp"},"dns":{"remote":"1.2.3.4","cn":"alidns"}}}"#;
        let e = Backup::parse(bad).unwrap_err();
        assert!(e.starts_with("接管方式无效"), "{e}");
        let bad_rule = r#"{"format":"ofvpn-backup","version":1,"settings":{
            "routing":{"rules":[{"id":"r1","kind":"ipCidr","value":"0.0.0.0/0","action":"direct"}]}}}"#;
        let e = Backup::parse(bad_rule).unwrap_err();
        assert!(e.starts_with("分流规则无效"), "{e}");
    }

    /// A file written before profiles / cfLines existed must still restore.
    #[test]
    fn an_older_backup_still_parses() {
        let old = r#"{"format":"ofvpn-backup","version":1,"app":"0.1.0","at":1,
            "settings":{"theme":"light","sources":[{"id":"own","name":"我的订阅","origin":"url"}]}}"#;
        let b = Backup::parse(old).unwrap();
        assert_eq!(b.settings.theme, "light");
        assert_eq!(b.settings.sources.len(), 1);
        assert!(b.settings.profiles.is_empty());
        assert!(b.secrets.is_empty());
        assert_eq!(b.settings.core_version, ofvpn_core::PINNED_SING_BOX_VERSION);
    }

    #[test]
    fn backup_rejects_control_chars_in_urls_and_normalizes_empty_secrets() {
        let mut v = serde_json::to_value(Backup::new(sample(), BackupSecrets::default())).unwrap();
        v["secrets"] = serde_json::json!({
            "urls": { "own": "https://example.com/sub\r\nInjected: 1" }
        });
        assert!(Backup::parse(&v.to_string()).is_err(), "CRLF in subscription URL must be rejected");

        v["secrets"] = serde_json::json!({
            "urls": { "own": " https://example.com/sub " }
        });
        assert!(Backup::parse(&v.to_string()).is_err(), "untrimmed subscription URL must be rejected");

        v["secrets"] = serde_json::json!({
            "uploadKey": "   ",
            "ispPassword": ""
        });
        let parsed = Backup::parse(&v.to_string()).unwrap();
        assert_eq!(parsed.secrets.upload_key, None);
        assert_eq!(parsed.secrets.isp_password, None);
        assert!(parsed.secrets.is_empty());
    }

    #[test]
    fn stamps_are_readable() {
        assert_eq!(stamp(0), "19700101-0000");
        assert_eq!(stamp(1_794_743_160), "20261115-1146");
        assert_eq!(stamp(1_794_743_160 + 86_400), "20261116-1146");
        assert_eq!(stamp(1_794_743_160 + 60), "20261115-1147");
    }
}
