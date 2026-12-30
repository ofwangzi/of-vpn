//! System timezone, regional format, and Chromium browser language alignment & restore
//! for AI Guard (AI 防泄露).
//!
//! Safety invariants (per spec):
//! 1. **Snapshot first**: Before ANY OS or browser modification, capture the original state and
//!    atomically persist `ai_guard_locale_snapshot.json` to disk. If saving fails, abort
//!    immediately without modifying anything.
//! 2. **Preserve initial snapshot on repeated alignment**: When a snapshot already exists on disk,
//!    NEVER overwrite its original timezone, auto-timezone, locale, or previously captured browser
//!    language values — only update `aligned_to_region` (and record any newly discovered browser
//!    profile). 「还原」 therefore ALWAYS restores the very first pre-ofVPN state.
//! 3. **Corporate policy protection**: If Chrome or Edge language settings are managed by Windows
//!    enterprise policy (`ForcedLanguages` / `ApplicationLocaleValue` under HKLM/HKCU), skip that
//!    browser and report it in `warnings` — never overwrite corporate policy.
//! 4. **Partial failure rollback**: If a later step fails after an earlier step succeeded, attempt
//!    to roll back all already-applied steps. If rollback succeeds AND this was a first-time
//!    alignment, remove the snapshot; if rollback fails (or on repeated alignment), KEEP the
//!    snapshot on disk so the user can click 「还原」.
//! 5. **Restore safety**: `restore()` restores exact original values from the snapshot and ONLY
//!    removes the snapshot file when every restore step succeeds.
//! 6. **Unknown region rejection**: Regions that cannot be mapped to a known profile are rejected
//!    with `"未知地区不允许对齐"`.
//! 7. **Never touches ofVPN's own UI language**.

use crate::settings::write_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Persisted snapshot filename under the application data directory.
pub const LOCALE_SNAPSHOT_FILENAME: &str = "ai_guard_locale_snapshot.json";

/// Windows `tzautoupdate` service `Start` value for Disabled.
pub const AUTO_TZ_DISABLED: u32 = 4;

/// Canonical error returned when attempting to align to an unknown or unmappable region.
pub const ERR_UNKNOWN_REGION: &str = "未知地区不允许对齐";

/// Prefix returned by `SystemLocaleBackend::set_auto_timezone` when neither the privileged
/// `ofvpn-service` IPC nor direct HKLM write has permission (`ERROR_ACCESS_DENIED`), allowing
/// `align()` / `restore()` to degrade cleanly to a warning instead of aborting timezone/locale sync.
pub const ERR_AUTO_TZ_ACCESS_DENIED: &str = "AUTO_TZ_ACCESS_DENIED";

/// Target timezone, regional format, and browser accept-languages profile for a known region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocaleTarget {
    pub region_label: String,
    pub windows_tz_id: String,
    pub tz_display: String,
    pub locale_tag: String,
    pub locale_display: String,
    pub browser_lang: String,
    pub browser_lang_display: String,
}

/// Captured original `intl.accept_languages` state for a single Chromium browser profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserLangSnapshot {
    /// Browser name: `"Edge"` or `"Chrome"`.
    pub browser: String,
    /// Path to the Chromium `Preferences` JSON file.
    pub profile_path: PathBuf,
    /// Original `intl.accept_languages` value (`None` if the key did not exist originally).
    pub original_accept_languages: Option<String>,
}

/// Persisted pre-alignment snapshot used to restore the system to its initial pre-ofVPN state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocaleSnapshot {
    pub saved_at_secs: u64,
    pub aligned_to_region: String,
    pub original_tz_id: String,
    /// Windows `tzautoupdate` service `Start` DWORD (e.g. 3 = Manual/On, 4 = Disabled).
    pub original_auto_tz: Option<u32>,
    /// Windows `HKCU\Control Panel\International\LocaleName`.
    pub original_locale: String,
    pub browser_snapshots: Vec<BrowserLangSnapshot>,
}

/// Read-only preview returned to the settings UI before/after alignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalePreview {
    pub aligned: bool,
    pub aligned_region: Option<String>,
    pub current_tz: String,
    pub current_locale: String,
    pub current_browser_lang: Option<String>,
    pub target: Option<LocaleTarget>,
    pub can_align: bool,
    pub can_restore: bool,
    pub warnings: Vec<String>,
}

/// Outcome of a successful [`align`] operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlignResult {
    pub aligned_region: String,
    pub target: LocaleTarget,
    pub modified_browsers: Vec<String>,
    pub warnings: Vec<String>,
}

/// Outcome of a successful [`restore`] operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub restored_tz_id: String,
    pub restored_locale: String,
    pub restored_browsers: Vec<String>,
    pub warnings: Vec<String>,
}

/// Discovered Chromium browser profile on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserProfile {
    /// `"Edge"` or `"Chrome"`.
    pub browser: String,
    /// Full path to the profile's `Preferences` JSON file.
    pub preferences_path: PathBuf,
}

/// OS abstraction for reading/writing timezone, locale, and Chromium browser preferences.
/// Implemented by [`SystemLocaleBackend`] in production and mocked in cross-platform unit tests.
pub trait LocaleBackend {
    fn get_timezone(&self) -> Result<String, String>;
    fn set_timezone(&self, windows_tz_id: &str) -> Result<(), String>;

    fn get_auto_timezone(&self) -> Result<Option<u32>, String>;
    fn set_auto_timezone(&self, start_value: u32) -> Result<(), String>;

    fn get_locale(&self) -> Result<String, String>;
    fn set_locale(&self, locale_tag: &str) -> Result<(), String>;

    /// Returns `Some(policy_name)` if `browser` (`"Edge"` / `"Chrome"`) language settings are
    /// enforced by corporate/enterprise policy, or `None` if user-modifiable.
    fn browser_policy_managed(&self, browser: &str) -> Option<String>;

    /// Discover installed Edge / Chrome profiles with existing `Preferences` files.
    fn discover_browser_profiles(&self) -> Vec<BrowserProfile>;

    /// Returns names of supported Chromium browsers (`"Edge"`, `"Chrome"`) that currently have
    /// running processes. Chromium overwrites `Preferences` on exit, so callers warn or skip
    /// modifying running browsers.
    fn running_browsers(&self) -> Vec<String> {
        Vec::new()
    }

    /// Read `intl.accept_languages` from a Chromium `Preferences` JSON file.
    fn read_browser_accept_languages(&self, preferences_path: &Path) -> Result<Option<String>, String> {
        read_chromium_accept_languages(preferences_path)
    }

    /// Update or remove `intl.accept_languages` in a Chromium `Preferences` JSON file.
    fn write_browser_accept_languages(
        &self,
        preferences_path: &Path,
        accept_languages: Option<&str>,
    ) -> Result<(), String> {
        write_chromium_accept_languages(preferences_path, accept_languages)
    }
}

// ─────────────────────────── Region Profile Mapping ───────────────────────────

struct RegionSpec {
    phrases: &'static [&'static str],
    short_tokens: &'static [&'static str],
    region_label: &'static str,
    windows_tz_id: &'static str,
    tz_display: &'static str,
    locale_tag: &'static str,
    locale_display: &'static str,
    browser_lang: &'static str,
    browser_lang_display: &'static str,
}

impl RegionSpec {
    fn to_target(&self) -> LocaleTarget {
        LocaleTarget {
            region_label: self.region_label.to_string(),
            windows_tz_id: self.windows_tz_id.to_string(),
            tz_display: self.tz_display.to_string(),
            locale_tag: self.locale_tag.to_string(),
            locale_display: self.locale_display.to_string(),
            browser_lang: self.browser_lang.to_string(),
            browser_lang_display: self.browser_lang_display.to_string(),
        }
    }
}

/// Specific cities / sub-regions checked FIRST, followed by country-level fallbacks.
const REGION_SPECS: &[RegionSpec] = &[
    // ── United States (West / Pacific) ──
    RegionSpec {
        phrases: &["洛杉矶", "洛杉磯", "los angeles", "美西", "us west", "us-west", "california", "加州", "las vegas", "拉斯维加斯"],
        short_tokens: &["lax", "la"],
        region_label: "美国 · 洛杉矶",
        windows_tz_id: "Pacific Standard Time",
        tz_display: "UTC−08:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    RegionSpec {
        phrases: &["圣何塞", "聖何塞", "san jose", "硅谷", "silicon valley"],
        short_tokens: &["sjc"],
        region_label: "美国 · 圣何塞",
        windows_tz_id: "Pacific Standard Time",
        tz_display: "UTC−08:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    RegionSpec {
        phrases: &["旧金山", "舊金山", "san francisco"],
        short_tokens: &["sfo", "sf"],
        region_label: "美国 · 旧金山",
        windows_tz_id: "Pacific Standard Time",
        tz_display: "UTC−08:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    RegionSpec {
        phrases: &["西雅图", "西雅圖", "seattle", "oregon", "俄勒冈"],
        short_tokens: &["sea"],
        region_label: "美国 · 西雅图",
        windows_tz_id: "Pacific Standard Time",
        tz_display: "UTC−08:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    // ── United States (Mountain) ──
    RegionSpec {
        phrases: &["凤凰城", "鳳凰城", "phoenix"],
        short_tokens: &["phx"],
        region_label: "美国 · 凤凰城",
        windows_tz_id: "US Mountain Standard Time",
        tz_display: "UTC−07:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    RegionSpec {
        phrases: &["丹佛", "denver"],
        short_tokens: &["den"],
        region_label: "美国 · 丹佛",
        windows_tz_id: "Mountain Standard Time",
        tz_display: "UTC−07:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    // ── United States (Central) ──
    RegionSpec {
        phrases: &["芝加哥", "chicago", "美中", "us central", "us-central"],
        short_tokens: &["ord", "chi"],
        region_label: "美国 · 芝加哥",
        windows_tz_id: "Central Standard Time",
        tz_display: "UTC−06:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    RegionSpec {
        phrases: &["达拉斯", "達拉斯", "dallas", "houston", "休斯顿"],
        short_tokens: &["dfw"],
        region_label: "美国 · 达拉斯",
        windows_tz_id: "Central Standard Time",
        tz_display: "UTC−06:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    // ── United States (East) ──
    RegionSpec {
        phrases: &["纽约", "紐約", "new york", "美东", "us east", "us-east", "newark", "纽瓦克"],
        short_tokens: &["nyc", "jfk", "ewr", "ny"],
        region_label: "美国 · 纽约",
        windows_tz_id: "Eastern Standard Time",
        tz_display: "UTC−05:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    RegionSpec {
        phrases: &["阿什本", "ashburn", "弗吉尼亚", "virginia", "华盛顿", "washington"],
        short_tokens: &["iad"],
        region_label: "美国 · 阿什本",
        windows_tz_id: "Eastern Standard Time",
        tz_display: "UTC−05:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    RegionSpec {
        phrases: &["迈阿密", "邁阿密", "miami", "atlanta", "亚特兰大"],
        short_tokens: &["mia", "atl"],
        region_label: "美国 · 迈阿密",
        windows_tz_id: "Eastern Standard Time",
        tz_display: "UTC−05:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
    // ── Japan ──
    RegionSpec {
        phrases: &["大阪", "osaka"],
        short_tokens: &["kix"],
        region_label: "日本 · 大阪",
        windows_tz_id: "Tokyo Standard Time",
        tz_display: "UTC+09:00",
        locale_tag: "ja-JP",
        locale_display: "日语（日本）",
        browser_lang: "ja-JP,ja,en-US,en",
        browser_lang_display: "日本語 (日本)",
    },
    RegionSpec {
        phrases: &["东京", "東京", "tokyo", "日本", "japan", "🇯🇵"],
        short_tokens: &["nrt", "hnd", "tyo", "jp"],
        region_label: "日本 · 东京",
        windows_tz_id: "Tokyo Standard Time",
        tz_display: "UTC+09:00",
        locale_tag: "ja-JP",
        locale_display: "日语（日本）",
        browser_lang: "ja-JP,ja,en-US,en",
        browser_lang_display: "日本語 (日本)",
    },
    // ── Singapore ──
    RegionSpec {
        phrases: &["新加坡", "狮城", "獅城", "singapore", "🇸🇬"],
        short_tokens: &["sin", "sg", "sgp"],
        region_label: "新加坡",
        windows_tz_id: "Singapore Standard Time",
        tz_display: "UTC+08:00",
        locale_tag: "en-SG",
        locale_display: "英语（新加坡）",
        browser_lang: "en-SG,en,zh-CN",
        browser_lang_display: "English (Singapore)",
    },
    // ── United Kingdom ──
    RegionSpec {
        phrases: &["伦敦", "倫敦", "london", "英国", "英國", "united kingdom", "britain", "england", "🇬🇧"],
        short_tokens: &["lhr", "lon", "uk", "gb"],
        region_label: "英国 · 伦敦",
        windows_tz_id: "GMT Standard Time",
        tz_display: "UTC+00:00",
        locale_tag: "en-GB",
        locale_display: "英语（英国）",
        browser_lang: "en-GB,en",
        browser_lang_display: "English (UK)",
    },
    // ── Germany ──
    RegionSpec {
        phrases: &["法兰克福", "法蘭克福", "frankfurt", "柏林", "berlin", "德国", "德國", "germany", "🇩🇪"],
        short_tokens: &["fra", "de", "deu"],
        region_label: "德国 · 法兰克福",
        windows_tz_id: "W. Europe Standard Time",
        tz_display: "UTC+01:00",
        locale_tag: "de-DE",
        locale_display: "德语（德国）",
        browser_lang: "de-DE,de,en-US,en",
        browser_lang_display: "Deutsch (Deutschland)",
    },
    // ── Hong Kong ──
    RegionSpec {
        phrases: &["香港", "hong kong", "hongkong", "🇭🇰"],
        short_tokens: &["hkg", "hk"],
        region_label: "中国香港",
        windows_tz_id: "China Standard Time",
        tz_display: "UTC+08:00",
        locale_tag: "zh-HK",
        locale_display: "中文（香港）",
        browser_lang: "zh-HK,zh-TW,zh,en-US,en",
        browser_lang_display: "中文（香港）",
    },
    // ── Taiwan ──
    RegionSpec {
        phrases: &["台北", "臺北", "taipei", "台湾", "臺灣", "taiwan", "🇹🇼"],
        short_tokens: &["tpe", "tw", "twn"],
        region_label: "中国台湾 · 台北",
        windows_tz_id: "Taipei Standard Time",
        tz_display: "UTC+08:00",
        locale_tag: "zh-TW",
        locale_display: "中文（台湾）",
        browser_lang: "zh-TW,zh,en-US,en",
        browser_lang_display: "中文（台灣）",
    },
    // ── South Korea ──
    RegionSpec {
        phrases: &["首尔", "首爾", "seoul", "韩国", "韓國", "south korea", "korea", "🇰🇷"],
        short_tokens: &["icn", "sel", "kr", "kor"],
        region_label: "韩国 · 首尔",
        windows_tz_id: "Korea Standard Time",
        tz_display: "UTC+09:00",
        locale_tag: "ko-KR",
        locale_display: "韩语（韩国）",
        browser_lang: "ko-KR,ko,en-US,en",
        browser_lang_display: "한국어 (대한민국)",
    },
    // ── Canada ──
    RegionSpec {
        phrases: &["温哥华", "溫哥華", "vancouver"],
        short_tokens: &["yvr"],
        region_label: "加拿大 · 温哥华",
        windows_tz_id: "Pacific Standard Time",
        tz_display: "UTC−08:00",
        locale_tag: "en-CA",
        locale_display: "英语（加拿大）",
        browser_lang: "en-CA,en",
        browser_lang_display: "English (Canada)",
    },
    RegionSpec {
        phrases: &["多伦多", "多倫多", "toronto", "蒙特利尔", "montreal", "加拿大", "canada", "🇨🇦"],
        short_tokens: &["yyz", "ca", "can"],
        region_label: "加拿大 · 多伦多",
        windows_tz_id: "Eastern Standard Time",
        tz_display: "UTC−05:00",
        locale_tag: "en-CA",
        locale_display: "英语（加拿大）",
        browser_lang: "en-CA,en",
        browser_lang_display: "English (Canada)",
    },
    // ── Australia ──
    RegionSpec {
        phrases: &["悉尼", "sydney", "墨尔本", "melbourne", "澳大利亚", "澳洲", "australia", "🇦🇺"],
        short_tokens: &["syd", "mel", "au", "aus"],
        region_label: "澳大利亚 · 悉尼",
        windows_tz_id: "AUS Eastern Standard Time",
        tz_display: "UTC+10:00",
        locale_tag: "en-AU",
        locale_display: "英语（澳大利亚）",
        browser_lang: "en-AU,en",
        browser_lang_display: "English (Australia)",
    },
    // ── France ──
    RegionSpec {
        phrases: &["巴黎", "paris", "法国", "法國", "france", "🇫🇷"],
        short_tokens: &["cdg", "par", "fr"],
        region_label: "法国 · 巴黎",
        windows_tz_id: "Romance Standard Time",
        tz_display: "UTC+01:00",
        locale_tag: "fr-FR",
        locale_display: "法语（法国）",
        browser_lang: "fr-FR,fr,en-US,en",
        browser_lang_display: "Français (France)",
    },
    // ── Netherlands ──
    RegionSpec {
        phrases: &["阿姆斯特丹", "amsterdam", "荷兰", "荷蘭", "netherlands", "holland", "🇳🇱"],
        short_tokens: &["ams", "nl", "nld"],
        region_label: "荷兰 · 阿姆斯特丹",
        windows_tz_id: "W. Europe Standard Time",
        tz_display: "UTC+01:00",
        locale_tag: "nl-NL",
        locale_display: "荷兰语（荷兰）",
        browser_lang: "nl-NL,nl,en-US,en",
        browser_lang_display: "Nederlands (Nederland)",
    },
    // ── United States (Country Fallback — placed after specific US cities) ──
    RegionSpec {
        phrases: &["美国", "美國", "united states", "america", "🇺🇸"],
        short_tokens: &["usa", "us"],
        region_label: "美国 · 洛杉矶",
        windows_tz_id: "Pacific Standard Time",
        tz_display: "UTC−08:00",
        locale_tag: "en-US",
        locale_display: "英语（美国）",
        browser_lang: "en-US,en",
        browser_lang_display: "English (US)",
    },
];

/// Map a region/country/city hint (or node display name) to a [`LocaleTarget`].
/// Returns `None` for unknown or unmappable regions — never guesses a fallback.
pub fn resolve_region(hint: &str) -> Option<LocaleTarget> {
    let trimmed = hint.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    let tokens: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|t| !t.is_empty()).collect();

    REGION_SPECS
        .iter()
        .find(|spec| {
            spec.phrases.iter().any(|p| lower.contains(p))
                || spec.short_tokens.iter().any(|kw| {
                    tokens.iter().any(|tok| {
                        *tok == *kw
                            || (tok.starts_with(kw)
                                && tok.len() > kw.len()
                                && tok[kw.len()..].chars().all(|c| c.is_ascii_digit()))
                    })
                })
        })
        .map(RegionSpec::to_target)
}

// ─────────────────────────── Snapshot Persistence ───────────────────────────

/// Load an existing [`LocaleSnapshot`] from `path`.
/// Returns `Ok(None)` if the file does not exist, or `Err` if it exists but cannot be read/parsed.
pub fn load_snapshot(path: &Path) -> Result<Option<LocaleSnapshot>, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("读取时区和地区快照失败：{e}")),
    };
    let snap: LocaleSnapshot =
        serde_json::from_slice(&bytes).map_err(|e| format!("解析时区和地区快照失败：{e}"))?;
    Ok(Some(snap))
}

/// Atomically persist [`LocaleSnapshot`] to `path` via temp file + rename.
pub fn save_snapshot(path: &Path, snapshot: &LocaleSnapshot) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(snapshot).map_err(|e| format!("序列化时区和地区快照失败：{e}"))?;
    write_atomic(path, &bytes).map_err(|e| format!("保存时区和地区原始快照失败：{e}"))
}

// ─────────────────────────── Chromium Preferences JSON ───────────────────────────

/// Read `intl.accept_languages` from a Chromium `Preferences` JSON file.
pub fn read_chromium_accept_languages(path: &Path) -> Result<Option<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("读取浏览器配置 {} 失败：{e}", path.display()))?;
    let val: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("解析浏览器配置 {} 失败：{e}", path.display()))?;
    let obj = val
        .as_object()
        .ok_or_else(|| format!("浏览器配置 {} 根节点不是 JSON 对象", path.display()))?;
    let lang = obj
        .get("intl")
        .and_then(Value::as_object)
        .and_then(|intl| intl.get("accept_languages"))
        .and_then(Value::as_str)
        .map(String::from);
    Ok(lang)
}

/// Patch (`Some(val)`) or remove (`None`) `intl.accept_languages` inside a Chromium `Preferences`
/// JSON file while preserving all other keys untouched. Written atomically via temp file + rename.
pub fn write_chromium_accept_languages(path: &Path, accept_languages: Option<&str>) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("读取浏览器配置 {} 失败：{e}", path.display()))?;
    let mut val: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("解析浏览器配置 {} 失败：{e}", path.display()))?;
    let root = val
        .as_object_mut()
        .ok_or_else(|| format!("浏览器配置 {} 根节点不是 JSON 对象", path.display()))?;

    match accept_languages {
        Some(langs) => {
            let intl_entry = root.entry("intl".to_string()).or_insert_with(|| Value::Object(Map::new()));
            let intl_obj = intl_entry
                .as_object_mut()
                .ok_or_else(|| format!("浏览器配置 {} 中的 intl 字段不是 JSON 对象", path.display()))?;
            intl_obj.insert("accept_languages".to_string(), Value::String(langs.to_string()));
        }
        None => {
            if let Some(intl_obj) = root.get_mut("intl").and_then(Value::as_object_mut) {
                intl_obj.remove("accept_languages");
            }
        }
    }

    let out = serde_json::to_vec(&val).map_err(|e| format!("序列化浏览器配置失败：{e}"))?;
    write_atomic(path, &out).map_err(|e| format!("写入浏览器配置 {} 失败：{e}", path.display()))
}

// ─────────────────────────── Preview / Align / Restore ───────────────────────────

/// Build a read-only [`LocalePreview`] showing current system values, target values for
/// `target_region_hint`, whether align/restore are available, and any policy warnings.
pub fn preview(
    snapshot_path: &Path,
    backend: &dyn LocaleBackend,
    target_region_hint: Option<&str>,
) -> LocalePreview {
    let mut warnings = Vec::new();

    let current_tz = match backend.get_timezone() {
        Ok(tz) => tz,
        Err(e) => {
            warnings.push(format!("无法读取当前系统时区：{e}"));
            String::new()
        }
    };
    let current_locale = match backend.get_locale() {
        Ok(loc) => loc,
        Err(e) => {
            warnings.push(format!("无法读取当前区域格式：{e}"));
            String::new()
        }
    };

    let profiles = backend.discover_browser_profiles();
    let mut policy_warned = BTreeSet::new();
    let mut current_browser_lang = None;
    for profile in &profiles {
        if let Some(policy) = backend.browser_policy_managed(&profile.browser) {
            if policy_warned.insert(profile.browser.clone()) {
                warnings.push(format!(
                    "{} 浏览器语言受公司策略管控（{policy}），对齐时将跳过",
                    profile.browser
                ));
            }
        }
        if current_browser_lang.is_none() {
            if let Ok(Some(lang)) = backend.read_browser_accept_languages(&profile.preferences_path) {
                current_browser_lang = Some(lang);
            }
        }
    }

    // Also report policy on browsers even if no profile was discovered yet.
    for browser in ["Edge", "Chrome"] {
        if !policy_warned.contains(browser) {
            if let Some(policy) = backend.browser_policy_managed(browser) {
                policy_warned.insert(browser.to_string());
                warnings.push(format!(
                    "{browser} 浏览器语言受公司策略管控（{policy}），对齐时将跳过"
                ));
            }
        }
    }

    let running = backend.running_browsers();
    for browser in ["Edge", "Chrome"] {
        if !policy_warned.contains(browser) && running.iter().any(|b| b == browser) {
            warnings.push(format!(
                "{browser} 正在运行，请先完全关闭后再对齐或还原，否则浏览器退出时会覆盖网页语言修改"
            ));
        }
    }

    let snapshot = match load_snapshot(snapshot_path) {
        Ok(s) => s,
        Err(e) => {
            warnings.push(e);
            None
        }
    };
    let can_restore = snapshot.is_some();
    let aligned = snapshot.is_some();
    let aligned_region = snapshot.map(|s| s.aligned_to_region);

    let target = target_region_hint.and_then(resolve_region);
    let can_align = target.is_some();

    LocalePreview {
        aligned,
        aligned_region,
        current_tz,
        current_locale,
        current_browser_lang,
        target,
        can_align,
        can_restore,
        warnings,
    }
}

/// Align system timezone, regional format, and non-policy-managed Chromium browser languages to
/// `region_hint`, enforcing snapshot-first persistence, corporate policy protection, and
/// partial-failure rollback.
pub fn align(
    snapshot_path: &Path,
    backend: &dyn LocaleBackend,
    region_hint: &str,
    now_secs: u64,
) -> Result<AlignResult, String> {
    let target = resolve_region(region_hint).ok_or_else(|| ERR_UNKNOWN_REGION.to_string())?;

    // Inspect current state BEFORE touching anything on the system.
    let pre_call_tz = backend.get_timezone().map_err(|e| format!("读取当前系统时区失败：{e}"))?;
    let pre_call_auto_tz = backend.get_auto_timezone().map_err(|e| format!("读取自动设置时区状态失败：{e}"))?;
    let pre_call_locale = backend.get_locale().map_err(|e| format!("读取当前系统区域格式失败：{e}"))?;

    let all_profiles = backend.discover_browser_profiles();
    let running_browsers = backend.running_browsers();
    let mut warnings = Vec::new();
    let mut policy_warned = BTreeSet::new();
    let mut running_warned = BTreeSet::new();
    let mut eligible_profiles: Vec<(BrowserProfile, Option<String>)> = Vec::new();

    for profile in all_profiles {
        if let Some(policy) = backend.browser_policy_managed(&profile.browser) {
            if policy_warned.insert(profile.browser.clone()) {
                warnings.push(format!(
                    "{} 浏览器受公司策略管控（{policy}），已跳过网页首选语言修改",
                    profile.browser
                ));
            }
            continue;
        }
        if running_browsers.iter().any(|b| b == &profile.browser) {
            if running_warned.insert(profile.browser.clone()) {
                warnings.push(format!(
                    "{} 正在运行，已跳过网页首选语言修改（运行中修改会在退出时被覆盖）；请完全关闭 {} 后重新对齐",
                    profile.browser, profile.browser
                ));
            }
            continue;
        }
        let current_lang = backend.read_browser_accept_languages(&profile.preferences_path)?;
        eligible_profiles.push((profile, current_lang));
    }

    // Load existing snapshot (if any) without clobbering original values.
    let existing_snapshot = load_snapshot(snapshot_path)?;
    let is_first_time = existing_snapshot.is_none();
    let previous_aligned_region = existing_snapshot.as_ref().map(|s| s.aligned_to_region.clone());

    let snapshot = match existing_snapshot {
        None => {
            let browser_snapshots = eligible_profiles
                .iter()
                .map(|(p, orig)| BrowserLangSnapshot {
                    browser: p.browser.clone(),
                    profile_path: p.preferences_path.clone(),
                    original_accept_languages: orig.clone(),
                })
                .collect();
            LocaleSnapshot {
                saved_at_secs: now_secs,
                aligned_to_region: target.region_label.clone(),
                original_tz_id: pre_call_tz.clone(),
                original_auto_tz: pre_call_auto_tz,
                original_locale: pre_call_locale.clone(),
                browser_snapshots,
            }
        }
        Some(mut snap) => {
            // CRITICAL: Preserve original_tz_id, original_auto_tz, original_locale, saved_at_secs,
            // and all previously recorded browser_snapshots!
            for (profile, current_lang) in &eligible_profiles {
                let already_tracked =
                    snap.browser_snapshots.iter().any(|b| b.profile_path == profile.preferences_path);
                if !already_tracked {
                    snap.browser_snapshots.push(BrowserLangSnapshot {
                        browser: profile.browser.clone(),
                        profile_path: profile.preferences_path.clone(),
                        original_accept_languages: current_lang.clone(),
                    });
                }
            }
            snap.aligned_to_region = target.region_label.clone();
            snap
        }
    };

    // CRITICAL: Save snapshot atomically BEFORE modifying ANY system setting!
    save_snapshot(snapshot_path, &snapshot)?;

    // Track applied steps so we can roll them back cleanly on partial failure.
    let mut auto_tz_changed = false;
    let mut tz_changed = false;
    let mut locale_changed = false;
    let mut modified_profiles: Vec<(BrowserProfile, Option<String>)> = Vec::new();

    let apply_result: Result<(), String> = (|| {
        // Step 1: Disable auto-timezone (if enabled) and set target timezone.
        if pre_call_auto_tz.is_some_and(|v| v != AUTO_TZ_DISABLED) {
            match backend.set_auto_timezone(AUTO_TZ_DISABLED) {
                Ok(()) => auto_tz_changed = true,
                Err(e) if e.contains(ERR_AUTO_TZ_ACCESS_DENIED) => {
                    warnings.push(
                        "无管理员权限关闭 Windows 自动时区开关（tzautoupdate），请确认核心服务已运行或手动关闭系统「自动设置时区」"
                            .to_string(),
                    );
                }
                Err(e) => return Err(format!("关闭自动设置时区失败：{e}")),
            }
        }
        backend.set_timezone(&target.windows_tz_id).map_err(|e| format!("设置系统时区失败：{e}"))?;
        tz_changed = true;

        // Step 2: Set regional format / locale.
        backend.set_locale(&target.locale_tag).map_err(|e| format!("设置区域格式失败：{e}"))?;
        locale_changed = true;

        // Step 3: Patch non-policy-managed Chromium browser accept_languages.
        for (profile, pre_lang) in &eligible_profiles {
            backend
                .write_browser_accept_languages(&profile.preferences_path, Some(&target.browser_lang))
                .map_err(|e| format!("修改 {} 浏览器网页首选语言失败：{e}", profile.browser))?;
            modified_profiles.push((profile.clone(), pre_lang.clone()));
        }
        Ok(())
    })();

    if let Err(err) = apply_result {
        let mut rollback_errors = Vec::new();

        // Roll back in reverse order.
        for (profile, pre_lang) in modified_profiles.into_iter().rev() {
            if let Err(rb_err) = backend.write_browser_accept_languages(&profile.preferences_path, pre_lang.as_deref()) {
                rollback_errors.push(format!("回滚 {} 语言失败：{rb_err}", profile.browser));
            }
        }
        if locale_changed {
            if let Err(rb_err) = backend.set_locale(&pre_call_locale) {
                rollback_errors.push(format!("回滚区域格式失败：{rb_err}"));
            }
        }
        if tz_changed {
            if let Err(rb_err) = backend.set_timezone(&pre_call_tz) {
                rollback_errors.push(format!("回滚系统时区失败：{rb_err}"));
            }
        }
        if auto_tz_changed {
            if let Some(prev_auto) = pre_call_auto_tz {
                if let Err(rb_err) = backend.set_auto_timezone(prev_auto) {
                    rollback_errors.push(format!("回滚自动时区状态失败：{rb_err}"));
                }
            }
        }

        if rollback_errors.is_empty() {
            if is_first_time {
                // First-time alignment rolled back cleanly -> remove snapshot.
                let _ = std::fs::remove_file(snapshot_path);
            } else if let Some(prev_region) = previous_aligned_region {
                // Repeated alignment rolled back cleanly -> restore previous aligned_to_region
                // while keeping the original snapshot intact on disk.
                let mut restored_snap = snapshot;
                restored_snap.aligned_to_region = prev_region;
                let _ = save_snapshot(snapshot_path, &restored_snap);
            }
            return Err(format!("{err}（已自动回滚修改）"));
        }

        // Rollback failed -> KEEP snapshot on disk so the user can click 「还原」!
        return Err(format!(
            "{err}；部分回滚失败（{}），已保留原始快照，请点击「还原」恢复原始设置",
            rollback_errors.join("；")
        ));
    }

    let mut modified_browsers = Vec::new();
    for (profile, _) in &modified_profiles {
        if !modified_browsers.contains(&profile.browser) {
            modified_browsers.push(profile.browser.clone());
        }
    }

    Ok(AlignResult {
        aligned_region: target.region_label.clone(),
        target,
        modified_browsers,
        warnings,
    })
}

/// Restore exact initial system timezone, auto-timezone, locale, and browser language settings
/// from the saved snapshot. The snapshot file is removed ONLY if every restore step succeeds.
pub fn restore(snapshot_path: &Path, backend: &dyn LocaleBackend) -> Result<RestoreResult, String> {
    let snapshot = load_snapshot(snapshot_path)?
        .ok_or_else(|| "当前没有可还原的时区和地区原始快照".to_string())?;

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut restored_browsers = Vec::new();

    if let Err(e) = backend.set_timezone(&snapshot.original_tz_id) {
        errors.push(format!("还原系统时区失败：{e}"));
    }

    if let Some(orig_auto_tz) = snapshot.original_auto_tz {
        if let Err(e) = backend.set_auto_timezone(orig_auto_tz) {
            if e.contains(ERR_AUTO_TZ_ACCESS_DENIED) {
                warnings.push(
                    "无管理员权限还原 Windows 自动时区开关（tzautoupdate），请确认核心服务已运行或手动调整系统「自动设置时区」"
                        .to_string(),
                );
            } else {
                errors.push(format!("还原自动设置时区状态失败：{e}"));
            }
        }
    }

    if let Err(e) = backend.set_locale(&snapshot.original_locale) {
        errors.push(format!("还原区域格式失败：{e}"));
    }

    let running_browsers = backend.running_browsers();
    let mut policy_warned = BTreeSet::new();
    let mut running_errored = BTreeSet::new();
    for bs in &snapshot.browser_snapshots {
        if let Some(policy) = backend.browser_policy_managed(&bs.browser) {
            if policy_warned.insert(bs.browser.clone()) {
                warnings.push(format!(
                    "{} 浏览器受公司策略管控（{policy}），已跳过语言还原",
                    bs.browser
                ));
            }
            continue;
        }
        if running_browsers.iter().any(|b| b == &bs.browser) {
            if running_errored.insert(bs.browser.clone()) {
                errors.push(format!(
                    "{} 正在运行，无法安全还原其网页首选语言，请完全关闭 {} 后重试还原",
                    bs.browser, bs.browser
                ));
            }
            continue;
        }
        match backend.write_browser_accept_languages(&bs.profile_path, bs.original_accept_languages.as_deref()) {
            Ok(()) => {
                if !restored_browsers.contains(&bs.browser) {
                    restored_browsers.push(bs.browser.clone());
                }
            }
            Err(e) => {
                errors.push(format!("还原 {} 浏览器语言失败：{e}", bs.browser));
            }
        }
    }

    if !errors.is_empty() {
        // CRITICAL: Keep snapshot on disk so the user can retry 「还原」.
        return Err(format!(
            "部分还原失败（{}），已保留原始快照以便重试",
            errors.join("；")
        ));
    }

    std::fs::remove_file(snapshot_path).map_err(|e| format!("已恢复系统设置，但清理快照文件失败：{e}"))?;

    Ok(RestoreResult {
        restored_tz_id: snapshot.original_tz_id,
        restored_locale: snapshot.original_locale,
        restored_browsers,
        warnings,
    })
}

// ─────────────────────────── System Backend Implementation ───────────────────────────

/// Production OS backend: uses Windows `tzutil.exe`, Windows Registry, and Chromium `Preferences`
/// JSON files on Windows; returns clear unsupported errors on non-Windows builds.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemLocaleBackend;

/// Discover Chromium (`Edge` and `Chrome`) `Preferences` files beneath a Windows `LocalAppData`
/// root directory (shared by Windows runtime and cross-platform tests).
pub fn discover_chromium_profiles_under(local_app_data: &Path) -> Vec<BrowserProfile> {
    let roots = [
        ("Edge", local_app_data.join("Microsoft").join("Edge").join("User Data")),
        ("Chrome", local_app_data.join("Google").join("Chrome").join("User Data")),
    ];

    let mut profiles = Vec::new();
    for (browser, user_data_dir) in roots {
        let Ok(entries) = std::fs::read_dir(&user_data_dir) else {
            continue;
        };
        let mut candidates: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
            .filter_map(|e| {
                let name = e.file_name();
                let name_str = name.to_str()?;
                let is_profile = name_str == "Default" || name_str.starts_with("Profile ");
                if !is_profile {
                    return None;
                }
                let pref = e.path().join("Preferences");
                pref.is_file().then_some(pref)
            })
            .collect();
        candidates.sort();
        for preferences_path in candidates {
            profiles.push(BrowserProfile { browser: browser.to_string(), preferences_path });
        }
    }
    profiles
}

#[cfg(windows)]
mod win_impl {
    use super::{discover_chromium_profiles_under, BrowserProfile, LocaleBackend, SystemLocaleBackend};
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ,
        RRF_NOEXPAND, RRF_RT_ANY, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn utf16_z(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_string()
    }

    fn reg_read_sz(root: HKEY, subkey: &str, value_name: &str) -> Result<Option<String>, String> {
        let k = wide(subkey);
        let v = wide(value_name);
        let mut bytes: u32 = 0;
        let rc = unsafe {
            RegGetValueW(
                root,
                k.as_ptr(),
                v.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut bytes,
            )
        };
        if matches!(rc, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("RegGetValueW({subkey}\\{value_name}) failed: {rc}"));
        }
        if bytes == 0 || bytes > 64 * 1024 {
            return Ok(Some(String::new()));
        }
        let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
        let rc = unsafe {
            RegGetValueW(
                root,
                k.as_ptr(),
                v.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("RegGetValueW({subkey}\\{value_name}) read failed: {rc}"));
        }
        let units = (bytes as usize / 2).min(buf.len());
        Ok(Some(utf16_z(&buf[..units])))
    }

    fn reg_read_dword(root: HKEY, subkey: &str, value_name: &str) -> Result<Option<u32>, String> {
        let k = wide(subkey);
        let v = wide(value_name);
        let mut val: u32 = 0;
        let mut bytes = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegGetValueW(
                root,
                k.as_ptr(),
                v.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut val as *mut u32).cast(),
                &mut bytes,
            )
        };
        if matches!(rc, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("RegGetValueW({subkey}\\{value_name}) failed: {rc}"));
        }
        Ok(Some(val))
    }

    fn reg_value_exists(root: HKEY, subkey: &str, value_name: &str) -> bool {
        let k = wide(subkey);
        let v = wide(value_name);
        let mut bytes: u32 = 0;
        let rc = unsafe {
            RegGetValueW(
                root,
                k.as_ptr(),
                v.as_ptr(),
                RRF_RT_ANY | RRF_NOEXPAND,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut bytes,
            )
        };
        rc == ERROR_SUCCESS
    }

    fn valid_tz_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 128
            && id.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            && !id.contains('"')
    }

    impl LocaleBackend for SystemLocaleBackend {
        fn get_timezone(&self) -> Result<String, String> {
            let output = Command::new("tzutil.exe")
                .arg("/g")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("无法执行 tzutil /g：{e}"))?;
            if !output.status.success() {
                return Err(format!("tzutil /g 退出码异常：{}", output.status));
            }
            let tz = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if tz.is_empty() {
                return Err("tzutil /g 返回空时区".into());
            }
            Ok(tz)
        }

        fn set_timezone(&self, windows_tz_id: &str) -> Result<(), String> {
            if !valid_tz_id(windows_tz_id) {
                return Err(format!("无效的 Windows 时区 ID：{windows_tz_id}"));
            }
            let output = Command::new("tzutil.exe")
                .args(["/s", windows_tz_id])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("无法执行 tzutil /s：{e}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                return Err(format!("tzutil /s \"{windows_tz_id}\" 失败（{}）：{detail}", output.status));
            }
            Ok(())
        }

        fn get_auto_timezone(&self) -> Result<Option<u32>, String> {
            reg_read_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\tzautoupdate",
                "Start",
            )
        }

        fn set_auto_timezone(&self, start_value: u32) -> Result<(), String> {
            // Primary path: delegate narrowly scoped `tzautoupdate\Start` update to the privileged
            // `ofvpn-service` over the owner-SID-restricted named pipe.
            match ofvpn_core::ipc::call(&ofvpn_core::ipc::Request::SetAutoTimezone { start: start_value }) {
                Ok(ofvpn_core::ipc::Response::Status(_)) => return Ok(()),
                Ok(ofvpn_core::ipc::Response::Error { message }) => {
                    log::warn!("SetAutoTimezone IPC returned error: {message}; falling back to direct registry write");
                }
                Ok(_) => {}
                Err(e) => {
                    log::warn!("SetAutoTimezone IPC unavailable ({e}); falling back to direct registry write");
                }
            }
            let key = wide(r"SYSTEM\CurrentControlSet\Services\tzautoupdate");
            let name = wide("Start");
            let rc = unsafe {
                RegSetKeyValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    name.as_ptr(),
                    REG_DWORD,
                    (&start_value as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                )
            };
            const ERROR_ACCESS_DENIED: u32 = 5;
            if rc == ERROR_ACCESS_DENIED {
                return Err(format!("{}: 修改 tzautoupdate 注册表权限不足（错误码 {rc}）", super::ERR_AUTO_TZ_ACCESS_DENIED));
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("修改 tzautoupdate 注册表失败（错误码 {rc}）"));
            }
            Ok(())
        }

        fn get_locale(&self) -> Result<String, String> {
            match reg_read_sz(HKEY_CURRENT_USER, r"Control Panel\International", "LocaleName")? {
                Some(v) if !v.is_empty() => Ok(v),
                _ => Err("未能读取 HKCU\\Control Panel\\International\\LocaleName".into()),
            }
        }

        fn set_locale(&self, locale_tag: &str) -> Result<(), String> {
            let tag = locale_tag.trim();
            if tag.is_empty() || tag.len() > 64 || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(format!("无效的区域格式标签：{locale_tag}"));
            }
            let key = wide(r"Control Panel\International");
            let name = wide("LocaleName");
            let val = wide(tag);
            let rc = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    REG_SZ,
                    val.as_ptr().cast(),
                    (val.len() * 2) as u32,
                )
            };
            if rc != ERROR_SUCCESS {
                return Err(format!("写入 LocaleName 注册表失败（错误码 {rc}）"));
            }
            // Notify running Windows shell / apps that regional format changed.
            let intl = wide("intl");
            let mut _result: usize = 0;
            unsafe {
                SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    intl.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    1000,
                    &mut _result,
                );
            }
            Ok(())
        }

        fn browser_policy_managed(&self, browser: &str) -> Option<String> {
            let base = match browser {
                "Chrome" => r"SOFTWARE\Policies\Google\Chrome",
                "Edge" => r"SOFTWARE\Policies\Microsoft\Edge",
                _ => return None,
            };
            let forced_list_subkey = format!(r"{base}\ForcedLanguages");
            for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
                if reg_value_exists(root, base, "ForcedLanguages")
                    || reg_value_exists(root, &forced_list_subkey, "1")
                {
                    return Some("ForcedLanguages".to_string());
                }
                if reg_value_exists(root, base, "ApplicationLocaleValue") {
                    return Some("ApplicationLocaleValue".to_string());
                }
            }
            None
        }

        fn discover_browser_profiles(&self) -> Vec<BrowserProfile> {
            let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") else {
                return Vec::new();
            };
            discover_chromium_profiles_under(&PathBuf::from(local_app_data))
        }

        fn running_browsers(&self) -> Vec<String> {
            use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
            use windows_sys::Win32::System::Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
            };
            let mut running = Vec::new();
            // SAFETY: Toolhelp32 snapshot enumeration; handle is closed before returning.
            unsafe {
                let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if snap == INVALID_HANDLE_VALUE {
                    return running;
                }
                let mut pe: PROCESSENTRY32W = std::mem::zeroed();
                pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                let mut more = Process32FirstW(snap, &mut pe) != 0;
                while more {
                    let n = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                    let exe = String::from_utf16_lossy(&pe.szExeFile[..n]);
                    if exe.eq_ignore_ascii_case("msedge.exe") && !running.iter().any(|b| b == "Edge") {
                        running.push("Edge".to_string());
                    } else if exe.eq_ignore_ascii_case("chrome.exe") && !running.iter().any(|b| b == "Chrome") {
                        running.push("Chrome".to_string());
                    }
                    more = Process32NextW(snap, &mut pe) != 0;
                }
                CloseHandle(snap);
            }
            running
        }
    }
}

#[cfg(not(windows))]
impl LocaleBackend for SystemLocaleBackend {
    fn get_timezone(&self) -> Result<String, String> {
        Ok(std::env::var("TZ").unwrap_or_else(|_| "UTC".to_string()))
    }

    fn set_timezone(&self, _windows_tz_id: &str) -> Result<(), String> {
        Err("系统时区对齐仅支持 Windows 平台".into())
    }

    fn get_auto_timezone(&self) -> Result<Option<u32>, String> {
        Ok(None)
    }

    fn set_auto_timezone(&self, _start_value: u32) -> Result<(), String> {
        Err("自动时区设置仅支持 Windows 平台".into())
    }

    fn get_locale(&self) -> Result<String, String> {
        Ok(std::env::var("LANG").unwrap_or_else(|_| "en-US".to_string()))
    }

    fn set_locale(&self, _locale_tag: &str) -> Result<(), String> {
        Err("区域格式对齐仅支持 Windows 平台".into())
    }

    fn browser_policy_managed(&self, _browser: &str) -> Option<String> {
        None
    }

    fn discover_browser_profiles(&self) -> Vec<BrowserProfile> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ofvpn-locale-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockState {
        tz: String,
        auto_tz: Option<u32>,
        locale: String,
        policies: BTreeMap<String, String>,
        running_browsers: Vec<String>,
        profiles: Vec<BrowserProfile>,
        /// Optional in-memory browser accept_languages map when `use_real_files == false`.
        browser_langs: BTreeMap<PathBuf, Option<String>>,
        use_real_files: bool,

        // Fault injection flags
        fail_set_tz: Option<String>,
        fail_set_tz_on_value: Option<String>,
        fail_set_auto_tz: Option<String>,
        fail_set_locale: Option<String>,
        fail_set_locale_on_value: Option<String>,
        fail_write_browser: Option<String>,
        fail_write_browser_for: Option<String>,

        // Call log for assertions
        mutations: Vec<String>,
    }

    struct MockBackend {
        state: RefCell<MockState>,
    }

    impl MockBackend {
        fn new(tz: &str, auto_tz: Option<u32>, locale: &str) -> Self {
            Self {
                state: RefCell::new(MockState {
                    tz: tz.to_string(),
                    auto_tz,
                    locale: locale.to_string(),
                    policies: BTreeMap::new(),
                    running_browsers: Vec::new(),
                    profiles: Vec::new(),
                    browser_langs: BTreeMap::new(),
                    use_real_files: false,
                    fail_set_tz: None,
                    fail_set_tz_on_value: None,
                    fail_set_auto_tz: None,
                    fail_set_locale: None,
                    fail_set_locale_on_value: None,
                    fail_write_browser: None,
                    fail_write_browser_for: None,
                    mutations: Vec::new(),
                }),
            }
        }

        fn add_virtual_browser(&self, browser: &str, path: &str, accept_languages: Option<&str>) {
            let p = PathBuf::from(path);
            let mut st = self.state.borrow_mut();
            st.profiles.push(BrowserProfile { browser: browser.to_string(), preferences_path: p.clone() });
            st.browser_langs.insert(p, accept_languages.map(String::from));
        }

        fn add_real_browser_file(&self, browser: &str, path: PathBuf) {
            let mut st = self.state.borrow_mut();
            st.use_real_files = true;
            st.profiles.push(BrowserProfile { browser: browser.to_string(), preferences_path: path });
        }

        fn set_policy(&self, browser: &str, policy: &str) {
            self.state.borrow_mut().policies.insert(browser.to_string(), policy.to_string());
        }
    }

    impl LocaleBackend for MockBackend {
        fn get_timezone(&self) -> Result<String, String> {
            Ok(self.state.borrow().tz.clone())
        }

        fn set_timezone(&self, windows_tz_id: &str) -> Result<(), String> {
            let mut st = self.state.borrow_mut();
            st.mutations.push(format!("set_tz:{windows_tz_id}"));
            if let Some(err) = &st.fail_set_tz {
                return Err(err.clone());
            }
            if st.fail_set_tz_on_value.as_deref() == Some(windows_tz_id) {
                return Err(format!("injected tz fail for {windows_tz_id}"));
            }
            st.tz = windows_tz_id.to_string();
            Ok(())
        }

        fn get_auto_timezone(&self) -> Result<Option<u32>, String> {
            Ok(self.state.borrow().auto_tz)
        }

        fn set_auto_timezone(&self, start_value: u32) -> Result<(), String> {
            let mut st = self.state.borrow_mut();
            st.mutations.push(format!("set_auto_tz:{start_value}"));
            if let Some(err) = &st.fail_set_auto_tz {
                return Err(err.clone());
            }
            st.auto_tz = Some(start_value);
            Ok(())
        }

        fn get_locale(&self) -> Result<String, String> {
            Ok(self.state.borrow().locale.clone())
        }

        fn set_locale(&self, locale_tag: &str) -> Result<(), String> {
            let mut st = self.state.borrow_mut();
            st.mutations.push(format!("set_locale:{locale_tag}"));
            if let Some(err) = &st.fail_set_locale {
                return Err(err.clone());
            }
            if st.fail_set_locale_on_value.as_deref() == Some(locale_tag) {
                return Err(format!("injected locale fail for {locale_tag}"));
            }
            st.locale = locale_tag.to_string();
            Ok(())
        }

        fn browser_policy_managed(&self, browser: &str) -> Option<String> {
            self.state.borrow().policies.get(browser).cloned()
        }

        fn discover_browser_profiles(&self) -> Vec<BrowserProfile> {
            self.state.borrow().profiles.clone()
        }

        fn running_browsers(&self) -> Vec<String> {
            self.state.borrow().running_browsers.clone()
        }

        fn read_browser_accept_languages(&self, preferences_path: &Path) -> Result<Option<String>, String> {
            let st = self.state.borrow();
            if st.use_real_files {
                drop(st);
                return read_chromium_accept_languages(preferences_path);
            }
            Ok(st.browser_langs.get(preferences_path).cloned().flatten())
        }

        fn write_browser_accept_languages(
            &self,
            preferences_path: &Path,
            accept_languages: Option<&str>,
        ) -> Result<(), String> {
            let mut st = self.state.borrow_mut();
            st.mutations.push(format!("set_browser:{}:{accept_languages:?}", preferences_path.display()));
            if let Some(err) = &st.fail_write_browser {
                return Err(err.clone());
            }
            if let Some(target_browser) = &st.fail_write_browser_for {
                if st
                    .profiles
                    .iter()
                    .any(|p| p.preferences_path == preferences_path && &p.browser == target_browser)
                {
                    return Err(format!("injected browser write fail for {target_browser}"));
                }
            }
            if st.use_real_files {
                drop(st);
                return write_chromium_accept_languages(preferences_path, accept_languages);
            }
            st.browser_langs.insert(preferences_path.to_path_buf(), accept_languages.map(String::from));
            Ok(())
        }
    }

    #[test]
    fn region_mapping_covers_chinese_english_codes_and_rejects_unknown() {
        let la = resolve_region("美国-洛杉矶-家宽").unwrap();
        assert_eq!(la.region_label, "美国 · 洛杉矶");
        assert_eq!(la.windows_tz_id, "Pacific Standard Time");
        assert_eq!(la.locale_tag, "en-US");
        assert_eq!(la.browser_lang, "en-US,en");

        let ny = resolve_region("US-NYC-01").unwrap();
        assert_eq!(ny.region_label, "美国 · 纽约");
        assert_eq!(ny.windows_tz_id, "Eastern Standard Time");

        let jp = resolve_region("Japan Tokyo NRT").unwrap();
        assert_eq!(jp.region_label, "日本 · 东京");
        assert_eq!(jp.windows_tz_id, "Tokyo Standard Time");
        assert_eq!(jp.locale_tag, "ja-JP");

        assert_eq!(resolve_region("新加坡-02").unwrap().windows_tz_id, "Singapore Standard Time");
        assert_eq!(resolve_region("UK London").unwrap().windows_tz_id, "GMT Standard Time");
        assert_eq!(resolve_region("DE-FRA-01").unwrap().windows_tz_id, "W. Europe Standard Time");
        assert_eq!(resolve_region("HK01").unwrap().locale_tag, "zh-HK");
        assert_eq!(resolve_region("台湾-台北").unwrap().windows_tz_id, "Taipei Standard Time");
        assert_eq!(resolve_region("KR-Seoul").unwrap().windows_tz_id, "Korea Standard Time");
        assert_eq!(resolve_region("Canada Toronto").unwrap().locale_tag, "en-CA");
        assert_eq!(resolve_region("Australia Sydney").unwrap().locale_tag, "en-AU");
        assert_eq!(resolve_region("France Paris").unwrap().locale_tag, "fr-FR");
        assert_eq!(resolve_region("Netherlands AMS").unwrap().locale_tag, "nl-NL");

        // Unknown / ambiguous / non-token words MUST return None.
        assert!(resolve_region("").is_none());
        assert!(resolve_region("火星节点-01").is_none());
        assert!(resolve_region("research-node-01").is_none()); // "sea" is not a whole token
        assert!(resolve_region("cluster-alpha").is_none()); // "us" is not a whole token
    }

    #[test]
    fn unknown_region_is_rejected_without_touching_system_or_snapshot() {
        let dir = temp_dir("unknown-region");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);
        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");

        let err = align(&snap_path, &backend, "未知神秘节点", 1_700_000_000).unwrap_err();
        assert_eq!(err, ERR_UNKNOWN_REGION);
        assert!(!snap_path.exists());
        assert!(backend.state.borrow().mutations.is_empty());

        let prev = preview(&snap_path, &backend, Some("未知神秘节点"));
        assert!(!prev.can_align);
        assert!(!prev.can_restore);
        assert!(prev.target.is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_save_failure_aborts_without_modifying_system() {
        let dir = temp_dir("snap-fail");
        // Create a regular file at `blocker`, then use `blocker/snapshot.json` so `create_dir_all`
        // fails reliably on both Linux and Windows.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a dir").unwrap();
        let bad_snap_path = blocker.join(LOCALE_SNAPSHOT_FILENAME);

        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
        backend.add_virtual_browser("Edge", "/virtual/edge/Preferences", Some("zh-CN,zh"));

        let err = align(&bad_snap_path, &backend, "美国-洛杉矶", 1_700_000_000).unwrap_err();
        assert!(err.contains("快照"), "unexpected error: {err}");
        // ZERO mutations must have occurred!
        assert!(backend.state.borrow().mutations.is_empty());
        assert_eq!(backend.state.borrow().tz, "China Standard Time");
        assert_eq!(backend.state.borrow().auto_tz, Some(3));
        assert_eq!(backend.state.borrow().locale, "zh-CN");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn repeated_alignment_preserves_initial_original_snapshot_values() {
        let dir = temp_dir("repeated");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);
        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
        backend.add_virtual_browser("Edge", "/virtual/edge/Preferences", Some("zh-CN,zh"));
        backend.add_virtual_browser("Chrome", "/virtual/chrome/Preferences", None);

        // 1st alignment -> US Los Angeles
        let res1 = align(&snap_path, &backend, "美国-洛杉矶", 1_700_000_100).unwrap();
        assert_eq!(res1.aligned_region, "美国 · 洛杉矶");
        assert_eq!(backend.state.borrow().tz, "Pacific Standard Time");
        assert_eq!(backend.state.borrow().auto_tz, Some(AUTO_TZ_DISABLED));
        assert_eq!(backend.state.borrow().locale, "en-US");

        // 2nd alignment -> Japan Tokyo
        let res2 = align(&snap_path, &backend, "日本-东京", 1_700_000_200).unwrap();
        assert_eq!(res2.aligned_region, "日本 · 东京");
        assert_eq!(backend.state.borrow().tz, "Tokyo Standard Time");
        assert_eq!(backend.state.borrow().locale, "ja-JP");

        // Verify snapshot STILL holds the very first China/zh-CN values!
        let snap = load_snapshot(&snap_path).unwrap().unwrap();
        assert_eq!(snap.saved_at_secs, 1_700_000_100);
        assert_eq!(snap.aligned_to_region, "日本 · 东京");
        assert_eq!(snap.original_tz_id, "China Standard Time");
        assert_eq!(snap.original_auto_tz, Some(3));
        assert_eq!(snap.original_locale, "zh-CN");
        assert_eq!(snap.browser_snapshots[0].original_accept_languages.as_deref(), Some("zh-CN,zh"));
        assert_eq!(snap.browser_snapshots[1].original_accept_languages, None);

        // Restore MUST return to the very first pre-ofVPN state and delete snapshot.
        let restored = restore(&snap_path, &backend).unwrap();
        assert_eq!(restored.restored_tz_id, "China Standard Time");
        assert_eq!(restored.restored_locale, "zh-CN");
        assert_eq!(backend.state.borrow().tz, "China Standard Time");
        assert_eq!(backend.state.borrow().auto_tz, Some(3));
        assert_eq!(backend.state.borrow().locale, "zh-CN");
        assert_eq!(
            backend.state.borrow().browser_langs.get(Path::new("/virtual/edge/Preferences")).cloned().flatten(),
            Some("zh-CN,zh".to_string())
        );
        assert_eq!(
            backend.state.borrow().browser_langs.get(Path::new("/virtual/chrome/Preferences")).cloned().flatten(),
            None
        );
        assert!(!snap_path.exists());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn partial_failure_triggers_rollback_and_failed_rollback_preserves_snapshot() {
        let dir = temp_dir("rollback");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);

        // Case A: Step 2 (locale) fails after step 1 (tz + auto_tz) succeeded; rollback succeeds ->
        // first-time snapshot is removed and system returns to original values.
        {
            let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
            backend.state.borrow_mut().fail_set_locale = Some("registry denied".into());

            let err = align(&snap_path, &backend, "美国-洛杉矶", 1_700_001_000).unwrap_err();
            assert!(err.contains("已自动回滚"), "unexpected error: {err}");
            assert_eq!(backend.state.borrow().tz, "China Standard Time");
            assert_eq!(backend.state.borrow().auto_tz, Some(3));
            assert_eq!(backend.state.borrow().locale, "zh-CN");
            assert!(!snap_path.exists(), "clean rollback on first-time align should remove snapshot");
        }

        // Case B: Step 3 (browser write) fails after step 1 & 2 succeeded, AND rollback of tz also
        // fails -> snapshot MUST stay on disk so user can click 「还原」!
        {
            let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
            backend.add_virtual_browser("Edge", "/virtual/edge/Preferences", Some("zh-CN,zh"));
            backend.state.borrow_mut().fail_write_browser = Some("file locked".into());
            // Allow setting Pacific Standard Time, fail rolling back to China Standard Time.
            backend.state.borrow_mut().fail_set_tz_on_value = Some("China Standard Time".into());

            let err = align(&snap_path, &backend, "美国-洛杉矶", 1_700_001_100).unwrap_err();
            assert!(err.contains("部分回滚失败"), "unexpected error: {err}");
            assert!(err.contains("还原"), "must prompt user to restore: {err}");
            assert!(snap_path.exists(), "failed rollback MUST preserve snapshot on disk");

            // Locale was rolled back cleanly, tz remained Pacific until user retries restore.
            assert_eq!(backend.state.borrow().locale, "zh-CN");
            assert_eq!(backend.state.borrow().tz, "Pacific Standard Time");

            // Clear the injected faults and click 「还原」 -> recovers completely!
            backend.state.borrow_mut().fail_write_browser = None;
            backend.state.borrow_mut().fail_set_tz_on_value = None;
            let prev = preview(&snap_path, &backend, Some("美国-洛杉矶"));
            assert!(prev.can_restore);

            restore(&snap_path, &backend).unwrap();
            assert_eq!(backend.state.borrow().tz, "China Standard Time");
            assert_eq!(backend.state.borrow().auto_tz, Some(3));
            assert_eq!(backend.state.borrow().locale, "zh-CN");
            assert!(!snap_path.exists());
        }

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn restore_partial_failure_keeps_snapshot_on_disk() {
        let dir = temp_dir("restore-fail");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);
        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
        backend.add_virtual_browser("Edge", "/virtual/edge/Preferences", Some("zh-CN,zh"));

        align(&snap_path, &backend, "新加坡", 1_700_002_000).unwrap();

        // Inject failure on browser restore while tz/locale restore succeed.
        backend.state.borrow_mut().fail_write_browser = Some("browser running".into());
        let err = restore(&snap_path, &backend).unwrap_err();
        assert!(err.contains("部分还原失败"), "unexpected error: {err}");
        assert!(snap_path.exists(), "snapshot must remain on disk when restore partially fails");
        // tz and locale were still restored in the same pass.
        assert_eq!(backend.state.borrow().tz, "China Standard Time");
        assert_eq!(backend.state.borrow().locale, "zh-CN");

        // Retry after closing browser -> succeeds and deletes snapshot.
        backend.state.borrow_mut().fail_write_browser = None;
        restore(&snap_path, &backend).unwrap();
        assert!(!snap_path.exists());
        assert_eq!(
            backend.state.borrow().browser_langs.get(Path::new("/virtual/edge/Preferences")).cloned().flatten(),
            Some("zh-CN,zh".to_string())
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn policy_managed_browser_is_skipped_and_reported_in_warnings() {
        let dir = temp_dir("policy");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);
        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
        backend.add_virtual_browser("Chrome", "/virtual/chrome/Preferences", Some("zh-CN,zh"));
        backend.add_virtual_browser("Edge", "/virtual/edge/Preferences", Some("zh-CN,zh"));
        backend.set_policy("Chrome", "ForcedLanguages");

        let prev = preview(&snap_path, &backend, Some("美国-洛杉矶"));
        assert!(prev.can_align);
        assert!(prev.warnings.iter().any(|w| w.contains("Chrome") && w.contains("ForcedLanguages")));

        let res = align(&snap_path, &backend, "美国-洛杉矶", 1_700_003_000).unwrap();
        assert!(res.warnings.iter().any(|w| w.contains("Chrome") && w.contains("ForcedLanguages")));
        assert_eq!(res.modified_browsers, vec!["Edge".to_string()]);

        // Chrome was untouched; Edge was updated.
        assert_eq!(
            backend.state.borrow().browser_langs.get(Path::new("/virtual/chrome/Preferences")).cloned().flatten(),
            Some("zh-CN,zh".to_string())
        );
        assert_eq!(
            backend.state.borrow().browser_langs.get(Path::new("/virtual/edge/Preferences")).cloned().flatten(),
            Some("en-US,en".to_string())
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn chromium_preferences_patch_and_restore_preserves_all_other_json_keys() {
        let dir = temp_dir("chromium-prefs");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);
        let edge_pref = dir.join("EdgePreferences");
        let chrome_pref = dir.join("ChromePreferences");

        let edge_initial = serde_json::json!({
            "profile": { "name": "Work", "exit_type": "Normal" },
            "intl": {
                "accept_languages": "zh-CN,zh,en",
                "selected_languages": "zh-CN,en-US"
            },
            "extensions": { "settings": { "abc": { "active": true } } }
        });
        let chrome_initial = serde_json::json!({
            "profile": { "name": "Personal" },
            "bookmarks": { "checksum": "12345" }
        });
        std::fs::write(&edge_pref, serde_json::to_vec_pretty(&edge_initial).unwrap()).unwrap();
        std::fs::write(&chrome_pref, serde_json::to_vec_pretty(&chrome_initial).unwrap()).unwrap();

        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
        backend.add_real_browser_file("Edge", edge_pref.clone());
        backend.add_real_browser_file("Chrome", chrome_pref.clone());

        // Align -> US Los Angeles
        align(&snap_path, &backend, "US-LAX-01", 1_700_004_000).unwrap();

        let edge_after: Value = serde_json::from_slice(&std::fs::read(&edge_pref).unwrap()).unwrap();
        assert_eq!(edge_after["intl"]["accept_languages"], "en-US,en");
        assert_eq!(edge_after["intl"]["selected_languages"], "zh-CN,en-US");
        assert_eq!(edge_after["profile"]["name"], "Work");
        assert_eq!(edge_after["extensions"]["settings"]["abc"]["active"], true);

        let chrome_after: Value = serde_json::from_slice(&std::fs::read(&chrome_pref).unwrap()).unwrap();
        assert_eq!(chrome_after["intl"]["accept_languages"], "en-US,en");
        assert_eq!(chrome_after["profile"]["name"], "Personal");
        assert_eq!(chrome_after["bookmarks"]["checksum"], "12345");

        // Restore -> exact original values; Chrome's absent `accept_languages` key removed cleanly.
        restore(&snap_path, &backend).unwrap();

        let edge_restored: Value = serde_json::from_slice(&std::fs::read(&edge_pref).unwrap()).unwrap();
        assert_eq!(edge_restored, edge_initial);

        let chrome_restored: Value = serde_json::from_slice(&std::fs::read(&chrome_pref).unwrap()).unwrap();
        assert!(chrome_restored["intl"].get("accept_languages").is_none());
        assert_eq!(chrome_restored["profile"]["name"], "Personal");
        assert_eq!(chrome_restored["bookmarks"]["checksum"], "12345");
        assert!(!snap_path.exists());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn discovers_chromium_profiles_under_local_app_data() {
        let dir = temp_dir("discover");
        let edge_default = dir.join("Microsoft/Edge/User Data/Default/Preferences");
        let edge_p1 = dir.join("Microsoft/Edge/User Data/Profile 1/Preferences");
        let edge_ignored = dir.join("Microsoft/Edge/User Data/Guest Profile/Preferences");
        let chrome_default = dir.join("Google/Chrome/User Data/Default/Preferences");

        for p in [&edge_default, &edge_p1, &edge_ignored, &chrome_default] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"{}").unwrap();
        }

        let found = discover_chromium_profiles_under(&dir);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0], BrowserProfile { browser: "Edge".into(), preferences_path: edge_default });
        assert_eq!(found[1], BrowserProfile { browser: "Edge".into(), preferences_path: edge_p1 });
        assert_eq!(found[2], BrowserProfile { browser: "Chrome".into(), preferences_path: chrome_default });

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_timezone_access_denied_warns_without_aborting_align_or_restore() {
        let dir = temp_dir("auto-tz-denied");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);
        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
        backend.add_virtual_browser("Chrome", "/virtual/chrome/Preferences", Some("zh-CN,zh"));
        backend.state.borrow_mut().fail_set_auto_tz = Some(format!("{ERR_AUTO_TZ_ACCESS_DENIED}: win32=5"));

        let res = align(&snap_path, &backend, "美国·洛杉矶", 1_700_005_000).unwrap();
        assert_eq!(backend.state.borrow().tz, "Pacific Standard Time");
        assert_eq!(backend.state.borrow().locale, "en-US");
        assert_eq!(res.modified_browsers, vec!["Chrome"]);
        assert!(res.warnings.iter().any(|w| w.contains("tzautoupdate")));

        let rest = restore(&snap_path, &backend).unwrap();
        assert_eq!(backend.state.borrow().tz, "China Standard Time");
        assert_eq!(backend.state.borrow().locale, "zh-CN");
        assert!(rest.warnings.iter().any(|w| w.contains("tzautoupdate")));
        assert!(!snap_path.exists());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn running_chromium_browsers_are_skipped_with_warning_on_align_and_preserve_snapshot_on_restore() {
        let dir = temp_dir("running-browsers");
        let snap_path = dir.join(LOCALE_SNAPSHOT_FILENAME);
        let backend = MockBackend::new("China Standard Time", Some(3), "zh-CN");
        backend.add_virtual_browser("Chrome", "/virtual/chrome/Preferences", Some("zh-CN,zh"));
        backend.add_virtual_browser("Edge", "/virtual/edge/Preferences", Some("zh-CN,zh"));
        backend.state.borrow_mut().running_browsers = vec!["Chrome".into()];

        // Preview warns that Chrome is running.
        let prev = preview(&snap_path, &backend, Some("美国·洛杉矶"));
        assert!(prev.warnings.iter().any(|w| w.contains("Chrome") && w.contains("正在运行")));

        // Align skips running Chrome with warning, while updating closed Edge + timezone + locale.
        let aligned = align(&snap_path, &backend, "美国·洛杉矶", 1_700_006_000).unwrap();
        assert_eq!(aligned.modified_browsers, vec!["Edge"]);
        assert!(aligned.warnings.iter().any(|w| w.contains("Chrome") && w.contains("已跳过")));
        assert_eq!(
            backend.state.borrow().browser_langs.get(&PathBuf::from("/virtual/chrome/Preferences")),
            Some(&Some("zh-CN,zh".into())),
            "running Chrome Preferences must not be touched"
        );
        assert_eq!(
            backend.state.borrow().browser_langs.get(&PathBuf::from("/virtual/edge/Preferences")),
            Some(&Some("en-US,en".into()))
        );

        // If Edge is now running during restore, restore refuses to drop the snapshot until Edge closes.
        backend.state.borrow_mut().running_browsers = vec!["Edge".into()];
        let err = restore(&snap_path, &backend).unwrap_err();
        assert!(err.contains("Edge") && err.contains("正在运行"), "{err}");
        assert!(snap_path.exists(), "snapshot must be preserved while Edge is still running");

        // Once Edge closes, restore completes and cleans up the snapshot.
        backend.state.borrow_mut().running_browsers.clear();
        let rest = restore(&snap_path, &backend).unwrap();
        assert_eq!(rest.restored_browsers, vec!["Edge"]);
        assert!(!snap_path.exists());

        let _ = std::fs::remove_dir_all(dir);
    }
}
