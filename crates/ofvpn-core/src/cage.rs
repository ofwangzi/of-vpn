//! Strict exit cage: a loopback-only proxy that pins one application to exactly one egress.
//!
//! A cage is not a rule set — it is a *port*. The application is pointed at that port (browser
//! `--proxy-server` / CLI `HTTPS_PROXY`), and every byte that arrives there can only leave
//! through one pinned egress. A cage is generated **blocked** (`default: "cage-block"`) and is
//! opened by the client only after it has measured the egress IP through the probe inbound, so
//! a restart, a reload or a crash can never leak on a drifted exit.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

pub const MAX_CAGES: usize = 8;
pub const MAX_ID_LEN: usize = 16;

/// The single shared sink every cage can be switched to (kill switch for cage traffic).
pub const TAG_BLOCK: &str = "cage-block";
/// Selector over the cages' real egresses, reached only through [`TAG_PROBE_IN`].
pub const TAG_PROBE: &str = "cage-probe";
/// Loopback inbound used to measure a cage's real public IP while that cage stays blocked.
pub const TAG_PROBE_IN: &str = "cage-probe-in";
pub const IN_PREFIX: &str = "cage-in-";
pub const OUT_PREFIX: &str = "cage-out-";

/// Built-in application presets. A preset is only a label for the UI and the launcher; the
/// mechanism itself is generic, so a new AI tool needs no code change.
pub const PRESETS: &[&str] = &["claude", "openai", "gemini", "cursor", "grok", "custom"];

/// Which single egress a cage may use. Both variants reuse an outbound tag that the generator
/// already builds and the audits already cover; neither creates a new kind of route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CageEgress {
    /// One concrete node tag from the current pool. Never `auto`, `proxy` or any urltest group.
    Node(String),
    /// The user's global fixed exit (`isp-exit`), when it is enabled.
    #[default]
    IspExit,
}

/// AppContainer profile name of a cage: the identity the WFP layer binds the cage port to.
/// Both the client (which creates the profile and launches the app inside it) and the service
/// (which derives the SID and permits it on the cage port) compute it from the cage id alone.
pub const APP_CONTAINER_PREFIX: &str = "ofvpn.cage.";

/// 隔离环境的应用承载模式：
/// * `Browser`：通过 AppContainer + WFP 双向锁死隔离 Chrome / Edge（默认，兼容历史配置）；
/// * `DesktopApp`：针对桌面 Agent / AI IDE（如 Cursor / Claude Desktop），通过 TUN `process_path`
///   透明路由 + WFP 仅锁网络（不锁文件系统），保留代码读写与本地 MCP 能力；
/// * `Cli`：针对命令行工具（Claude Code / Codex / Gemini CLI），通过本地代理口 + `ofvpn-run` 环境注入。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CageMode {
    #[default]
    Browser,
    DesktopApp,
    Cli,
}

/// 缓存锁定出口 IP 的地理与时区摘要，供「环境一致化（TZ / LANG 自动对齐）」使用。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PinnedRegion {
    /// ISO 3166-1 alpha-2 两位国家码（大写，如 `US`、`JP`、`SG`）。
    pub country_code: String,
    /// 城市或地区展示名（可选）。
    pub city: String,
    /// IANA 时区标识（如 `America/Los_Angeles`、`Asia/Tokyo`）。
    pub timezone: String,
    /// 运营商或 ASN 描述（可选，仅用于展示与体检对比）。
    pub org: String,
}

/// A configured cage (persisted with the user's settings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Cage {
    pub id: String,
    pub preset: Option<String>,
    pub enabled: bool,
    pub egress: CageEgress,
    /// The egress IP measured the first time the cage was opened. A different measurement
    /// trips the cage instead of letting the application see a new exit.
    pub pinned_ip: Option<IpAddr>,
    /// 进程级绑定：
    /// * `Browser` 模式下绑定 AppContainer 容器 SID；
    /// * `DesktopApp` 模式下绑定可执行文件镜像路径（WFP 仅锁网络、不锁文件）；
    /// * `Cli` 模式下关闭以便本机终端接入。
    pub process_bound: bool,
    /// 承载模式（默认 `Browser`，保证旧配置无缝升级）。
    pub mode: CageMode,
    /// `DesktopApp` 模式下需要透明接管的可执行文件完整路径（如 `C:\...\Cursor.exe`）。
    pub app_path: Option<String>,
    /// 启动浏览器 / CLI 时是否按锁定出口所在地区自动对齐 `TZ` 时区与语言环境变量。
    pub align_env: bool,
    /// 首次探活或环境体检缓存的出口地区与时区。
    pub pinned_region: Option<PinnedRegion>,
}

impl Default for Cage {
    fn default() -> Self {
        Cage {
            id: String::new(),
            preset: None,
            enabled: false,
            egress: CageEgress::default(),
            pinned_ip: None,
            // 默认开：新建与升级上来的笼都按进程绑定。
            process_bound: true,
            mode: CageMode::Browser,
            app_path: None,
            align_env: false,
            pinned_region: None,
        }
    }
}

/// A cage plus the loopback port picked for this start (never persisted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CageInstance {
    pub cage: Cage,
    pub port: u16,
}

pub fn inbound_tag(id: &str) -> String {
    format!("{IN_PREFIX}{id}")
}

pub fn outbound_tag(id: &str) -> String {
    format!("{OUT_PREFIX}{id}")
}

/// AppContainer profile name of cage `id` (see [`APP_CONTAINER_PREFIX`]).
pub fn app_container_name(id: &str) -> String {
    format!("{APP_CONTAINER_PREFIX}{id}")
}

pub fn is_inbound_tag(tag: &str) -> bool {
    tag.strip_prefix(IN_PREFIX).is_some_and(valid_id)
}

pub fn is_outbound_tag(tag: &str) -> bool {
    tag.strip_prefix(OUT_PREFIX).is_some_and(valid_id)
}

/// Names an outbound may never take: the cage tags themselves, and anything in their namespace.
pub fn is_reserved_name(name: &str) -> bool {
    name == TAG_BLOCK
        || name == TAG_PROBE
        || name == TAG_PROBE_IN
        || name.starts_with(IN_PREFIX)
        || name.starts_with(OUT_PREFIX)
        || name.starts_with("cage-")
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id != "probe"
        && !id.starts_with('-')
        && !id.ends_with('-')
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// 系统级高危或通用宿主进程名：禁止作为透明进程隔离目标，以免把整个系统或全机脚本环境锁死。
const FORBIDDEN_DESKTOP_EXES: &[&str] = &[
    "svchost.exe",
    "system",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "explorer.exe",
    "sing-box.exe",
    "ofvpn.exe",
    "ofvpn-run.exe",
    "ofvpn-app.exe",
    "ofvpn-service.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "node.exe",
    "python.exe",
    "pythonw.exe",
];

/// 校验桌面应用透明隔离的目标可执行文件路径：
/// 必须是非空绝对路径、不含控制字符与 `..` 路径遍历、且不得指向系统关键进程或通用脚本解释器。
pub fn valid_app_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
        return false;
    }
    if trimmed.split(['\\', '/']).any(|seg| seg == "..") {
        return false;
    }
    let is_win_abs = {
        let b = trimmed.as_bytes();
        b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    };
    if is_win_abs && (!trimmed.to_ascii_lowercase().ends_with(".exe")
        || trimmed[2..].contains(':') || trimmed[3..].split(['\\', '/']).any(|s| s.is_empty() || s.ends_with(['.', ' ']))) {
        return false;
    }
    let is_unix_abs = trimmed.starts_with('/') && !trimmed.starts_with("//");
    if !is_win_abs && !is_unix_abs {
        return false;
    }
    let Some(file_name) = trimmed.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()) else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();
    !FORBIDDEN_DESKTOP_EXES.contains(&lower.as_str())
}

/// 根据出口国家码推断默认浏览器/CLI 语言标识（面向海外主流 AI 平台保持环境一致）。
pub fn locale_for_country(country_code: &str) -> &'static str {
    match country_code.trim().to_ascii_uppercase().as_str() {
        "GB" => "en-GB",
        "AU" => "en-AU",
        "CA" => "en-CA",
        "DE" | "AT" | "CH" => "en-US",
        _ => "en-US",
    }
}

pub fn validate<'a>(cages: impl IntoIterator<Item = &'a Cage>) -> Result<(), String> {
    let cages: Vec<&Cage> = cages.into_iter().collect();
    if cages.len() > MAX_CAGES {
        return Err(format!("at most {MAX_CAGES} cages are supported"));
    }
    let mut seen = HashSet::new();
    let mut seen_apps: HashSet<String> = HashSet::new();
    for c in cages {
        if !valid_id(&c.id) {
            return Err(format!("cage id '{}' is invalid", c.id));
        }
        if !seen.insert(c.id.as_str()) {
            return Err(format!("duplicate cage id '{}'", c.id));
        }
        if let CageEgress::Node(tag) = &c.egress {
            if tag.trim().is_empty() {
                return Err(format!("cage '{}' has no egress node", c.id));
            }
            if is_reserved_name(tag) || tag == crate::singbox::TAG_AUTO || tag == crate::singbox::TAG_PROXY {
                return Err(format!("cage '{}' egress '{}' is not a concrete node", c.id, tag));
            }
        }
        if c.enabled && ((c.mode == CageMode::DesktopApp && !c.process_bound)
            || (c.mode == CageMode::Cli && c.process_bound)) {
            return Err(format!("inconsistent process binding for '{}'", c.id));
        }
        if let Some(app) = &c.app_path {
            if !valid_app_path(app) {
                return Err(format!("cage '{}' appPath '{}' is invalid or forbidden", c.id, app));
            }
            if c.mode == CageMode::DesktopApp && !seen_apps.insert(app.trim().replace('/', "\\").to_ascii_lowercase()) {
                return Err(format!("duplicate desktop app path '{}'", app));
            }
        } else if c.mode == CageMode::DesktopApp && c.enabled {
            return Err(format!("desktop app cage '{}' requires appPath", c.id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cage(id: &str) -> Cage {
        Cage { id: id.into(), enabled: true, ..Cage::default() }
    }

    #[test]
    fn ids_are_narrow_and_tag_helpers_agree() {
        for ok in ["claude", "codex-1", "a", "x9"] {
            assert!(valid_id(ok), "{ok}");
            assert!(is_inbound_tag(&inbound_tag(ok)));
            assert!(is_outbound_tag(&outbound_tag(ok)));
        }
        for bad in ["", "Claude", "a b", "-x", "x-", "probe", "0123456789abcdefg"] {
            assert!(!valid_id(bad), "{bad}");
        }
        assert!(!is_inbound_tag("cage-in-"));
        assert!(!is_outbound_tag("cage-out-Bad"));
    }

    #[test]
    fn cage_namespace_is_reserved() {
        for name in [TAG_BLOCK, TAG_PROBE, TAG_PROBE_IN, "cage-in-x", "cage-out-x", "cage-anything"] {
            assert!(is_reserved_name(name), "{name}");
        }
        assert!(!is_reserved_name("node-1"));
    }

    #[test]
    fn validate_rejects_limits_duplicates_and_fake_egresses() {
        let one = cage("a");
        assert!(validate([&one]).is_ok());
        assert!(validate([&one, &cage("a")]).is_err());
        assert!(validate([&cage("Bad")]).is_err());
        let many: Vec<Cage> = (0..=MAX_CAGES).map(|i| cage(&format!("c{i}"))).collect();
        assert!(validate(many.iter()).is_err());
        for fake in ["auto", "proxy", "cage-block", "  "] {
            let c = Cage { egress: CageEgress::Node(fake.into()), ..cage("a") };
            assert!(validate([&c]).is_err(), "{fake}");
        }
    }

    /// 进程级绑定默认开：升级上来的旧设置（没有这个字段）也必须按绑定处理。
    #[test]
    fn process_binding_defaults_to_on() {
        let upgraded: Cage = serde_json::from_str(r#"{"id":"claude","enabled":true}"#).unwrap();
        assert!(upgraded.process_bound, "旧设置缺字段时必须默认绑定");
        assert!(Cage::default().process_bound);
        let off: Cage = serde_json::from_str(r#"{"id":"claude","processBound":false}"#).unwrap();
        assert!(!off.process_bound, "用户可以逐笼关掉");
        assert_eq!(app_container_name("claude"), "ofvpn.cage.claude");
        assert_eq!(app_container_name("a-b"), format!("{APP_CONTAINER_PREFIX}a-b"));
        assert_eq!(upgraded.mode, CageMode::Browser);
        assert!(!upgraded.align_env);
        assert!(upgraded.app_path.is_none());
    }

    #[test]
    fn desktop_app_path_validation_blocks_system_interpreters_and_traversal() {
        assert!(valid_app_path(r"C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe"));
        assert!(valid_app_path(r"C:\Program Files\Claude\Claude.exe"));
        assert!(valid_app_path("/opt/cursor/cursor"));
        for bad in [
            "",
            "Cursor.exe",
            r"C:\Program Files\..\evil.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Program Files\ofVPN\sing-box.exe",
            "C:\\Users\\alice\\bad\n.exe",
        ] {
            assert!(!valid_app_path(bad), "expected forbidden/invalid: {bad}");
        }
        let ok_desktop = Cage {
            mode: CageMode::DesktopApp,
            app_path: Some(r"C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe".into()),
            ..cage("cursor")
        };
        assert!(validate([&ok_desktop]).is_ok());
        // 启用桌面应用模式但未指定路径必须被拒；两个桌面应用笼绑定同一可执行文件也必须被拒。
        let missing_path = Cage { mode: CageMode::DesktopApp, app_path: None, ..cage("cursor") };
        assert!(validate([&missing_path]).is_err());
        let dup = Cage { id: "cursor-2".into(), ..ok_desktop.clone() };
        assert!(validate([&ok_desktop, &dup]).is_err());
    }
}
