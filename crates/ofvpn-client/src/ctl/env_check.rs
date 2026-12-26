//! 出口与端点连通性检查及桌面应用扫描。
//!
//! 所有网络探测与文件系统扫描均在 `Ctl` 互斥锁外执行，避免阻塞 UI 状态推送或破坏锁序。

use super::Ctl;
use ofvpn_core::cage::{self, CageMode};
use ofvpn_core::ipc::{Request, Response};
use ofvpn_core::env_check::{
    self, DetectedDesktopApp, EnvCheckReport, EvalContext, ExitProfile, PlatformProbe, AI_PROBE_TARGETS,
};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) const ROUTE_UNVERIFIED: &str = "ENV_CHECK_ROUTE_UNVERIFIED";
const CHANGED: &str = "出口或策略已经改变，请重新体检";
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_SNIPPET_BYTES: usize = 4 * 1024;

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 扫描本机常见已安装桌面 Agent / AI IDE 可执行文件（仅读盘检查路径是否存在，不启动任何程序）。
pub(super) fn detect_desktop_agents() -> Vec<DetectedDesktopApp> {
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let program_files = std::env::var("ProgramFiles").unwrap_or_default();
    let program_files_x86 = std::env::var("ProgramFiles(x86)").unwrap_or_default();
    let mut apps = detect_desktop_agents_in(&local_app, &program_files, &program_files_x86, |p| Path::new(p).is_file());
    // Also find custom installations via their launcher directory, without executing PATH entries.
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            if !dir.is_absolute()
                || !dir.ends_with("resources/app/bin")
                || dir.to_string_lossy().starts_with(['/', '\\'])
            {
                continue;
            }
            let Some(root) = dir.ancestors().nth(3) else { continue };
            for (id, name, preset) in [
                ("cursor", "Cursor", "cursor"),
                ("antigravity", "Antigravity", "gemini"),
                ("windsurf", "Windsurf", "custom"),
            ] {
                if apps.iter().any(|a| a.id == id) {
                    continue;
                }
                let exe = root.join(format!("{name}.exe"));
                if exe.is_file() && cage::valid_app_path(&exe.to_string_lossy()) {
                    apps.push(DetectedDesktopApp {
                        id: id.into(),
                        name: name.into(),
                        preset: preset.into(),
                        recommended_mode: CageMode::DesktopApp,
                        path: exe.to_string_lossy().into_owned(),
                    });
                }
            }
        }
    }
    apps
}

/// 纯可测扫描逻辑：按优先级在常见安装根目录中匹配已知 AI 桌面应用。
fn detect_desktop_agents_in(
    local_app: &str,
    program_files: &str,
    program_files_x86: &str,
    exists: impl Fn(&str) -> bool,
) -> Vec<DetectedDesktopApp> {
    struct Spec {
        id: &'static str,
        name: &'static str,
        preset: &'static str,
        candidates: &'static [(u8, &'static str)], // 0=LOCALAPPDATA, 1=ProgramFiles, 2=ProgramFiles(x86)
    }
    const SPECS: &[Spec] = &[
        Spec {
            id: "cursor",
            name: "Cursor",
            preset: "cursor",
            candidates: &[(0, r"Programs\cursor\Cursor.exe"), (1, r"cursor\Cursor.exe")],
        },
        Spec {
            id: "claude",
            name: "Claude Desktop",
            preset: "claude",
            candidates: &[
                (0, r"AnthropicClaude\claude.exe"),
                (0, r"Programs\claude-desktop\Claude.exe"),
                (1, r"Claude\Claude.exe"),
            ],
        },
        Spec {
            id: "windsurf",
            name: "Windsurf",
            preset: "custom",
            candidates: &[(0, r"Programs\Windsurf\Windsurf.exe"), (1, r"Windsurf\Windsurf.exe")],
        },
        Spec {
            id: "antigravity",
            name: "Antigravity",
            preset: "gemini",
            candidates: &[(0, r"Programs\Antigravity\Antigravity.exe"), (1, r"Antigravity\Antigravity.exe")],
        },
        Spec {
            id: "vscode",
            name: "VS Code",
            preset: "custom",
            candidates: &[
                (0, r"Programs\Microsoft VS Code\Code.exe"),
                (1, r"Microsoft VS Code\Code.exe"),
                (2, r"Microsoft VS Code\Code.exe"),
            ],
        },
        Spec {
            id: "chatgpt",
            name: "ChatGPT Desktop",
            preset: "openai",
            candidates: &[(0, r"Programs\ChatGPT\ChatGPT.exe"), (1, r"ChatGPT\ChatGPT.exe")],
        },
    ];

    let mut out = Vec::new();
    for spec in SPECS {
        for &(root_kind, rel) in spec.candidates {
            let base = match root_kind {
                0 => local_app,
                1 => program_files,
                _ => program_files_x86,
            };
            if base.trim().is_empty() {
                continue;
            }
            let full = format!("{}\\{}", base.trim_end_matches(['\\', '/']), rel);
            if cage::valid_app_path(&full) && exists(&full) {
                out.push(DetectedDesktopApp {
                    id: spec.id.into(),
                    name: spec.name.into(),
                    preset: spec.preset.into(),
                    recommended_mode: CageMode::DesktopApp,
                    path: full,
                });
                break;
            }
        }
    }
    out
}

/// 发起一次按需只读 AI 环境体检：`target` = `"main"` 或具体隔离环境 ID。
pub(super) fn run_env_check(me: &Ctl, target: &str) -> Result<EnvCheckReport, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("请指定体检目标（主线路或具体隔离环境）".into());
    }
    let (gen, revision, session, tun_active, dns_hijack, ipv6_blocked, proxy_port, cage, selected, active) = {
        let g = me.lock();
        if g.conn != "on" || g.protection_lost || g.cage_stale || g.cage_sealing {
            return Err("当前线路尚未就绪，请连接后重试".into());
        }
        let applied = g.applied.as_ref().ok_or("当前线路尚未生效")?;
        let (cage, proxy_port) = if target == "main" {
            // Main-line TUN traffic may follow app-specific direct rules. Never fall back
            // to sockets without an explicitly verified loopback proxy.
            if !applied.mode.system_proxy() || g.proxy_drift {
                return Err(ROUTE_UNVERIFIED.into());
            }
            (None, applied.proxy_port)
        } else {
            let id = target.strip_prefix("cage:").ok_or("未知的体检目标")?;
            let c = g.settings.cages.iter().find(|c| c.id == id).ok_or("找不到隔离环境")?;
            if !super::cages::live(&g, c) {
                return Err("请等待出口验证通过".into());
            }
            if c.mode == CageMode::Browser && c.process_bound {
                return Err("绑定浏览器的入口只允许该容器使用，请查看后台探活结果".into());
            }
            let port = g.cage_listeners.ports.get(id).copied().ok_or("环境入口尚未分配")?;
            (Some(c.clone()), port)
        };
        (
            g.gen,
            g.cage_revision,
            g.core_session.ok_or(ROUTE_UNVERIFIED)?,
            applied.mode.tun(),
            g.settings.dns.hijack,
            !applied.ipv6,
            proxy_port,
            cage,
            g.settings.selected.clone(),
            g.active.clone(),
        )
    };
    let locally_current = || {
        let g = me.lock();
        (gen, revision, Some(session)) == (g.gen, g.cage_revision, g.core_session)
            && g.conn == "on" && !g.protection_lost && !g.cage_sealing && !g.cage_stale
            && g.settings.selected == selected && g.active == active
            && match &cage {
                Some(c) => g.settings.cages.contains(c) && super::cages::live(&g, c)
                    && g.cage_listeners.ports.get(&c.id).copied() == Some(proxy_port),
                None => !g.proxy_drift && g.applied.as_ref()
                    .is_some_and(|t| t.mode.system_proxy() && t.proxy_port == proxy_port),
            }
    };
    let ready = || {
        locally_current()
            && matches!(me.backend.call(&Request::ProbeReady {
                session,
                id: cage.as_ref().map(|c| c.id.clone()),
                port: proxy_port,
            }), Ok(Response::CageAck))
            && locally_current()
    };
    // Re-check the same service generation, lease and listener before every fallback.
    let exit = probe_exit_profile(proxy_port, &ready)?;
    if !ready() {
        return Err(CHANGED.into());
    }

    // Do not send further probes through an unexpected exit.
    if let (Some(c), Some(profile)) = (&cage, &exit) {
        if c.pinned_ip != profile.ip.parse().ok() {
            if !super::cages::manual_drift(me, (gen, revision), c, profile.ip.clone()) {
                return Err("出口或策略已经改变，请重新体检".into());
            }
            return Ok(env_check::evaluate_report(EvalContext {
                target,
                checked_at: now_s(),
                exit,
                platforms: Vec::new(),
                cage: Some(c),
                tun_active,
                dns_hijack,
                ipv6_blocked,
                cage_open: false,
            }));
        }
    }
    // No platform requests if the exit could not be measured, or after a session change.
    let platforms: Vec<PlatformProbe> = if exit.is_none() {
        Vec::new()
    } else {
        let ready = &ready;
        std::thread::scope(|s| {
            let handles: Vec<_> = AI_PROBE_TARGETS.iter().map(|&(id, name, url)| {
                s.spawn(move || ready().then(|| probe_platform(proxy_port, id, name, url)))
            }).collect();
            handles.into_iter().map(|h| h.join().ok().flatten()).collect::<Option<Vec<_>>>()
        }).ok_or(CHANGED)?
    };
    if !ready() {
        return Err(CHANGED.into());
    }
    let cage_open = cage.is_some();
    Ok(env_check::evaluate_report(EvalContext {
        target,
        checked_at: now_s(),
        exit,
        platforms,
        cage: cage.as_ref(),
        tun_active,
        dns_hijack,
        ipv6_blocked,
        cage_open,
    }))
}

fn build_agent(proxy_port: u16) -> Result<ureq::Agent, String> {
    let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{proxy_port}")).map_err(|e| e.to_string())?;
    Ok(ureq::AgentBuilder::new().timeout(PROBE_TIMEOUT).redirects(0).proxy(proxy).build())
}

fn fetch_text(agent: &ureq::Agent, url: &str) -> Option<String> {
    let resp = agent
        .get(url)
        .set("User-Agent", "ofVPN-EnvCheck/1.0")
        .set("Accept", "application/json,text/plain;q=0.9")
        .call()
        .ok()?;
    let mut body = String::new();
    resp.into_reader().take(MAX_BODY_BYTES as u64).read_to_string(&mut body).ok()?;
    Some(body)
}

/// 依次查询多源免 Key 公共 IP 情报接口（首源失败自动降级回退，保证离线友好与高可用）。
fn probe_exit_profile(proxy_port: u16, ready: &impl Fn() -> bool) -> Result<Option<ExitProfile>, String> {
    let agent = build_agent(proxy_port)?;
    first_verified_exit(ready, |url| fetch_text(&agent, url))
}

fn first_verified_exit(ready: &impl Fn() -> bool, mut fetch: impl FnMut(&str) -> Option<String>) -> Result<Option<ExitProfile>, String> {
    type Parser = fn(&str) -> Option<ExitProfile>;
    for (url, parse) in [
        ("https://ipwho.is/", env_check::parse_ipwho as Parser),
        ("https://ipinfo.io/json", env_check::parse_ipinfo as Parser),
        ("https://www.cloudflare.com/cdn-cgi/trace", env_check::parse_cf_trace as Parser),
    ] {
        if !ready() {
            return Err(CHANGED.into());
        }
        if let Some(p) = fetch(url).as_deref().and_then(parse) {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

fn probe_platform(proxy_port: u16, id: &str, name: &str, url: &str) -> PlatformProbe {
    let Ok(agent) = build_agent(proxy_port) else {
        return PlatformProbe {
            id: id.into(),
            name: name.into(),
            url: url.into(),
            status: "error".into(),
            http_status: None,
            latency_ms: None,
            detail_code: "envCheck.platform.unreachable".into(),
        };
    };
    let start = Instant::now();
    let call = agent.get(url).set("User-Agent", "ofVPN connectivity check").call();
    let latency_ms = Some(start.elapsed().as_millis().min(u32::MAX as u128) as u32);
    let (http_status, cf_mitigated, snippet) = match call {
        Ok(resp) => {
            let code = resp.status();
            let cf = resp.header("cf-mitigated").is_some_and(|v| v.eq_ignore_ascii_case("challenge"));
            let mut buf = String::new();
            let _ = resp.into_reader().take(MAX_SNIPPET_BYTES as u64).read_to_string(&mut buf);
            (Some(code), cf, buf)
        }
        Err(ureq::Error::Status(code, resp)) => {
            let cf = resp.header("cf-mitigated").is_some_and(|v| v.eq_ignore_ascii_case("challenge"));
            let mut buf = String::new();
            let _ = resp.into_reader().take(MAX_SNIPPET_BYTES as u64).read_to_string(&mut buf);
            (Some(code), cf, buf)
        }
        Err(_) => (None, false, String::new()),
    };
    let (status, detail_code) = env_check::classify_http_probe(http_status, &snippet, cf_mitigated);
    PlatformProbe {
        id: id.into(),
        name: name.into(),
        url: url.into(),
        status: status.into(),
        http_status,
        latency_ms: http_status.and(latency_ms),
        detail_code: detail_code.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cage_v3_next_exit_source_requires_fresh_approval() {
        use std::cell::Cell;
        let requests = Cell::new(0);
        let ready = || requests.get() == 0;
        let r = first_verified_exit(&ready, |_| {
            requests.set(requests.get() + 1);
            None
        });
        assert_eq!(r.unwrap_err(), CHANGED);
        assert_eq!(requests.get(), 1);
    }

    #[test]
    fn desktop_agent_scanner_finds_known_installs_and_deduplicates() {
        let local = r"C:\Users\alice\AppData\Local";
        let pf = r"C:\Program Files";
        let found = detect_desktop_agents_in(local, pf, "", |p| {
            p == r"C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe"
                || p == r"C:\Users\alice\AppData\Local\AnthropicClaude\claude.exe"
                || p == r"C:\Program Files\Claude\Claude.exe"
        });
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, "cursor");
        assert_eq!(found[0].recommended_mode, CageMode::DesktopApp);
        assert_eq!(found[1].id, "claude");
        // 当用户目录与 Program Files 同时存在 Claude 时，只返回首个命中，避免重复。
        assert_eq!(found[1].path, r"C:\Users\alice\AppData\Local\AnthropicClaude\claude.exe");
    }
}
