//! 严格出口笼的运行期看护：分配端口、探活、钉定出口 IP、漂移即熔断。
//!
//! 笼在内核里出生即封死（selector 的 `default` 是 `cage-block`），只有探活确认出口 IP 与钉定值
//! 一致之后，客户端才通过 clash_api 打开它。任何不确定——探活失败、钉定出口不可用、出口 IP
//! 漂移——都保持封死：宁可让 AI 应用连不上，也不能让它从别的 IP 出去。
//!
//! 锁序：所有 HTTP / clash_api 调用都在锁外完成，`Inner` 只在写状态的那一瞬被持有。

use super::{now_s, Ctl};
use crate::settings::Settings;
use ofvpn_core::cage::{self, Cage, CageInstance};
use ofvpn_core::clash::ClashClient;
use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// 两次探活之间的间隔。出口 IP 漂移的代价是封号，20 秒足够短。
const POLL: Duration = Duration::from_secs(20);
/// 与主出口 IP 探测同一个目标：不在 Cloudflare 网段内，不受优选测速直连规则影响。
const PROBE_URL: &str = "https://checkip.amazonaws.com/";
const MAX_IP_RESPONSE: usize = 128;

/// 笼从未被看护过（刚启动、还没探活）。
pub(super) const STATE_BLOCKED: &str = "blocked";
/// 探活通过，笼已打开，出口 IP 与钉定值一致。
pub(super) const STATE_OPEN: &str = "open";
/// 探活失败或出口 IP 漂移，笼已熔断并切断存量连接。
pub(super) const STATE_TRIPPED: &str = "tripped";
/// 钉定出口不可用（线路没了 / 内核里没有这个笼），笼保持封死。
pub(super) const STATE_UNAVAILABLE: &str = "unavailable";

/// 原因码（UI 按当前语言格式化；后端不拼自然语言句子，漂移两端的 IP 由 UI 用 `pinnedIp` /
/// `exitIp` 自己填）。
pub(super) const REASON_NONE: &str = "";
pub(super) const REASON_NO_CORE_CAGE: &str = "noCoreCage";
pub(super) const REASON_NO_EGRESS: &str = "noEgress";
pub(super) const REASON_PROBE_UNAVAILABLE: &str = "probeUnavailable";
pub(super) const REASON_OPEN_FAILED: &str = "openFailed";
pub(super) const REASON_UNREACHABLE: &str = "unreachable";
pub(super) const REASON_DRIFT: &str = "drift";

/// 一个笼的运行期状态（不属于持久化设置）。
#[derive(Debug, Clone, Default)]
pub(super) struct CageRuntime {
    pub state: String,
    /// 原因码；空 = 正常。
    pub reason_code: String,
    pub exit_ip: Option<String>,
    /// 内核里实际选中的出口出站 tag。
    pub egress: Option<String>,
    pub checked_at: Option<u64>,
}

pub(super) struct Assigned {
    pub instances: Vec<CageInstance>,
    pub probe_port: u16,
}

/// 为每个启用的笼分配 loopback 端口（`taken` = 已被 clash_api / mixed 占用的端口）。
/// 已分配过的端口原样复用：热重载时旧内核还占着它，换端口会让已经启动的浏览器全部断链。
pub(super) fn assign(settings: &Settings, taken: &[u16]) -> Result<Option<Assigned>, String> {
    let enabled: Vec<&Cage> = settings.cages.iter().filter(|c| c.enabled).collect();
    if enabled.is_empty() {
        return Ok(None);
    }
    let mut used: HashSet<u16> = taken.iter().copied().collect();
    let mut instances = Vec::with_capacity(enabled.len());
    for cage in enabled {
        let port = pick(settings.cage_ports.get(&cage.id).copied(), &mut used)?;
        instances.push(CageInstance { cage: cage.clone(), port });
    }
    let probe_port = pick(settings.cage_probe_port, &mut used)?;
    Ok(Some(Assigned { instances, probe_port }))
}

fn pick(previous: Option<u16>, used: &mut HashSet<u16>) -> Result<u16, String> {
    if let Some(port) = previous.filter(|p| *p >= ofvpn_core::traffic::MIN_PROXY_PORT && !used.contains(p)) {
        used.insert(port);
        return Ok(port);
    }
    for _ in 0..8 {
        let port = Ctl::free_port(None)?;
        if used.insert(port) {
            return Ok(port);
        }
    }
    Err("没有可用的本机端口".into())
}

/// 探活 + 熔断循环。一个连接纪元一条线程，纪元变了就退出；重新钉定 / 改出口会立刻唤醒它。
pub(super) fn spawn(ctl: &Ctl, gen: u64, clash: Arc<ClashClient>) {
    let me = ctl.clone();
    std::thread::spawn(move || {
        let worker = me.clone();
        // 一条线程 panic 不该让笼永远停在旧状态上：与其它后台线程一样兜住。
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || run(&worker, gen, clash)));
    });
}

fn run(me: &Ctl, gen: u64, clash: Arc<ClashClient>) {
    let mut first = true;
    loop {
        if !first {
            let g = me.lock();
            let (mut g, _) = me
                .cage_wake
                .wait_timeout_while(g, POLL, |s| s.gen == gen && !s.cage_kick)
                .unwrap_or_else(|p| p.into_inner());
            if g.gen != gen {
                return;
            }
            g.cage_kick = false;
        }
        first = false;
        let (cages, probe_port) = {
            let g = me.lock();
            if g.gen != gen || !matches!(g.conn.as_str(), "on" | "down") {
                return;
            }
            (g.settings.cages.clone(), g.settings.cage_probe_port)
        };
        let Some(probe_port) = probe_port else { continue };
        for cage in cages.iter().filter(|c| c.enabled) {
            check_one(me, gen, &clash, cage, probe_port);
        }
    }
}

fn check_one(me: &Ctl, gen: u64, clash: &ClashClient, cage: &Cage, probe_port: u16) {
    let out_tag = cage::outbound_tag(&cage.id);
    let members = match clash.group_members(&out_tag) {
        Ok(m) => m,
        Err(e) => {
            log::warn!("cage {}: outbound group not available: {e}", cage.id);
            return record(me, gen, &cage.id, runtime(STATE_UNAVAILABLE, REASON_NO_CORE_CAGE, None, None));
        }
    };
    let egress: Vec<&String> = members.iter().filter(|m| m.as_str() != cage::TAG_BLOCK).collect();
    let Some(egress) = (egress.len() == 1).then(|| egress[0].clone()) else {
        return record(me, gen, &cage.id, runtime(STATE_UNAVAILABLE, REASON_NO_EGRESS, None, None));
    };
    if let Err(e) = clash.select(cage::TAG_PROBE, &egress) {
        log::warn!("cage {}: probe selector not selectable: {e}", cage.id);
        return record(me, gen, &cage.id, runtime(STATE_UNAVAILABLE, REASON_PROBE_UNAVAILABLE, None, None));
    }
    // 探活要花几秒：期间用户可能停用了笼、换了出口或点了重新钉定，那这一轮的结论就作废。
    let Some(ip) = probe_ip(probe_port) else {
        if let Some(cage) = current(me, gen, cage) {
            trip(me, gen, clash, &cage, &egress, None, REASON_UNREACHABLE);
        }
        return;
    };
    let Some(cage) = current(me, gen, cage) else { return };
    match cage.pinned_ip.map(|p| p.to_string()) {
        None => {
            // 首次通过：把实测出口钉成唯一允许的出口，然后再开门。
            if !pin(me, gen, &cage.id, &ip) {
                return;
            }
            open(me, gen, clash, &cage, &egress, &ip);
        }
        Some(pinned) if pinned == ip => open(me, gen, clash, &cage, &egress, &ip),
        Some(pinned) => {
            log::warn!("cage {}: exit IP drifted: pinned {pinned}, measured {ip}", cage.id);
            trip(me, gen, clash, &cage, &egress, Some(ip.clone()), REASON_DRIFT)
        }
    }
}

/// 实时设置里的这个笼是否还和探活开始时一样（仍启用、出口与钉定值都没动）。
fn current(me: &Ctl, gen: u64, expected: &Cage) -> Option<Cage> {
    let g = me.lock();
    if g.gen != gen {
        return None;
    }
    let cage = g.settings.cages.iter().find(|c| c.id == expected.id)?;
    (cage.enabled && cage.egress == expected.egress && cage.pinned_ip == expected.pinned_ip).then(|| cage.clone())
}

fn open(me: &Ctl, gen: u64, clash: &ClashClient, cage: &Cage, egress: &str, ip: &str) {
    let out_tag = cage::outbound_tag(&cage.id);
    let already = clash.now(&out_tag).ok().flatten().as_deref() == Some(egress);
    if !already {
        if let Err(e) = clash.select(&out_tag, egress) {
            log::warn!("cage {}: could not open: {e}", cage.id);
            return record(me, gen, &cage.id, runtime(STATE_UNAVAILABLE, REASON_OPEN_FAILED, None, Some(egress.into())));
        }
    }
    record(me, gen, &cage.id, runtime(STATE_OPEN, REASON_NONE, Some(ip.to_owned()), Some(egress.to_owned())));
}

fn trip(me: &Ctl, gen: u64, clash: &ClashClient, cage: &Cage, egress: &str, ip: Option<String>, reason: &str) {
    seal(clash, &cage.id);
    record(me, gen, &cage.id, runtime(STATE_TRIPPED, reason, ip, Some(egress.to_owned())));
}

/// 把一个笼切回 `cage-block` 并切断它自己的存量连接。
fn seal(clash: &ClashClient, id: &str) {
    let out_tag = cage::outbound_tag(id);
    if let Err(e) = clash.select(&out_tag, cage::TAG_BLOCK) {
        log::warn!("cage {id}: could not close: {e}");
    }
    // 只切断这个笼自己的连接；`close_all()` 会连用户正常隧道里的连接一起打断。
    if let Ok(connections) = clash.connections() {
        for c in connections.iter().filter(|c| c.chains.iter().any(|t| t == &out_tag)) {
            let _ = clash.close_connection(&c.id);
        }
    }
}

/// 用户改了出口或清掉钉定值：不等下一轮探活，立刻把这个笼封死并回到「等待探活」。
pub(super) fn reseal(me: &Ctl, clash: &ClashClient, id: &str) {
    seal(clash, id);
    let gen = me.lock().gen;
    record(me, gen, id, runtime(STATE_BLOCKED, REASON_NONE, None, None));
}

/// 记录首次实测到的出口 IP。返回 false = 纪元已变或这个 IP 读不出来，调用方应停止开门。
fn pin(me: &Ctl, gen: u64, id: &str, ip: &str) -> bool {
    let Ok(addr) = ip.parse::<IpAddr>() else { return false };
    let saved = {
        let mut g = me.lock();
        if g.gen != gen {
            return false;
        }
        match g.settings.cages.iter_mut().find(|c| c.id == id) {
            Some(c) if c.pinned_ip.is_none() => {
                c.pinned_ip = Some(addr);
                true
            }
            _ => false,
        }
    };
    if saved {
        // 在 data_ops 下把实时设置落盘：不会用旧快照盖掉并发达到的用户 patch。
        me.persist_settings();
        me.toast("已钉定出口 IP", Some(format!("{id} → {ip}")), "ok");
    }
    true
}

fn runtime(state: &str, reason_code: &str, exit_ip: Option<String>, egress: Option<String>) -> CageRuntime {
    CageRuntime { state: state.into(), reason_code: reason_code.into(), exit_ip, egress, checked_at: Some(now_s()) }
}

fn record(me: &Ctl, gen: u64, id: &str, next: CageRuntime) {
    let changed = {
        let mut g = me.lock();
        if g.gen != gen {
            return;
        }
        let changed = g.cage_runtime.get(id).is_none_or(|cur| {
            cur.state != next.state
                || cur.reason_code != next.reason_code
                || cur.exit_ip != next.exit_ip
                || cur.egress != next.egress
        });
        g.cage_runtime.insert(id.to_owned(), next);
        changed
    };
    if changed {
        me.emit();
    }
}

/// 通过探活入口（`cage-probe-in`，与笼完全隔离）取当前出口 IP。
fn probe_ip(port: u16) -> Option<String> {
    use std::io::Read;
    let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}")).ok()?;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).redirects(0).proxy(proxy).build();
    let response = agent.get(PROBE_URL).call().ok()?;
    let mut body = String::new();
    response.into_reader().take((MAX_IP_RESPONSE + 1) as u64).read_to_string(&mut body).ok()?;
    if body.len() > MAX_IP_RESPONSE {
        return None;
    }
    let ip = body.trim();
    ip.parse::<IpAddr>().is_ok().then(|| ip.to_owned())
}

/// 启动器实际做了什么，原样交回 UI（UI 可以把命令与环境展示给用户复核）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Launched {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub port: u16,
}

/// 在笼里启动一个浏览器：`spec` = `{"kind":"browser","browser":"chrome"|"edge","url":…}`。
///
/// 只做两件事：把入口指向笼的 loopback 端口，并让 DNS / WebRTC 不再另走它途。应用自己拿不到
/// 别的出口——笼本身才是边界。
///
/// 笼开了进程级绑定时，浏览器必须放进本笼的 AppContainer（`ofvpn.cage.<id>`）里启动：服务侧
/// 只按这个名字推导出的容器 SID 放行笼口，容器外的任何进程——包括同一用户的普通进程——都连不上。
/// 启动失败一律报错，绝不退回普通启动。
///
/// 这里只接受浏览器：任意 `program` + 任意 `args` 等于把"执行任意程序"的能力交给渲染进程，
/// 与本应用"零 shell 权限"的边界相悖。命令行应用由 UI 生成代理环境变量命令、用户自己粘贴到
/// 终端执行（见 `Cages.tsx`）——但那只能用在没开进程绑定的笼上。
pub(super) fn launch(me: &Ctl, id: &str, spec: &serde_json::Value) -> Result<Launched, String> {
    let (port, connected, bound) = {
        let g = me.lock();
        let cage = g.settings.cages.iter().find(|c| c.id == id && c.enabled).ok_or("这个笼不存在或没有启用")?;
        let port = g.settings.cage_ports.get(id).copied().ok_or("这个笼还没有分配端口，请先连接")?;
        (port, matches!(g.conn.as_str(), "on" | "down"), cage.process_bound)
    };
    if !connected {
        return Err("ofVPN 没有连接，笼端口没有在监听".into());
    }
    if spec["kind"].as_str() != Some("browser") {
        return Err("只支持在笼里启动浏览器".into());
    }
    let program = browser_exe(spec["browser"].as_str().unwrap_or("chrome"))?;
    let profile_dir = me.paths.config_dir.join("cage-profiles").join(id);
    let mut args: Vec<String> = vec![
        // 只走笼：DNS 交给代理（本地一律 NOTFOUND，保留 loopback），WebRTC 不允许绕过代理的 UDP。
        format!("--proxy-server=socks5://127.0.0.1:{port}"),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        format!("--user-data-dir={}", profile_dir.display()),
        "--no-first-run".into(),
        // 固定出口在境外：界面语言跟着中文走会与出口 IP 的地区信号打架。
        "--lang=en-US".into(),
    ];
    if bound {
        // 浏览器自己的沙箱会给子进程另开一个容器身份，那样网络进程就不带本笼的容器 SID，
        // 笼口不会放行它。整个浏览器已经在 AppContainer 里，进程隔离由容器承担。
        args.push("--no-sandbox".into());
    }
    if let Some(url) = spec["url"].as_str().and_then(https_url) {
        args.push(url);
    }
    if bound {
        std::fs::create_dir_all(&profile_dir).map_err(|e| format!("无法准备笼的配置目录：{e}"))?;
        let container = crate::appcontainer::ensure(&cage::app_container_name(id))?;
        // 容器默认读不到用户目录里的任何文件：笼自己的配置目录给完全权限；
        // 浏览器安装在系统 Program Files 下时 Windows 已默认对 ALL APPLICATION PACKAGES 授权读执行，
        // 且非提权客户端无权改写系统目录 DACL，仅用户目录（如 %LOCALAPPDATA%）需要显式补读执行权限。
        crate::appcontainer::grant_dir(&profile_dir, &container, GENERIC_ALL)?;
        if let Some(dir) = program.parent() {
            let roots: Vec<String> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
                .into_iter()
                .filter_map(|k| std::env::var(k).ok())
                .collect();
            let root_refs: Vec<&str> = roots.iter().map(String::as_str).collect();
            if needs_browser_dir_grant(&program, &root_refs) {
                if let Err(e) = crate::appcontainer::grant_dir(dir, &container, GENERIC_READ | GENERIC_EXECUTE) {
                    log::warn!("cage: failed to grant browser dir {} to AppContainer: {e}", dir.display());
                }
            }
        }
        crate::appcontainer::spawn(&container, &program, &args)?;
    } else {
        std::process::Command::new(&program).args(&args).spawn().map_err(|e| format!("启动失败：{e}"))?;
    }
    Ok(Launched { program: program.to_string_lossy().into_owned(), args, env: Vec::new(), port })
}

/// 授予容器目录的权限位（与 `ACCESS_MASK` 的 GENERIC_* 一致）。
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;

/// 浏览器安装在系统 `Program Files` 目录时，Windows 已默认授予 `ALL APPLICATION PACKAGES`
/// 只读执行权限，且非提权客户端无权改写系统目录 DACL；仅用户目录安装才需要补只读执行权限。
fn needs_browser_dir_grant(program: &std::path::Path, system_roots: &[&str]) -> bool {
    let norm = |s: &str| s.trim_end_matches(['\\', '/']).replace('/', "\\").to_ascii_lowercase();
    let prog = norm(&program.to_string_lossy());
    !system_roots.iter().filter(|r| !r.is_empty()).any(|root| {
        let prefix = norm(root);
        prog == prefix || prog.starts_with(&format!("{prefix}\\"))
    })
}

/// 只放行干净的 https 地址：不接受控制字符、非 https 协议或没有主机名的值。
fn https_url(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    (parsed.scheme() == "https" && parsed.host_str().is_some()).then(|| raw.to_owned())
}

fn browser_exe(which: &str) -> Result<std::path::PathBuf, String> {
    let relative: &[&str] = match which {
        "chrome" => &["Google\\Chrome\\Application\\chrome.exe"],
        "edge" => &["Microsoft\\Edge\\Application\\msedge.exe"],
        _ => return Err("只支持 Chrome / Edge".into()),
    };
    for base in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        let Ok(root) = std::env::var(base) else { continue };
        for rel in relative {
            let path = std::path::Path::new(&root).join(rel);
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    Err(format!("没有找到 {}", if which == "chrome" { "Chrome" } else { "Edge" }))
}

#[cfg(test)]
mod tests {
    use super::needs_browser_dir_grant;
    use std::path::Path;

    #[test]
    fn system_program_files_browsers_do_not_require_dacl_write() {
        let roots = [r"C:\Program Files", r"C:\Program Files (x86)\"];
        assert!(!needs_browser_dir_grant(
            Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            &roots,
        ));
        assert!(!needs_browser_dir_grant(
            Path::new(r"c:/program files (x86)/Microsoft/Edge/Application/msedge.exe"),
            &roots,
        ));
        // 用户目录安装仍需要给 AppContainer 补只读执行权限
        assert!(needs_browser_dir_grant(
            Path::new(r"C:\Users\alice\AppData\Local\Google\Chrome\Application\chrome.exe"),
            &roots,
        ));
        // 避免前缀误伤（Program Files Extra 不是 Program Files）
        assert!(needs_browser_dir_grant(
            Path::new(r"C:\Program Files Extra\Chrome\chrome.exe"),
            &roots,
        ));
    }
}
