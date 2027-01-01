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
use ofvpn_core::clash::{ClashClient, Connection};
use ofvpn_core::intel::{self, PrivacyGuideItem, Purpose, TrafficIntel};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// 两次探活之间的间隔。出口 IP 漂移的代价是封号，20 秒足够短。
const POLL: Duration = Duration::from_secs(20);
/// 与主出口 IP 探测同一个目标：不在 Cloudflare 网段内，不受优选测速直连规则影响。
const PROBE_URL: &str = "https://checkip.amazonaws.com/";
const MAX_IP_RESPONSE: usize = 128;
/// 每个笼在内存中最多保留的主机观测条数（防长期运行无限增长，绝不落盘）。
const MAX_OBSERVED_HOSTS: usize = 128;
/// 每个笼在内存中最多追踪的活跃连接 ID 数量（用于连接去重与流量增量计算）。
const MAX_SEEN_CONNS: usize = 256;
/// 每个观测主机最多记录的进程名数量。
const MAX_HOST_PROCESSES: usize = 4;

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

/// 单个被观测主机在本次会话内的脱敏摘要（仅存内存，断开或退出自动清空）。
#[derive(Debug, Clone)]
pub(super) struct ObservedHost {
    pub host: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub hits: u64,
    pub upload: u64,
    pub download: u64,
    pub processes: Vec<String>,
    pub intel: TrafficIntel,
    pub acknowledged: bool,
}

/// 单个笼在当前会话内的流量观测存储（零持久化，有界内存）。
#[derive(Debug, Clone, Default)]
pub(super) struct CageTelemetryStore {
    pub hosts: HashMap<String, ObservedHost>,
    pub acked: HashSet<String>,
    /// `conn_id -> (已累计 upload, 已累计 download)`，用于按连接去重和增量统计流量。
    seen_conns: HashMap<String, (u64, u64)>,
}

impl CageTelemetryStore {
    /// 未确认的未知主机数量（用于 UI 徽标提示）。
    pub(super) fn unacked_unknown_count(&self) -> usize {
        self.hosts.values().filter(|h| h.intel.purpose == Purpose::Unknown && !h.acknowledged).count()
    }
}

/// 前端展示用的单条笼观测主机记录。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiObservedHost {
    pub host: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub hits: u64,
    pub upload: u64,
    pub download: u64,
    pub processes: Vec<String>,
    pub intel: TrafficIntel,
    pub acknowledged: bool,
}

/// 笼内观测按用途聚合的统计计数。
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CageSummary {
    pub total: usize,
    pub core: usize,
    pub telemetry: usize,
    pub error_reporting: usize,
    pub infrastructure: usize,
    pub unknown: usize,
    pub unacked_unknown: usize,
}

/// 单项诚实保护诊断结果。
///
/// `status` 严格区分：
/// * `"ok"` — 已验证生效；
/// * `"warn"` — 存在降级、异常或待核查风险；
/// * `"unverified"` — 尚未验证（例如未连接或未完成首测）；
/// * `"unknown"` — 本地无法验证（例如网页内部指纹与平台服务端风控）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CageDiagItem {
    pub check: String,
    pub status: String,
    pub detail_code: String,
    pub params: HashMap<String, String>,
}

/// 单个笼的流量情报、诚实诊断与只读隐私参考报告。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CageTelemetryReport {
    pub cage_id: String,
    pub preset: Option<String>,
    pub generated_at: u64,
    pub summary: CageSummary,
    pub hosts: Vec<UiObservedHost>,
    pub diagnostics: Vec<CageDiagItem>,
    pub privacy_guide: Vec<PrivacyGuideItem>,
    /// 可直接复制/存档的脱敏 JSON 诊断摘要（不含任何密钥、订阅 URL 或本机路径）。
    pub redacted_report: serde_json::Value,
}

/// 将 Clash API 返回的实时连接批量归并到各笼的内存观测表里。
///
/// 返回 `true` 表示主机数或未确认未知连接数发生了 UI 可见的变化。
pub(super) fn ingest_connections(
    stores: &mut HashMap<String, CageTelemetryStore>,
    conns: &[Connection],
    now: u64,
) -> bool {
    let active_ids: HashSet<&str> = conns.iter().filter(|c| !c.id.is_empty()).map(|c| c.id.as_str()).collect();
    let mut visible_change = false;
    for c in conns {
        let Some(cage_id) = intel::cage_from_chains(&c.chains) else {
            continue;
        };
        let host = intel::normalize_host(c.host());
        if host.is_empty() {
            continue;
        }
        let store = stores.entry(cage_id).or_default();
        let (is_new_conn, delta_up, delta_down) = if c.id.is_empty() {
            (true, c.upload, c.download)
        } else if let Some((prev_up, prev_down)) = store.seen_conns.get_mut(&c.id) {
            let du = c.upload.saturating_sub(*prev_up);
            let dd = c.download.saturating_sub(*prev_down);
            *prev_up = c.upload;
            *prev_down = c.download;
            (false, du, dd)
        } else {
            if store.seen_conns.len() >= MAX_SEEN_CONNS {
                // 优先只清理已断开的历史连接 ID，避免正在活跃的连接在下次轮询被重复累计流量和命中次数。
                store.seen_conns.retain(|id, _| active_ids.contains(id.as_str()));
                if store.seen_conns.len() >= MAX_SEEN_CONNS {
                    store.seen_conns.clear();
                }
            }
            store.seen_conns.insert(c.id.clone(), (c.upload, c.download));
            (true, c.upload, c.download)
        };
        let proc_name = c.metadata.process_path.rsplit(['\\', '/']).next().unwrap_or_default().trim().to_string();
        if let Some(entry) = store.hosts.get_mut(&host) {
            entry.last_seen = entry.last_seen.max(now);
            if is_new_conn {
                entry.hits = entry.hits.saturating_add(1);
            }
            entry.upload = entry.upload.saturating_add(delta_up);
            entry.download = entry.download.saturating_add(delta_down);
            if !proc_name.is_empty()
                && entry.processes.len() < MAX_HOST_PROCESSES
                && !entry.processes.iter().any(|p| p.eq_ignore_ascii_case(&proc_name))
            {
                entry.processes.push(proc_name);
            }
        } else {
            if store.hosts.len() >= MAX_OBSERVED_HOSTS {
                if let Some(oldest) = store.hosts.iter().min_by_key(|(_, h)| h.last_seen).map(|(k, _)| k.clone()) {
                    store.hosts.remove(&oldest);
                }
            }
            let classified = intel::classify(&host);
            let acknowledged = store.acked.contains(&host);
            let mut processes = Vec::new();
            if !proc_name.is_empty() {
                processes.push(proc_name);
            }
            store.hosts.insert(
                host.clone(),
                ObservedHost {
                    host,
                    first_seen: now,
                    last_seen: now,
                    hits: 1,
                    upload: delta_up,
                    download: delta_down,
                    processes,
                    intel: classified,
                    acknowledged,
                },
            );
            visible_change = true;
        }
    }
    visible_change
}

/// 构建单个笼的诚实诊断项：严格区分「已验证」「异常/降级」「尚未验证」「无法判断」。
pub(super) fn build_diagnostics(
    cage: &Cage,
    rt: Option<&CageRuntime>,
    connected: bool,
    wfp_protected: bool,
    summary: &CageSummary,
) -> Vec<CageDiagItem> {
    let mut items = Vec::with_capacity(5);
    let state = rt.map(|r| r.state.as_str()).filter(|s| !s.is_empty()).unwrap_or(STATE_BLOCKED);
    let reason = rt.map(|r| r.reason_code.as_str()).unwrap_or(REASON_NONE);

    // 1. 出口 IP 钉定与漂移保护
    let mut exit_params = HashMap::new();
    if let Some(ip) = cage.pinned_ip {
        exit_params.insert("pinned".into(), ip.to_string());
    }
    if let Some(ip) = rt.and_then(|r| r.exit_ip.as_ref()) {
        exit_params.insert("ip".into(), ip.clone());
    }
    let (exit_status, exit_detail) = if !cage.enabled {
        ("unverified", "cages.diag.exitDisabled")
    } else if !connected {
        ("unverified", "cages.diag.exitNotConnected")
    } else if state == STATE_OPEN {
        ("ok", "cages.diag.exitPinnedOk")
    } else if state == STATE_TRIPPED && reason == REASON_DRIFT {
        ("warn", "cages.diag.exitDrifted")
    } else if state == STATE_TRIPPED {
        ("warn", "cages.diag.exitUnreachable")
    } else if state == STATE_UNAVAILABLE {
        ("warn", "cages.diag.exitUnavailable")
    } else {
        ("unverified", "cages.diag.exitWaitingProbe")
    };
    items.push(CageDiagItem {
        check: "exitPin".into(),
        status: exit_status.into(),
        detail_code: exit_detail.into(),
        params: exit_params,
    });

    // 2. 进程级绑定边界
    let (bind_status, bind_detail) = if !cage.process_bound {
        ("warn", "cages.diag.bindOff")
    } else if !cfg!(windows) {
        ("unverified", "cages.diag.bindWindowsOnly")
    } else if connected && wfp_protected {
        ("ok", "cages.diag.bindActive")
    } else {
        ("unverified", "cages.diag.bindWaiting")
    };
    items.push(CageDiagItem {
        check: "processBinding".into(),
        status: bind_status.into(),
        detail_code: bind_detail.into(),
        params: HashMap::new(),
    });

    // 3. 防泄漏规则（IPv6/QUIC 拦截 + 笼 DNS + 出生即封闭 + WFP 断网保护）
    let (leak_status, leak_detail) = if !connected {
        ("unverified", "cages.diag.leakNotConnected")
    } else if wfp_protected {
        ("ok", "cages.diag.leakActive")
    } else {
        ("warn", "cages.diag.leakNoWfp")
    };
    items.push(CageDiagItem {
        check: "leakGuard".into(),
        status: leak_status.into(),
        detail_code: leak_detail.into(),
        params: HashMap::new(),
    });

    // 4. 未知连接发现
    let mut unk_params = HashMap::new();
    unk_params.insert("n".into(), summary.unacked_unknown.to_string());
    unk_params.insert("total".into(), summary.total.to_string());
    let (unk_status, unk_detail) = if summary.unacked_unknown > 0 {
        ("warn", "cages.diag.unknownFound")
    } else if summary.total > 0 {
        ("ok", "cages.diag.unknownClean")
    } else {
        ("unverified", "cages.diag.unknownNone")
    };
    items.push(CageDiagItem {
        check: "unknownTraffic".into(),
        status: unk_status.into(),
        detail_code: unk_detail.into(),
        params: unk_params,
    });

    // 5. 浏览器指纹与平台风控（诚实标注本地无法验证，绝不虚假宣称已生效）
    items.push(CageDiagItem {
        check: "clientFingerprint".into(),
        status: "unknown".into(),
        detail_code: "cages.diag.fingerprintUnknown".into(),
        params: HashMap::new(),
    });

    items
}

/// 生成单个笼的实时流量情报与诚实诊断报告（不含任何密钥、订阅链接或本机路径）。
pub(super) fn telemetry(me: &Ctl, id: &str) -> Result<CageTelemetryReport, String> {
    if !cage::valid_id(id) {
        return Err("隔离环境编号无效".into());
    }
    // 锁外拉取一次最新活跃连接，保证打开面板即可看到最新观测与未知连接发现。
    let clash = me.lock().clash.clone();
    let live_conns = clash.and_then(|c| c.connections().ok());
    let now = now_s();
    let (report, changed) = {
        let mut g = me.lock();
        let changed = live_conns.as_deref().is_some_and(|list| ingest_connections(&mut g.cage_telemetry, list, now));
        let cage = g.settings.cages.iter().find(|c| c.id == id).cloned().ok_or("找不到此隔离环境")?;
        let rt = g.cage_runtime.get(id).cloned();
        let connected = matches!(g.conn.as_str(), "on" | "down");
        let tun_active = g.applied.as_ref().map_or(g.settings.traffic.mode.tun(), |t| t.mode.tun());
        let wfp_protected = connected && g.service == "ok" && !g.protection_lost && tun_active;
        let port = g.settings.cage_ports.get(id).copied();

        let mut hosts: Vec<UiObservedHost> = g
            .cage_telemetry
            .get(id)
            .map(|s| {
                s.hosts
                    .values()
                    .map(|h| UiObservedHost {
                        host: h.host.clone(),
                        first_seen: h.first_seen,
                        last_seen: h.last_seen,
                        hits: h.hits,
                        upload: h.upload,
                        download: h.download,
                        processes: h.processes.clone(),
                        intel: h.intel.clone(),
                        acknowledged: h.acknowledged,
                    })
                    .collect()
            })
            .unwrap_or_default();
        // 未确认的未知主机排最前，其次按最近出现时间倒序、主机名升序稳定排序。
        hosts.sort_by(|a, b| {
            let a_prio = a.intel.purpose == Purpose::Unknown && !a.acknowledged;
            let b_prio = b.intel.purpose == Purpose::Unknown && !b.acknowledged;
            b_prio.cmp(&a_prio).then_with(|| b.last_seen.cmp(&a.last_seen)).then_with(|| a.host.cmp(&b.host))
        });

        let mut summary = CageSummary { total: hosts.len(), ..Default::default() };
        for h in &hosts {
            match h.intel.purpose {
                Purpose::Core => summary.core += 1,
                Purpose::Telemetry => summary.telemetry += 1,
                Purpose::ErrorReporting => summary.error_reporting += 1,
                Purpose::Infrastructure => summary.infrastructure += 1,
                Purpose::Unknown => {
                    summary.unknown += 1;
                    if !h.acknowledged {
                        summary.unacked_unknown += 1;
                    }
                }
            }
        }

        let diagnostics = build_diagnostics(&cage, rt.as_ref(), connected, wfp_protected, &summary);
        let privacy_guide = intel::preset_privacy_guide(cage.preset.as_deref());
        let redacted_report = serde_json::json!({
            "schema": "ofvpn-cage-diagnostics-v1",
            "generatedAt": now,
            "cage": {
                "id": cage.id,
                "preset": cage.preset,
                "enabled": cage.enabled,
                "processBound": cage.process_bound,
                "port": port,
                "state": rt.as_ref().map(|r| r.state.as_str()).filter(|s| !s.is_empty()).unwrap_or(STATE_BLOCKED),
                "reasonCode": rt.as_ref().map(|r| r.reason_code.as_str()).unwrap_or(REASON_NONE),
                "pinnedIp": cage.pinned_ip.map(|ip| ip.to_string()),
                "measuredExitIp": rt.as_ref().and_then(|r| r.exit_ip.clone()),
            },
            "protection": {
                "connected": connected,
                "wfpProtected": wfp_protected,
            },
            "summary": summary,
            "diagnostics": diagnostics.iter().map(|d| serde_json::json!({
                "check": d.check,
                "status": d.status,
                "detailCode": d.detail_code,
            })).collect::<Vec<_>>(),
            "observedHosts": hosts.iter().map(|h| serde_json::json!({
                "host": h.host,
                "vendor": h.intel.vendor,
                "purpose": h.intel.purpose,
                "confidence": h.intel.confidence,
                "mixedUse": h.intel.mixed_use,
                "basisCode": h.intel.basis_code,
                "acknowledged": h.acknowledged,
                "hits": h.hits,
                "upload": h.upload,
                "download": h.download,
            })).collect::<Vec<_>>(),
        });

        (
            CageTelemetryReport {
                cage_id: cage.id,
                preset: cage.preset,
                generated_at: now,
                summary,
                hosts,
                diagnostics,
                privacy_guide,
                redacted_report,
            },
            changed,
        )
    };
    if changed {
        me.emit();
    }
    Ok(report)
}

/// 将某笼观测到的未知主机在本次会话内标记为「已知」。
pub(super) fn ack_host(me: &Ctl, id: &str, raw_host: &str) -> Result<(), String> {
    if !cage::valid_id(id) {
        return Err("隔离环境编号无效".into());
    }
    let host = intel::normalize_host(raw_host);
    if host.is_empty() {
        return Err("主机名不能为空".into());
    }
    let changed = {
        let mut g = me.lock();
        if !g.settings.cages.iter().any(|c| c.id == id) {
            return Err("找不到此隔离环境".into());
        }
        let store = g.cage_telemetry.entry(id.to_owned()).or_default();
        let inserted = store.acked.insert(host.clone());
        let updated = store.hosts.get_mut(&host).is_some_and(|h| {
            let prev = h.acknowledged;
            h.acknowledged = true;
            !prev
        });
        inserted || updated
    };
    if changed {
        me.emit();
    }
    Ok(())
}

/// 清空某笼本次会话内的全部内存观测记录。
pub(super) fn clear_telemetry(me: &Ctl, id: &str) -> Result<(), String> {
    if !cage::valid_id(id) {
        return Err("隔离环境编号无效".into());
    }
    let changed = {
        let mut g = me.lock();
        if !g.settings.cages.iter().any(|c| c.id == id) {
            return Err("找不到此隔离环境".into());
        }
        g.cage_telemetry.remove(id).is_some()
    };
    if changed {
        me.emit();
    }
    Ok(())
}

pub(super) struct Assigned {
    pub instances: Vec<CageInstance>,
    pub probe_port: u16,
}

/// 为每个启用的笼分配 loopback 端口（`taken` = 已被 clash_api / mixed 占用的端口）。
/// 已分配过的端口原样复用：热重载时旧内核还占着它，换端口会让已经启动的浏览器全部断链。
pub(super) fn assign(settings: &Settings, taken: &[u16]) -> Result<Option<Assigned>, String> {
    let enabled: Vec<&Cage> = settings.cages.iter().filter(|c| c.enabled).collect();
    if enabled.is_empty() && !settings.ai_guard.enabled {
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
            (g.settings.cages.clone(), g.applied_probe_port.or(g.settings.cage_probe_port))
        };
        let Some(probe_port) = probe_port else { continue };
        for cage in cages.iter().filter(|c| c.enabled) {
            check_one(me, gen, &clash, cage, probe_port);
        }
        // 顺带在锁外采样一次活跃连接，持续更新各笼的未知连接发现与流量统计。
        if let Ok(conns) = clash.connections() {
            let now = now_s();
            let changed = {
                let mut g = me.lock();
                if g.gen != gen {
                    return;
                }
                ingest_connections(&mut g.cage_telemetry, &conns, now)
            };
            if changed {
                me.emit();
            }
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
    let ip_opt = {
        let _probe_guard = me.cage_probe_ops.lock().unwrap_or_else(|p| p.into_inner());
        if let Err(e) = clash.select(cage::TAG_PROBE, &egress) {
            log::warn!("cage {}: probe selector not selectable: {e}", cage.id);
            return record(me, gen, &cage.id, runtime(STATE_UNAVAILABLE, REASON_PROBE_UNAVAILABLE, None, None));
        }
        // 探活要花几秒：期间用户可能停用了笼、换了出口或点了重新钉定，那这一轮的结论就作废。
        probe_ip(probe_port)
    };
    let Some(ip) = ip_opt else {
        if let Some(cage) = current(me, gen, cage) {
            trip(me, gen, clash, &cage, &egress, None, REASON_UNREACHABLE);
        }
        return;
    };
    let Some(cage) = current(me, gen, cage) else { return };
    match cage.pinned_ip.map(|p| p.to_string()) {
        None => {
            // 首次通过：把实测出口钉成唯一允许的出口，然后再开门。
            if !pin(me, gen, &cage.id, &cage.egress, &ip) {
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
            return record(
                me,
                gen,
                &cage.id,
                runtime(STATE_UNAVAILABLE, REASON_OPEN_FAILED, None, Some(egress.into())),
            );
        }
    }
    record(me, gen, &cage.id, runtime(STATE_OPEN, REASON_NONE, Some(ip.to_owned()), Some(egress.to_owned())));
}

fn trip(me: &Ctl, gen: u64, clash: &ClashClient, cage: &Cage, egress: &str, ip: Option<String>, reason: &str) {
    seal(me, clash, &cage.id);
    record(me, gen, &cage.id, runtime(STATE_TRIPPED, reason, ip, Some(egress.to_owned())));
}

/// 通过 Clash API 选择性切断满足条件的存量连接（绝不调用 `close_all()` 误伤其他正常隧道流量）。
pub(super) fn close_connections_where(
    backend: &dyn super::CoreBackend,
    clash: &ClashClient,
    pred: impl Fn(&Connection) -> bool,
) -> usize {
    let Ok(connections) = backend.list_connections(clash) else {
        return 0;
    };
    let mut closed = 0;
    for c in connections.iter().filter(|c| pred(c)) {
        if backend.close_connection(clash, &c.id).is_ok() {
            closed += 1;
        }
    }
    closed
}

/// 把一个笼切回 `cage-block` 并切断它自己的存量连接。
fn seal(me: &Ctl, clash: &ClashClient, id: &str) {
    let out_tag = cage::outbound_tag(id);
    if let Err(e) = clash.select(&out_tag, cage::TAG_BLOCK) {
        log::warn!("cage {id}: could not close: {e}");
    }
    // 只切断这个笼自己的连接；`close_all()` 会连用户正常隧道里的连接一起打断。
    close_connections_where(&*me.backend, clash, |c| c.chains.iter().any(|t| t == &out_tag));
}

/// 用户改了出口或清掉钉定值：不等下一轮探活，立刻把这个笼封死并回到「等待探活」。
pub(super) fn reseal(me: &Ctl, clash: &ClashClient, id: &str) {
    seal(me, clash, id);
    let gen = me.lock().gen;
    record(me, gen, id, runtime(STATE_BLOCKED, REASON_NONE, None, None));
}

/// 记录首次实测到的出口 IP。返回 false = 纪元已变、笼配置已并发变更或这个 IP 读不出来，调用方应停止开门。
pub(super) fn pin(me: &Ctl, gen: u64, id: &str, expected_egress: &cage::CageEgress, ip: &str) -> bool {
    let Ok(addr) = ip.parse::<IpAddr>() else { return false };
    let saved = {
        let mut g = me.lock();
        if g.gen != gen {
            return false;
        }
        match g.settings.cages.iter_mut().find(|c| c.id == id) {
            Some(c) if c.enabled && c.egress == *expected_egress && c.pinned_ip.is_none() => {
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
    saved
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
pub(super) fn probe_ip(port: u16) -> Option<String> {
    use std::io::Read;
    let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}")).ok()?;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).redirects(0).proxy(proxy).build();
    let response = agent.get(PROBE_URL).call().ok()?;
    if response.status() != 200 {
        return None;
    }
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
    if !cage::valid_id(id) {
        return Err("隔离环境编号无效".into());
    }
    let (port, connected, bound) = {
        let g = me.lock();
        let cage = g.settings.cages.iter().find(|c| c.id == id && c.enabled).ok_or("此隔离环境不存在或未启用")?;
        let port = g
            .settings
            .cage_ports
            .get(id)
            .copied()
            .filter(|p| *p >= ofvpn_core::traffic::MIN_PROXY_PORT)
            .ok_or("尚未给此环境分配代理端口，请先连接")?;
        (port, matches!(g.conn.as_str(), "on" | "down"), cage.process_bound)
    };
    if !connected {
        return Err("ofVPN 尚未连接，专用代理端口没有监听".into());
    }
    if spec["kind"].as_str() != Some("browser") {
        return Err("只支持从隔离环境启动浏览器".into());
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
        std::fs::create_dir_all(&profile_dir).map_err(|e| format!("无法准备隔离环境的配置目录：{e}"))?;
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
    !system_roots.iter().any(|root| {
        let prefix = norm(root);
        !prefix.is_empty() && (prog == prefix || prog.starts_with(&format!("{prefix}\\")))
    })
}

/// 只放行干净的 https 地址：不接受控制字符、非 https 协议或没有主机名的值。
fn https_url(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    (parsed.scheme() == "https" && parsed.host_str().is_some()).then(|| parsed.as_str().to_owned())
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
    use super::*;
    use ofvpn_core::clash::Metadata;
    use std::path::Path;

    fn mk_conn(id: &str, host: &str, chain: &str, up: u64, down: u64) -> Connection {
        Connection {
            id: id.into(),
            upload: up,
            download: down,
            chains: vec!["LosAngeles-REALITY".into(), chain.into()],
            metadata: Metadata {
                host: host.into(),
                process_path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn https_url_normalizes_whitespace_and_rejects_control_or_non_https() {
        assert_eq!(https_url("  https://example.com/path "), Some("https://example.com/path".into()));
        assert_eq!(https_url("http://example.com"), None);
        assert_eq!(https_url("https://example.com/\n--flag"), None);
        assert_eq!(https_url("--evil-flag"), None);
    }

    #[test]
    fn system_program_files_browsers_do_not_require_dacl_write() {
        let roots = [r"C:\Program Files", r"C:\Program Files (x86)\"];
        assert!(!needs_browser_dir_grant(Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), &roots,));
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
        assert!(needs_browser_dir_grant(Path::new(r"C:\Program Files Extra\Chrome\chrome.exe"), &roots,));
    }

    #[test]
    fn ingest_deduplicates_connections_accumulates_bytes_and_caps_memory() {
        let mut stores = HashMap::new();
        let batch1 = vec![
            mk_conn("c1", "api.anthropic.com", "cage-out-claude", 100, 400),
            mk_conn("c2", "mystery.plugin.invalid", "cage-out-claude", 50, 20),
            // 非笼连接必须被忽略
            mk_conn("c3", "example.com", "proxy", 999, 999),
        ];
        assert!(ingest_connections(&mut stores, &batch1, 1000));
        let st = stores.get("claude").expect("claude telemetry store");
        assert_eq!(st.hosts.len(), 2);
        assert_eq!(st.unacked_unknown_count(), 1);
        assert_eq!(st.hosts["api.anthropic.com"].hits, 1);
        assert_eq!(st.hosts["api.anthropic.com"].upload, 100);
        assert_eq!(st.hosts["api.anthropic.com"].processes, vec!["chrome.exe"]);

        // 同一连接 c1 持续增长流量：hits 不重复累加，仅增量追加字节数
        let batch2 = vec![mk_conn("c1", "api.anthropic.com", "cage-out-claude", 260, 1000)];
        assert!(!ingest_connections(&mut stores, &batch2, 1020));
        let st = &stores["claude"];
        assert_eq!(st.hosts["api.anthropic.com"].hits, 1);
        assert_eq!(st.hosts["api.anthropic.com"].upload, 260);
        assert_eq!(st.hosts["api.anthropic.com"].download, 1000);

        // 超过 MAX_OBSERVED_HOSTS 时必须淘汰最久未见的条目，保持内存有界
        let flood: Vec<Connection> = (0..(MAX_OBSERVED_HOSTS + 10))
            .map(|i| mk_conn(&format!("f-{i}"), &format!("h{i}.example.invalid"), "cage-out-claude", 1, 1))
            .collect();
        assert!(ingest_connections(&mut stores, &flood, 2000));
        assert!(stores["claude"].hosts.len() <= MAX_OBSERVED_HOSTS);
    }

    #[test]
    fn honest_diagnostics_distinguish_ok_warn_unverified_and_unknown() {
        let cage = Cage {
            sync_id: None,
            id: "claude".into(),
            preset: Some("claude".into()),
            enabled: true,
            egress: cage::CageEgress::IspExit,
            pinned_ip: Some("203.0.113.42".parse().unwrap()),
            process_bound: true,
        };
        let rt_open = CageRuntime {
            state: STATE_OPEN.into(),
            reason_code: REASON_NONE.into(),
            exit_ip: Some("203.0.113.42".into()),
            egress: Some("isp-exit".into()),
            checked_at: Some(100),
        };
        let summary_warn = CageSummary { total: 2, core: 1, unknown: 1, unacked_unknown: 1, ..Default::default() };
        let diags = build_diagnostics(&cage, Some(&rt_open), true, true, &summary_warn);
        let status_of = |k: &str| diags.iter().find(|d| d.check == k).unwrap().status.as_str();
        assert_eq!(status_of("exitPin"), "ok");
        assert_eq!(status_of("leakGuard"), "ok");
        assert_eq!(status_of("unknownTraffic"), "warn");
        // 指纹/风控必须诚实标 unknown，绝不谎报 ok
        assert_eq!(status_of("clientFingerprint"), "unknown");

        // 未连接且关闭进程绑定：出口与防泄漏为 unverified，进程绑定诚实标 warn
        let unbound = Cage { process_bound: false, ..cage };
        let diags_off = build_diagnostics(&unbound, None, false, false, &CageSummary::default());
        let status_off = |k: &str| diags_off.iter().find(|d| d.check == k).unwrap().status.as_str();
        assert_eq!(status_off("exitPin"), "unverified");
        assert_eq!(status_off("processBinding"), "warn");
        assert_eq!(status_off("leakGuard"), "unverified");
        assert_eq!(status_off("unknownTraffic"), "unverified");
        assert_eq!(status_off("clientFingerprint"), "unknown");
    }

    #[test]
    fn ingest_connections_prunes_closed_ids_without_double_counting_active_conns() {
        let mut stores = HashMap::new();
        let active = mk_conn("active-1", "api.anthropic.com", "cage-out-claude", 500, 1500);
        assert!(ingest_connections(&mut stores, &[active], 1000));

        // 塞满已断开的历史连接 ID，再把 active-1 与一个新连接一起送入，active-1 绝不能被清掉重算
        let st = stores.get_mut("claude").unwrap();
        for i in 0..MAX_SEEN_CONNS {
            st.seen_conns.insert(format!("closed-{i}"), (10, 20));
        }
        let batch = vec![
            mk_conn("active-1", "api.anthropic.com", "cage-out-claude", 600, 1700),
            mk_conn("new-1", "api.anthropic.com", "cage-out-claude", 50, 100),
        ];
        assert!(!ingest_connections(&mut stores, &batch, 1010));
        let host = &stores["claude"].hosts["api.anthropic.com"];
        assert_eq!(host.hits, 2, "active-1 must not be counted twice when closed IDs are pruned");
        assert_eq!(host.upload, 650);
        assert_eq!(host.download, 1800);
        assert!(stores["claude"].seen_conns.contains_key("active-1"));
        assert!(stores["claude"].seen_conns.contains_key("new-1"));
        assert!(stores["claude"].seen_conns.len() <= 2);
    }

    #[test]
    fn needs_browser_dir_grant_ignores_degenerate_root_only_entries() {
        let local = Path::new(r"C:\Users\alice\AppData\Local\Google\Chrome\Application\chrome.exe");
        assert!(needs_browser_dir_grant(local, &["/", "\\", ""]));
        let sys = Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
        assert!(!needs_browser_dir_grant(sys, &[r"C:\Program Files"]));
    }
}
