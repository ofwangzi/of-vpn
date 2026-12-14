//! 出口检查、持久化钉定和连接回收。出口异常时必须核对阻断结果。
//! 网络调用不持有 Inner。独立的探活锁覆盖共享选择器，提交锁只覆盖开关和落盘。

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

/// 一轮探活结束后的等待时间。多环境串行执行，实际间隔还包括所有探针耗时。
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
/// No new launches or checks while controller and service acknowledgements are pending.
pub(super) const STATE_CLOSING: &str = "closing";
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
                // 防止长会话连接 ID 集合无限膨胀；清理后仅影响极旧已断连接的去重键。
                store.seen_conns.clear();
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
        ("unverified", "cages.diag.bindActive")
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
        ("unverified", "cages.diag.leakActive")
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
    // 锁外拉取一次最新活跃连接，保证打开面板即可看到最新观测与未知连接发现；
    // 同时记录当前连接纪元，防止锁外等待期间断开连接后把旧连接污染回空白会话。
    let (clash, gen, revision) = {
        let g = me.lock();
        (g.clash.clone(), g.gen, g.cage_revision)
    };
    let live_conns = clash.and_then(|c| c.connections().ok());
    let now = now_s();
    let (report, changed) = {
        let mut g = me.lock();
        let changed = if g.gen == gen && g.cage_revision == revision && matches!(g.conn.as_str(), "on" | "down") {
            live_conns.as_deref().is_some_and(|list| ingest_connections(&mut g.cage_telemetry, list, now))
        } else {
            false
        };
        let cage = g.settings.cages.iter().find(|c| c.id == id).cloned().ok_or("找不到该隔离环境")?;
        let rt = g.cage_runtime.get(id).filter(|r| r.state != STATE_OPEN || live(&g, &cage)).cloned();
        let connected = g.conn == "on" && !g.protection_lost;
        let tun_active = g.applied.as_ref().map_or(g.settings.traffic.mode.tun(), |t| t.mode.tun());
        let wfp_protected = connected && g.service == "ok" && !g.protection_lost && tun_active;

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
            "schema": "ofvpn-cage-diagnostics-v2",
            "generatedAt": now,
            "cage": {
                "mode": cage.mode,
                "enabled": cage.enabled,
                "processBound": cage.process_bound,
                "state": rt.as_ref().map(|r| r.state.as_str()).filter(|s| !s.is_empty()).unwrap_or(STATE_BLOCKED),
                "reasonCode": rt.as_ref().map(|r| r.reason_code.as_str()).unwrap_or(REASON_NONE),
                "hasPin": cage.pinned_ip.is_some(),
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
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || run(&worker, gen, clash))).is_err() {
            let mut g = me.lock();
            if g.gen == gen {
                invalidate(&mut g, true);
                drop(g);
                schedule_reseal(&me);
                me.emit();
            }
        }
    });
}

use ofvpn_core::ipc::{CagePhase, CoreSession, CoreStatus, Request, Response, CAGE_LEASE_SECS, CAGE_PROTOCOL};

/// An adopted controller has no trustworthy local listener map. Rebuild whenever either
/// side has cages, including a disabled/deleted last desktop binding still held by the service.
pub(super) fn adoption_requires_refresh(settings: &Settings, status: &CoreStatus) -> bool {
    status.cage_protocol != CAGE_PROTOCOL
        || !status.cage_ids.is_empty()
        || !status.desktop_ids.is_empty()
        || settings.cages.iter().any(|c| c.enabled)
}

pub(super) fn policy_changed(old: &[Cage], new: &[Cage]) -> bool {
    let key = |c: &Cage| (c.id.clone(), c.egress.clone(), c.mode, c.app_path.clone(), c.process_bound);
    !old.iter().filter(|c| c.enabled).map(key).eq(new.iter().filter(|c| c.enabled).map(key))
}

pub(super) fn live(g: &super::Inner, cage: &Cage) -> bool {
    cage.enabled
        && g.core_session.is_some()
        && !g.cage_sealing
        && !g.cage_stale
        && !g.protection_lost
        && g.conn == "on"
        && g.cage_runtime.get(&cage.id).is_some_and(|rt| {
            rt.state == STATE_OPEN
                && rt.checked_at.is_some_and(|t| now_s().saturating_sub(t) < CAGE_LEASE_SECS)
                && cage.pinned_ip.is_some()
                && rt.exit_ip.as_deref().and_then(|s| s.parse().ok()) == cage.pinned_ip
        })
}

/// Invalidate before changing the settings. Carry old ids across rapid edits.
pub(super) fn invalidate(g: &mut super::Inner, stale: bool) {
    g.cage_revision = g.cage_revision.wrapping_add(1);
    g.cage_runtime.clear();
    g.cage_kick = false;
    if g.clash.is_none() {
        return;
    }
    g.cage_pending.extend(g.settings.cages.iter().filter(|c| c.enabled).map(|c| c.id.clone()));
    g.cage_sealing = !g.cage_pending.is_empty();
    for id in &g.cage_pending {
        g.cage_runtime.insert(id.clone(), runtime(STATE_CLOSING, REASON_NONE, None, None));
    }
    g.cage_stale |= stale;
}

fn session_is_current(me: &Ctl, session: CoreSession) -> bool {
    matches!(me.backend.call(&Request::Status), Ok(Response::Status(st)) if st.active_session() == Some(session))
}

fn lease_ack(me: &Ctl, id: &str, session: CoreSession, phase: CagePhase) -> Option<bool> {
    let response = me.backend.call(&Request::CageLease { id: id.into(), session, phase }).ok()?;
    Some(matches!(response, Response::CageAck))
}

fn lease(me: &Ctl, id: &str, session: CoreSession, phase: CagePhase) -> bool {
    lease_ack(me, id, session, phase) == Some(true)
}

type Epoch = (u64, u64);

pub(super) fn manual_drift(me: &Ctl, epoch: Epoch, expected: &Cage, ip: String) -> bool {
    let _guard = me.cage_gate.lock().unwrap_or_else(|p| p.into_inner());
    let (next, clash, session) = {
        let mut g = me.lock();
        if !current(&g, epoch, expected) || !live(&g, expected) {
            return false;
        }
        let Some(clash) = g.clash.clone() else { return false };
        g.cage_revision = g.cage_revision.wrapping_add(1);
        g.cage_runtime.remove(&expected.id);
        ((g.gen, g.cage_revision), clash, g.core_session)
    };
    close(me, next, &clash, &expected.id, session, Some(ip), REASON_DRIFT);
    let g = me.lock();
    (g.gen, g.cage_revision) == next
}

pub(super) fn schedule_reseal(me: &Ctl) {
    let (epoch, clash, session) = {
        let g = me.lock();
        if !g.cage_sealing {
            return;
        }
        let Some(clash) = g.clash.clone() else { return };
        ((g.gen, g.cage_revision), clash, g.core_session)
    };
    let me = me.clone();
    std::thread::spawn(move || {
        let _guard = me.cage_gate.lock().unwrap_or_else(|p| p.into_inner());
        let ids = {
            let g = me.lock();
            if (g.gen, g.cage_revision) != epoch || !g.cage_sealing {
                return;
            }
            g.cage_pending.clone()
        };
        for id in ids {
            let g = me.lock();
            if (g.gen, g.cage_revision) != epoch {
                return;
            }
            drop(g);
            close(&me, epoch, &clash, &id, session, None, REASON_NONE);
        }
        let mut g = me.lock();
        if (g.gen, g.cage_revision) != epoch {
            return;
        }
        g.cage_pending.clear();
        g.cage_sealing = false;
        g.cage_kick = true;
        drop(g);
        me.cage_wake.notify_all();
        me.emit();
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
        let (epoch, cages, probe_port) = {
            let g = me.lock();
            if g.gen != gen {
                return;
            }
            if g.cage_sealing || g.cage_stale || g.conn == "connecting" {
                continue;
            }
            ((gen, g.cage_revision), g.settings.cages.clone(), g.cage_listeners.probe)
        };
        let Some(port) = probe_port else { continue };
        for cage in cages.iter().filter(|c| c.enabled) {
            check_one(me, epoch, &clash, cage, port);
        }
        if let Ok(conns) = clash.connections() {
            let mut g = me.lock();
            if (g.gen, g.cage_revision) != epoch {
                continue;
            }
            let changed = ingest_connections(&mut g.cage_telemetry, &conns, now_s());
            drop(g);
            if changed {
                me.emit();
            }
        }
    }
}

fn current(g: &super::Inner, epoch: Epoch, expected: &Cage) -> bool {
    (g.gen, g.cage_revision) == epoch
        && !g.cage_sealing
        && !g.cage_stale
        && expected.enabled
        && g.settings.cages.contains(expected)
}

fn probe(clash: &ClashClient, cage: &Cage, port: u16) -> Result<(String, IpAddr), &'static str> {
    let group = cage::outbound_tag(&cage.id);
    let members = clash.group_members(&group).map_err(|_| REASON_NO_CORE_CAGE)?;
    let egress = match &cage.egress {
        cage::CageEgress::IspExit => ofvpn_core::singbox::TAG_ISP,
        cage::CageEgress::Node(n) => n,
    };
    if members.len() != 2 || !members.iter().any(|m| m == cage::TAG_BLOCK) || !members.iter().any(|m| m == egress) {
        return Err(REASON_NO_EGRESS);
    }
    let selected = || clash.now(cage::TAG_PROBE).ok().flatten().as_deref() == Some(egress);
    if clash.select(cage::TAG_PROBE, egress).is_err() || !selected() {
        return Err(REASON_PROBE_UNAVAILABLE);
    }
    let ip = probe_ip(port).ok_or(REASON_UNREACHABLE)?;
    if !selected() {
        return Err(REASON_PROBE_UNAVAILABLE);
    }
    Ok((egress.to_owned(), ip))
}

fn check_one(me: &Ctl, epoch: Epoch, clash: &ClashClient, cage: &Cage, port: u16) {
    let _probe = me.cage_probe_gate.lock().unwrap_or_else(|p| p.into_inner());
    let (session, retry_seal) = {
        let g = me.lock();
        if !current(&g, epoch, cage) {
            return;
        }
        (g.core_session, g.cage_runtime.get(&cage.id).is_some_and(|r| r.reason_code == "sealUnconfirmed"))
    };
    if retry_seal {
        let _guard = me.cage_gate.lock().unwrap_or_else(|p| p.into_inner());
        if current(&me.lock(), epoch, cage) {
            close(me, epoch, clash, &cage.id, session, None, REASON_NONE);
        }
        return;
    }
    let can_probe = {
        let g = me.lock();
        g.conn == "on" && !g.protection_lost
    } && session.is_some_and(|s| session_is_current(me, s));
    let result = if can_probe { probe(clash, cage, port) } else { Err(REASON_PROBE_UNAVAILABLE) };
    // Never hold the seal gate for the external IP request.
    let _guard = me.cage_gate.lock().unwrap_or_else(|p| p.into_inner());
    if !current(&me.lock(), epoch, cage) {
        return;
    }
    let fail = |reason, ip| close(me, epoch, clash, &cage.id, session, ip, reason);
    let (egress, ip) = match result {
        Ok(v) => v,
        Err(reason) => return fail(reason, None),
    };
    if cage.pinned_ip.is_some_and(|p| p != ip) {
        return fail(REASON_DRIFT, Some(ip.to_string()));
    }
    let Some(session) = session else { return fail(REASON_PROBE_UNAVAILABLE, None) };
    if !session_is_current(me, session) {
        return fail(REASON_PROBE_UNAVAILABLE, None);
    }
    let mut expected = cage.clone();
    if cage.pinned_ip.is_none() {
        if !pin(me, epoch, cage, ip) {
            return fail(REASON_OPEN_FAILED, None);
        }
        expected.pinned_ip = Some(ip);
    }
    let valid = || {
        let g = me.lock();
        current(&g, epoch, &expected) && g.conn == "on" && !g.protection_lost
    };
    let tag = cage::outbound_tag(&cage.id);
    let selected = || clash.now(&tag).ok().flatten().as_deref() == Some(&egress);
    let phase = if cage.mode == cage::CageMode::Cli { CagePhase::CliOpen } else { CagePhase::Open };
    if !valid()
        || !lease(me, &cage.id, session, CagePhase::Opening)
        || (!selected() && clash.select(&tag, &egress).is_err())
        || !selected()
        || !valid()
        || !lease(me, &cage.id, session, phase)
        || !valid()
    {
        return fail(REASON_OPEN_FAILED, None);
    }
    record(me, epoch, &cage.id, runtime(STATE_OPEN, REASON_NONE, Some(ip.to_string()), Some(egress)));
}

fn close(me: &Ctl, epoch: Epoch, clash: &ClashClient, id: &str, session: Option<CoreSession>, ip: Option<String>, reason: &str) {
    // Revoke the UI's live state before waiting for IPC or any controller request. The
    // service revokes its CLI lookup before the potentially slow drain, under the same token.
    record(me, epoch, id, runtime(STATE_CLOSING, reason, ip.clone(), None));
    let closed = session.is_some_and(|session| {
        acknowledge_seal(|phase| lease_ack(me, id, session, phase), || seal(clash, id))
    });
    let (state, reason) = if !closed {
        (STATE_UNAVAILABLE, "sealUnconfirmed")
    } else if reason.is_empty() {
        (STATE_BLOCKED, reason)
    } else {
        (STATE_TRIPPED, reason)
    };
    record(me, epoch, id, runtime(state, reason, ip, None));
}

fn acknowledge_seal(mut update: impl FnMut(CagePhase) -> Option<bool>, drain: impl FnOnce() -> bool) -> bool {
    // An explicit rejection means this generation may no longer own the controller.
    // On a transport outage, still try to shut the captured controller locally.
    if update(CagePhase::Closing) == Some(false) {
        return false;
    }
    let drained = drain();
    let phase = if drained { CagePhase::Closed } else { CagePhase::Unconfirmed };
    update(phase) == Some(true) && drained
}

fn seal(clash: &ClashClient, id: &str) -> bool {
    let tag = cage::outbound_tag(id);
    confirm_seal(
        clash.select(&tag, cage::TAG_BLOCK).is_ok(),
        || clash.cage_connection_ids(&tag).ok(),
        |id| clash.close_connection(id).is_ok(),
        || clash.now(&tag).ok().flatten().as_deref() == Some(cage::TAG_BLOCK),
    )
}

fn confirm_seal(
    selected: bool,
    mut active_ids: impl FnMut() -> Option<Vec<String>>,
    mut cut: impl FnMut(&str) -> bool,
    blocked: impl FnOnce() -> bool,
) -> bool {
    let Some(ids) = active_ids() else { return false };
    let mut closed = true;
    for id in ids {
        closed &= !id.is_empty() && cut(&id);
    }
    selected && closed && blocked() && active_ids().is_some_and(|v| v.is_empty())
}

fn pin(me: &Ctl, epoch: Epoch, expected: &Cage, ip: IpAddr) -> bool {
    let result = {
        let _data = me.data_ops.lock().unwrap_or_else(|p| p.into_inner());
        let _write = me.settings_io.lock().unwrap_or_else(|p| p.into_inner());
        let mut g = me.lock();
        if !current(&g, epoch, expected) {
            return false;
        }
        let mut settings = g.settings.clone();
        let Some(c) = settings.cages.iter_mut().find(|c| c.id == expected.id) else { return false };
        c.pinned_ip = Some(ip);
        // Commit the pin once, instead of hoping a second write can undo a cancelled first one.
        me.write_settings(&settings).map(|()| g.settings = settings)
    };
    if let Err(e) = result {
        me.toast(&e.msg, None, "warn");
        return false;
    }
    true
}

fn runtime(state: &str, reason_code: &str, exit_ip: Option<String>, egress: Option<String>) -> CageRuntime {
    CageRuntime { state: state.into(), reason_code: reason_code.into(), exit_ip, egress, checked_at: Some(now_s()) }
}

fn record(me: &Ctl, epoch: Epoch, id: &str, next: CageRuntime) {
    let changed = {
        let mut g = me.lock();
        if (g.gen, g.cage_revision) != epoch {
            return;
        }
        let changed = g.cage_runtime.get(id).is_none_or(|cur| {
            cur.checked_at != next.checked_at
                || cur.state != next.state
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
fn probe_ip(port: u16) -> Option<IpAddr> {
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
    ip.parse::<IpAddr>().ok()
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
    let (port, connected, cage) = {
        let g = me.lock();
        let cage =
            g.settings.cages.iter().find(|c| c.id == id && c.enabled).cloned().ok_or("此隔离环境不存在或未启用")?;
        let port = g.cage_listeners.ports.get(id).copied().ok_or("尚未给此环境分配代理端口，请先连接")?;
        (port, live(&g, &cage) && cage.mode == cage::CageMode::Browser, cage)
    };
    let bound = cage.process_bound && cage.mode == cage::CageMode::Browser;
    if !connected {
        return Err("请先选择已验证出口的浏览器环境".into());
    }
    if spec["kind"].as_str() != Some("browser") {
        return Err("只支持从隔离环境启动浏览器".into());
    }
    let browser = spec["browser"].as_str().unwrap_or("chrome");
    let program = browser_exe(browser)?;
    let profile_dir = browser_profile_dir(&me.paths.config_dir, id, browser);
    let url = spec["url"].as_str().and_then(https_url);
    let args = browser_args(port, &profile_dir, url);
    let env: Vec<(String, String)> = Vec::new();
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
        crate::appcontainer::spawn(&container, &program, &args, &env)?;
    } else {
        let mut cmd = std::process::Command::new(&program);
        cmd.args(&args);
        for (k, v) in &env {
            cmd.env(k, v);
        }
        cmd.spawn().map_err(|e| format!("启动失败：{e}"))?;
    }
    Ok(Launched { program: program.to_string_lossy().into_owned(), args, env, port })
}

/// 按 `(cage id, browser)` 隔离浏览器配置目录，避免同一隔离环境下同时/交替使用
/// Chrome 与 Edge 时共享 `user-data-dir` 导致锁冲突或配置损坏。
fn browser_profile_dir(config_dir: &std::path::Path, id: &str, browser: &str) -> std::path::PathBuf {
    config_dir.join("cage-profiles").join(id).join(browser)
}

/// 保留浏览器自己的沙箱、系统时区和默认语言。
fn browser_args(port: u16, profile_dir: &std::path::Path, url: Option<String>) -> Vec<String> {
    let mut args: Vec<String> = vec![
        // 只走笼：DNS 交给代理（本地一律 NOTFOUND，保留 loopback），WebRTC 不允许绕过代理的 UDP。
        format!("--proxy-server=socks5://127.0.0.1:{port}"),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--disable-quic".into(),
        format!("--user-data-dir={}", profile_dir.display()),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-background-networking".into(),
    ];
    if let Some(u) = url {
        args.push(u);
    }
    args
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
    fn cage_v3_seal_requires_both_drain_and_service_ack() {
        let mut phases = Vec::new();
        assert!(acknowledge_seal(|phase| { phases.push(phase); Some(true) }, || true));
        assert_eq!(phases, [CagePhase::Closing, CagePhase::Closed]);
        assert!(!acknowledge_seal(|phase| (phase == CagePhase::Closing).then_some(true), || true));
        assert!(!acknowledge_seal(|_| Some(true), || false));
        assert!(!acknowledge_seal(|_| Some(false), || panic!("stale session")));
        let mut attempted = false;
        assert!(!acknowledge_seal(|_| None, || { attempted = true; true }));
        assert!(attempted);
    }

    #[test]
    fn cage_seal_requires_readback_and_drain_and_never_closes_an_empty_id() {
        let verify = |selected, blocked, delete_ok, remaining: Option<Vec<String>>| {
            let mut snapshots = [Some(vec!["own".into()]), remaining].into_iter();
            confirm_seal(selected, || snapshots.next().flatten(), |id| id == "own" && delete_ok, || blocked)
        };
        assert!(verify(true, true, true, Some(vec![])));
        assert!(!verify(false, true, true, Some(vec![])));
        assert!(!verify(true, false, true, Some(vec![])));
        assert!(!verify(true, true, false, Some(vec![])));
        assert!(!verify(true, true, true, None));
        assert!(!verify(true, true, true, Some(vec!["new".into()])));
        assert!(!confirm_seal(true, || Some(vec![String::new()]), |_| panic!("empty id"), || true));
    }

    #[test]
    fn cage_epoch_invalidates_identical_recreated_cages_and_changed_bindings() {
        let mut g = super::super::Inner::default();
        let cage = Cage { id: "test".into(), enabled: true, ..Default::default() };
        g.settings.cages.push(cage.clone());
        let epoch = (g.gen, g.cage_revision);
        assert!(current(&g, epoch, &cage));
        invalidate(&mut g, false);
        assert!(!current(&g, epoch, &cage));
        let mut changed = cage.clone();
        changed.process_bound = !cage.process_bound;
        assert!(policy_changed(std::slice::from_ref(&cage), &[changed]));
        g.cage_sealing = true;
        assert!(!current(&g, (g.gen, g.cage_revision), &cage));
        g.cage_sealing = false;
        g.cage_stale = true;
        assert!(!current(&g, (g.gen, g.cage_revision), &cage));
    }

    #[test]
    fn browser_launch_isolates_profiles_per_browser_and_hardens_flags() {
        let base = Path::new(r"C:\ofvpn-cfg");
        let chrome_dir = browser_profile_dir(base, "claude", "chrome");
        let edge_dir = browser_profile_dir(base, "claude", "edge");
        assert_ne!(chrome_dir, edge_dir, "Chrome 与 Edge 不得共用同一个 user-data-dir");
        assert!(chrome_dir.ends_with(Path::new("cage-profiles").join("claude").join("chrome")));
        assert!(edge_dir.ends_with(Path::new("cage-profiles").join("claude").join("edge")));

        let bound_args = browser_args(24001, &chrome_dir, Some("https://claude.ai".into()));
        for required in [
            "--proxy-server=socks5://127.0.0.1:24001",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-quic",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "https://claude.ai",
        ] {
            assert!(bound_args.iter().any(|a| a == required), "缺少启动参数 {required}: {bound_args:?}");
        }
        assert!(!bound_args.iter().any(|arg| arg == "--no-sandbox" || arg.starts_with("--lang=")));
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
            id: "claude".into(),
            preset: Some("claude".into()),
            enabled: true,
            egress: cage::CageEgress::IspExit,
            pinned_ip: Some("203.0.113.42".parse().unwrap()),
            process_bound: true,
            ..Default::default()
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
        assert_eq!(status_of("leakGuard"), "unverified");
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
}
