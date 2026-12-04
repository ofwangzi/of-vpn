import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { api, demo, type AppState, type ClipOffer, type DnsSettings, type IspSettings, type Routing, type Settings, type Stats, type ThemeMode, type ThemeSchedule, type TrafficSettings, type UiConn, type UiLog, type UiSource, type UiStyle } from './backend';
import { DEFAULT_DNS, DEFAULT_NODE_TEST_FALLBACK, DEFAULT_TRAFFIC } from './screens/trafficModel';
import { AUTO_ID, userMsg } from './copy';
import { GROUPS, type ExtNode, type Node, type Source } from './data';
import { TOK, tokensFor, type Mode, type Tok } from './theme';
import { DEFAULT_THEME_SCHEDULE, resolveAutoTheme } from './themeSchedule';

export type Conn = AppState['conn'];
export type Page = 'home' | 'nodes' | 'connections' | 'network' | 'cf' | 'logs' | 'analysis' | 'isp' | 'settings' | 'rules';
export type View = 'main' | 'tray' | 'onboard';
export type SettingsSection = 'general' | 'network' | 'profiles' | 'diagnostics' | 'advanced';
export type NodesTab = 'lines' | 'sources';
export type TestState = AppState['test'];
export interface Toast { id: number; title: string; description?: string; tone?: 'warn' | 'bad' | 'ok' }

const q = new URLSearchParams(location.search);
const pick = <T extends string>(k: string, all: readonly T[], d: T): T => {
  const v = q.get(k) as T | null;
  return v && all.includes(v) ? v : d;
};

function useSystemDark() {
  const [dark, setDark] = useState(() => matchMedia('(prefers-color-scheme: dark)').matches);
  useEffect(() => {
    const m = matchMedia('(prefers-color-scheme: dark)');
    const f = () => setDark(m.matches);
    m.addEventListener('change', f);
    return () => m.removeEventListener('change', f);
  }, []);
  return dark;
}

const GB = 1024 ** 3;
export function relTime(s: number | null | undefined): string {
  if (!s) return '从未';
  const d = Math.max(0, Date.now() / 1000 - s);
  if (d < 60) return '刚刚';
  if (d < 3600) return `${Math.floor(d / 60)} 分钟前`;
  if (d < 86400) return `${Math.floor(d / 3600)} 小时前`;
  const t = new Date(s * 1000);
  const hm = `${String(t.getHours()).padStart(2, '0')}:${String(t.getMinutes()).padStart(2, '0')}`;
  if (d < 2 * 86400) return `昨天 ${hm}`;
  return `${t.getMonth() + 1}月${t.getDate()}日`;
}
const ymd = (s: number) => { const t = new Date(s * 1000); return `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`; };

function toSource(s: UiSource): Source {
  const u = s.userinfo;
  const used = u ? ((u.upload ?? 0) + (u.download ?? 0)) / GB : 0;
  return {
    id: s.id, name: s.name, own: s.own, kind: s.kind, format: s.format, url: s.masked, origin: s.origin, count: s.count, updated: relTime(s.updatedAt),
    traffic: u?.total ? { used: Math.round(used * 10) / 10, total: Math.round((u.total / GB) * 10) / 10 } : undefined,
    expire: u?.expire ? ymd(u.expire) : undefined,
    enabled: s.enabled, auto: s.auto, allowInsecure: s.allowInsecure, insecureCount: s.insecureCount, lastError: s.lastError,
    skipped: s.skipped ? `已跳过 ${s.skipped} 条` : undefined,
  };
}

const DEFAULT_ROUTING: Routing = { cnDirect: true, rules: [] };
const EMPTY_NODE: Node = { id: '', name: '', city: '—', proto: '', group: '—', ms: null, exit: '—', geo: [0, 0] };

function useStore() {
  const [st, setSt] = useState<AppState | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [themeOverride, setThemeOverride] = useState<ThemeMode | null>(null);
  const themeMode: ThemeMode = themeOverride ?? ((st?.settings.theme as ThemeMode | undefined) ?? 'system');
  const [scheduleOverride, setScheduleOverride] = useState<ThemeSchedule | null>(null);
  const themeSchedule: ThemeSchedule = scheduleOverride ?? st?.settings.themeSchedule ?? DEFAULT_THEME_SCHEDULE;
  const sysDark = useSystemDark();
  const [autoTick, setAutoTick] = useState(() => Date.now());
  useEffect(() => {
    if (themeMode !== 'auto') return;
    const h = window.setInterval(() => setAutoTick(Date.now()), 30000);
    return () => clearInterval(h);
  }, [themeMode]);
  const autoResolved = useMemo(() => resolveAutoTheme(themeSchedule, new Date(autoTick)), [themeSchedule, autoTick]);
  const mode: Mode = themeMode === 'system' ? (sysDark ? 'dark' : 'light') : themeMode === 'auto' ? autoResolved.mode : themeMode;
  const [styleOverride, setStyleOverride] = useState<UiStyle | null>(null);
  const uiStyle: UiStyle = styleOverride ?? (st?.settings.uiStyle === 'win11' ? 'win11' : 'classic');
  const win11 = uiStyle === 'win11';
  const t: Tok = tokensFor(uiStyle, mode) ?? TOK[mode];
  const rCtrl = win11 ? 4 : 8;
  const rCard = win11 ? 8 : 12;

  const [view, setView] = useState<View>(pick('view', ['main', 'tray', 'onboard'] as const, 'main'));
  const [page, setPage] = useState<Page>(pick('page', ['home', 'nodes', 'connections', 'network', 'cf', 'logs', 'analysis', 'isp', 'settings', 'rules'] as const, 'home'));
  const [nodesTab, setNodesTab] = useState<NodesTab>(pick('tab', ['lines', 'sources'] as const, 'lines'));
  const openNodes = useCallback((tab: NodesTab = 'lines') => {
    setNodesTab(tab);
    setPage('nodes');
  }, []);
  const normSection = (s?: string | null): SettingsSection => {
    if (s === 'network' || s === 'profiles' || s === 'diagnostics' || s === 'advanced' || s === 'general') return s;
    if (s === 'reset') return 'advanced';
    return 'general';
  };
  const [settingsSection, setSettingsSection] = useState<SettingsSection>(() => normSection(q.get('section')));
  const openSettings = useCallback((section: SettingsSection | 'about' | 'reset' = 'general') => {
    setSettingsSection(normSection(section));
    setPage('settings');
  }, []);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [now, setNow] = useState(() => Date.now());
  const [visible, setVisible] = useState(!document.hidden);
  const tid = useRef(1);

  const toast = useCallback((x: Omit<Toast, 'id'>) => {
    const id = tid.current++;
    setToasts(ts => [...ts.slice(-2), { ...x, id }]);
  }, []);
  const dropToast = useCallback((id: number) => setToasts(ts => ts.filter(x => x.id !== id)), []);
  /** run a backend call; errors become a toast (never logged with payloads) */
  const toastRef = useRef(toast);
  const call = useCallback(async function <T>(p: Promise<T>, fallback = '出了点问题，请再试一次'): Promise<T | undefined> {
    try { return await p; } catch (e) { toastRef.current({ title: userMsg(e, fallback), tone: 'bad' }); return undefined; }
  }, []);

  // ── backend subscription ──
  useEffect(() => {
    const offs = [
      api.on('state', s => { setSt(s); setThemeOverride(null); setScheduleOverride(null); setStyleOverride(null); }),
      api.on('toast', x => toast(x)),
      api.on('visibility', v => setVisible(v)),
    ];
    api.getState().then(s => {
      setSt(s);
      // 首次运行且没有订阅 → 引导页；跳过过就不再弹（HIG：能跳过就跳过，跳过后不再重复）
      let skipped = false;
      try { skipped = localStorage.getItem('ofvpn.onboard.skipped') === '1'; } catch { /* private mode */ }
      if (!q.get('view') && s.sources.length === 0 && !skipped) setView(v => (v === 'main' ? 'onboard' : v));
    }, e => setLoadErr(userMsg(e, '暂时打不开')));
    const vis = () => setVisible(!document.hidden);
    document.addEventListener('visibilitychange', vis);
    return () => { offs.forEach(f => f()); document.removeEventListener('visibilitychange', vis); };
  }, [toast]);

  useEffect(() => {
    const el = document.documentElement;
    el.className = `theme-${mode}`;
    el.dataset.style = uiStyle === 'win11' ? 'win11' : 'apple';
    if (uiStyle !== 'win11') el.dataset.backdrop = 'solid';
    else if (el.dataset.backdrop === 'solid') el.dataset.backdrop = 'mica';
  }, [mode, uiStyle]);

  // 自动主题模式下，一旦跨过定时段或日出日落边界导致 mode 翻转，立刻同步原生窗口底色与标题栏明暗
  useEffect(() => {
    if (themeMode !== 'auto' || !st) return;
    api.syncWindowTheme(mode).catch(() => {});
  }, [themeMode, mode, st]);


  const conn: Conn = st?.conn ?? 'off';
  const since = st?.since ?? null;

  // 1s timer for the elapsed clock; stopped while hidden
  useEffect(() => {
    if (conn !== 'on' || !visible) return;
    const f = requestAnimationFrame(() => setNow(Date.now()));
    const h = window.setInterval(() => setNow(Date.now()), 1000);
    return () => { cancelAnimationFrame(f); clearInterval(h); };
  }, [conn, visible]);

  // ── clipboard prompt: one read per window focus (in the backend); prompt only, never auto-import ──
  const [clip, setClipRaw] = useState<ClipOffer | null>(null);
  useEffect(() => {
    if (view === 'tray') return;
    const check = () => { api.clipboardCheck().then(o => { if (o) setClipRaw(o); }, () => {}); };
    window.addEventListener('focus', check);
    if (document.hasFocus() || q.get('clip') === '1') check();
    return () => window.removeEventListener('focus', check);
  }, [view]);
  const [addOpen, setAddOpen] = useState<string | null>(() => {
    const k = q.get('add') as 'yaml' | 'links' | 'url' | null;
    return demo && k && k in demo.samples ? demo.samples[k] : null;
  });
  const dismissClip = useCallback(() => { setClipRaw(null); api.clipboardDismiss().catch(() => {}); }, []);
  const takeClip = useCallback(async () => {
    setClipRaw(null);
    const text = await call(api.clipboardTake());
    if (text) setAddOpen(text);
  }, [call]);

  // ── view models ──
  const rawNodes = st?.nodes;
  const allNodes = useMemo(() => rawNodes ?? [], [rawNodes]);
  const nodes: Node[] = useMemo(() => (rawNodes ?? []).filter(n => n.src === 'own').map(n => ({
    id: n.id, name: n.name, city: n.city, proto: n.proto, group: n.group, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason, delayFallbackMs: n.delayFallbackMs, optimizedIndex: n.optimizedIndex, optimizedBase: n.optimizedBase, optimizedIp: n.optimizedIp, exit: '—', geo: n.geo, skipped: n.skipped, skipReason: n.skipReason, sourceId: n.sourceId ?? n.src,
  })), [rawNodes]);
  const extNodes: ExtNode[] = useMemo(() => (rawNodes ?? []).filter(n => n.src !== 'own').map(n => ({
    id: n.id, name: n.name, src: n.src, sourceId: n.sourceId ?? n.src, city: n.city, proto: n.proto, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason, delayFallbackMs: n.delayFallbackMs, optimizedIndex: n.optimizedIndex, optimizedBase: n.optimizedBase, optimizedIp: n.optimizedIp, exit: '—', geo: n.geo, insecure: n.insecure, skipped: n.skipped, skipReason: n.skipReason,
  })), [rawNodes]);
  const sources: Source[] = useMemo(() => (st?.sources ?? []).map(toSource), [st?.sources]);

  const selectedId = st?.selected ?? null;
  const autoMode = selectedId == null;
  const activeKey = st?.active ?? st?.selected ?? '';
  const cur = allNodes.find(n => n.id === activeKey || activeKey.startsWith(`${n.id}-优选`))
    ?? allNodes.find(n => n.src === 'own')
    ?? null;
  const nodeId = cur?.id ?? '';
  const node: Node = cur
    ? { id: cur.id, name: cur.name, city: cur.city, proto: cur.proto, group: cur.group, ms: cur.ms, exit: st?.exitIp ?? '—', geo: cur.geo }
    : EMPTY_NODE;
  const manual = allNodes.find(n => n.id === selectedId);
  const manualName = manual ? (manual.city && manual.city !== '—' ? manual.city : manual.name) : '这条线路';
  const elapsed = conn === 'on' && since ? Math.max(0, Math.floor((now - since) / 1000)) : 0;

  // ── actions ──
  const setNodeId = useCallback((id: string) => {
    if (id === AUTO_ID) {
      if ((st?.selected ?? null) == null) return;
      call(api.selectNode(null));
      return;
    }
    call(api.selectNode(id));
  }, [call, st?.selected]);
  const selectAuto = useCallback(() => setNodeId(AUTO_ID), [setNodeId]);
  const connect = useCallback(() => { call(api.connect()); }, [call]);
  /** 断开不再二次确认：这是高频低风险操作，改用一条可读的 toast 说明现在的网络状态。 */
  const disconnect = useCallback(async () => {
    try {
      await api.disconnect();
      toastRef.current({ title: '已断开 ofVPN', description: '现在使用本地网络上网' });
    } catch (e) {
      toastRef.current({ title: userMsg(e, '没能断开连接'), tone: 'bad' });
    }
  }, []);
  const [ask, setAsk] = useState<{ message: string; confirmLabel: string; title?: string; danger?: boolean; resolve: (v: boolean) => void } | null>(null);
  const askConfirm = useCallback((message: string, confirmLabel = '确定', opts: { title?: string; danger?: boolean } = {}) => new Promise<boolean>(resolve => {
    setAsk({ message, confirmLabel, ...opts, resolve });
  }), []);
  const answerAsk = useCallback((v: boolean) => setAsk(a => { a?.resolve(v); return null; }), []);
  const requestDisconnect = useCallback(() => { void disconnect(); }, [disconnect]);
  const runTest = useCallback(() => { call(api.runTest()); }, [call]);
  const testNodes = useCallback((id?: string) => { call(api.testNodes(id), '没能测试线路延迟'); }, [call]);
  const cancelTest = useCallback(() => { call(api.cancelTest(), '没能取消测速'); }, [call]);
  const setSettings = useCallback((p: Partial<Settings>) => { call(api.setSettings(p)); }, [call]);
  const setThemeMode = useCallback((m: ThemeMode) => { setThemeOverride(m); setSettings({ theme: m }); }, [setSettings]);
  const setThemeSchedule = useCallback((s: ThemeSchedule) => { setScheduleOverride(s); setSettings({ themeSchedule: s }); }, [setSettings]);
  const setUiStyle = useCallback((s: UiStyle) => { setStyleOverride(s); setSettings({ uiStyle: s }); }, [setSettings]);
  const setSyncSub = useCallback((v: boolean) => setSettings({ syncSub: v }), [setSettings]);
  const setWeekly = useCallback((v: boolean) => setSettings({ schedule: v ? 'weekly' : 'off' }), [setSettings]);
  const setSchedule = useCallback((v: string) => setSettings({ schedule: v as Settings['schedule'] }), [setSettings]);
  const setAutostart = useCallback((v: boolean) => setSettings({ autostart: v }), [setSettings]);
  /** 优选 IP 模式: 自动 = 所有符合条件的内核线路，关闭 = 一条都不换 */
  const setCfMode = useCallback((m: 'auto' | 'none') => setSettings({ cfMode: m }), [setSettings]);
  /** Saves the whole routing table; the backend validates again (errors become a toast). */
  const saveRouting = useCallback(async (routing: Routing) => {
    // setSettings resolves to void/null, so success is "did not throw"
    try { await api.setSettings({ routing }); return true; } catch (e) { toastRef.current({ title: userMsg(e, '规则没有保存'), tone: 'bad' }); return false; }
  }, []);
  /** P0-2: takeover mode / DNS policy; resolves true when the backend accepted it. */
  const saveTraffic = useCallback(async (traffic: TrafficSettings) => (await call(api.setSettings({ traffic }), '设置没有保存')) !== undefined, [call]);
  const saveDns = useCallback(async (dns: DnsSettings) => {
    try { await api.setSettings({ dns }); return true; }
    catch (e) { toastRef.current({ title: userMsg(e, '设置没有保存'), tone: 'bad' }); return false; }
  }, []);
  const saveNodeDnsFallback = useCallback(async (v: 'ask' | 'allow' | 'never') => (await call(api.setSettings({ nodeDnsFallback: v }), '设置没有保存')) !== undefined, [call]);
  const saveNodeTestFallback = useCallback(async (v: string) => (await call(api.setSettings({ nodeTestFallback: v }), '设置没有保存')) !== undefined, [call]);
  const saveUploadBase = useCallback(async (v: string) => (await call(api.setSettings({ uploadBase: v }), '设置没有保存')) !== undefined, [call]);
  const setAutoCheckUpdate = useCallback((v: boolean) => setSettings({ autoCheckUpdate: v }), [setSettings]);
  const skipUpdateVersion = useCallback((v: string | null) => setSettings({ skippedUpdateVersion: v }), [setSettings]);
  const checkUpdate = useCallback(async () => await call(api.checkUpdate(), '检查更新失败'), [call]);
  const downloadUpdate = useCallback(async () => (await call(api.downloadUpdate(), '下载更新失败')) !== undefined, [call]);
  const cancelUpdateDownload = useCallback(() => call(api.cancelUpdateDownload(), '没能取消下载'), [call]);
  const installUpdate = useCallback(async () => (await call(api.installUpdate(), '没能启动安装程序')) !== undefined, [call]);
  const openFeedbackIssue = useCallback(async (category?: string, summary?: string) => await call(api.openFeedbackIssue(category, summary), '没能打开反馈页面'), [call]);
  const openReleasePage = useCallback(async () => await call(api.openReleasePage(), '没能打开版本发布页'), [call]);
  /** 安装/修复核心服务: errors (UAC denied / failed) become a red toast with the exact reason. */
  const repairService = useCallback(async () => (await call(api.repairService(), '核心服务没能安装或修复')) !== undefined, [call]);
  const restoreSystemProxy = useCallback(() => call(api.restoreSystemProxy()), [call]);
  const saveIsp = useCallback(async (isp: IspSettings, password?: string | null) => (await call(api.saveIsp(isp, password))) !== undefined, [call]);
  const setIsp = useCallback((v: boolean) => { if (st) saveIsp({ ...st.isp, enabled: v }); }, [st, saveIsp]);
  const patchSource = useCallback((id: string, p: Partial<Pick<Source, 'name' | 'enabled' | 'auto' | 'allowInsecure'>>) => { call(api.setSource(id, p)); }, [call]);
  /** 编辑订阅: replace the URL or the pasted body in place. Resolves false on failure so the
   *  dialog can stay open with the text the user typed. */
  const editSource = useCallback(async (id: string, p: { url: string } | { body: string }) => {
    try {
      await api.setSource(id, p);
      return true;
    } catch (e) {
      toastRef.current({ title: userMsg(e, '没能保存这条订阅'), tone: 'bad' });
      return false;
    }
  }, []);
  const removeSource = useCallback((id: string) => call(api.removeSource(id)), [call]);
  const refreshSource = useCallback((id?: string) => call(api.refreshSources(id)), [call]);
  const importSource = useCallback((input: string, own: boolean, name?: string) => api.importSource(input, own, name), []);
  const previewImport = useCallback((input: string, own: boolean) => api.previewImport(input, own), []);
  const revealOwn = useCallback(() => api.revealOwn(), []);
  const revealSource = useCallback((id: string) => api.revealSource(id), []);
  const selectGroupMember = useCallback(async (id: string, member: string) => (await call(api.selectGroupMember(id, member), '策略组没有切换')) !== undefined, [call]);
  const resumeGroupAuto = useCallback(async (id: string) => (await call(api.resumeGroupAuto(id), '策略组没有恢复')) !== undefined, [call]);
  const confirmGroupSwitch = useCallback(async (id: string, accept: boolean) => (await call(api.confirmGroupSwitch(id, accept), '操作没有生效')) !== undefined, [call]);
  const copySource = useCallback((id: string) => call(api.copySourceUrl(id)), [call]);
  const saveUploadKey = useCallback(async (k: string | null) => (await call(api.saveUploadKey(k))) !== undefined, [call]);
  const clearSubscription = useCallback(() => call(api.clearSubscription()), [call]);
  const resetConfig = useCallback(() => call(api.resetConfig()), [call]);
  const clearLocalData = useCallback(() => call(api.clearLocalData()), [call]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [statsErr, setStatsErr] = useState<string | null>(null);
  // 读失败必须可见：null 数据渲染成 0 会把"读不到"伪装成"没用过"
  const loadStats = useCallback(() => {
    api.getStats().then(s => { setStats(s); setStatsErr(null); }, e => setStatsErr(userMsg(e, '读不到统计')));
  }, []);

  // ── live connections (连接 page) ──
  // Only polled while that page is open and connected: the list is a snapshot of the core's own
  // state, and refreshing it in the background would be pure noise.
  const [conns, setConns] = useState<UiConn[] | null>(null);
  const [connsErr, setConnsErr] = useState<string | null>(null);
  const loadConns = useCallback(async () => {
    try { setConns(await api.getConnections()); setConnsErr(null); }
    catch (e) { setConns([]); setConnsErr(userMsg(e, '读不到连接列表')); }
  }, []);
  const liveConn = conn === 'on' || conn === 'down';
  useEffect(() => {
    if (page !== 'connections' || !visible || !liveConn) return;
    let stop = false;
    const tick = async () => { if (stop) return; await loadConns(); };
    void tick();
    const h = window.setInterval(tick, 2000);
    return () => { stop = true; clearInterval(h); };
  }, [page, visible, liveConn, loadConns]);
  const closeConn = useCallback(async (id: string) => {
    await call(api.closeConnection(id), '没能断开这条连接');
    await loadConns();
  }, [call, loadConns]);
  const closeAllConns = useCallback(async () => {
    await call(api.closeAllConnections(), '没能断开连接');
    await loadConns();
  }, [call, loadConns]);

  // ── service log (日志 page) ──
  // The service owns `core-data\service.log` (SYSTEM + Administrators only), so the client asks
  // it for the tail over IPC instead of reading the file. Only fetched while that page is open,
  // and only every 3 s while 自动刷新 is on — otherwise the list moves while the user reads it.
  const [logs, setLogs] = useState<UiLog | null>(null);
  const [logsErr, setLogsErr] = useState<string | null>(null);
  const [appLogs, setAppLogs] = useState<UiLog | null>(null);
  const [appLogsErr, setAppLogsErr] = useState<string | null>(null);
  const [logsAuto, setLogsAuto] = useState(true);
  const loadLogs = useCallback(async (n = 500) => {
    try { setLogs(await api.getLogs(n)); setLogsErr(null); }
    catch (e) { setLogsErr(userMsg(e, '读不到日志')); }
  }, []);
  const loadAppLogs = useCallback(async (n = 500) => {
    try { setAppLogs(await api.getAppLogs(n)); setAppLogsErr(null); }
    catch (e) { setAppLogsErr(userMsg(e, '读不到客户端日志')); }
  }, []);
  const exportDiagnostics = useCallback(async () =>
    await call(api.exportDiagnostics(), '没能导出诊断报告'), [call]);
  useEffect(() => {
    if (page !== 'logs' || !visible) return;
    const f = requestAnimationFrame(() => { void loadLogs(); void loadAppLogs(); });
    if (!logsAuto) return () => cancelAnimationFrame(f);
    const h = window.setInterval(() => { void loadLogs(); void loadAppLogs(); }, 3000);
    return () => { cancelAnimationFrame(f); clearInterval(h); };
  }, [page, visible, logsAuto, loadLogs, loadAppLogs]);

  // ── 配置方案 (profiles) ──
  // Which one is 当前 is derived by the backend (a stored flag would go stale on the first edit),
  // so nothing here caches it: the UI reads `activeProfile` off the state it already gets.
  const saveProfile = useCallback(async (name: string, id?: string | null) =>
    (await call(api.saveProfile(name, id ?? null), '没能保存方案')) !== undefined, [call]);
  const applyProfile = useCallback(async (id: string) =>
    (await call(api.applyProfile(id), '没能切换方案')) !== undefined, [call]);
  const renameProfile = useCallback(async (id: string, name: string) =>
    (await call(api.renameProfile(id, name), '没能改名')) !== undefined, [call]);
  const deleteProfile = useCallback(async (id: string) =>
    (await call(api.deleteProfile(id), '没能删除方案')) !== undefined, [call]);

  // ── 深链 (clash:// / ofvpn://) ──
  // The prompt only appears when a link arrived; accepting it goes through the same import path as
  // 添加订阅, so a link can never do something the UI could not do by hand.
  const acceptLink = useCallback(async () => await call(api.acceptLink(), '没能添加这个订阅'), [call]);
  const dismissLink = useCallback(async () => { await call(api.dismissLink(), '没能关掉这个提示'); }, [call]);

  // ── 节点解析兜底确认 ──
  // 境外 DoH 全不可达且无钉扎时的一次性同意；remember 把选择写进设置，弹窗不再重复。
  const answerDnsFallback = useCallback(async (allow: boolean, remember: boolean) => {
    await call(api.answerDnsFallback(allow, remember), '没能提交这个选择');
  }, [call]);

  // ── 备份 / 恢复 ──
  // The file is written by the backend (there is no file dialog plugin), so the UI shows the path
  // it got back. A restore returns what it could not bring back instead of a bare "成功".
  const exportBackup = useCallback(async (withSecrets: boolean) =>
    await call(api.exportBackup(withSecrets), '没能导出备份'), [call]);
  const importBackup = useCallback(async (json: string) =>
    await call(api.importBackup(json), '没能恢复这个备份'), [call]);

  // mock-only demo controls (DemoPanel, screenshot automation). `demo` is null in production.
  const setConn = useCallback((c: Conn) => demo?.setConn(c), []);
  const allDown = useCallback(() => demo?.setConn('down'), []);
  const ispFail = useCallback(() => demo?.ispFail(), []);

  return {
    ready: st !== null, loadErr, raw: st, ask, answerAsk, askConfirm, requestDisconnect,
    themeMode, setThemeMode, themeSchedule, setThemeSchedule, autoSunTimes: { sunrise: autoResolved.sunrise, sunset: autoResolved.sunset }, mode, t, uiStyle, setUiStyle, win11, rCtrl, rCard, view, setView, page, setPage, nodesTab, setNodesTab, openNodes, settingsSection, openSettings, conn, setConn, connect, disconnect, allDown,
    elapsed, node, nodeId, selectedId, autoMode, manualName, selectAuto, setNodeId, nodes, test: (st?.test ?? 'idle') as TestState, runTest, cancelTest, tested: st?.tested ?? [],
    syncSub: st?.settings.syncSub ?? false, setSyncSub, weekly: st?.settings.schedule === 'weekly', setWeekly,
    schedule: st?.settings.schedule ?? 'off', setSchedule,
    autostart: st?.settings.autostart ?? false, setAutostart,
    routing: st?.settings.routing ?? DEFAULT_ROUTING, saveRouting,
    traffic: st?.settings.traffic ?? DEFAULT_TRAFFIC, saveTraffic, dns: st?.settings.dns ?? DEFAULT_DNS, saveDns,
    appliedMode: st?.appliedMode ?? null, proxyDrift: st?.proxyDrift ?? false, serviceRepair: st?.serviceRepair ?? 'idle', repairService, restoreSystemProxy,
    isp: st?.isp.enabled ?? false, setIsp, ispCfg: st?.isp ?? null, ispHasPassword: st?.ispHasPassword ?? false, saveIsp, ispFail,
    toasts, toast, dropToast, visible,
    sources, patchSource, editSource, removeSource, refreshSource, importSource, previewImport, revealOwn, revealSource, copySource, selectGroupMember, resumeGroupAuto, confirmGroupSwitch,
    extNodes, addOpen, setAddOpen, clip, dismissClip, takeClip, showClip: setClipRaw,
    cfIps: st?.cfIps ?? [], prevCfIps: st?.prevCfIps ?? [], cfTestedAt: st?.cfTestedAt ?? null,
    cfLines: st?.cfLines ?? [], groupStatus: st?.groupStatus ?? [],
    cfMode: st?.settings.cfMode ?? 'auto', setCfMode,
    linkOffer: st?.linkOffer ?? null, acceptLink, dismissLink,
    dnsFallbackOffer: st?.dnsFallbackOffer ?? null, answerDnsFallback,
    connStage: st?.connStage ?? '', testProgress: st?.testProgress ?? null,
    nodeTest: st?.nodeTest ?? null, testNodes,
    nodeDnsFallback: st?.settings.nodeDnsFallback ?? 'ask', saveNodeDnsFallback,
    nodeTestFallback: st?.settings.nodeTestFallback ?? DEFAULT_NODE_TEST_FALLBACK, saveNodeTestFallback,
    uploadBase: st?.settings.uploadBase ?? '', saveUploadBase,
    hasUploadKey: st?.hasUploadKey ?? false, saveUploadKey, clearSubscription, resetConfig, clearLocalData,
    stats, statsErr, loadStats, conns: liveConn ? conns : [], connsErr: liveConn ? connsErr : null, loadConns, closeConn, closeAllConns,
    logs, logsErr, loadLogs, appLogs, appLogsErr, loadAppLogs, exportDiagnostics, logsAuto, setLogsAuto,
    profiles: st?.profiles ?? [], activeProfile: st?.activeProfile ?? null,
    saveProfile, applyProfile, renameProfile, deleteProfile, exportBackup, importBackup, service: st?.service ?? 'unknown', protectionLost: st?.protectionLost ?? false, coreVersion: st?.coreVersion ?? '', pinnedCoreVersion: st?.pinnedCoreVersion ?? '',
    appVersion: st?.appVersion ?? '', groups: GROUPS,
    update: st?.update ?? null,
    autoCheckUpdate: st?.settings.autoCheckUpdate ?? true,
    setAutoCheckUpdate,
    skippedUpdateVersion: st?.settings.skippedUpdateVersion ?? null,
    skipUpdateVersion,
    checkUpdate,
    downloadUpdate,
    cancelUpdateDownload,
    installUpdate,
    openFeedbackIssue,
    openReleasePage,
  };
}

export type Store = ReturnType<typeof useStore>;

// ── traffic speed lives in its own context ──
// `traffic` events stream in about once per second while connected, and only the home page's
// upload/download tiles read them. Keeping `speed` in the main store made every `useApp()`
// consumer (52 call sites across 23 files) re-render each second for two numbers.
export const SpeedCtx = createContext({ up: 0, down: 0 });
export const useSpeed = () => useContext(SpeedCtx);

export const Ctx = createContext<Store | null>(null);
export { useStore };
export const useApp = () => useContext(Ctx)!;

export const fmtElapsed = (s: number) =>
  [Math.floor(s / 3600), Math.floor((s % 3600) / 60), s % 60].map(n => String(n).padStart(2, '0')).join(':');

export function useReducedMotion() {
  return useMemo(() => matchMedia('(prefers-reduced-motion: reduce)').matches, []);
}
