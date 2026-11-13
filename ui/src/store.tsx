import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, demo, IS_MOCK, type AppState, type ClipOffer, type DnsSettings, type IspSettings, type Routing, type Settings, type Stats, type TrafficSettings, type UiSource, type UiStyle } from './backend';
import { DEFAULT_DNS, DEFAULT_TRAFFIC } from './screens/trafficModel';
import { AUTO_ID, DISCONNECT_ASK, userMsg } from './copy';
import { GROUPS, type ExtNode, type Node, type Source } from './data';
import { TOK, type Mode, type Tok } from './theme';

export type Conn = AppState['conn'];
export type Page = 'home' | 'nodes' | 'analysis' | 'isp' | 'settings' | 'rules';
export type View = 'main' | 'tray' | 'onboard';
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
    id: s.id, name: s.name, own: s.own, format: s.format, url: s.masked, origin: s.origin, count: s.count, updated: relTime(s.updatedAt),
    traffic: u?.total ? { used: Math.round(used * 10) / 10, total: Math.round((u.total / GB) * 10) / 10 } : undefined,
    expire: u?.expire ? ymd(u.expire) : undefined,
    enabled: s.enabled, auto: s.auto, allowInsecure: s.allowInsecure, insecureCount: s.insecureCount, lastError: s.lastError,
    skipped: s.skipped ? `已跳过 ${s.skipped} 条` : undefined,
  };
}

const DEFAULT_ROUTING: Routing = { cnDirect: true, rules: [] };
const EMPTY_NODE: Node = { id: '', city: '—', group: '—', ms: null, exit: '—', geo: [0, 0] };

function useStore() {
  const [st, setSt] = useState<AppState | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [themeOverride, setThemeOverride] = useState<'system' | Mode | null>(null);
  const themeMode: 'system' | Mode = themeOverride ?? ((st?.settings.theme as 'system' | Mode | undefined) ?? 'system');
  const sysDark = useSystemDark();
  const mode: Mode = themeMode === 'system' ? (sysDark ? 'dark' : 'light') : themeMode;
  const t: Tok = TOK[mode];
  const [styleOverride, setStyleOverride] = useState<UiStyle | null>(null);
  const uiStyle: UiStyle = styleOverride ?? (st?.settings.uiStyle === 'classic' ? 'classic' : 'win11');
  const win11 = uiStyle === 'win11';
  const rCtrl = win11 ? 4 : 9;
  const rCard = win11 ? 8 : 12;

  const [view, setView] = useState<View>(pick('view', ['main', 'tray', 'onboard'] as const, 'main'));
  const [page, setPage] = useState<Page>(pick('page', ['home', 'nodes', 'analysis', 'isp', 'settings', 'rules'] as const, 'home'));
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [now, setNow] = useState(Date.now());
  const [speed, setSpeed] = useState({ up: 0, down: 0 });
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
      api.on('state', s => { setSt(s); setThemeOverride(null); setStyleOverride(null); }),
      api.on('toast', x => toast(x)),
      // clash /traffic is bytes per second → MB/s
      api.on('traffic', x => setSpeed({ up: Math.round((x.up / 1048576) * 10) / 10, down: Math.round((x.down / 1048576) * 10) / 10 })),
      api.on('visibility', v => setVisible(v)),
    ];
    api.getState().then(s => {
      setSt(s);
      // first run: no subscription yet → import page (unless a view was forced in the URL)
      if (!q.get('view') && s.sources.length === 0) setView(v => (v === 'main' ? 'onboard' : v));
    }, e => setLoadErr(userMsg(e, '暂时打不开')));
    const vis = () => setVisible(!document.hidden);
    document.addEventListener('visibilitychange', vis);
    return () => { offs.forEach(f => f()); document.removeEventListener('visibilitychange', vis); };
  }, [toast]);

  useEffect(() => {
    const el = document.documentElement;
    el.className = `theme-${mode}`;
    el.dataset.style = uiStyle;
    // chrome event / getChrome will refine mica vs solid on Win10; classic is always solid.
    if (uiStyle === 'classic') el.dataset.backdrop = 'solid';
    else if (el.dataset.backdrop === 'solid') el.dataset.backdrop = 'mica';
  }, [mode, uiStyle]);


  const conn: Conn = st?.conn ?? 'off';
  const since = st?.since ?? null;

  // 1s timer for the elapsed clock; stopped while hidden
  useEffect(() => {
    if (conn !== 'on' || !visible) return;
    setNow(Date.now());
    const h = window.setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(h);
  }, [conn, visible]);
  useEffect(() => { if (conn !== 'on') setSpeed({ up: 0, down: 0 }); }, [conn]);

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
  const allNodes = st?.nodes ?? [];
  const nodes: Node[] = useMemo(() => allNodes.filter(n => n.src === 'own').map(n => ({
    id: n.id, city: n.city, group: n.group, ms: n.ms, exit: '—', geo: n.geo, skipped: n.skipped, skipReason: n.skipReason,
  })), [allNodes]);
  const extNodes: ExtNode[] = useMemo(() => allNodes.filter(n => n.src !== 'own').map(n => ({
    id: n.id, src: n.src, city: n.city, proto: n.proto, ms: n.ms, exit: '—', geo: n.geo, insecure: n.insecure, skipped: n.skipped, skipReason: n.skipReason,
  })), [allNodes]);
  const sources: Source[] = useMemo(() => (st?.sources ?? []).map(toSource), [st?.sources]);

  const selectedId = st?.selected ?? null;
  const autoMode = selectedId == null;
  const activeKey = st?.active ?? st?.selected ?? '';
  const cur = allNodes.find(n => n.id === activeKey || activeKey.startsWith(`${n.id}-优选`))
    ?? allNodes.find(n => n.src === 'own')
    ?? null;
  const nodeId = cur?.id ?? '';
  const node: Node = cur
    ? { id: cur.id, city: cur.city, group: cur.group, ms: cur.ms, exit: st?.exitIp ?? '—', geo: cur.geo }
    : EMPTY_NODE;
  const manual = allNodes.find(n => n.id === selectedId);
  const manualName = manual ? (manual.city && manual.city !== '—' ? manual.city : manual.name) : '这条线路';
  const elapsed = since ? Math.max(0, Math.floor((now - since) / 1000)) : 0;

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
  const disconnect = useCallback(() => { call(api.disconnect()); }, [call]);
  const [ask, setAsk] = useState<{ message: string; confirmLabel: string; title?: string; danger?: boolean; resolve: (v: boolean) => void } | null>(null);
  const askConfirm = useCallback((message: string, confirmLabel = '确定', opts: { title?: string; danger?: boolean } = {}) => new Promise<boolean>(resolve => {
    setAsk({ message, confirmLabel, ...opts, resolve });
  }), []);
  const answerAsk = useCallback((v: boolean) => setAsk(a => { a?.resolve(v); return null; }), []);
  const requestDisconnect = useCallback(async () => {
    if (await askConfirm(DISCONNECT_ASK, '断开')) disconnect();
  }, [askConfirm, disconnect]);
  const runTest = useCallback(() => { call(api.runTest()); }, [call]);
  const setSettings = useCallback((p: Partial<Settings>) => { call(api.setSettings(p)); }, [call]);
  const setThemeMode = useCallback((m: 'system' | Mode) => { setThemeOverride(m); setSettings({ theme: m }); }, [setSettings]);
  const setUiStyle = useCallback((s: UiStyle) => { setStyleOverride(s); setSettings({ uiStyle: s }); }, [setSettings]);
  const setSyncSub = useCallback((v: boolean) => setSettings({ syncSub: v }), [setSettings]);
  const setWeekly = useCallback((v: boolean) => setSettings({ schedule: v ? 'weekly' : 'off' }), [setSettings]);
  const setSchedule = useCallback((v: string) => setSettings({ schedule: v as Settings['schedule'] }), [setSettings]);
  const setAutostart = useCallback((v: boolean) => setSettings({ autostart: v }), [setSettings]);
  /** Saves the whole routing table; the backend validates again (errors become a toast). */
  const saveRouting = useCallback(async (routing: Routing) => {
    // setSettings resolves to void/null, so success is "did not throw"
    try { await api.setSettings({ routing }); return true; } catch (e) { toastRef.current({ title: userMsg(e, '规则没有保存'), tone: 'bad' }); return false; }
  }, []);
  /** P0-2: takeover mode / DNS policy; resolves true when the backend accepted it. */
  const saveTraffic = useCallback(async (traffic: TrafficSettings) => (await call(api.setSettings({ traffic }), '设置没有保存')) !== undefined, [call]);
  const saveDns = useCallback(async (dns: DnsSettings) => (await call(api.setSettings({ dns }), '设置没有保存')) !== undefined, [call]);
  /** 安装/修复核心服务: errors (UAC denied / failed) become a red toast with the exact reason. */
  const repairService = useCallback(async () => (await call(api.repairService(), '核心服务没能安装或修复')) !== undefined, [call]);
  const restoreSystemProxy = useCallback(() => call(api.restoreSystemProxy()), [call]);
  const saveIsp = useCallback(async (isp: IspSettings, password?: string | null) => (await call(api.saveIsp(isp, password))) !== undefined, [call]);
  const setIsp = useCallback((v: boolean) => { if (st) saveIsp({ ...st.isp, enabled: v }); }, [st, saveIsp]);
  const patchSource = useCallback((id: string, p: Partial<Pick<Source, 'name' | 'enabled' | 'auto' | 'allowInsecure'>>) => { call(api.setSource(id, p)); }, [call]);
  const removeSource = useCallback((id: string) => call(api.removeSource(id)), [call]);
  const refreshSource = useCallback((id?: string) => call(api.refreshSources(id)), [call]);
  const importSource = useCallback((input: string, own: boolean, name?: string) => api.importSource(input, own, name), []);
  const previewImport = useCallback((input: string, own: boolean) => api.previewImport(input, own), []);
  const revealOwn = useCallback(() => api.revealOwn(), []);
  const copySource = useCallback((id: string) => call(api.copySourceUrl(id)), [call]);
  const saveUploadKey = useCallback(async (k: string | null) => (await call(api.saveUploadKey(k))) !== undefined, [call]);
  const clearSubscription = useCallback(() => call(api.clearSubscription()), [call]);
  const resetConfig = useCallback(() => call(api.resetConfig()), [call]);
  const clearLocalData = useCallback(() => call(api.clearLocalData()), [call]);
  const [stats, setStats] = useState<Stats | null>(null);
  const loadStats = useCallback(() => { api.getStats().then(setStats, () => {}); }, []);

  // mock-only demo controls (DemoPanel, screenshot automation). `demo` is null in production.
  const setConn = useCallback((c: Conn) => demo?.setConn(c), []);
  const allDown = useCallback(() => demo?.setConn('down'), []);
  const ispFail = useCallback(() => demo?.ispFail(), []);

  return {
    ready: st !== null, loadErr, raw: st, ask, answerAsk, askConfirm, requestDisconnect,
    themeMode, setThemeMode, mode, t, uiStyle, setUiStyle, win11, rCtrl, rCard, view, setView, page, setPage, conn, setConn, connect, disconnect, allDown,
    elapsed, node, nodeId, selectedId, autoMode, manualName, selectAuto, setNodeId, nodes, test: (st?.test ?? 'idle') as TestState, runTest, tested: st?.tested ?? [],
    syncSub: st?.settings.syncSub ?? false, setSyncSub, weekly: st?.settings.schedule === 'weekly', setWeekly,
    schedule: st?.settings.schedule ?? 'off', setSchedule,
    autostart: st?.settings.autostart ?? false, setAutostart,
    routing: st?.settings.routing ?? DEFAULT_ROUTING, saveRouting,
    traffic: st?.settings.traffic ?? DEFAULT_TRAFFIC, saveTraffic, dns: st?.settings.dns ?? DEFAULT_DNS, saveDns,
    appliedMode: st?.appliedMode ?? null, proxyDrift: st?.proxyDrift ?? false, serviceRepair: st?.serviceRepair ?? 'idle', repairService, restoreSystemProxy,
    isp: st?.isp.enabled ?? false, setIsp, ispCfg: st?.isp ?? null, ispHasPassword: st?.ispHasPassword ?? false, saveIsp, ispFail,
    toasts, toast, dropToast, speed, visible,
    sources, patchSource, removeSource, refreshSource, importSource, previewImport, revealOwn, copySource,
    extNodes, addOpen, setAddOpen, clip, dismissClip, takeClip, showClip: setClipRaw,
    cfIps: st?.cfIps ?? [], prevCfIps: st?.prevCfIps ?? [], cfTestedAt: st?.cfTestedAt ?? null,
    hasUploadKey: st?.hasUploadKey ?? false, saveUploadKey, clearSubscription, resetConfig, clearLocalData,
    stats, loadStats, service: st?.service ?? 'unknown', protectionLost: st?.protectionLost ?? false, coreVersion: st?.coreVersion ?? '', pinnedCoreVersion: st?.pinnedCoreVersion ?? '',
    appVersion: st?.appVersion ?? '', groups: GROUPS,
  };
}

export type Store = ReturnType<typeof useStore>;
const Ctx = createContext<Store | null>(null);
export function StoreProvider({ children }: { children: ReactNode }) {
  const s = useStore();
  // screenshot / recording automation hook — mock builds only (stripped from production)
  if (IS_MOCK) (window as unknown as { __app: Store }).__app = s;
  return <Ctx.Provider value={s}>{children}</Ctx.Provider>;
}
export const useApp = () => useContext(Ctx)!;

export const fmtElapsed = (s: number) =>
  [Math.floor(s / 3600), Math.floor((s % 3600) / 60), s % 60].map(n => String(n).padStart(2, '0')).join(':');

export function useReducedMotion() {
  return useMemo(() => matchMedia('(prefers-reduced-motion: reduce)').matches, []);
}
