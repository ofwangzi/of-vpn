import { initialSettingsLocation, settingsLocation, type SettingsSection, type SettingsTarget, type LegacySettingsPage } from './screens/settingsModel';
import type { ManualNode } from './backend';
import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { api, demo, type AiGuardConfig, type AiGuardStatus, type AiLineCandidate, type AppState, type ClipOffer, type DetectedCorpVpn, type DnsSettings, type IspSettings, type LanguageMode, type LocalePreview, type Routing, type Settings, type Stats, type ThemeMode, type ThemeSchedule, type TrafficSettings, type UiConn, type UiLog, type UiSource, type UiStyle } from './backend';
import { DEFAULT_DNS, DEFAULT_NODE_TEST_FALLBACK, DEFAULT_TRAFFIC, proxyOnlyWarning } from './screens/trafficModel';
import { AUTO_ID, userMsg } from './copy';
import { GROUPS, type ExtNode, type Node, type Source } from './data';
import { resolveLocale, setCurrentLocale, tr as trBase, trRelTime, trSkippedLabel, trToast, type DictKey, type Locale } from './i18n';
import { TOK, tokensFor, type Mode, type Tok } from './theme';
import { DEFAULT_THEME_SCHEDULE, resolveAutoTheme } from './themeSchedule';
import { rollbackFailedOverride } from './storeModel';
import { useHotkeyRecording } from './hooks/useHotkeyRecording';
import { isWindowHidden, setShellWindowHidden } from './windowVisible';

export type Conn = AppState['conn'];
export type Page = 'home' | 'nodes' | 'connections' | 'network' | 'cf' | 'analysis' | 'rules';
export type View = 'main' | 'tray' | 'onboard';
export type { SettingsSection } from './screens/settingsModel';
export type NodesTab = 'lines' | 'sources';
export type TestState = AppState['test'];
interface ToastError { code?: string; msg?: string }
export interface Toast { id: number; title: string; description?: string; tone?: 'warn' | 'bad' | 'ok'; fromBackend?: boolean; settingsSection?: SettingsSection }
type ToastInput = Omit<Toast, 'id'> | { fallback: DictKey; error?: ToastError; settingsSection?: SettingsSection };
// Deferred prompts may be displayed in a different language than when requested.
export type ConfirmText = string | ((locale: Locale) => string);
interface ConfirmOptions { title?: ConfirmText; danger?: boolean; waitForSettings?: boolean }
interface Confirmation extends ConfirmOptions {
  id: number;
  message: ConfirmText;
  confirmLabel: ConfirmText;
  resolve: (v: boolean) => void;
}

function errorDetail(e: unknown): ToastError | undefined {
  if (e && typeof e === 'object') {
    const o = e as { code?: unknown; msg?: unknown };
    const code = typeof o.code === 'string' && o.code.trim() ? o.code.trim() : undefined;
    const msg = typeof o.msg === 'string' && o.msg.trim() ? o.msg.trim() : undefined;
    if (code || msg) return { code, msg };
  }
  if (typeof e === 'string' && e.trim().startsWith('{')) {
    try { return errorDetail(JSON.parse(e) as unknown); } catch { return undefined; }
  }
  // Keep only displayable backend text, never a raw exception or technical payload.
  if (typeof e === 'string' && userMsg(e, '')) return { msg: e.trim() };
  return undefined;
}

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

// Either system preference requests the same fallback. An explicit app setting still wins.
const reducedTransparencyMedia = window.matchMedia?.('(prefers-reduced-transparency: reduce), (prefers-contrast: more)');
const REDUCED_TRANSPARENCY_KEY = 'ofvpn.reducedTransparency';

function readReducedTransparencyOverride() {
  const fromUrl = q.get('rt');
  if (fromUrl === '1' || fromUrl === 'true') return true;
  if (fromUrl === '0' || fromUrl === 'false') return false;
  try {
    const saved = localStorage.getItem(REDUCED_TRANSPARENCY_KEY);
    if (saved === '1') return true;
    if (saved === '0') return false;
  } catch { /* private mode */ }
  return null;
}

function subscribeReducedTransparency(onChange: () => void) {
  reducedTransparencyMedia?.addEventListener('change', onChange);
  return () => reducedTransparencyMedia?.removeEventListener('change', onChange);
}

function readSystemReducedTransparency() {
  return reducedTransparencyMedia?.matches ?? false;
}

const GB = 1024 ** 3;
export function relTime(s: number | null | undefined, locale?: Locale): string {
  return trRelTime(s, locale);
}
const ymd = (s: number) => { const t = new Date(s * 1000); return `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`; };

function toSource(s: UiSource, locale: Locale): Source {
  const u = s.userinfo;
  const used = u ? ((u.upload ?? 0) + (u.download ?? 0)) / GB : 0;
  return {
    id: s.id, name: s.name, own: s.own, kind: s.kind, format: s.format, url: s.masked, origin: s.origin, count: s.count, updated: trRelTime(s.updatedAt, locale),
    traffic: u?.total ? { used: Math.round(used * 10) / 10, total: Math.round((u.total / GB) * 10) / 10 } : undefined,
    expire: u?.expire ? ymd(u.expire) : undefined,
    enabled: s.enabled, auto: s.auto, allowInsecure: s.allowInsecure, insecureCount: s.insecureCount, lastError: s.lastError,
    skipped: s.skipped
      ? s.skippedLabels?.length
        ? `${trBase('subs.skippedTag', { count: s.skipped }, locale)} (${s.skippedLabels.map(l => trSkippedLabel(l, locale)).join(locale === 'zh-CN' ? '、' : ', ')})`
        : trBase('subs.skippedTag', { count: s.skipped }, locale)
      : undefined,
  };
}

const DEFAULT_ROUTING: Routing = { cnDirect: true, rules: [] };
const EMPTY_NODE: Node = { id: '', name: '', city: '—', proto: '', group: '—', ms: null, exit: '—', geo: [0, 0] };
const EMPTY_CORP_VPNS: DetectedCorpVpn[] = [];
const DEFAULT_AI_GUARD_STATUS: AiGuardStatus = {
  state: 'off',
  enabled: false,
  pinned_node_id: null,
  pinned_node_name: null,
  pinned_line_type: 'unknown',
  pinned_egress_ip: null,
  observed_egress_ip: null,
  enabled_services: [],
  block_telemetry: true,
  reason: null,
  corp_vpn_conflict: null,
};
const DEFAULT_AI_GUARD_CONFIG: AiGuardConfig = {
  enabled: false,
  pinned_node_id: null,
  pinned_egress_ip: null,
  block_telemetry: true,
  services: { gemini: true, chat_gpt: true, claude: false, cursor: false, grok: false },
};

function useStore() {
  const [st, setSt] = useState<AppState | null>(null);
  const hotkeyRecording = useHotkeyRecording(st?.settings.hotkeys);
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
  const sysReducedTrans = useSyncExternalStore(subscribeReducedTransparency, readSystemReducedTransparency);
  const [reducedTransOverride, setReducedTransOverride] = useState(readReducedTransparencyOverride);
  useEffect(() => {
    // The tray stays mounted when hidden. Storage events come from the other window.
    const sync = (event: StorageEvent) => {
      if (event.key === REDUCED_TRANSPARENCY_KEY || event.key === null) {
        setReducedTransOverride(readReducedTransparencyOverride());
      }
    };
    window.addEventListener('storage', sync);
    return () => window.removeEventListener('storage', sync);
  }, []);
  const reducedTransparency = reducedTransOverride ?? sysReducedTrans;
  // Keep this independent of deferred theme transitions, which can finish after a media change.
  useLayoutEffect(() => {
    document.documentElement.dataset.reducedTransparency = String(reducedTransparency);
  }, [reducedTransparency]);
  const setReducedTransparency = useCallback((next: boolean) => {
    setReducedTransOverride(next);
    try { localStorage.setItem(REDUCED_TRANSPARENCY_KEY, next ? '1' : '0'); } catch { /* private mode */ }
  }, []);
  const [langOverride, setLangOverride] = useState<LanguageMode | null>(() => {
    const fromUrl = q.get('lang');
    if (fromUrl === 'system' || fromUrl === 'zh-CN' || fromUrl === 'en') return fromUrl;
    return null;
  });
  // The cache is a startup fallback, not a pending change to backend settings.
  const [startupLanguage] = useState<LanguageMode>(() => {
    try {
      const saved = localStorage.getItem('ofvpn.language');
      if (saved === 'system' || saved === 'zh-CN' || saved === 'en') return saved;
    } catch { /* private mode */ }
    return 'system';
  });
  const langMode: LanguageMode = langOverride ?? st?.settings.language ?? startupLanguage;
  const locale: Locale = resolveLocale(langMode);
  useLayoutEffect(() => { setCurrentLocale(locale); }, [locale]);
  const tr = useCallback((key: DictKey, vars?: Record<string, string | number>) => trBase(key, vars, locale), [locale]);
  const t: Tok = tokensFor(uiStyle, mode) ?? TOK[mode];
  const rCtrl = win11 ? 4 : 10;
  const rCard = win11 ? 8 : 16;
  const rModal = win11 ? 8 : 20;

  const [view, setView] = useState<View>(pick('view', ['main', 'tray', 'onboard'] as const, 'main'));
  const checkedOnboarding = useRef(false);
  const [page, setBasePage] = useState<Page>(() => pick('page', ['home', 'nodes', 'connections', 'network', 'cf', 'analysis', 'rules'] as const, 'home'));
  const [addOpen, setAddOpen] = useState<string | null>(() => {
    const k = q.get('add') as 'yaml' | 'links' | 'url' | null;
    return demo && k && k in demo.samples ? demo.samples[k] : null;
  });
  const [importPending, setImportPending] = useState(false);
  // A restore can outlive its detail page. Keep the lock with the writes,
  // including the interval before React commits the disabled controls.
  const importing = useRef(false);
  const runImport = useCallback(async <T,>(write: () => Promise<T>) => {
    if (importing.current) throw new Error('Import already in progress');
    importing.current = true;
    setImportPending(true);
    try { return await write(); }
    finally {
      importing.current = false;
      setImportPending(false);
    }
  }, []);
  const [settings, setSettingsLocation] = useState(() => initialSettingsLocation(q));
  const openSettings = useCallback((target?: SettingsTarget) => {
    // A repeated shortcut or tray action must keep the active panel and its draft.
    setSettingsLocation(current => target ? settingsLocation(target) : current ?? settingsLocation('general'));
  }, []);
  const closeSettings = useCallback(() => setSettingsLocation(null), []);
  const setPage = useCallback((next: Page | LegacySettingsPage) => {
    // Older callers still send page names. None of them become a base page.
    if (next === 'settings' || next === 'cages' || next === 'logs' || next === 'isp') {
      openSettings(next === 'settings' ? undefined : next);
      return;
    }
    if (importPending) return;
    closeSettings();
    setAddOpen(null);
    setBasePage(next);
  }, [importPending, openSettings, closeSettings]);
  const [nodesTab, setNodesTab] = useState<NodesTab>(pick('tab', ['lines', 'sources'] as const, 'lines'));
  const openNodes = useCallback((tab: NodesTab = 'lines') => {
    setNodesTab(tab);
    setPage('nodes');
  }, [setPage]);
  // Warnings stay open until dismissed. Retain the original backend text across language changes.
  const [queuedToasts, setToasts] = useState<(ToastInput & { id: number })[]>([]);
  const toasts = useMemo(() => queuedToasts.map((x): Toast => {
    if ('fallback' in x) {
      return { id: x.id, title: userMsg(x.error, trBase(x.fallback, undefined, locale), locale), tone: 'bad', settingsSection: x.settingsSection };
    }
    return x.fromBackend ? trToast(x, locale) : x;
  }), [queuedToasts, locale]);
  const [visible, setVisible] = useState(() => !isWindowHidden());
  const tid = useRef(1);

  const toast = useCallback((x: ToastInput) => {
    const id = tid.current++;
    setToasts(ts => [...ts.slice(-2), { ...x, id }]);
  }, []);
  const dropToast = useCallback((id: number) => setToasts(ts => ts.filter(x => x.id !== id)), []);
  /** run a backend call; errors become a toast (never logged with payloads) */
  const commandError = useCallback((e: unknown, fallback: DictKey, settingsSection?: SettingsSection) => {
    toast({ error: errorDetail(e), fallback, settingsSection });
  }, [toast]);
  const call = useCallback(async function <T>(p: Promise<T>, fallback: DictKey = 'err.short', settingsSection?: SettingsSection): Promise<T | undefined> {
    try { return await p; } catch (e) { commandError(e, fallback, settingsSection); return undefined; }
  }, [commandError]);
  /** 执行无返回值的后端命令并显式返回布尔成功态，避免依赖 IPC 将 void 序列化为 null 的巧合。 */
  const callVoid = useCallback(async (p: Promise<unknown>, fallback: DictKey = 'err.short', settingsSection?: SettingsSection): Promise<boolean> => {
    try { await p; return true; } catch (e) { commandError(e, fallback, settingsSection); return false; }
  }, [commandError]);

  // ── AI 防泄露 (AI Guard) ──
  const [aiGuardStatusOverride, setAiGuardStatusOverride] = useState<AiGuardStatus | null>(null);
  const [aiGuardConfigState, setAiGuardConfigState] = useState<AiGuardConfig | null>(null);
  const [aiGuardCandidates, setAiGuardCandidates] = useState<AiLineCandidate[]>([]);
  const [aiGuardLocale, setAiGuardLocale] = useState<LocalePreview | null>(null);
  const aiGuardSeqRef = useRef(0);
  const refreshAiGuardStatus = useCallback(() => {
    const seq = ++aiGuardSeqRef.current;
    return api.aiGuardStatus().then(next => {
      if (aiGuardSeqRef.current === seq) setAiGuardStatusOverride(next);
      return next;
    }, () => undefined);
  }, []);
  const refreshAiGuardConfig = useCallback(() => {
    return api.aiGuardConfig().then(next => {
      setAiGuardConfigState(next);
      return next;
    }, () => undefined);
  }, []);
  const loadAiGuardCandidates = useCallback(async () => {
    try {
      const list = await api.aiGuardCandidates();
      setAiGuardCandidates(list);
      return list;
    } catch { return []; }
  }, []);
  const loadAiGuardLocalePreview = useCallback(async () => {
    try {
      const pv = await api.aiGuardLocalePreview();
      setAiGuardLocale(pv);
      return pv;
    } catch { return undefined; }
  }, []);
  const setAiGuardConfig = useCallback(async (next: AiGuardConfig) => {
    const res = await call(api.aiGuardSetConfig(next), 'aiGuard.err.setConfig');
    if (res) {
      setAiGuardStatusOverride(res);
      void refreshAiGuardConfig();
      void loadAiGuardLocalePreview();
    }
    return res;
  }, [call, refreshAiGuardConfig, loadAiGuardLocalePreview]);
  const retryAiGuard = useCallback(async () => {
    const res = await call(api.aiGuardRetry(), 'aiGuard.err.retry');
    if (res) setAiGuardStatusOverride(res);
    return res;
  }, [call]);
  const confirmAiGuardIp = useCallback(async () => {
    const res = await call(api.aiGuardConfirmIp(), 'aiGuard.err.confirmIp');
    if (res) {
      setAiGuardStatusOverride(res);
      void refreshAiGuardConfig();
    }
    return res;
  }, [call, refreshAiGuardConfig]);
  const alignAiGuardLocale = useCallback(async () => {
    const res = await call(api.aiGuardAlignLocale(), 'aiGuard.err.alignLocale');
    if (res) void loadAiGuardLocalePreview();
    return res;
  }, [call, loadAiGuardLocalePreview]);
  const restoreAiGuardLocale = useCallback(async () => {
    const res = await call(api.aiGuardRestoreLocale(), 'aiGuard.err.restoreLocale');
    if (res) void loadAiGuardLocalePreview();
    return res;
  }, [call, loadAiGuardLocalePreview]);

  // ── backend subscription ──
  useEffect(() => {
    let alive = true;
    let latestPush: AppState | undefined;
    let readFailed = false;
    const checkOnboarding = (s: AppState) => {
      // 首次运行且没有订阅 → 引导页；跳过过就不再弹（HIG：能跳过就跳过，跳过后不再重复）
      if (checkedOnboarding.current) return;
      checkedOnboarding.current = true;
      let skipped = false;
      try { skipped = localStorage.getItem('ofvpn.onboard.skipped') === '1'; } catch { /* private mode */ }
      if (!q.get('view') && !initialSettingsLocation(q) && s.sources.length === 0 && !skipped) setView(v => (v === 'main' ? 'onboard' : v));
    };
    const receiveState = (s: AppState) => {
      setSt(s);
      if (s.settings.theme === 'auto') setAutoTick(Date.now());
      if (s.aiGuard) setAiGuardStatusOverride(s.aiGuard);
      if (s.settings.aiGuard) setAiGuardConfigState(s.settings.aiGuard);
    };
    const vis = () => {
      const shown = !isWindowHidden();
      setVisible(shown);
      // WebView2 can suspend the schedule timer while the window is hidden.
      if (shown) setAutoTick(Date.now());
    };
    const offs = [
      api.on('state', s => {
        if (!alive) return;
        latestPush = s;
        receiveState(s);
        if (readFailed) {
          readFailed = false;
          setLoadErr(null);
          checkOnboarding(s);
        }
        // 仅在后端状态已追平乐观设置时清理 override，避免测速进度等无关推送把外观瞬间回弹
        setThemeOverride(cur => (cur === null || s.settings.theme === cur ? null : cur));
        setScheduleOverride(cur => (cur === null || JSON.stringify(s.settings.themeSchedule) === JSON.stringify(cur) ? null : cur));
        setStyleOverride(cur => (cur === null || s.settings.uiStyle === cur ? null : cur));
        if (!q.get('lang')) {
          setLangOverride(cur => (cur === null || s.settings.language === cur ? null : cur));
          if (s.settings.language) {
            try { localStorage.setItem('ofvpn.language', s.settings.language); } catch { /* private mode */ }
          }
        }
      }),
      api.on('toast', x => { if (alive) toast({ ...x, fromBackend: true }); }),
      api.on('ai-guard-alert', () => {
        if (!alive || view === 'tray') return;
        void refreshAiGuardStatus();
      }),
      api.on('visibility', shown => {
        if (!alive) return;
        // Document visibility and shell visibility can change independently.
        setShellWindowHidden(!shown);
        vis();
      }),
    ];
    api.getState().then(snapshot => {
      if (!alive) return;
      // A push can arrive before getState resolves. Use it for startup decisions too.
      const s = latestPush ?? snapshot;
      if (!latestPush) {
        receiveState(s);
        if (!q.get('lang') && s.settings.language) {
          setLangOverride(cur => (cur === null || s.settings.language === cur ? null : cur));
          try { localStorage.setItem('ofvpn.language', s.settings.language); } catch { /* private mode */ }
        }
      }
      checkOnboarding(s);
    }, e => {
      if (!alive) return;
      if (latestPush) checkOnboarding(latestPush);
      else {
        readFailed = true;
        setLoadErr(userMsg(e, trBase('err.loadState')));
      }
    });
    document.addEventListener('visibilitychange', vis);
    return () => { alive = false; offs.forEach(f => f()); document.removeEventListener('visibilitychange', vis); };
  }, [toast, view, refreshAiGuardStatus]);

  const prevModeRef = useRef<Mode | null>(null);
  const vtSeqRef = useRef(0);
  // 使用 useLayoutEffect 在首帧绘制前同步写入 theme-dark / theme-light，避免首屏闪白与 CSS 变量过渡卡死在旧主题色
  useLayoutEffect(() => {
    const el = document.documentElement;
    const apply = () => {
      el.classList.remove('theme-light', 'theme-dark');
      el.classList.add(`theme-${mode}`);
      el.lang = locale;
      el.dataset.style = uiStyle === 'win11' ? 'win11' : 'apple';
      if (uiStyle !== 'win11') el.dataset.backdrop = 'solid';
      else if (el.dataset.backdrop === 'solid') el.dataset.backdrop = 'mica';
      document.querySelector('meta[name="theme-color"]')?.setAttribute('content', t.bg);
    };

    const modeChanged = prevModeRef.current !== null && prevModeRef.current !== mode;
    prevModeRef.current = mode;

    // 仅在真正发生明暗切换、页面可见、未开启减弱动态且未处于截图冻结态时启用 340ms 整屏同步柔和溶隐
    const doc = document as Document & { startViewTransition?: (cb: () => void) => { finished: Promise<void> } };
    const allowMotion = typeof window !== 'undefined'
      && !window.matchMedia('(prefers-reduced-motion: reduce)').matches
      && !q.get('freeze')
      && !document.hidden;

    if (modeChanged && allowMotion && typeof doc.startViewTransition === 'function') {
      const seq = ++vtSeqRef.current;
      el.classList.add('theme-switching');
      const vt = doc.startViewTransition(() => {
        apply();
        void el.offsetHeight;
      });
      vt.finished.catch(() => {}).finally(() => {
        if (vtSeqRef.current === seq) el.classList.remove('theme-switching');
      });
      return;
    }

    if (modeChanged) {
      // 不支持 View Transitions 时先强制刷新样式再分两帧恢复过渡，杜绝输入框闪白或颜色卡死
      el.classList.add('theme-switching');
      apply();
      void el.offsetHeight;
      let raf2 = 0;
      const raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => el.classList.remove('theme-switching'));
      });
      return () => {
        cancelAnimationFrame(raf1);
        if (raf2) cancelAnimationFrame(raf2);
        el.classList.remove('theme-switching');
      };
    }

    apply();
  }, [mode, uiStyle, t.bg, locale]);

  // 自动主题模式下，仅由主窗口同步原生窗口底色与标题栏明暗（托盘窗口无需重复调用，不随无关 state 推送重复触发）
  const ready = st !== null;
  useEffect(() => {
    if (view === 'tray' || themeMode !== 'auto' || !ready) return;
    api.syncWindowTheme(mode).catch(() => {});
  }, [view, themeMode, mode, ready]);


  const conn: Conn = st?.conn ?? 'off';
  const since = st?.since ?? null;
  const pendingReload = st?.pendingReload ?? false;

  // Refresh AI Guard status & config on connect / disconnect / reload transitions (main window only).
  useEffect(() => {
    if (view === 'tray' || !ready) return;
    void refreshAiGuardStatus();
    void refreshAiGuardConfig();
  }, [view, ready, conn, pendingReload, refreshAiGuardStatus, refreshAiGuardConfig]);

  // ── clipboard prompt: one read per window focus (in the backend); prompt only, never auto-import ──
  const [clip, setClipRaw] = useState<ClipOffer | null>(null);
  const clipSeqRef = useRef(0);
  useEffect(() => {
    if (view === 'tray') return;
    let alive = true;
    const check = () => {
      const seq = ++clipSeqRef.current;
      api.clipboardCheck().then(o => { if (alive && clipSeqRef.current === seq && o) setClipRaw(o); }, () => {});
    };
    window.addEventListener('focus', check);
    // StrictMode replays this effect. Only the live instance may consume the one-shot offer.
    if (document.hasFocus() || q.get('clip') === '1') queueMicrotask(() => { if (alive) check(); });
    return () => { alive = false; window.removeEventListener('focus', check); };
  }, [view]);
  const dismissClip = useCallback(() => { clipSeqRef.current++; setClipRaw(null); api.clipboardDismiss().catch(() => {}); }, []);
  const takeClip = useCallback(async () => {
    clipSeqRef.current++;
    setClipRaw(null);
    const text = await call(api.clipboardTake());
    if (text) setAddOpen(current => current ?? text);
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
  const sources: Source[] = useMemo(() => (st?.sources ?? []).map(s => toSource(s, locale)), [st?.sources, locale]);

  const selectedId = st?.selected ?? null;
  const autoMode = selectedId == null;
  const activeKey = st?.active ?? st?.selected ?? '';
  // Originals precede their optimized copies. Prefer the exact active tag
  // before falling back to the base when a copy is no longer listed.
  const cur = allNodes.find(n => n.id === activeKey)
    ?? allNodes.find(n => activeKey.startsWith(`${n.id}-优选`))
    ?? allNodes.find(n => n.src === 'own')
    ?? null;
  const nodeId = cur?.id ?? '';
  const node: Node = cur
    ? { id: cur.id, name: cur.name, city: cur.city, proto: cur.proto, group: cur.group, ms: cur.ms, exit: st?.exitIp ?? '—', geo: cur.geo }
    : EMPTY_NODE;
  const manual = allNodes.find(n => n.id === selectedId);
  const manualName = manual ? (manual.city && manual.city !== '—' ? manual.city : manual.name) : tr('home.thisLine');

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
  const connect = useCallback(() => { void callVoid(api.connect(), undefined, 'network'); }, [callVoid]);
  /** 断开不再二次确认：这是高频低风险操作，改用一条可读的 toast 说明现在的网络状态。 */
  const disconnect = useCallback(async () => {
    if (await callVoid(api.disconnect(), 'err.disconnect')) {
      toast({ title: trBase('conn.disconnectedToast'), description: trBase('conn.disconnectedToastDesc') });
    }
  }, [callVoid, toast]);
  const [confirmations, setConfirmations] = useState<Confirmation[]>([]);
  const nextConfirmation = useRef(0);
  // 托盘请求等设置关闭再显示，期间不阻塞设置内发起的确认。
  const ask = confirmations.find(item => !item.waitForSettings || !settings) ?? null;
  const askConfirm = useCallback((message: ConfirmText, confirmLabel: ConfirmText = trBase('common.ok'), opts: ConfirmOptions = {}) => new Promise<boolean>(resolve => {
    const item = { id: ++nextConfirmation.current, message, confirmLabel, ...opts, resolve };
    setConfirmations(queue => [...queue, item]);
  }), []);
  const answerAsk = useCallback((v: boolean) => {
    if (!ask) return;
    setConfirmations(queue => queue.filter(item => item !== ask));
    ask.resolve(v);
  }, [ask]);
  const requestDisconnect = useCallback(() => { void disconnect(); }, [disconnect]);
  const runTest = useCallback(() => { call(api.runTest()); }, [call]);
  const testNodes = useCallback((id?: string) => { call(api.testNodes(id), 'err.testNodes'); }, [call]);
  const cancelTest = useCallback(() => { call(api.cancelTest(), 'err.cancelTest'); }, [call]);
  const setSettings = useCallback((p: Partial<Settings>) => callVoid(api.setSettings(p), 'err.saveSettings'), [callVoid]);
  const setThemeMode = useCallback(async (m: ThemeMode) => {
    if (m === 'auto') setAutoTick(Date.now());
    setThemeOverride(m);
    const ok = await setSettings({ theme: m });
    if (!ok) setThemeOverride(cur => rollbackFailedOverride(cur, m, false));
    return ok;
  }, [setSettings]);
  const setThemeSchedule = useCallback(async (s: ThemeSchedule) => {
    setScheduleOverride(s);
    const ok = await setSettings({ themeSchedule: s });
    if (!ok) setScheduleOverride(cur => rollbackFailedOverride(cur, s, false));
    return ok;
  }, [setSettings]);
  const setUiStyle = useCallback(async (s: UiStyle) => {
    if (typeof document !== 'undefined' && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
      const el = document.documentElement;
      el.dataset.styleSwitching = 'true';
      window.setTimeout(() => { delete el.dataset.styleSwitching; }, 240);
    }
    setStyleOverride(s);
    const ok = await setSettings({ uiStyle: s });
    if (!ok) setStyleOverride(cur => rollbackFailedOverride(cur, s, false));
    return ok;
  }, [setSettings]);
  const setLanguage = useCallback(async (m: LanguageMode) => {
    let prevLang: string | null = null;
    setLangOverride(m);
    try {
      prevLang = localStorage.getItem('ofvpn.language');
      localStorage.setItem('ofvpn.language', m);
    } catch { /* private mode */ }
    const ok = await setSettings({ language: m });
    if (!ok) {
      setLangOverride(cur => rollbackFailedOverride(cur, m, false));
      try {
        if (localStorage.getItem('ofvpn.language') === m) {
          if (prevLang !== null) localStorage.setItem('ofvpn.language', prevLang);
          else localStorage.removeItem('ofvpn.language');
        }
      } catch { /* private mode */ }
    }
    return ok;
  }, [setSettings]);
  const setSyncSub = useCallback((v: boolean) => setSettings({ syncSub: v }), [setSettings]);
  const setWeekly = useCallback((v: boolean) => setSettings({ schedule: v ? 'weekly' : 'off' }), [setSettings]);
  const setSchedule = useCallback((v: string) => setSettings({ schedule: v as Settings['schedule'] }), [setSettings]);
  const setAutostart = useCallback((v: boolean) => setSettings({ autostart: v }), [setSettings]);
  const setAutoConnectOnStart = useCallback((v: boolean) => setSettings({ autoConnectOnStart: v }), [setSettings]);
  /** 优选 IP 模式: 自动 = 所有符合条件的内核线路，关闭 = 一条都不换 */
  const setCfMode = useCallback((m: 'auto' | 'none') => setSettings({ cfMode: m }), [setSettings]);
  /** Saves the whole routing table; the backend validates again (errors become a toast). */
  const saveRouting = useCallback((routing: Routing) => callVoid(api.setSettings({ routing }), 'err.saveRouting'), [callVoid]);
  // Patch only the intended fields. Another window can change the rest during a confirmation.
  const saveTraffic = useCallback((traffic: Partial<TrafficSettings>) => callVoid(api.setSettings({ traffic }), 'err.saveSettings'), [callVoid]);
  // Tray → 仅系统代理: the tray menu never switches directly; it shows the main window and asks
  // this window to run the same 「保护不完整」 confirmation as 设置 → 网络 → 接管方式.
  const proxyConfirmRef = useRef({ traffic: st?.settings.traffic ?? DEFAULT_TRAFFIC, view, saveTraffic, askConfirm });
  useEffect(() => {
    proxyConfirmRef.current = { traffic: st?.settings.traffic ?? DEFAULT_TRAFFIC, view, saveTraffic, askConfirm };
  });
  const proxyConfirmBusy = useRef(false);
  useEffect(() => {
    if (view === 'tray') return;
    return api.on('tray-confirm-proxy-only', () => {
      const cur = proxyConfirmRef.current;
      if (cur.view === 'tray' || proxyConfirmBusy.current || cur.traffic.mode === 'proxy') return;
      proxyConfirmBusy.current = true;
      void (async () => {
        try {
          const ok = await cur.askConfirm(proxyOnlyWarning, lang => trBase('traffic.proxyOnlyConfirmBtn', undefined, lang), {
            title: lang => trBase('traffic.proxyOnlyConfirmTitle', undefined, lang), danger: true, waitForSettings: true,
          });
          if (!ok) return;
          const latest = proxyConfirmRef.current.traffic;
          if (latest.mode !== 'proxy') await proxyConfirmRef.current.saveTraffic({ mode: 'proxy' });
        } finally {
          proxyConfirmBusy.current = false;
        }
      })();
    });
  }, [view]);
  const saveDns = useCallback((dns: Partial<DnsSettings>) => callVoid(api.setSettings({ dns }), 'err.saveSettings'), [callVoid]);
  const saveNodeDnsFallback = useCallback((v: 'ask' | 'allow' | 'never') => callVoid(api.setSettings({ nodeDnsFallback: v }), 'err.saveSettings'), [callVoid]);
  const saveNodeTestFallback = useCallback((v: string) => callVoid(api.setSettings({ nodeTestFallback: v }), 'err.saveSettings'), [callVoid]);
  const saveUploadBase = useCallback((v: string) => callVoid(api.setSettings({ uploadBase: v }), 'err.saveSettings'), [callVoid]);
  const setAutoCheckUpdate = useCallback((v: boolean) => setSettings({ autoCheckUpdate: v }), [setSettings]);
  const skipUpdateVersion = useCallback((v: string | null) => setSettings({ skippedUpdateVersion: v }), [setSettings]);
  const checkUpdate = useCallback(async () => await call(api.checkUpdate(), 'err.checkUpdate'), [call]);
  const downloadUpdate = useCallback(() => callVoid(api.downloadUpdate(), 'err.downloadUpdate'), [callVoid]);
  const cancelUpdateDownload = useCallback(() => call(api.cancelUpdateDownload(), 'err.cancelDownload'), [call]);
  const installUpdate = useCallback(() => callVoid(api.installUpdate(), 'err.installUpdate'), [callVoid]);
  const openFeedbackIssue = useCallback(async (category?: string, summary?: string) => await call(api.openFeedbackIssue(category, summary), 'err.openFeedback'), [call]);
  const openReleasePage = useCallback(async () => await call(api.openReleasePage(), 'err.openRelease'), [call]);
  /** 安装/修复核心服务: errors (UAC denied / failed) become a red toast with the exact reason. */
  const repairService = useCallback(() => callVoid(api.repairService(), 'err.repairService'), [callVoid]);
  const restoreSystemProxy = useCallback(() => callVoid(api.restoreSystemProxy()), [callVoid]);
  const applyPendingReload = useCallback(() => callVoid(api.applyPendingReload()), [callVoid]);
  const saveIsp = useCallback((isp: IspSettings, password?: string | null) => callVoid(api.saveIsp(isp, password)), [callVoid]);
  const setIsp = useCallback((v: boolean) => { if (st) saveIsp({ ...st.isp, enabled: v }); }, [st, saveIsp]);
  const patchSource = useCallback((id: string, p: Partial<Pick<Source, 'name' | 'enabled' | 'auto' | 'allowInsecure'>>) => { call(api.setSource(id, p), undefined, 'data'); }, [call]);
  /** 编辑订阅: replace the URL or the pasted body in place. Resolves false on failure so the
   *  dialog can stay open with the text the user typed. */
  const editSource = useCallback((id: string, p: { url: string } | { body: string }) =>
    callVoid(api.setSource(id, p), 'err.saveSource', 'data'), [callVoid]);
  const removeSource = useCallback((id: string) => callVoid(api.removeSource(id), undefined, 'data'), [callVoid]);
  const refreshSource = useCallback((id?: string) => callVoid(api.refreshSources(id), undefined, 'data'), [callVoid]);
  const importSource = useCallback((input: string, own: boolean, name?: string, migrateRules?: boolean, inlineOnly?: boolean) =>
    runImport(() => api.importSource(input, own, name, migrateRules, inlineOnly)), [runImport]);
  const previewImport = useCallback((input: string, own: boolean, inlineOnly?: boolean) => api.previewImport(input, own, inlineOnly), []);
  const addManualNode = useCallback((link: string | null, node: ManualNode | null) => api.addManualNode(link, node), []);
  const getManualNode = useCallback((name: string) => api.getManualNode(name), []);
  const updateManualNode = useCallback((name: string, node: ManualNode) => api.updateManualNode(name, node), []);
  const deleteManualNode = useCallback((name: string) => callVoid(api.deleteManualNode(name)), [callVoid]);
  const duplicateManualNode = useCallback(async (name: string) =>
    (await call(api.duplicateManualNode(name), 'err.actionFailed')) ?? null, [call]);
  const revealOwn = useCallback(() => api.revealOwn(), []);
  const revealSource = useCallback((id: string) => api.revealSource(id), []);
  const selectGroupMember = useCallback((id: string, member: string) => callVoid(api.selectGroupMember(id, member), 'err.switchGroup'), [callVoid]);
  const resumeGroupAuto = useCallback((id: string) => callVoid(api.resumeGroupAuto(id), 'err.resumeGroup'), [callVoid]);
  const confirmGroupSwitch = useCallback((id: string, accept: boolean) => callVoid(api.confirmGroupSwitch(id, accept), 'err.actionFailed'), [callVoid]);
  const copySource = useCallback((id: string) => callVoid(api.copySourceUrl(id)), [callVoid]);
  const saveUploadKey = useCallback((k: string | null) => callVoid(api.saveUploadKey(k)), [callVoid]);
  const clearSubscription = useCallback(() => callVoid(api.clearSubscription()), [callVoid]);
  const resetConfig = useCallback(() => callVoid(api.resetConfig()), [callVoid]);
  const clearLocalData = useCallback(() => callVoid(api.clearLocalData()), [callVoid]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [statsErr, setStatsErr] = useState<string | null>(null);
  const statsSeqRef = useRef(0);
  // 读失败必须可见：null 数据渲染成 0 会把"读不到"伪装成"没用过"
  const loadStats = useCallback(() => {
    const seq = ++statsSeqRef.current;
    api.getStats().then(
      s => { if (statsSeqRef.current === seq) { setStats(s); setStatsErr(null); } },
      e => { if (statsSeqRef.current === seq) setStatsErr(userMsg(e, trBase('err.readStats'))); },
    );
  }, []);

  // ── live connections (连接 page) ──
  // 轮询生命周期统一由挂载中的 Connections 页面控制（含暂停态），此处仅提供防乱序拉取方法，杜绝双重轮询
  const [conns, setConns] = useState<UiConn[] | null>(null);
  // A poll started in the previous session can finish after reconnect. Keep the session stamp
  // from the moment the request started so that late result is not shown as the new session.
  const [connsSession, setConnsSession] = useState<number | null | undefined>(undefined);
  const [connsErr, setConnsErr] = useState<string | null>(null);
  const connsSeqRef = useRef(0);
  const loadConns = useCallback(async () => {
    const seq = ++connsSeqRef.current;
    const session = since;
    try {
      const next = await api.getConnections();
      if (connsSeqRef.current === seq) { setConns(next); setConnsSession(session); setConnsErr(null); }
    } catch (e) {
      if (connsSeqRef.current === seq) { setConns([]); setConnsSession(session); setConnsErr(userMsg(e, trBase('err.readConns'))); }
    }
  }, [since]);
  const liveConn = conn === 'on' || conn === 'down';
  // Resolve whether the backend accepted the close, so a paused snapshot only drops rows
  // that were really closed (a failed close used to make the row vanish until refresh resumed).
  const closeConn = useCallback(async (id: string) => {
    const ok = await callVoid(api.closeConnection(id), 'err.closeConn');
    await loadConns();
    return ok;
  }, [callVoid, loadConns]);
  const closeAllConns = useCallback(async () => {
    const ok = await callVoid(api.closeAllConnections(), 'err.closeAllConns');
    await loadConns();
    return ok;
  }, [callVoid, loadConns]);

  // ── service log (日志 page) ──
  // 轮询生命周期统一由挂载中的 Logs 页面控制，此处仅提供防乱序拉取方法，杜绝双重轮询
  const [logs, setLogs] = useState<UiLog | null>(null);
  const [logsErr, setLogsErr] = useState<string | null>(null);
  const [appLogs, setAppLogs] = useState<UiLog | null>(null);
  const [appLogsErr, setAppLogsErr] = useState<string | null>(null);
  const [logsAuto, setLogsAuto] = useState(true);
  const logsSeqRef = useRef(0);
  const appLogsSeqRef = useRef(0);
  const loadLogs = useCallback(async (n = 500, signal?: AbortSignal) => {
    const seq = ++logsSeqRef.current;
    try {
      const next = await api.getLogs(n);
      if (logsSeqRef.current === seq && !signal?.aborted) { setLogs(next); setLogsErr(null); return true; }
    } catch (e) {
      if (logsSeqRef.current === seq && !signal?.aborted) setLogsErr(userMsg(e, trBase('err.readLogs')));
    }
    return false;
  }, []);
  const loadAppLogs = useCallback(async (n = 500, signal?: AbortSignal) => {
    const seq = ++appLogsSeqRef.current;
    try {
      const next = await api.getAppLogs(n);
      if (appLogsSeqRef.current === seq && !signal?.aborted) { setAppLogs(next); setAppLogsErr(null); return true; }
    } catch (e) {
      if (appLogsSeqRef.current === seq && !signal?.aborted) setAppLogsErr(userMsg(e, trBase('err.readAppLogs')));
    }
    return false;
  }, []);
  // Keep the last successful destination available after the toast expires,
  // even when the user switches categories while the export is running.
  const [diagnosticPath, setDiagnosticPath] = useState('');
  const exportDiagnostics = useCallback(async () => {
    const path = await call(api.exportDiagnostics(), 'err.exportDiag');
    if (path) setDiagnosticPath(path);
    return path;
  }, [call]);

  // ── 配置方案 (profiles) ──
  // Which one is 当前 is derived by the backend (a stored flag would go stale on the first edit),
  // so nothing here caches it: the UI reads `activeProfile` off the state it already gets.
  const saveProfile = useCallback((name: string, id?: string | null) =>
    callVoid(api.saveProfile(name, id ?? null), 'err.saveProfile'), [callVoid]);
  const applyProfile = useCallback((id: string) =>
    callVoid(api.applyProfile(id), 'err.applyProfile'), [callVoid]);
  const renameProfile = useCallback((id: string, name: string) =>
    callVoid(api.renameProfile(id, name), 'err.renameProfile'), [callVoid]);
  const deleteProfile = useCallback((id: string) =>
    callVoid(api.deleteProfile(id), 'err.deleteProfile'), [callVoid]);

  // ── 深链 (clash:// / ofvpn://) ──
  // The prompt only appears when a link arrived; accepting it goes through the same import path as
  // 添加订阅, so a link can never do something the UI could not do by hand.
  const acceptLink = useCallback(() => call(runImport(() => api.acceptLink()), 'err.acceptLink', 'data'), [call, runImport]);
  const dismissLink = useCallback(async () => { await call(api.dismissLink(), 'err.dismissLink'); }, [call]);

  // ── 节点解析兜底确认 ──
  // 境外 DoH 全不可达且无钉扎时的一次性同意；remember 把选择写进设置，弹窗不再重复。
  const answerDnsFallback = useCallback(async (allow: boolean, remember: boolean) => {
    await call(api.answerDnsFallback(allow, remember), 'err.submit');
  }, [call]);

  // ── 备份 / 恢复 ──
  // The file is written by the backend (there is no file dialog plugin), so the UI shows the path
  // it got back. A restore returns what it could not bring back instead of a bare "成功".
  const exportBackup = useCallback(async (withSecrets: boolean, passphrase?: string | null) =>
    await call(api.exportBackup(withSecrets, passphrase ?? null), 'err.exportBackup'), [call]);
  const importBackup = useCallback(async (json: string, passphrase?: string | null, opts?: { throwOnError?: boolean }) => {
    const request = runImport(() => api.importBackup(json, passphrase ?? null));
    return opts?.throwOnError ? request : call(request, 'err.importBackup');
  }, [call, runImport]);

  // mock-only demo controls (DemoPanel, screenshot automation). `demo` is null in production.
  const setConn = useCallback((c: Conn) => demo?.setConn(c), []);
  const allDown = useCallback(() => demo?.setConn('down'), []);
  const ispFail = useCallback(() => demo?.ispFail(), []);

  return {
    ready: st !== null, loadErr, raw: st, hotkeyRecording, ask, answerAsk, askConfirm, requestDisconnect,
    themeMode, setThemeMode, themeSchedule, setThemeSchedule, autoSunTimes: { sunrise: autoResolved.sunrise, sunset: autoResolved.sunset }, mode, t, uiStyle, setUiStyle, win11, reducedTransparency, setReducedTransparency, rCtrl, rCard, rModal, langMode, setLanguage, locale, tr, view, setView, page, setPage, nodesTab, setNodesTab, openNodes, settings, openSettings, closeSettings, conn, setConn, connect, disconnect, allDown,
    since, node, nodeId, selectedId, autoMode, manualName, selectAuto, setNodeId, nodes, test: (st?.test ?? 'idle') as TestState, runTest, cancelTest, tested: st?.tested ?? [],
    syncSub: st?.settings.syncSub ?? false, setSyncSub, weekly: st?.settings.schedule === 'weekly', setWeekly,
    schedule: st?.settings.schedule ?? 'off', setSchedule,
    autostart: st?.settings.autostart ?? false, setAutostart,
    autoConnectOnStart: st?.settings.autoConnectOnStart ?? false, setAutoConnectOnStart, setSettings,
    lastConnectedLine: st?.settings.lastConnectedLine ?? null,
    routing: st?.settings.routing ?? DEFAULT_ROUTING, saveRouting,
    traffic: st?.settings.traffic ?? DEFAULT_TRAFFIC, saveTraffic, dns: st?.settings.dns ?? DEFAULT_DNS, saveDns,
    appliedMode: st?.appliedMode ?? null, proxyDrift: st?.proxyDrift ?? false, serviceRepair: st?.serviceRepair ?? 'idle', repairService, restoreSystemProxy,
    pendingReload, applyPendingReload,
    conflict: st?.conflict ?? null, corpVpns: st?.corpVpns ?? EMPTY_CORP_VPNS,
    aiGuardStatus: aiGuardStatusOverride ?? st?.aiGuard ?? DEFAULT_AI_GUARD_STATUS,
    aiGuardConfig: aiGuardConfigState ?? st?.settings.aiGuard ?? DEFAULT_AI_GUARD_CONFIG,
    aiGuardCandidates, aiGuardLocale,
    refreshAiGuardStatus, refreshAiGuardConfig, loadAiGuardCandidates, loadAiGuardLocalePreview,
    setAiGuardConfig, retryAiGuard, confirmAiGuardIp, alignAiGuardLocale, restoreAiGuardLocale,
    isp: st?.isp.enabled ?? false, setIsp, ispCfg: st?.isp ?? null, ispHasPassword: st?.ispHasPassword ?? false, saveIsp, ispFail,
    toasts, toast, dropToast, visible,
    sources, patchSource, editSource, removeSource, refreshSource, importSource, previewImport, revealOwn, revealSource, copySource, selectGroupMember, resumeGroupAuto, confirmGroupSwitch,
    addManualNode, getManualNode, updateManualNode, deleteManualNode, duplicateManualNode,
    extNodes, addOpen, setAddOpen, importPending, clip, dismissClip, takeClip, showClip: setClipRaw,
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
    stats, statsErr, loadStats, conns: !liveConn ? [] : connsSession === since ? conns : null, connsErr: liveConn && connsSession === since ? connsErr : null, loadConns, closeConn, closeAllConns,
    logs, logsErr, loadLogs, appLogs, appLogsErr, loadAppLogs, exportDiagnostics, diagnosticPath, logsAuto, setLogsAuto,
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
  const [reduced, setReduced] = useState(() => (typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)').matches : false));
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const sync = () => setReduced(mq.matches);
    sync();
    mq.addEventListener?.('change', sync);
    return () => mq.removeEventListener?.('change', sync);
  }, []);
  return reduced;
}
