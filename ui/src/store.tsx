import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { EXT_NODES, NODES, SOURCES, SAMPLE_INPUT, type ExtNode, type Node, type Source } from './data';
import { TOK, type Mode, type Tok } from './theme';

export type Conn = 'off' | 'connecting' | 'on' | 'down';
export type Page = 'home' | 'nodes' | 'analysis' | 'isp' | 'settings';
export type View = 'main' | 'tray' | 'onboard';
export type TestState = 'idle' | 'running' | 'done' | 'error';
export interface Toast { id: number; title: string; description?: string; tone?: 'warn' | 'bad' | 'ok' }

const q = new URLSearchParams(location.search);
const pick = <T extends string>(k: string, all: readonly T[], d: T): T => {
  const v = q.get(k) as T | null;
  return v && all.includes(v) ? v : d;
};

const DEMO_SINCE_S = 2 * 3600 + 14 * 60 + 36; // 02:14:36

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

function useStore() {
  const [themeMode, setThemeMode] = useState<'system' | Mode>(pick('theme', ['system', 'light', 'dark'] as const, 'system'));
  const sysDark = useSystemDark();
  const mode: Mode = themeMode === 'system' ? (sysDark ? 'dark' : 'light') : themeMode;
  const t: Tok = TOK[mode];

  const [view, setView] = useState<View>(pick('view', ['main', 'tray', 'onboard'] as const, 'main'));
  const [page, setPage] = useState<Page>(pick('page', ['home', 'nodes', 'analysis', 'isp', 'settings'] as const, 'home'));
  const [conn, setConn] = useState<Conn>(pick('conn', ['off', 'connecting', 'on', 'down'] as const, 'on'));
  const [since, setSince] = useState(() => Date.now() - DEMO_SINCE_S * 1000);
  const [nodeId, setNodeId] = useState('lax-r');
  const [nodes, setNodes] = useState<Node[]>(NODES);
  const [test, setTest] = useState<TestState>(pick('test', ['idle', 'running', 'done', 'error'] as const, 'idle'));
  const [syncSub, setSyncSub] = useState(false);
  const [weekly, setWeekly] = useState(true);
  const [autostart, setAutostart] = useState(true);
  const [isp, setIsp] = useState(q.get('isp') === '1');
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [now, setNow] = useState(Date.now());
  const [speed, setSpeed] = useState({ up: 1.2, down: 8.6 });
  const tid = useRef(1);

  // ── 多订阅 ──
  const [sources, setSources] = useState<Source[]>(() => SOURCES.map(x => (x.id === 'xh' && q.get('insecure') === '1' ? { ...x, allowInsecure: true } : x)));
  const [extNodes] = useState<ExtNode[]>(EXT_NODES);
  const addQ = q.get('add') as keyof typeof SAMPLE_INPUT | null;
  const [addOpen, setAddOpen] = useState<string | null>(addQ && addQ in SAMPLE_INPUT ? SAMPLE_INPUT[addQ] : null);
  const [clip, setClip] = useState<string | null>(q.get('clip') === '1' ? SAMPLE_INPUT.url : null);
  const clipSeen = useRef(new Set<string>());
  const patchSource = useCallback((id: string, p: Partial<Source>) => setSources(ss => ss.map(x => (x.id === id ? { ...x, ...p } : x))), []);
  // 剪贴板：只在窗口获得焦点时读一次，只弹提示，不自动导入，内容不写日志（原型里用示例链接模拟）
  useEffect(() => {
    const onFocus = () => {
      const v = SAMPLE_INPUT.url; // 正式版：navigator.clipboard.readText() 一次
      if (/^https?:\/\/\S+/.test(v) && !clipSeen.current.has(v)) { clipSeen.current.add(v); setClip(v); }
    };
    if (q.get('clipdemo') === '1') window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  }, []);

  useEffect(() => {
    document.documentElement.className = `theme-${mode}`;
  }, [mode]);

  // 1s 计时；页面隐藏时停下
  useEffect(() => {
    if (conn !== 'on') return;
    let h: number | undefined;
    const start = () => { if (!h) h = window.setInterval(() => setNow(Date.now()), 1000); };
    const stop = () => { if (h) { clearInterval(h); h = undefined; } };
    const vis = () => (document.hidden ? stop() : start());
    start();
    document.addEventListener('visibilitychange', vis);
    return () => { stop(); document.removeEventListener('visibilitychange', vis); };
  }, [conn]);

  // 速度示例数据，每 2.5s 变一次
  useEffect(() => {
    if (conn !== 'on' || q.get('freeze') === '1') return;
    const h = window.setInterval(() => {
      if (document.hidden) return;
      setSpeed(s => ({
        up: Math.max(0.3, Math.round((s.up + (Math.random() - 0.5) * 0.6) * 10) / 10),
        down: Math.max(1, Math.round((s.down + (Math.random() - 0.5) * 2.4) * 10) / 10),
      }));
    }, 2500);
    return () => clearInterval(h);
  }, [conn]);

  const toast = useCallback((x: Omit<Toast, 'id'>) => {
    const id = tid.current++;
    setToasts(ts => [...ts.slice(-2), { ...x, id }]);
  }, []);
  const dropToast = useCallback((id: number) => setToasts(ts => ts.filter(x => x.id !== id)), []);

  const connTimer = useRef<number | undefined>(undefined);
  const connect = useCallback(() => {
    clearTimeout(connTimer.current);
    setConn('connecting');
    connTimer.current = window.setTimeout(() => {
      setSince(Date.now());
      setNow(Date.now());
      setConn('on');
    }, 1600);
  }, []);
  const disconnect = useCallback(() => {
    clearTimeout(connTimer.current);
    setConn('off');
  }, []);
  const allDown = useCallback(() => {
    clearTimeout(connTimer.current);
    setConn('down');
    toast({ title: '所有节点不可用，已断开', description: '不会回落直连，流量已阻断', tone: 'bad' });
  }, [toast]);

  const testTimer = useRef<number[]>([]);
  const [tested, setTested] = useState<string[]>([]);
  const runTest = useCallback(() => {
    testTimer.current.forEach(clearTimeout);
    testTimer.current = [];
    setTest('running');
    setTested([]);
    const STEP = 480;
    // 逐个节点测速：每行依次得到新延迟（Counter 翻动），未测到的行显示小转圈
    NODES.forEach((n, i) => {
      testTimer.current.push(window.setTimeout(() => {
        setNodes(ns => ns.map(x => (x.id === n.id ? { ...x, ms: Math.max(28, Math.round(x.ms + (Math.random() - 0.55) * 14)) } : x)));
        setTested(ts => [...ts, n.id]);
      }, 600 + i * STEP));
    });
    testTimer.current.push(window.setTimeout(() => {
      toast({ title: '已跳过 1 个 Hysteria2 节点', description: '证书指纹转换失败（hex → base64），其余节点正常', tone: 'warn' });
    }, 2400));
    testTimer.current.push(window.setTimeout(() => {
      setTest('done');
      toast({ title: '优选 IP 已更新', description: '仅测 Cloudflare 官方 IP 段，保留前 5 个', tone: 'ok' });
    }, 600 + NODES.length * STEP + 300));
  }, [toast]);

  const ispFail = useCallback(() => {
    clearTimeout(connTimer.current);
    setConn('down');
    toast({ title: 'ISP 出口失败，已断开', description: '不会回落直连', tone: 'bad' });
  }, [toast]);

  const node = nodes.find(n => n.id === nodeId)!;
  const elapsed = Math.max(0, Math.floor((now - since) / 1000));

  return {
    themeMode, setThemeMode, mode, t, view, setView, page, setPage, conn, setConn, connect, disconnect, allDown,
    elapsed, node, nodeId, setNodeId, nodes, test, setTest, runTest, tested, syncSub, setSyncSub, weekly, setWeekly,
    autostart, setAutostart, isp, setIsp, ispFail, toasts, toast, dropToast, speed,
    sources, setSources, patchSource, extNodes, addOpen, setAddOpen, clip, setClip,
  };
}

export type Store = ReturnType<typeof useStore>;
const Ctx = createContext<Store | null>(null);
export function StoreProvider({ children }: { children: ReactNode }) {
  const s = useStore();
  (window as unknown as { __app: Store }).__app = s; // 仅供截图 / 录屏自动化
  return <Ctx.Provider value={s}>{children}</Ctx.Provider>;
}
export const useApp = () => useContext(Ctx)!;

export const fmtElapsed = (s: number) =>
  [Math.floor(s / 3600), Math.floor((s % 3600) / 60), s % 60].map(n => String(n).padStart(2, '0')).join(':');

export function useReducedMotion() {
  return useMemo(() => matchMedia('(prefers-reduced-motion: reduce)').matches, []);
}
