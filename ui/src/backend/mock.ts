// Development / screenshot backend (VITE_BACKEND=mock). NOT included in production builds
// (vite.config.ts aliases `@backend` to tauri.ts unless VITE_BACKEND=mock).
// All data is fictitious: RFC 5737 documentation IPs, *.example.invalid hosts, fake tokens.
import { normalizeValue, validateRouting } from '../screens/rulesModel';
import { validateDns, validateTraffic } from '../screens/trafficModel';
import type { Api, AppState, Chrome, Demo, ClipOffer, Preview, Stats, ToastMsg, UiNode, UiSource } from './types';

const q = new URLSearchParams(location.search);
const pick = <T extends string>(k: string, all: readonly T[], d: T): T => {
  const v = q.get(k) as T | null;
  return v && all.includes(v) ? v : d;
};

const MOCK_STYLE = pick('style', ['win11', 'classic'] as const, 'win11');
const MOCK_CHROME: Chrome = {
  backdrop: MOCK_STYLE === 'classic' ? 'solid' : 'mica',
  accentLight: '#0067C0',
  accentDark: '#4CC2FF',
};
if (typeof document !== 'undefined') {
  document.documentElement.dataset.style = MOCK_STYLE;
  document.documentElement.dataset.backdrop = MOCK_CHROME.backdrop;
  document.documentElement.style.setProperty('--accent-light', MOCK_CHROME.accentLight);
  document.documentElement.style.setProperty('--accent-dark', MOCK_CHROME.accentDark);
}

const own = (id: string, city: string, group: string, ms: number, geo: [number, number]): UiNode =>
  ({ id, name: `${city} ${group}`, city, group, proto: group === 'Hysteria2' ? 'Hysteria2' : 'VLESS', ms, geo, src: 'own', insecure: false, skipped: false, skipReason: null });
const ext = (id: string, src: string, city: string, proto: string, ms: number, geo: [number, number], insecure = false): UiNode =>
  ({ id, name: city, city, group: proto, proto, ms, geo, src, insecure, skipped: false, skipReason: null });

const OWN_NODES: UiNode[] = [
  own('lax-r', '洛杉矶', 'REALITY', 42, [-118.2, 34.0]), own('chi-r', '芝加哥', 'REALITY', 58, [-87.6, 41.9]),
  own('mia-r', '迈阿密', 'REALITY', 71, [-80.2, 25.8]), own('sjc-w', '圣何塞', 'CF WS', 38, [-121.9, 37.3]),
  own('sea-w', '西雅图', 'CF WS', 51, [-122.3, 47.6]), own('lax-w', '洛杉矶', 'CF WS', 44, [-118.2, 34.0]),
  own('dfw-w', '达拉斯', 'CF WS', 55, [-96.8, 32.8]), own('ash-g', '阿什本', 'CF gRPC', 46, [-77.5, 39.0]),
  own('fra-g', '法兰克福', 'CF gRPC', 63, [8.7, 50.1]), own('nrt-h', '东京', 'Hysteria2', 67, [139.7, 35.7]),
  own('sin-h', '新加坡', 'Hysteria2', 74, [103.8, 1.35]),
];
const EXT_NODES: UiNode[] = [
  ext('xh-hk', 'xh', '香港 01', 'VMess', 36, [114.2, 22.3]), ext('xh-tw', 'xh', '台北 02', 'Trojan', 48, [121.5, 25.0]),
  ext('xh-jp', 'xh', '东京 03', 'VLESS', 52, [139.7, 35.7]), ext('xh-sg', 'xh', '新加坡 04', 'SS', 61, [103.8, 1.35]),
  ext('xh-kr', 'xh', '首尔 05', 'TUIC', 44, [127.0, 37.6], true), ext('xh-us', 'xh', '洛杉矶 06', 'Hysteria2', 139, [-118.2, 34.0], true),
  ext('fr-hk', 'fr', '香港', 'Trojan', 40, [114.2, 22.3]), ext('fr-jp', 'fr', '大阪', 'VMess', 57, [135.5, 34.7]),
  ext('fr-us', 'fr', '圣何塞', 'SS', 151, [-121.9, 37.3]),
];
const GiB = 1024 ** 3;
const now = () => Math.floor(Date.now() / 1000);
const SOURCES: UiSource[] = [
  { id: 'own', name: 'ofVPN 自建', own: true, format: '自建订阅', masked: 'https://sub.example.invalid/s/••••••••', origin: 'url', count: 11, skipped: 0, skippedLabels: [],
    updatedAt: now() - 120, userinfo: null, enabled: true, auto: true, allowInsecure: false, insecureCount: 0, lastError: null },
  { id: 'xh', name: '星河机场', own: false, format: 'Clash YAML', masked: 'https://sub.xinghe.example.invalid/api/••••••••', origin: 'url', count: 6, skipped: 2, skippedLabels: ['WireGuard', 'SSR'],
    updatedAt: now() - 3600, userinfo: { upload: 8.4 * GiB, download: 120 * GiB, total: 500 * GiB, expire: Date.UTC(2027, 2, 1) / 1000 }, enabled: true, auto: false,
    allowInsecure: q.get('insecure') === '1', insecureCount: 2, lastError: null },
  { id: 'fr', name: '朋友分享', own: false, format: '分享链接', masked: 'https://paste.example.invalid/raw/••••••••', origin: 'url', count: 3, skipped: 0, skippedLabels: [],
    updatedAt: now() - 26 * 3600, userinfo: null, enabled: true, auto: false, allowInsecure: false, insecureCount: 0, lastError: null },
];
const CF = ['198.51.100.12', '198.51.100.27', '198.51.100.33', '198.51.100.48', '198.51.100.61'];

const onboard = q.get('view') === 'onboard';
const state: AppState = {
  conn: pick('conn', ['off', 'connecting', 'on', 'down'] as const, 'on'),
  since: Date.now() - (2 * 3600 + 14 * 60 + 36) * 1000,
  selected: 'lax-r', active: 'lax-r', exitIp: '203.0.113.42',
  nodes: onboard ? [] : [...OWN_NODES, ...EXT_NODES],
  sources: onboard ? [] : SOURCES,
  test: pick('test', ['idle', 'running', 'done', 'error'] as const, 'idle'), tested: [],
  cfIps: CF.map((ip, i) => ({ ip, ms: [31, 34, 36, 39, 42][i], mbps: [88, 81, 79, 74, 70][i] })),
  prevCfIps: CF.map((ip, i) => ({ ip, ms: [34, 33, 41, 39, 47][i], mbps: null })),
  cfTestedAt: now() - 86400,
  settings: { theme: pick('theme', ['system', 'light', 'dark'] as const, 'system'), uiStyle: pick('style', ['win11', 'classic'] as const, 'win11'), syncSub: false, schedule: 'weekly', autostart: true,
    cfMode: 'auto', cfNames: [], cfTestedAt: now() - 86400, coreVersion: '1.14.4', selected: 'lax-r',
    // ?rules=0 starts with an empty table
    routing: { cnDirect: true, rules: q.get('rules') === '0' ? [] : [
      { id: 'm1', kind: 'domainSuffix', value: 'corp.example', action: 'direct', enabled: true, note: '公司内网' },
      { id: 'm2', kind: 'processName', value: 'Game.exe', action: 'direct', enabled: true, note: '' },
      { id: 'm3', kind: 'domainKeyword', value: 'adserver', action: 'reject', enabled: false, note: '' },
    ] },
    // ?mode=proxy|both, ?hijack=0
    traffic: { mode: pick('mode', ['tun', 'proxy', 'both'] as const, 'tun'), proxyPort: 17890 },
    dns: { remote: 'cloudflare', cn: 'alidns', fakeip: true, hijack: q.get('hijack') !== '0' } },
  isp: { enabled: q.get('isp') === '1', protocol: 'socks', server: q.get('ispempty') === '1' ? '' : '203.0.113.10', port: 1080, username: q.get('ispempty') === '1' ? '' : 'demo-user' },
  ispHasPassword: true, hasUploadKey: false, service: q.get('service') === 'down' ? 'missing' : 'ok', protectionLost: q.get('protlost') === '1', coreVersion: '1.14.4', pinnedCoreVersion: '1.14.4', appVersion: '0.1.0',
  appliedMode: null, proxyDrift: q.get('drift') === '1', serviceRepair: 'idle',
};
const syncApplied = () => { state.appliedMode = state.conn === 'on' || state.conn === 'down' ? state.settings.traffic.mode : null; if (!state.appliedMode) state.proxyDrift = false; };
syncApplied();
const markSkipped = () => {
  for (const n of state.nodes) {
    const s = state.sources.find(x => x.id === n.src);
    n.skipped = n.insecure && !(s?.allowInsecure);
    n.skipReason = n.skipped ? '不校验证书，已跳过' : null;
  }
};
markSkipped();

// stats: 8 days of hourly buckets (fictitious)
const H0 = Math.floor(Date.now() / 3600e3);
const LAT24 = [44, 43, 41, 40, 39, 41, 46, 52, 58, 55, 49, 47, 45, 48, 53, 61, 66, 59, 51, 47, 44, 43, 42, 42];
const DAY_DOWN = [2.6, 4.9, 3.1, 3.6, 2.4, 4.1, 3.8, 3.2];
const stats: Stats = {
  hours: Array.from({ length: 8 * 24 }, (_, i) => {
    const h = H0 - (8 * 24 - 1 - i);
    const d = DAY_DOWN[Math.floor(i / 24)] * 1e9 / 24;
    const lat = LAT24[i % 24];
    return { h, up: Math.round(d * 0.11), down: Math.round(d), latSum: lat * 10, latN: 10 };
  }),
  groupSecs: { REALITY: 46 * 600, 'CF WS': 31 * 600, 'CF gRPC': 15 * 600, Hysteria2: 8 * 600 },
  failover: [
    { at: Date.now() - 2 * 3600e3, from: '芝加哥 REALITY', to: '洛杉矶 REALITY', why: '3 次超时' },
    { at: Date.now() - 6 * 3600e3, from: '东京 Hysteria2', to: '圣何塞 CF WS', why: '丢包 20%' },
    { at: Date.now() - 20 * 3600e3, from: '西雅图 CF WS', to: '阿什本 CF gRPC', why: '握手失败' },
    { at: Date.now() - 3 * 86400e3, from: '迈阿密 REALITY', to: '芝加哥 REALITY', why: '延迟过高' },
  ],
};

type L = (x: never) => void;
const listeners: Record<string, Set<L>> = {};
const emit = (ev: string, x: unknown) => listeners[ev]?.forEach(f => f(x as never));
const push = () => emit('state', structuredClone(state));
const toast = (t: ToastMsg) => emit('toast', t);

export const SAMPLE_INPUT = {
  yaml: `proxies:
  - { name: 香港 01, type: vmess, server: 203.0.113.101, port: 443, uuid: ••••, tls: true }
  - { name: 台北 02, type: trojan, server: 203.0.113.102, port: 443, password: •••• }
  - { name: 东京 03, type: vless, server: 203.0.113.103, port: 443, uuid: •••• }
  - { name: 新加坡 04, type: ss, server: 203.0.113.104, port: 8388, cipher: aes-256-gcm }
  - { name: 首尔 05, type: tuic, server: 203.0.113.105, port: 443, skip-cert-verify: true }
  - { name: 洛杉矶 06, type: hysteria2, server: 203.0.113.106, port: 443, skip-cert-verify: true }
  - { name: 法兰克福 07, type: wireguard, server: 203.0.113.107, port: 51820 }
  - { name: 伦敦 08, type: ssr, server: 203.0.113.108, port: 443 }
rules:
  - MATCH,DIRECT`,
  links: `trojan://••••@198.51.100.201:443#香港
vmess://eyJhZGQiOiIxOTguNTEuMTAwLjIwMiIs••••#大阪
ss://YWVzLTI1Ni1nY206••••@198.51.100.203:8388#圣何塞`,
  url: 'https://sub.xinghe.example.invalid/api/v1/client/subscribe?token=••••••••',
};

const PNAME: Record<string, string> = { vmess: 'VMess', vless: 'VLESS', trojan: 'Trojan', ss: 'SS', hysteria2: 'Hysteria2', hy2: 'Hysteria2', tuic: 'TUIC', wireguard: 'WireGuard', ssr: 'SSR' };
const OK = ['vmess', 'vless', 'trojan', 'ss', 'hysteria2', 'hy2', 'tuic'];
/** Mock-only approximation; the real app parses in Rust (crates/ofvpn-core). */
function mockPreview(text: string): Preview {
  const s = text.trim();
  const out: Preview = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: null };
  if (!s) return out;
  const tally = (types: { t: string; insecure: boolean }[]) => {
    const m = new Map<string, number>();
    for (const x of types) {
      if (OK.includes(x.t)) { out.ok++; m.set(PNAME[x.t], (m.get(PNAME[x.t]) ?? 0) + 1); if (x.insecure) out.insecure++; } else out.skipped.push(PNAME[x.t] ?? x.t);
    }
    out.protos = [...m.entries()];
  };
  const yamlTypes = (y: string) => y.split('\n').map(l => /type: (\w+)/.exec(l)).filter(Boolean).map(r => ({ t: r![1], insecure: /skip-cert-verify: true/.test(r!.input) }));
  if (/^https:\/\/\S+$/.test(s)) {
    out.format = '订阅地址'; tally(yamlTypes(SAMPLE_INPUT.yaml)); out.ignored = ['分流规则']; out.suggestedName = '星河机场'; return out;
  }
  if (/^\s*proxies:/m.test(s)) {
    out.format = 'Clash YAML'; tally(yamlTypes(s));
    if (/^\s*rules:/m.test(s)) out.ignored.push('分流规则');
    if (/^\s*dns:/m.test(s)) out.ignored.push('DNS');
    if (/^\s*script:/m.test(s)) out.ignored.push('脚本');
    return out;
  }
  const lines = s.split(/\s+/).filter(l => /^[a-z0-9]+:\/\//i.test(l));
  if (lines.length) { out.format = '分享链接'; tally(lines.map(l => ({ t: l.split('://')[0].toLowerCase(), insecure: /allowInsecure=1|insecure=1/.test(l) }))); }
  return out;
}

let clipShown = false;
// fake traffic (bytes/s) while connected; fixed with ?freeze=1 for screenshots
const MB = 1048576;
let tr = { up: 1.2 * MB, down: 8.6 * MB };
setTimeout(() => emit('traffic', tr), 50);
if (q.get('freeze') !== '1') setInterval(() => {
  if (state.conn !== 'on' || document.hidden) return;
  tr = { up: Math.max(0.3 * MB, tr.up + (Math.random() - 0.5) * 0.6 * MB), down: Math.max(MB, tr.down + (Math.random() - 0.5) * 2.4 * MB) };
  emit('traffic', tr);
}, 2500);
const wait = (ms: number) => new Promise(r => setTimeout(r, ms));

export const api: Api = {
  kind: 'mock',
  getState: async () => structuredClone(state),
  getStats: async () => structuredClone(stats),
  previewImport: async input => mockPreview(input),
  importSource: async (input, ownSrc, name) => {
    const pv = mockPreview(input);
    if (!pv.ok) throw { code: 'NO_USABLE_LINES', msg: '没有能用的线路。请先导入订阅，或者打开已停用的订阅' };
    const id = ownSrc ? 'own' : `s${Date.now()}`;
    state.sources.push({ id, name: name || (ownSrc ? 'ofVPN 自建' : '新订阅'), own: ownSrc, format: ownSrc ? '自建订阅' : pv.format === '分享链接' ? '分享链接' : 'Clash YAML',
      masked: /^https:/.test(input) ? 'https://sub.new.example.invalid/s/••••••••' : null, origin: /^https:/.test(input) ? 'url' : 'inline', count: pv.ok,
      skipped: pv.skipped.length, skippedLabels: pv.skipped, updatedAt: now(), userinfo: null, enabled: true, auto: ownSrc, allowInsecure: false, insecureCount: pv.insecure, lastError: null });
    if (ownSrc && !state.nodes.some(n => n.src === 'own')) state.nodes.unshift(...OWN_NODES);
    push();
    return pv;
  },
  refreshSources: async id => { await wait(500); state.sources.forEach(s => { if (!id || s.id === id) s.updatedAt = now(); }); push(); },
  removeSource: async id => { state.sources = state.sources.filter(s => s.id !== id); state.nodes = state.nodes.filter(n => n.src !== id); push(); },
  setSource: async (id, p) => { const s = state.sources.find(x => x.id === id); if (s) Object.assign(s, p); markSkipped(); push(); },
  revealOwn: async () => 'https://sub.example.invalid/s/ofv_DEMO7K2mxQ4pTokenNotReal_9',
  copySourceUrl: async () => {},
  clearSubscription: async () => { state.sources = state.sources.filter(s => !s.own); state.nodes = state.nodes.filter(n => n.src !== 'own'); push(); },
  selectNode: async id => { const n = state.nodes.find(x => x.id === id); if (n?.skipped) throw new Error(n.skipReason ?? '已跳过'); state.selected = id; state.active = id; push(); },
  connect: async () => { state.conn = 'connecting'; push(); await wait(1600); state.conn = 'on'; state.since = Date.now(); syncApplied(); push(); },
  disconnect: async () => { state.conn = 'off'; state.since = null; syncApplied(); push(); },
  runTest: async () => {
    state.test = 'running'; state.tested = []; push();
    const own = state.nodes.filter(n => n.src === 'own');
    for (const n of own) {
      await wait(480);
      n.ms = Math.max(28, Math.round((n.ms ?? 50) + (Math.random() - 0.55) * 14));
      state.tested.push(n.id); push();
    }
    state.tested = state.nodes.map(n => n.id);
    state.test = 'done'; state.cfTestedAt = now(); push();
    toast({ title: '优选 IP 已更新', description: '仅测 Cloudflare 官方 IP 段，保留前 5 个', tone: 'ok' });
  },
  setSettings: async p => {
    // same contract as the real backend: whole table validated, stored normalized, errors in Chinese
    if (p.routing) {
      const e = validateRouting(p.routing);
      if (e) throw e;
      p = { ...p, routing: { cnDirect: p.routing.cnDirect, rules: p.routing.rules.map(r => {
        const n = normalizeValue(r.kind, r.action, r.value);
        return { ...r, value: 'value' in n ? n.value : r.value, note: r.note.trim().slice(0, 100) };
      }) } };
    }
    if (p.traffic) { const e = validateTraffic(p.traffic); if (e) throw { code: 'CANNOT_CHANGE', msg: e }; }
    if (p.dns) { const e = validateDns(p.dns); if (e) throw { code: 'CANNOT_CHANGE', msg: e }; }
    Object.assign(state.settings, p); syncApplied(); push();
    if (p.uiStyle || p.theme) emit('chrome', { backdrop: state.settings.uiStyle === 'classic' ? 'solid' : 'mica', accentLight: '#0067C0', accentDark: '#4CC2FF' });
  },
  saveIsp: async (isp, pw) => { state.isp = isp; if (pw) state.ispHasPassword = true; push(); },
  saveUploadKey: async k => { state.hasUploadKey = !!k; push(); },
  resetConfig: async () => { push(); },
  clearLocalData: async () => { state.sources = []; state.nodes = []; push(); },
  clipboardCheck: async (): Promise<ClipOffer | null> => {
    if (clipShown || (q.get('clipdemo') !== '1' && q.get('clip') !== '1')) return null;
    clipShown = true;
    return { kind: 'url', hint: 'sub.xinghe.example.invalid' };
  },
  clipboardTake: async () => SAMPLE_INPUT.url,
  clipboardDismiss: async () => {},
  openMain: async () => {},
  hideWindow: async () => {},
  quitApp: async () => {},
  minimize: async () => {},
  toggleMaximize: async () => {},
  startDrag: async () => {},
  repairService: async () => {
    // ?uac=deny | fail: the two error paths of the real UAC flow
    state.serviceRepair = 'running'; push();
    await new Promise(r => setTimeout(r, 900));
    state.serviceRepair = 'idle';
    const uac = q.get('uac');
    if (uac === 'deny') { push(); throw { code: 'SERVICE_INSTALL_DENIED', msg: '没有得到管理员授权，核心服务没有安装或修复，电脑上什么都没改。需要时再点「安装/修复核心服务」，并在 Windows 弹窗里选「是」' }; }
    if (uac === 'fail') { push(); throw { code: 'SERVICE_INSTALL_FAILED', msg: '核心服务没能安装或修复。请再点一次「安装/修复核心服务」；还不行请重新安装 ofVPN' }; }
    state.service = 'ok'; push();
    toast({ title: '核心服务已安装好', description: '可以连接了。', tone: 'ok' });
  },
  restoreSystemProxy: async () => { state.proxyDrift = false; push(); },
  getChrome: async () => ({ backdrop: state.settings.uiStyle === 'classic' ? 'solid' : 'mica', accentLight: '#0067C0', accentDark: '#4CC2FF' }),
  on(ev: string, cb: L) {
    (listeners[ev] ??= new Set()).add(cb);
    return () => listeners[ev].delete(cb);
  },
} as Api;

/** mock-only demo hooks (DemoPanel / screenshot automation) */
export const demo: Demo | null = {
  samples: SAMPLE_INPUT,
  setConn: (c: AppState['conn']) => { state.conn = c; syncApplied(); if (c === 'down') toast({ title: '所有线路都连不上，已暂停上网保护你。点「断开」可恢复普通上网。', tone: 'bad' }); push(); },
  ispFail: () => { state.conn = 'down'; toast({ title: '所有线路都连不上，已暂停上网保护你。点「断开」可恢复普通上网。', tone: 'bad' }); push(); },
  toast,
  traffic: (up: number, down: number) => emit('traffic', { up, down }),
};
