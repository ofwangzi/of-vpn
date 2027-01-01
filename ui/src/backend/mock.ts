import { FAKE_UUID_1 } from './testFixtures';
import type { ManualNode } from './types';
import { tr as translate } from '../i18n';
// Development / screenshot backend (VITE_BACKEND=mock). NOT included in production builds
// (vite.config.ts aliases `@backend` to tauri.ts unless VITE_BACKEND=mock).
// All data is fictitious: RFC 5737 documentation IPs, *.example.invalid hosts, fake tokens.
import { MAX_RULES, normalizePolicyGroup, normalizeValue, parseImportedPolicyGroups, removePolicyGroupsForSource, validateRouting } from '../screens/rulesModel';
import { isMockRemoteUrl, parseClashRulesPreview, trimImportInput } from '../ui/subsModel';
import { validateDns, validateProbeUrl, validateTraffic, validateUploadBase } from '../screens/trafficModel';
import { isCurrentAsyncOperation } from './mockModel';
import { HOTKEY_ACTIONS, hotkeyParts, mergeHotkeys, recordHotkey, type Hotkeys, type HotkeyStatus } from '../screens/hotkeysModel';
import type {
  AiGuardConfig, AiGuardState, AiGuardStatus, AiLineCandidate, AiServiceId,
  AlignResult, Api, AppState, Chrome, ClipOffer, CuratedId, Demo, Hy2Bandwidth,
  LocalePreview, LocaleTarget, Preview, Profile, RestoreResult, Stats, ToastMsg,
  UiConn, UiLog, UiNode, UiSource,
} from './types';

const q = new URLSearchParams(location.search);
const pick = <T extends string>(k: string, all: readonly T[], d: T): T => {
  const v = q.get(k) as T | null;
  return v && all.includes(v) ? v : d;
};

const rawStyle = q.get('style');
const MOCK_STYLE: 'win11' | 'classic' = rawStyle === 'win11' ? 'win11' : 'classic';
const MOCK_CHROME: Chrome = {
  backdrop: MOCK_STYLE === 'win11' ? 'mica' : 'solid',
  accentLight: '#0067C0',
  accentDark: '#4CC2FF',
};
if (typeof document !== 'undefined') {
  document.documentElement.dataset.style = MOCK_STYLE === 'win11' ? 'win11' : 'apple';
  document.documentElement.dataset.backdrop = MOCK_CHROME.backdrop;
  document.documentElement.style.setProperty('--accent-light', MOCK_CHROME.accentLight);
  document.documentElement.style.setProperty('--accent-dark', MOCK_CHROME.accentDark);
}

const own = (id: string, city: string, group: string, ms: number, geo: [number, number]): UiNode =>
  ({ id, name: `${city} ${group}`, city, group, proto: group === 'Hysteria2' ? 'Hysteria2' : 'VLESS', ms, delayTestFailed: false, hy2BandwidthKey: group === 'Hysteria2' ? id : null, geo, src: 'own', sourceId: 'own', insecure: false, skipped: false, skipReason: null });
const ext = (id: string, src: string, city: string, proto: string, ms: number, geo: [number, number], insecure = false): UiNode =>
  ({ id, name: city, city: city.replace(/\s+\d+$/, ''), group: proto, proto, ms, delayTestFailed: false, geo, src, sourceId: src, insecure, skipped: false, skipReason: null });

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
  { id: 'own', name: 'ofVPN 自建', own: true, kind: 'self', format: '自建订阅', masked: 'https://sub.example.invalid/s/••••••••', origin: 'url', count: 11, skipped: 0, skippedLabels: [],
    updatedAt: now() - 120, userinfo: null, enabled: true, auto: true, allowInsecure: false, insecureCount: 0, lastError: null },
  { id: 'xh', name: '星河机场', own: false, kind: 'third', format: 'Clash YAML', masked: 'https://sub.xinghe.example.invalid/api/••••••••', origin: 'url', count: 6, skipped: 2, skippedLabels: ['WireGuard', 'SSR'],
    updatedAt: now() - 3600, userinfo: { upload: 8.4 * GiB, download: 120 * GiB, total: 500 * GiB, expire: Date.UTC(2027, 2, 1) / 1000 }, enabled: true, auto: false,
    allowInsecure: q.get('insecure') === '1', insecureCount: 2, lastError: null },
  { id: 'fr', name: '朋友分享', own: false, kind: 'third', format: '分享链接', masked: 'https://paste.example.invalid/raw/••••••••', origin: 'url', count: 3, skipped: 0, skippedLabels: [],
    updatedAt: now() - 26 * 3600, userinfo: null, enabled: true, auto: false, allowInsecure: false, insecureCount: 0, lastError: null },
];
const CF = ['198.51.100.12', '198.51.100.27', '198.51.100.33', '198.51.100.48', '198.51.100.61'];

const onboard = q.get('view') === 'onboard';
const stress = q.get('stress');
const makeInitialNodes = (): UiNode[] => {
  if (onboard || stress === 'empty') return [];
  const base = [...OWN_NODES, ...EXT_NODES];
  if (stress === 'timeout') {
    return base.map(n => ({ ...n, ms: null, delayTestFailed: true, delayTestReason: 'line', delayFallbackMs: null }));
  }
  if (stress === '500') {
    const cities = ['东京', '新加坡', '洛杉矶', '法兰克福', '香港', '圣何塞', '首尔', '大阪', '西雅图', '伦敦'];
    const protos = ['REALITY', 'CF WS', 'Hysteria2', 'Trojan', 'VMess'];
    return Array.from({ length: 500 }, (_, i) => {
      const city = cities[i % cities.length];
      const proto = protos[i % protos.length];
      return own(`stress-${i}`, `${city} #${String(i + 1).padStart(3, '0')}`, proto, 28 + (i * 7) % 160, [-118.2, 34.0]);
    });
  }
  return base;
};
const aiParam = q.get('ai');
const defaultConn = aiParam === 'disconnected' ? 'off' : 'on';
const state: AppState = {
  conn: pick('conn', ['off', 'connecting', 'on', 'down'] as const, defaultConn),
  since: Date.now() - (2 * 3600 + 14 * 60 + 36) * 1000,
  selected: 'lax-r', active: 'lax-r', exitIp: '203.0.113.42',
  nodes: makeInitialNodes(),
  sources: onboard || stress === 'empty' ? [] : SOURCES,
  test: pick('test', ['idle', 'running', 'done', 'error'] as const, 'idle'), tested: [],
  cfIps: CF.map((ip, i) => ({ ip, ms: [31, 34, 36, 39, 42][i], mbps: [88, 81, 79, 74, 70][i] })),
  prevCfIps: CF.map((ip, i) => ({ ip, ms: [34, 33, 41, 39, 47][i], mbps: null })),
  cfTestedAt: now() - 86400,
  settings: { theme: pick('theme', ['system', 'light', 'dark', 'auto'] as const, 'system'), themeSchedule: { mode: 'custom', darkStart: '19:00', darkEnd: '07:00', lat: null, lon: null, city: null }, uiStyle: MOCK_STYLE, language: pick('lang', ['system', 'zh-CN', 'en'] as const, 'system'), syncSub: false, schedule: 'weekly', autostart: true, autoConnectOnStart: false, lastConnectedLine: '洛杉矶 REALITY',
    cfMode: 'auto', cfNames: [], cfTestedAt: now() - 86400, coreVersion: '1.14.7', selected: 'lax-r',
    hotkeys: q.get('hotkeys') === 'demo'
      ? { toggleConnection: 'Ctrl+Alt+C', toggleWindow: 'Ctrl+Alt+W', toggleRouting: 'Ctrl+Alt+R' }
      : { toggleConnection: null, toggleWindow: null, toggleRouting: null },
    autoCheckUpdate: true, lastUpdateCheckAt: now() - 3600, skippedUpdateVersion: null, nodeSort: pick('nodeSort', ['default', 'latency'] as const, 'default'), favoriteNodes: (q.get('fav') ?? '').split(',').filter(Boolean), subRefreshInterval: pick('subRefresh', ['3h', '6h', '12h', '24h', 'off'] as const, '12h'), allowHttpSubscriptions: false,
    // ?rules=0 starts with an empty table
    routing: { cnDirect: true, groups: [{ id: 'ai', name: 'AI 出口', type: 'fallback', members: ['洛杉矶 REALITY', '东京 Hysteria2'], manualMember: null, failClosed: false }], rules: q.get('rules') === '0' ? [] : [
      { id: 'm1', kind: 'domainSuffix', value: 'corp.example', action: 'direct', enabled: true, note: '公司内网' },
      { id: 'm2', kind: 'processName', value: 'Game.exe', action: 'direct', enabled: true, note: '' },
      { id: 'm3', kind: 'domainKeyword', value: 'adserver', action: 'reject', enabled: false, note: '' },
    ] },
    // ?mode=proxy|both, ?hijack=0
    traffic: { mode: pick('mode', ['tun', 'proxy', 'both'] as const, 'tun'), proxyPort: 17890, allowLan: q.get('lan') === '1', ipv6: q.get('ipv6') !== '0', corpVpnManual: { extraCidrs: [], extraDomains: [] } },
    dns: { remote: 'cloudflare', cn: 'alidns', fakeip: true, hijack: q.get('hijack') !== '0', realIpDomains: [] },
    nodeTestFallback: q.get('probeoff') === '1' ? '' : 'https://cp.cloudflare.com/generate_204',
    uploadBase: q.get('upbase') ?? '',
    cages: q.get('cages') === '0' ? [] : [
      { id: 'claude', preset: 'claude', enabled: true, egress: { node: '洛杉矶 REALITY' }, pinnedIp: '203.0.113.42', processBound: q.get('cagebound') !== '0' },
    ],
    cagePorts: { claude: 24001 }, cageProbePort: 24002 },
  isp: { enabled: q.get('isp') === '1', exitKind: 'server', exitNode: null, scope: 'own', entrySources: [], entryGroup: null, protocol: 'socks', server: q.get('ispempty') === '1' ? '' : '203.0.113.10', port: 1080, username: q.get('ispempty') === '1' ? '' : 'demo-user' },
  ispHasPassword: true, hasUploadKey: false, service: q.get('service') === 'down' ? 'missing' : 'ok', protectionLost: q.get('protlost') === '1', coreVersion: '1.14.7', pinnedCoreVersion: '1.14.7', appVersion: '0.5.1',
  linkOffer: q.get('link') === '1' ? { host: 'sub.example.com', masked: 'https://sub.example.com/api/••••••••', name: '朋友分享的', own: false } : null,
  dnsFallbackOffer: q.get('dnsfall') === '1' ? { hosts: 3 } : null,
  connStage: '',
  testProgress: null,
  nodeTest: null,
  appliedMode: null, proxyDrift: q.get('drift') === '1', serviceRepair: 'idle',
  pendingReload: q.get('pendingreload') === '1',
  conflict: q.get('conflict') === 'clash'
    ? { kind: 'defaultRouteTakeover', program: 'Clash Verge', adapter: 'Mihomo', detail: 'Mihomo', message: 'Clash Verge 正在接管网络，请先关闭' }
    : q.get('conflict') === 'corp'
      ? { kind: 'fullTunnelCorpVpn', program: 'GlobalProtect', adapter: 'PANGP', detail: 'GlobalProtect', message: '公司 VPN（GlobalProtect）正在接管全部流量，请先断开它' }
      : null,
  corpVpns: q.get('corpvpn') === '1'
    ? [{ name: 'GlobalProtect', interface: 'PANGP Virtual Ethernet', subnets: ['10.10.0.0/16', '10.20.0.0/16', '172.16.8.0/24'], dnsServers: ['10.10.0.53'], dnsSuffixes: ['corp.com'], endpointIps: ['198.51.100.10'] }]
    : [],
  aiGuard: undefined,
  update: q.get('update') === 'ready'
    ? { status: 'ready', hasBadge: true, currentVersion: '0.5.1', latestVersion: '0.5.2', notes: '### Security\n\n- **示例安全加固**：升级 `cookie` 至 `0.18.3` 并优化更新说明排版。\n\n### Changed\n\n- 改进版本说明预览体验。', pubDate: '2026-12-09', downloadedBytes: 18 * 1024 * 1024, totalBytes: 18 * 1024 * 1024, downloadedPath: 'C:\\Users\\demo\\AppData\\Local\\ofVPN\\updates\\ofVPN_0.5.2_x64-setup.exe', lastCheckedAt: now(), error: null, releaseUrl: 'https://github.com/ofwangzi/of-vpn/releases/latest' }
    : { status: 'latest', hasBadge: false, currentVersion: '0.5.1', latestVersion: null, notes: null, pubDate: null, downloadedBytes: 0, totalBytes: 0, downloadedPath: null, lastCheckedAt: now() - 3600, error: null, releaseUrl: 'https://github.com/ofwangzi/of-vpn/releases/latest' },
  profiles: [], activeProfile: null,
  cages: q.get('cages') === '0' ? [] : [
    { id: 'claude', port: 24001, state: q.get('cagetrip') === '1' ? 'tripped' : 'open', reasonCode: q.get('cagetrip') === '1' ? 'drift' : '', exitIp: q.get('cagetrip') === '1' ? '198.51.100.7' : '203.0.113.42', pinnedIp: '203.0.113.42', egress: '洛杉矶 REALITY', checkedAt: now() - 12, observedHosts: 5, unknownHosts: 1 },
  ],
  groupStatus: q.get('groupfail') === '1'
    ? [{ id: 'ai', current: '洛杉矶 REALITY', state: 'pending', pendingTo: '东京 Hysteria2', fromIp: '149.28.202.220', toIp: '203.0.113.42' }]
    : [{ id: 'ai', current: '洛杉矶 REALITY', state: 'ok', pendingTo: null, fromIp: null, toIp: null }],
  // 优选 IP fixtures: the CF WS/gRPC lines gain, REALITY / Hysteria2 cannot be re-fronted, and
  // one line got slower after 优选 (that happens — the page must not pretend otherwise).
  cfLines: [
    { node: '圣何塞 CF WS', server: 'sjc.example.invalid', port: 443, capable: true, active: true, reason: '', baseMs: 58, bestIp: '104.16.12.34', bestMs: 22, at: now() - 300, sourceName: '自建订阅', selfHosted: true },
    { node: '洛杉矶 CF WS', server: 'lax.example.invalid', port: 443, capable: true, active: true, reason: '', baseMs: 64, bestIp: '104.16.12.34', bestMs: 26, at: now() - 300, sourceName: '自建订阅', selfHosted: true },
    { node: '西雅图 CF WS', server: 'sea.example.invalid', port: 443, capable: true, active: true, reason: '', baseMs: 71, bestIp: '104.16.12.34', bestMs: 34, at: now() - 300, sourceName: '自建订阅', selfHosted: true },
    { node: '达拉斯 CF WS', server: 'dfw.example.invalid', port: 443, capable: true, active: true, reason: '', baseMs: 82, bestIp: '104.16.12.34', bestMs: 47, at: now() - 300, sourceName: '自建订阅', selfHosted: true },
    { node: '阿什本 CF gRPC', server: 'ash.example.invalid', port: 443, capable: true, active: true, reason: '', baseMs: 96, bestIp: '104.16.12.34', bestMs: 88, at: now() - 300, sourceName: '自建订阅', selfHosted: true },
    { node: '法兰克福 CF gRPC', server: 'fra.example.invalid', port: 443, capable: true, active: true, reason: '', baseMs: 143, bestIp: '104.16.12.34', bestMs: 151, at: now() - 300, sourceName: '自建订阅', selfHosted: true },
    { node: '洛杉矶 REALITY', server: 'lax-r.example.invalid', port: 443, capable: false, active: false, reason: '该协议暂不支持优选加速', baseMs: 42, bestIp: null, bestMs: null, at: null, sourceName: '自建订阅', selfHosted: true },
    { node: '芝加哥 REALITY', server: 'chi-r.example.invalid', port: 443, capable: false, active: false, reason: '该协议暂不支持优选加速', baseMs: 58, bestIp: null, bestMs: null, at: null, sourceName: '自建订阅', selfHosted: true },
    { node: '迈阿密 REALITY', server: 'mia-r.example.invalid', port: 443, capable: false, active: false, reason: '该协议暂不支持优选加速', baseMs: 71, bestIp: null, bestMs: null, at: null, sourceName: '自建订阅', selfHosted: true },
    { node: '东京 Hysteria2', server: 'nrt.example.invalid', port: 8443, capable: false, active: false, reason: '该协议暂不支持优选加速', baseMs: 67, bestIp: null, bestMs: null, at: null, sourceName: '自建订阅', selfHosted: true },
    { node: '新加坡 Hysteria2', server: 'sin.example.invalid', port: 8443, capable: false, active: false, reason: '该协议暂不支持优选加速', baseMs: 74, bestIp: null, bestMs: null, at: null, sourceName: '自建订阅', selfHosted: true },
  ],
};
// demo fixtures: 「家里」 matches what the mock starts with (so it shows 当前), 「公司」 differs
// in line, rules and mode (so it shows 切换) — the two states the panel has to look right in.
if (state.sources.length) {
  const enabled = state.sources.filter(s => s.enabled).map(s => s.id);
  state.profiles = [
    { id: 'p1', name: '家里', createdAt: now() - 86400 * 3, sources: enabled, selected: state.settings.selected,
      routing: structuredClone(state.settings.routing), traffic: structuredClone(state.settings.traffic), dns: { ...state.settings.dns } },
    { id: 'p2', name: '公司', createdAt: now() - 86400, sources: enabled, selected: null,
      routing: { cnDirect: false, rules: [] }, traffic: { ...structuredClone(state.settings.traffic), mode: 'proxy' }, dns: { ...state.settings.dns, fakeip: false } },
  ];
  state.activeProfile = 'p1';
}
// Optimized local copies for the demo: the base row folds them under itself.
{
  const base = state.nodes.find(n => n.id === 'lax-w');
  if (base) {
    for (const [i, ip, ms] of [[1, '104.16.12.34', 33], [2, '104.16.23.45', 30]] as const) {
      state.nodes.push({ ...base, id: `lax-w-o${i}`, name: `${base.name}-优选${i}`, ms,
        delayTestFailed: false, delayTestReason: null, delayFallbackMs: null,
        optimizedIndex: i, optimizedBase: base.name, optimizedIp: ip });
    }
  }
}

const MOCK_AI_CANDIDATES: AiLineCandidate[] = [
  { id: 'us-la', name: '美国 · 洛杉矶', lineType: 'residential', uptime24hPct: 99.9, jitterMs: 3, currentLatencyMs: 42, insufficientData: false, recommended: true, regionHint: '美国 · 洛杉矶' },
  { id: 'jp-tyo', name: '日本 · 东京', lineType: 'residential', uptime24hPct: 99.2, jitterMs: 5, currentLatencyMs: 67, insufficientData: false, recommended: false, regionHint: '日本 · 东京' },
  { id: 'sg', name: '新加坡', lineType: 'datacenter', uptime24hPct: 98.6, jitterMs: 8, currentLatencyMs: 74, insufficientData: false, recommended: false, regionHint: '新加坡' },
  { id: 'de-fra', name: '德国 · 法兰克福', lineType: 'unknown', uptime24hPct: null, jitterMs: null, currentLatencyMs: 128, insufficientData: true, recommended: false, regionHint: '德国 · 法兰克福' },
];

const MOCK_LOCALE_TARGETS: Record<string, LocaleTarget> = {
  'us-la': {
    regionLabel: '美国 · 洛杉矶',
    windowsTzId: 'Pacific Standard Time',
    tzDisplay: 'UTC−08:00',
    localeTag: 'en-US',
    localeDisplay: '英语（美国）',
    browserLang: 'en-US,en',
    browserLangDisplay: 'English (US)',
  },
  'jp-tyo': {
    regionLabel: '日本 · 东京',
    windowsTzId: 'Tokyo Standard Time',
    tzDisplay: 'UTC+09:00',
    localeTag: 'ja-JP',
    localeDisplay: '日语（日本）',
    browserLang: 'ja-JP,ja,en-US,en',
    browserLangDisplay: '日本語 (日本)',
  },
  sg: {
    regionLabel: '新加坡',
    windowsTzId: 'Singapore Standard Time',
    tzDisplay: 'UTC+08:00',
    localeTag: 'en-SG',
    localeDisplay: '英语（新加坡）',
    browserLang: 'en-SG,en,zh-CN',
    browserLangDisplay: 'English (Singapore)',
  },
};

const mockAiEnabledInit = !!aiParam && !['off', 'pick'].includes(aiParam);
const mockAiConfig: AiGuardConfig = {
  enabled: mockAiEnabledInit,
  pinned_node_id: mockAiEnabledInit ? 'us-la' : null,
  pinned_egress_ip: mockAiEnabledInit ? '203.0.113.42' : null,
  block_telemetry: true,
  services: { gemini: true, chat_gpt: true, claude: false, cursor: false, grok: false },
};
let mockAiRuntimeState: AiGuardState = (() => {
  if (!mockAiEnabledInit) return 'off';
  if (aiParam === 'dropped') return 'line_dropped';
  if (aiParam === 'disconnected') return 'disconnected_blocked';
  if (aiParam === 'ip_changed') return 'ip_changed';
  if (aiParam === 'conflict') return 'conflict_blocked';
  return state.conn === 'off' ? 'disconnected_blocked' : 'protected';
})();
let mockAiObservedIp: string | null = aiParam === 'ip_changed' ? '198.51.100.88' : null;
let mockAiReason: string | null =
  aiParam === 'dropped'
    ? '固定线路「美国 · 洛杉矶」不可达'
    : aiParam === 'ip_changed'
      ? '固定线路「美国 · 洛杉矶」出口 IP 已变化（203.0.113.42 → 198.51.100.88），请确认'
      : aiParam === 'conflict'
        ? 'Clash Verge 正在接管网络，请先关闭'
        : null;
let mockAiCorpConflict: string | null = aiParam === 'conflict' ? 'Clash Verge 正在接管网络，请先关闭' : null;

const mockLocaleOrig = { tz: 'China Standard Time', locale: 'zh-CN', browserLang: 'zh-CN,zh,en' };
const mockLocaleState = {
  aligned: aiParam === 'aligned',
  alignedRegion: aiParam === 'aligned' ? '美国 · 洛杉矶' : null as string | null,
  currentTz: aiParam === 'aligned' ? 'Pacific Standard Time' : mockLocaleOrig.tz,
  currentLocale: aiParam === 'aligned' ? 'en-US' : mockLocaleOrig.locale,
  currentBrowserLang: (aiParam === 'aligned' ? 'en-US,en' : mockLocaleOrig.browserLang) as string | null,
  warnings: q.get('aiwarn') === '1' ? ['Edge 浏览器语言受公司策略管控（ForcedLanguages），对齐时将跳过'] : [] as string[],
};

function mockAiEffectiveServices(cfg: AiGuardConfig): AiServiceId[] {
  const order: AiServiceId[] = ['gemini', 'chat_gpt', 'cursor', 'grok'];
  return order.filter(s => !!cfg.services[s]);
}

function buildMockAiGuardStatus(): AiGuardStatus {
  const cand = MOCK_AI_CANDIDATES.find(c => c.id === mockAiConfig.pinned_node_id) ?? null;
  const node = state.nodes.find(n => n.id === mockAiConfig.pinned_node_id || n.name === mockAiConfig.pinned_node_id) ?? null;
  return {
    state: mockAiConfig.enabled ? mockAiRuntimeState : 'off',
    enabled: mockAiConfig.enabled,
    pinned_node_id: mockAiConfig.pinned_node_id,
    pinned_node_name: cand?.name ?? node?.name ?? mockAiConfig.pinned_node_id,
    pinned_line_type: cand?.lineType ?? 'unknown',
    pinned_egress_ip: mockAiConfig.pinned_egress_ip,
    observed_egress_ip: mockAiObservedIp,
    enabled_services: mockAiEffectiveServices(mockAiConfig),
    block_telemetry: mockAiConfig.block_telemetry,
    reason: mockAiReason,
    corp_vpn_conflict: mockAiCorpConflict,
  };
}

function buildMockLocalePreview(): LocalePreview {
  const target = mockAiConfig.pinned_node_id ? (MOCK_LOCALE_TARGETS[mockAiConfig.pinned_node_id] ?? null) : null;
  return {
    aligned: mockLocaleState.aligned,
    alignedRegion: mockLocaleState.alignedRegion,
    currentTz: mockLocaleState.currentTz,
    currentLocale: mockLocaleState.currentLocale,
    currentBrowserLang: mockLocaleState.currentBrowserLang,
    target,
    canAlign: target !== null,
    canRestore: mockLocaleState.aligned,
    warnings: [...mockLocaleState.warnings],
  };
}

function syncMockAiGuard() {
  state.settings.aiGuard = structuredClone(mockAiConfig);
  state.aiGuard = buildMockAiGuardStatus();
}

const syncApplied = () => { state.appliedMode = state.conn === 'on' || state.conn === 'down' ? state.settings.traffic.mode : null; if (!state.appliedMode) state.proxyDrift = false; syncMockAiGuard(); };
syncApplied();
const markSkipped = () => {
  for (const n of state.nodes) {
    const s = state.sources.find(x => x.id === n.src);
    n.skipped = (n.sourceId === 'manual' && s?.enabled === false) || (n.insecure && !s?.allowInsecure);
    n.skipReason = n.skipped ? (s?.enabled === false ? '订阅已停用' : '不校验证书，已跳过') : null;
  }
};
markSkipped();

// stats: 8 days of hourly buckets (fictitious, 模拟真实作息波动曲线：凌晨低谷、夜间备份上传、晚间高峰)
const H0 = Math.floor(Date.now() / 3600e3);
const LAT24 = [44, 43, 41, 40, 39, 41, 46, 52, 58, 55, 49, 47, 45, 48, 53, 61, 66, 59, 51, 47, 44, 43, 42, 42];
const DAY_DOWN = [2.6, 4.9, 3.1, 3.6, 2.4, 4.1, 3.8, 3.2];
// 24 小时自然下载/上传权重（均已按平均值 1.0 归一化，保持每日总流量一致）
const DOWN_WEIGHT = [0.22, 0.14, 0.10, 0.08, 0.11, 0.18, 0.38, 0.85, 1.18, 1.38, 1.15, 0.92, 1.04, 1.48, 1.24, 1.16, 1.32, 1.08, 1.56, 1.82, 1.94, 1.72, 1.25, 0.70];
const UP_WEIGHT   = [0.40, 0.30, 1.45, 2.10, 0.45, 0.25, 0.42, 0.75, 1.20, 1.40, 1.05, 0.80, 0.95, 1.55, 1.10, 1.25, 0.98, 0.85, 1.15, 1.32, 1.65, 1.28, 0.85, 0.50];
const stats: Stats = {
  hours: Array.from({ length: 8 * 24 }, (_, i) => {
    const h = H0 - (8 * 24 - 1 - i);
    const localHour = new Date(h * 3600e3).getHours();
    const base = (DAY_DOWN[Math.floor(i / 24)] * 1e9) / 24;
    const lat = LAT24[i % 24];
    return {
      h,
      up: Math.round(base * 0.11 * UP_WEIGHT[localHour]),
      down: Math.round(base * DOWN_WEIGHT[localHour]),
      latSum: lat * 10,
      latN: 10,
    };
  }),
  groupSecs: { REALITY: 46 * 600, 'CF WS': 31 * 600, 'CF gRPC': 15 * 600, Hysteria2: 8 * 600 },
  failover: [
    { at: Date.now() - 2 * 3600e3, from: '芝加哥 REALITY', to: '洛杉矶 REALITY', why: '3 次超时' },
    { at: Date.now() - 6 * 3600e3, from: '东京 Hysteria2', to: '圣何塞 CF WS', why: '丢包 20%' },
    { at: Date.now() - 18 * 3600e3, from: '西雅图 CF WS', to: '阿什本 CF gRPC', why: '握手失败' },
    { at: Date.now() - 3 * 86400e3, from: '迈阿密 REALITY', to: '芝加哥 REALITY', why: '延迟过高' },
  ],
};

type L = (x: never) => void;
const listeners: Record<string, Set<L>> = {};
const emit = (ev: string, x: unknown) => listeners[ev]?.forEach(f => f(x as never));
/**
 * Same rule as `Settings::matches_profile`: a profile is 当前 only while every part of it still
 * matches what is in effect. Recomputing on every push keeps the mock honest when the user edits
 * a rule or toggles a subscription.
 */
const profileMatches = (p: Profile): boolean => {
  const enabled = state.sources.filter(s => s.enabled).map(s => s.id);
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
  return p.selected === state.settings.selected && same(p.sources, enabled)
    && same(p.routing, state.settings.routing) && same(p.traffic, state.settings.traffic) && same(p.dns, state.settings.dns);
};
const push = () => {
  state.activeProfile = state.profiles.find(profileMatches)?.id ?? null;
  const enabled = new Set(state.sources.filter(s => s.enabled).map(s => s.id));
  const lines = new Map(state.nodes.filter(n => !n.skipped && enabled.has(n.src)).map(n => [n.name, n]));
  state.groupStatus = (state.settings.routing.groups ?? []).map(group => {
    const previous = state.groupStatus.find(s => s.id === group.id);
    const available = group.members.filter(m => lines.has(m) && (group.type === 'fallback' || !lines.get(m)?.insecure));
    const blocked = state.appliedMode && group.failClosed
      && (group.manualMember ? !available.includes(group.manualMember) : !available.length);
    if (!blocked && !group.manualMember && previous?.state === 'pending' && previous.pendingTo && available.includes(previous.pendingTo)) return previous;
    const active = previous?.current && available.includes(previous.current) ? previous.current : available[0];
    return {
      id: group.id, state: blocked ? 'blocked' : group.manualMember ? 'manual' : 'ok',
      current: blocked ? null : group.manualMember ?? active ?? null,
      pendingTo: null, fromIp: null, toIp: null,
    };
  });
  emit('state', structuredClone(state));
};
// Mock-only simulation: Ctrl+Alt+X (or a ?hotkeyConflict=... combination) is owned by another app.
let mockRecording = false;
let mockHotkeysStopped = false;
const mockTaken = new Set(['Ctrl+Alt+X']);
{
  const conflict = q.get('hotkeyConflict');
  if (conflict) mockTaken.add(conflict);
}
function mockHotkeyStatus(): HotkeyStatus[] {
  const h: Hotkeys = state.settings.hotkeys ?? {};
  return HOTKEY_ACTIONS.map(action => {
    const shortcut = h[action] ?? null;
    const conflict = !!shortcut && mockTaken.has(shortcut);
    return { action, shortcut, registered: !!shortcut && !conflict && !mockRecording && !mockHotkeysStopped, error: conflict ? 'conflict' : null };
  });
}
function publishMockHotkeys() { emit('hotkeys-status', mockHotkeyStatus()); }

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
proxy-groups:
  - name: Demo Group
    type: fallback
    proxies:
      - 香港 01
      - 台北 02
rules:
  - DOMAIN,api.example.com,Demo Group
  - DOMAIN-SUFFIX,direct.example.org,DIRECT
  - DOMAIN-KEYWORD,ads-demo,REJECT
  - IP-CIDR,203.0.113.0/24,Demo Group,no-resolve
  - PROCESS-NAME,Telegram.exe,Demo Group
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - RULE-SET,ads,REJECT
  - MATCH,Demo Group
rules:
  - MATCH,DIRECT`,
  links: `trojan://demo-node#香港
vmess://demo-node#大阪
ss://demo-node#圣何塞`,
  url: 'https://sub.xinghe.example.invalid/api/subscribe?token=demo-sub',
};

const PNAME: Record<string, string> = { vmess: 'VMess', vless: 'VLESS', trojan: 'Trojan', ss: 'SS', hysteria2: 'Hysteria2', hy2: 'Hysteria2', tuic: 'TUIC', anytls: 'AnyTLS', wireguard: 'WireGuard', ssr: 'SSR', xhttp: 'xhttp 传输暂不支持' };
const OK = ['vmess', 'vless', 'trojan', 'ss', 'hysteria2', 'hy2', 'tuic', 'anytls'];
const MOCK_HTTP_DISABLED_MSG = '当前仅允许 HTTPS 订阅链接。如需使用 HTTP 订阅，请到「设置 → 高级」开启「允许未加密的 HTTP 订阅链接」';
const MOCK_BAD_SCHEME_MSG = '不支持这种订阅链接协议，请使用有效的订阅链接';
const MOCK_NO_LINES_MSG = '没有能用的线路。请先导入订阅，或者打开已停用的订阅';

/** Mock-only approximation; the real app parses in Rust (crates/ofvpn-core). */
function mockPreview(text: string, inlineOnly = false): Preview {
  const s = trimImportInput(text);
  const out: Preview = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: null };
  if (!s) return out;
  const tally = (types: { t: string; insecure: boolean }[]) => {
    const m = new Map<string, number>();
    for (const x of types) {
      if (OK.includes(x.t)) { out.ok++; m.set(PNAME[x.t], (m.get(PNAME[x.t]) ?? 0) + 1); if (x.insecure) out.insecure++; } else out.skipped.push(PNAME[x.t] ?? x.t);
    }
    out.protos = [...m.entries()];
  };
  // Count proxy types only. A proxy group's type is not a skipped protocol.
  const yamlTypes = (y: string) => (y.split(/^proxies:/m)[1] ?? '').split(/^[^\s-]/m, 1)[0]
    .split('\n').map(l => /type: (\w+)/.exec(l)).filter(Boolean).map(r => ({ t: /network:\s*(?:xhttp|splithttp)/i.test(r!.input) ? 'xhttp' : r![1], insecure: /skip-cert-verify: true/.test(r!.input) }));
  if (isMockRemoteUrl(s, inlineOnly)) {
    if (/^http:\/\//i.test(s) && !state.settings.allowHttpSubscriptions) {
      return { ...out, format: '订阅地址', error: MOCK_HTTP_DISABLED_MSG, errorCode: 'SUB_URL_NOT_HTTPS' };
    }
    out.format = '订阅地址'; tally(yamlTypes(SAMPLE_INPUT.yaml));
    const parsedRules = parseClashRulesPreview(SAMPLE_INPUT.yaml);
    out.migratableRules = parsedRules.rules.length + parsedRules.geosite.length;
    out.skippedRuleTypes = parsedRules.skippedTypes;
    out.truncatedRules = parsedRules.truncated;
    out.ignored = ['分流规则']; out.suggestedName = '星河机场'; return out;
  }
  if (/^\s*proxies:/m.test(s)) {
    out.format = 'Clash YAML'; tally(yamlTypes(s));
    const parsedRules = parseClashRulesPreview(s);
    out.migratableRules = parsedRules.rules.length + parsedRules.geosite.length;
    out.skippedRuleTypes = parsedRules.skippedTypes;
    out.truncatedRules = parsedRules.truncated;
    if (/^\s*rules:/m.test(s)) out.ignored.push('分流规则');
    if (/^\s*dns:/m.test(s)) out.ignored.push('DNS');
    if (/^\s*script:/m.test(s)) out.ignored.push('脚本');
    return out;
  }
  const lines = s.split(/\s+/).filter(l => /^[a-z0-9]+:\/\//i.test(l));
  if (lines.length) { out.format = '分享链接'; tally(lines.map(l => ({ t: /[?&]type=(?:xhttp|splithttp)(?:&|#|$)/i.test(l) ? 'xhttp' : l.split('://')[0].toLowerCase(), insecure: /allowInsecure=1|insecure=1/.test(l) }))); }
  return out;
}

let clipShown = false;
/** 取消测速: the mock's fake loop checks this between nodes. */
let testCancelled = false;
let operationSequence = 0;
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

/** 连接 page demo data (the real list comes from the core's clash_api). */
const CLOSED = new Set<string>();
let sourceSequence = 0;
const MOCK_CONNS: UiConn[] = [
  { id: 'c0', host: 'api.anthropic.com', dest: 'api.anthropic.com:443', network: 'tcp', kind: 'socks', process: 'chrome.exe',
    processPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', chain: '洛杉矶 REALITY → cage-out-claude', rule: 'inbound:cage-in-claude', up: 420_000, down: 6_840_000, age: 412,
    cageId: 'claude', intel: { vendor: 'Anthropic', purpose: 'core', confidence: 'confirmed', mixedUse: false, basisCode: 'officialAiService', verifiedAt: '2026-12' } },
  { id: 'c0b', host: 'statsig.anthropic.com', dest: 'statsig.anthropic.com:443', network: 'tcp', kind: 'socks', process: 'chrome.exe',
    processPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', chain: '洛杉矶 REALITY → cage-out-claude', rule: 'inbound:cage-in-claude', up: 18_400, down: 24_100, age: 95,
    cageId: 'claude', intel: { vendor: 'Anthropic / Statsig', purpose: 'telemetry', confidence: 'confirmed', mixedUse: true, basisCode: 'officialTelemetryEndpoint', verifiedAt: '2026-12' } },
  { id: 'c0c', host: 'edge-sync.example-plugin.invalid', dest: 'edge-sync.example-plugin.invalid:443', network: 'tcp', kind: 'socks', process: 'chrome.exe',
    processPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', chain: '洛杉矶 REALITY → cage-out-claude', rule: 'inbound:cage-in-claude', up: 6_400, down: 9_200, age: 18,
    cageId: 'claude', intel: { vendor: '', purpose: 'unknown', confidence: 'unknown', mixedUse: false, basisCode: 'unclassifiedHost', verifiedAt: '' } },
  { id: 'c1', host: 'www.youtube.com', dest: 'www.youtube.com:443', network: 'tcp', kind: 'tun', process: 'chrome.exe',
    processPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', chain: '美国-优选1 → auto → proxy', rule: 'final', up: 1_240_000, down: 18_400_000, age: 942,
    cageId: null, intel: { vendor: '', purpose: 'unknown', confidence: 'unknown', mixedUse: false, basisCode: 'unclassifiedHost', verifiedAt: '' } },
  { id: 'c2', host: 'api.github.com', dest: 'api.github.com:443', network: 'tcp', kind: 'tun', process: 'Code.exe',
    processPath: 'C:\\Users\\demo\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', chain: '日本-东京 → auto → proxy', rule: 'final', up: 86_000, down: 2_310_000, age: 213,
    cageId: null, intel: { vendor: 'GitHub', purpose: 'infrastructure', confidence: 'likely', mixedUse: true, basisCode: 'codeAndUpdates', verifiedAt: '2026-12' } },
  { id: 'c3', host: '223.5.5.5', dest: '223.5.5.5:443', network: 'udp', kind: 'tun', process: 'svchost.exe',
    processPath: 'C:\\Windows\\System32\\svchost.exe', chain: 'direct', rule: 'geoip-cn', up: 4_200, down: 9_800, age: 38,
    cageId: null, intel: { vendor: '', purpose: 'unknown', confidence: 'unknown', mixedUse: false, basisCode: 'ipLiteral', verifiedAt: '' } },
  { id: 'c4', host: 'cdn.example.invalid', dest: 'cdn.example.invalid:443', network: 'tcp', kind: 'http', process: 'msedge.exe',
    processPath: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', chain: '新加坡 → auto → proxy', rule: 'final', up: 320_000, down: 5_120_000, age: 77,
    cageId: null, intel: { vendor: '', purpose: 'unknown', confidence: 'unknown', mixedUse: false, basisCode: 'unclassifiedHost', verifiedAt: '' } },
];
function mockConns(): UiConn[] { return MOCK_CONNS.filter(c => !CLOSED.has(c.id)).map(c => ({ ...c })); }

/** Mock 笼内存流量观测表（支持 ack 与 clear 交互预览）。 */
const mockCageHosts = new Map<string, import('./types').UiObservedHost[]>([
  ['claude', [
    { host: 'edge-sync.example-plugin.invalid', firstSeen: now() - 90, lastSeen: now() - 8, hits: 2, upload: 6_400, download: 9_200, processes: ['chrome.exe'], acknowledged: false,
      intel: { vendor: '', purpose: 'unknown', confidence: 'unknown', mixedUse: false, basisCode: 'unclassifiedHost', verifiedAt: '' } },
    { host: 'api.anthropic.com', firstSeen: now() - 600, lastSeen: now() - 2, hits: 14, upload: 420_000, download: 6_840_000, processes: ['chrome.exe'], acknowledged: false,
      intel: { vendor: 'Anthropic', purpose: 'core', confidence: 'confirmed', mixedUse: false, basisCode: 'officialAiService', verifiedAt: '2026-12' } },
    { host: 'statsig.anthropic.com', firstSeen: now() - 520, lastSeen: now() - 15, hits: 4, upload: 18_400, download: 24_100, processes: ['chrome.exe'], acknowledged: false,
      intel: { vendor: 'Anthropic / Statsig', purpose: 'telemetry', confidence: 'confirmed', mixedUse: true, basisCode: 'officialTelemetryEndpoint', verifiedAt: '2026-12' } },
    { host: 'o123.ingest.sentry.io', firstSeen: now() - 480, lastSeen: now() - 60, hits: 1, upload: 4_100, download: 1_200, processes: ['chrome.exe'], acknowledged: false,
      intel: { vendor: 'Sentry', purpose: 'errorReporting', confidence: 'confirmed', mixedUse: false, basisCode: 'knownErrorReporting', verifiedAt: '2026-12' } },
    { host: 'challenges.cloudflare.com', firstSeen: now() - 590, lastSeen: now() - 300, hits: 2, upload: 12_000, download: 94_000, processes: ['chrome.exe'], acknowledged: false,
      intel: { vendor: 'Cloudflare', purpose: 'infrastructure', confidence: 'confirmed', mixedUse: false, basisCode: 'securityChallenge', verifiedAt: '2026-12' } },
  ]],
]);
const syncMockCageCounts = (id: string) => {
  const hosts = mockCageHosts.get(id) ?? [];
  const rt = state.cages.find(c => c.id === id);
  if (rt) {
    rt.observedHosts = hosts.length;
    rt.unknownHosts = hosts.filter(h => h.intel.purpose === 'unknown' && !h.acknowledged).length;
  }
};

/** 日志 page demo data (the real tail comes from the service). */
const LOG_PATH = 'C:\\Program Files\\ofVPN\\core-data\\service.log';
const MOCK_LOG: string[] = [
  '2026-11-15 09:12:03Z INFO  ofvpn_service: ofVPN service 0.2.0 starting',
  '2026-11-15 09:12:03Z INFO  ofvpn_service::pipe: listening on \\\\.\\pipe\\ofvpn-core',
  '2026-11-15 09:12:03Z INFO  ofvpn_service::supervisor: core verified: sing-box 1.14.4',
  '2026-11-15 09:12:09Z INFO  ofvpn_service::supervisor: kill switch armed (12 rules)',
  '2026-11-15 09:12:09Z INFO  ofvpn_service::core: inbound/tun[tun-in]: started at 172.19.0.1/30',
  '2026-11-15 09:12:09Z INFO  ofvpn_service::core: inbound/mixed[mixed-in]: listening at 127.0.0.1:17890',
  '2026-11-15 09:12:10Z WARN  ofvpn_service::core: outbound/vless[美国-优选1]: connection reset by peer',
  '2026-11-15 09:12:11Z INFO  ofvpn_service::supervisor: core restarted (1)',
  '2026-11-15 09:13:40Z INFO  ofvpn_service::core: router: loaded geoip-cn.srs in 41ms',
  '2026-11-15 09:14:02Z ERROR ofvpn_service::supervisor: core exited unexpectedly (code 1), restarting',
];
function mockLog(lines: number): UiLog {
  // one new line per refresh, so the page visibly follows a running service
  if (state.conn === 'on' || state.conn === 'down') {
    const t = new Date(Date.now()).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
    MOCK_LOG.push(`${t} INFO  ofvpn_service::core: connection to cdn.example.invalid:443 via 新加坡`);
    if (MOCK_LOG.length > 400) MOCK_LOG.splice(0, MOCK_LOG.length - 400);
  }
  const n = lines || 300;
  const cut = Math.max(0, MOCK_LOG.length - n);
  return { lines: MOCK_LOG.slice(cut), path: LOG_PATH, truncated: cut > 0 };
}


const manualStore = new Map<string, ManualNode>();

function mockProtoLabel(p: ManualNode['kind']['protocol']): string {
  switch (p) {
    case 'vless': return 'VLESS';
    case 'vmess': return 'VMess';
    case 'trojan': return 'Trojan';
    case 'shadowsocks': return 'Shadowsocks';
    case 'hysteria2': return 'Hysteria2';
    case 'tuic': return 'TUIC';
    case 'anytls': return 'AnyTLS';
    case 'wireguard': return 'WireGuard';
  }
}

function parseMockShareLink(raw: string): ManualNode {
  const s = raw.trim();
  if (!s || s.split(/\r?\n/).filter(l => l.trim()).length !== 1) {
    throw { code: 'MANUAL_NODE_INVALID', msg: '请只粘贴一条分享链接' };
  }
  const hashIdx = s.indexOf('#');
  const frag = hashIdx >= 0 ? decodeURIComponent(s.slice(hashIdx + 1)).trim() : '';
  const body = hashIdx >= 0 ? s.slice(0, hashIdx) : s;
  const scheme = body.split('://')[0]?.toLowerCase() ?? '';
  if (scheme === 'ss') {
    const rest = body.slice(5);
    const at = rest.lastIndexOf('@');
    if (at < 0) throw { code: 'MANUAL_NODE_INVALID', msg: '无法识别这条分享链接' };
    const hp = rest.slice(at + 1).split('?')[0];
    const colon = hp.lastIndexOf(':');
    const server = hp.slice(0, colon);
    const port = Number(hp.slice(colon + 1));
    if (!server || !port) throw { code: 'MANUAL_NODE_INVALID', msg: '无法识别这条分享链接' };
    return { name: frag || `${server}:${port}`, server, port, kind: { protocol: 'shadowsocks', method: 'aes-256-gcm', password: 'demo-password' }, source: 'manual' };
  }
  if (scheme === 'wireguard' || scheme === 'wg') {
    const pct = (x: string) => { try { return decodeURIComponent(x); } catch { return x; } };
    const rest = body.slice(scheme.length + 3);
    const qi = rest.indexOf('?');
    const authority = (qi >= 0 ? rest.slice(0, qi) : rest).replace(/\/$/, '');
    const query = qi >= 0 ? rest.slice(qi + 1) : '';
    const at = authority.lastIndexOf('@');
    const bad = () => ({ code: 'MANUAL_NODE_INVALID', msg: '无法识别这条分享链接' });
    if (at < 0) throw bad();
    const hp = authority.slice(at + 1);
    const m = hp.startsWith('[') ? /^\[([^\]]+)\]:(\d+)$/.exec(hp) : /^(.+):(\d+)$/.exec(hp);
    if (!m) throw bad();
    const params = new Map<string, string>();
    for (const pair of query.split('&')) {
      if (!pair) continue;
      const eq = pair.indexOf('=');
      const k = pct(eq >= 0 ? pair.slice(0, eq) : pair).toLowerCase().replace(/[-_]/g, '');
      params.set(k, pct(eq >= 0 ? pair.slice(eq + 1) : ''));
    }
    const pick = (...ks: string[]) => ks.map(k => params.get(k)).find(v => v && v.trim()) ?? '';
    const norm = (k: string) => { const t = k.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''); return t + '='.repeat((4 - (t.length % 4)) % 4); };
    const priv = pct(authority.slice(0, at));
    const pub = pick('publickey', 'peerpublickey', 'pk');
    if (!priv || !pub) throw bad();
    const addr = [pick('address', 'addresses', 'localaddress', 'ip'), pick('ipv6')].filter(Boolean).join(',');
    if (!addr) throw bad();
    const server = m[1]!;
    const port = Number(m[2]);
    const reservedRaw = pick('reserved').replace(/^\[|\]$/g, '');
    const reserved = reservedRaw.includes(',') ? reservedRaw.split(',').map(x => Number(x.trim())) : null;
    const psk = pick('presharedkey', 'psk');
    const keepalive = Number(pick('keepalive', 'persistentkeepalive') || '0');
    const mtu = Number(pick('mtu') || '0');
    return {
      name: frag || `${server}:${port}`, server, port, source: 'manual',
      kind: {
        protocol: 'wireguard', private_key: norm(priv),
        local_address: addr.split(',').map(a => a.trim()).filter(Boolean).map(a => (a.includes('/') ? a : `${a}/${a.includes(':') ? 128 : 32}`)),
        mtu: mtu || null,
        peers: [{
          server, port, public_key: norm(pub), pre_shared_key: psk ? norm(psk) : null,
          allowed_ips: pick('allowedips').split(',').map(a => a.trim()).filter(Boolean),
          reserved: reserved && reserved.length === 3 ? [reserved[0]!, reserved[1]!, reserved[2]!] : null,
          persistent_keepalive: keepalive || null,
        }],
      },
    };
  }
  if (['vless', 'trojan', 'hysteria2', 'hy2', 'tuic', 'anytls'].includes(scheme)) {
    const u = new URL(body.replace(/^hy2:\/\//i, 'hysteria2://'));
    const server = u.hostname.replace(/^\[|\]$/g, '');
    const port = Number(u.port || '443');
    const name = frag || `${server}:${port}`;
    const sni = u.searchParams.get('sni') || server;
    if (scheme === 'vless') {
      return { name, server, port, kind: { protocol: 'vless', uuid: u.username || FAKE_UUID_1, flow: u.searchParams.get('flow') || null, security: { type: 'tls', sni, fingerprint: 'chrome', alpn: [], insecure: false }, transport: { type: 'tcp' } }, source: 'manual' };
    }
    if (scheme === 'trojan') {
      return { name, server, port, kind: { protocol: 'trojan', password: decodeURIComponent(u.username || 'demo-password'), tls: { sni, fingerprint: 'chrome', alpn: [], insecure: false }, transport: { type: 'tcp' } }, source: 'manual' };
    }
    if (scheme === 'tuic') {
      return { name, server, port, kind: { protocol: 'tuic', uuid: u.username || FAKE_UUID_1, password: decodeURIComponent(u.password || 'demo-password'), congestion_control: 'bbr', udp_relay_mode: 'native', tls: { sni, fingerprint: null, alpn: ['h3'], insecure: false } }, source: 'manual' };
    }
    if (scheme === 'anytls') {
      return { name, server, port, kind: { protocol: 'anytls', password: decodeURIComponent(u.username || 'demo-password'), tls: { sni, fingerprint: 'chrome', alpn: [], insecure: false }, idle_session_check_interval: null, idle_session_timeout: null, min_idle_session: null }, source: 'manual' };
    }
    return { name, server, port, kind: { protocol: 'hysteria2', password: decodeURIComponent(u.username || 'demo-password'), sni, certificate_sha256: null, public_key_sha256: null, obfs_password: null, insecure: false, default_up_mbps: null, default_down_mbps: null, server_ports: [], hop_interval: null }, source: 'manual' };
  }
  if (scheme === 'vmess') {
    return { name: frag || 'Manual VMess', server: 'vmess.example.invalid', port: 443, kind: { protocol: 'vmess', uuid: FAKE_UUID_1, alter_id: 0, cipher: 'auto', tls: { sni: 'vmess.example.invalid', fingerprint: 'chrome', alpn: [], insecure: false }, transport: { type: 'ws', path: '/', host: null, max_early_data: null } }, source: 'manual' };
  }
  throw { code: 'MANUAL_NODE_INVALID', msg: '无法识别这条分享链接' };
}

function manualTag(local: string, previous?: string): string {
  if (!local || [...local].length > 64 || local === '.' || local === '..' || local.startsWith('cage-')
      || ['direct', 'auto', 'proxy', 'isp-exit', 'block', 'dns-out', 'local-split'].includes(local)) {
    throw { code: 'MANUAL_NODE_INVALID', msg: '节点名称无效' };
  }
  if (!previous && manualStore.size >= 200) throw { code: 'MANUAL_NODE_INVALID', msg: '手动节点最多 200 个' };
  for (const [tag, node] of manualStore) {
    if (node.name === local) {
      if (tag === previous) return previous;
      throw { code: 'MANUAL_NODE_INVALID', msg: '已有同名手动节点' };
    }
  }
  const taken = new Set<string>();
  for (const n of state.nodes) {
    if (n.sourceId === 'manual' && n.id === previous) continue;
    taken.add(n.id);
    taken.add(n.name);
  }
  for (const { routing } of [state.settings, ...state.profiles]) {
    for (const group of routing.groups ?? []) taken.add(`group-${group.id}`);
  }
  let tag = local;
  for (let i = 2; taken.has(tag); i++) tag = `${local} (${i})`;
  return tag;
}

function updateManualRefs(from: string, to: string | null) {
  if (from === to) return;
  const { settings, isp, profiles } = state;
  const routings = [settings.routing, ...profiles.map(p => p.routing)];
  if (!to) {
    const last = manualStore.size === 1;
    if (isp.enabled && ((isp.exitKind === 'node' && isp.exitNode === from)
        || (last && isp.scope === 'sources' && isp.entrySources?.length === 1 && isp.entrySources[0] === 'manual')
        || settings.routing.groups?.some(g => g.id === isp.entryGroup && g.members.length === 1 && g.members[0] === from))) {
      throw { code: 'MANUAL_NODE_INVALID', msg: '请先修改固定出口' };
    }
    if (settings.cages?.some(c => typeof c.egress === 'object' && c.egress.node === from)) {
      throw { code: 'MANUAL_NODE_INVALID', msg: '请先更换绑定这条线路的严格出口笼' };
    }
    if (routings.some(r => r.groups?.some(g => g.failClosed &&
        (g.manualMember === from || (g.members.length === 1 && g.members[0] === from))))) {
      throw { code: 'MANUAL_NODE_INVALID', msg: '请先修改使用这条线路的严格策略组' };
    }
    if (last) {
      for (const p of profiles) p.sources = p.sources.filter(s => s !== 'manual');
      if (isp.entrySources) isp.entrySources = isp.entrySources.filter(s => s !== 'manual');
    }
  }
  const update = (list: string[]) => [...new Set(list.flatMap(t => t !== from ? [t] : to ? [to] : []))];
  if (state.selected === from) state.selected = to;
  if (state.active === from) state.active = to;
  if (settings.selected === from) settings.selected = to;
  if (settings.lastConnectedLine === from) settings.lastConnectedLine = to;
  if (settings.favoriteNodes) settings.favoriteNodes = update(settings.favoriteNodes);
  settings.cfNames = update(settings.cfNames);
  if (isp.exitNode === from) isp.exitNode = to;
  if (to) {
    for (const c of settings.cages ?? []) {
      if (typeof c.egress === 'object' && c.egress.node === from) c.egress.node = to;
    }
    for (const c of state.cages) if (c.egress === from) c.egress = to;
  }
  for (const p of profiles) if (p.selected === from) p.selected = to;
  for (const routing of routings) {
    const empty = new Set<string>();
    for (const g of routing.groups ?? []) {
      g.members = update(g.members);
      if (g.manualMember === from) g.manualMember = to;
      if (!g.members.length) empty.add(g.id);
    }
    routing.groups = routing.groups?.filter(g => !empty.has(g.id));
    for (const r of [...routing.rules, ...(routing.ruleSets ?? [])]) {
      if (r.group && empty.has(r.group)) r.group = null;
    }
    if (routing === settings.routing && isp.entryGroup && empty.has(isp.entryGroup)) isp.entryGroup = null;
  }
}

function manualInsecure(k: ManualNode['kind']): boolean {
  if (k.protocol === 'vless') return k.security.type === 'none' || (k.security.type === 'tls' && k.security.insecure);
  if (k.protocol === 'hysteria2') return k.insecure && !k.certificate_sha256 && !k.public_key_sha256;
  return 'tls' in k && !!k.tls?.insecure;
}

function syncMockManualSource() {
  state.nodes = state.nodes.filter(n => n.sourceId !== 'manual');
  const list = [...manualStore.values()];
  if (list.length === 0) {
    state.sources = state.sources.filter(s => s.id !== 'manual');
  } else {
    let src = state.sources.find(s => s.id === 'manual');
    if (!src) {
      src = { id: 'manual', name: '手动节点', own: false, kind: 'third', format: '分享链接', masked: null, origin: 'inline', count: list.length, skipped: 0, skippedLabels: [], updatedAt: now(), userinfo: null, enabled: true, auto: true, allowInsecure: false, insecureCount: 0, lastError: null };
      state.sources.push(src);
    } else {
      src.count = list.length;
      src.updatedAt = now();
    }
    src.insecureCount = list.filter(n => manualInsecure(n.kind)).length;
    for (const [tag, mn] of manualStore) {
      state.nodes.push({
        id: tag,
        name: tag,
        city: tag,
        group: '手动节点',
        proto: mockProtoLabel(mn.kind.protocol),
        ms: 38,
        delayTestFailed: false,
        geo: [114.17, 22.32],
        src: 'manual',
        sourceId: 'manual',
        insecure: manualInsecure(mn.kind),
        skipped: !src.enabled,
        skipReason: null,
      });
    }
  }
  markSkipped();
  push();
}

export const api: Api = {
  kind: 'mock',
  getState: async () => structuredClone(state),
  getStats: async () => structuredClone(stats),
  getConnections: async () => {
    if (state.conn !== 'on' && state.conn !== 'down') throw { code: 'NOT_CONNECTED', msg: '还没有连接。连接后才能看这台电脑上的连接' };
    return mockConns();
  },
  closeConnection: async id => { CLOSED.add(id); },
  closeAllConnections: async () => { for (const c of mockConns()) CLOSED.add(c.id); },
  getLogs: async lines => mockLog(lines ?? 0),
  getAppLogs: async lines => {
    const base = mockLog(lines ?? 0);
    return {
      ...base,
      path: 'C:\\Users\\you\\AppData\\Roaming\\app.ofvpn.client\\ofvpn.log',
      lines: [
        '2026-12-03 08:10:00Z WARN  ofvpn_client::ctl: subscription fetch via local proxy failed, retrying direct',
        '2026-12-03 08:10:02Z INFO  ofvpn_client::ctl: subscription refreshed directly (2 sources)',
        '2026-12-03 08:11:30Z ERROR ofvpn_client::ctl: reload rejected: generated config failed validation',
      ],
    };
  },
  exportDiagnostics: async () =>
    'C:\\Users\\you\\AppData\\Roaming\\app.ofvpn.client\\diagnostics\\ofvpn-diag-20261203-0810.txt',
  previewImport: async (input, _own, inlineOnly) => mockPreview(input, inlineOnly),
  importSource: async (input, ownSrc, name, migrateRules, inlineOnly) => {
    const pv = mockPreview(input, inlineOnly);
    if (pv.error) throw { code: pv.errorCode ?? 'SUB_URL_NOT_HTTPS', msg: pv.error };
    if (!pv.ok) throw { code: 'NO_USABLE_LINES', msg: MOCK_NO_LINES_MSG };
    const id = `s${Date.now()}-${++sourceSequence}`;
    const trimmed = trimImportInput(input);
    const parsedUrl = (() => {
      if (!isMockRemoteUrl(trimmed, inlineOnly)) return null;
      try { return new URL(trimmed); } catch { return null; }
    })();
    const parsedHost = parsedUrl?.host ?? null;
    const scheme = parsedUrl?.protocol ?? 'https:';
    const subName = name || (ownSrc ? (parsedHost || '我的 VPS') : '新订阅');
    state.sources.push({ id, name: subName, own: ownSrc, kind: ownSrc ? 'self' : 'third', format: ownSrc ? '自建订阅' : pv.format === '分享链接' ? '分享链接' : 'Clash YAML',
      masked: parsedHost ? `${scheme}//${parsedHost}/s/••••••••` : null, origin: parsedHost ? 'url' : 'inline', count: pv.ok,
      skipped: pv.skipped.length, skippedLabels: pv.skipped, updatedAt: now(), userinfo: null, enabled: true, auto: ownSrc, allowInsecure: false, insecureCount: pv.insecure, lastError: null });
    const yamlBody = pv.format === 'Clash YAML' ? trimmed : parsedHost ? SAMPLE_INPUT.yaml : '';
    const importedGroups = parseImportedPolicyGroups(yamlBody, id);
    if (importedGroups.length) {
      state.settings.routing = { ...state.settings.routing, groups: [...(state.settings.routing.groups ?? []), ...importedGroups] };
    }
    if (migrateRules && yamlBody) {
      const parsed = parseClashRulesPreview(yamlBody);
      const groupByName = new Map(importedGroups.map(g => [g.name.toLowerCase(), g.id]));
      const existing = state.settings.routing.rules ?? [];
      const seen = new Set(existing.map(r => `${r.kind}:${r.kind === 'processName' ? r.value.toLowerCase() : r.value}`));
      const added = [...existing];
      let migrated = 0;
      let deduped = 0;
      let truncated = parsed.truncated;
      for (const ir of parsed.rules) {
        const k = `${ir.kind}:${ir.kind === 'processName' ? ir.value.toLowerCase() : ir.value}`;
        if (seen.has(k)) { deduped += 1; continue; }
        if (added.length >= MAX_RULES) { truncated += 1; continue; }
        seen.add(k);
        const group = ir.action === 'proxy' && ir.target ? (groupByName.get(ir.target.toLowerCase()) ?? null) : null;
        added.push({ id: `clash-r-${Date.now()}-${++sourceSequence}`, kind: ir.kind, value: ir.value, action: ir.action, group, enabled: true, note: translate('rules.importedFromNote', { name: subName }) });
        migrated += 1;
      }
      const ruleSets = [...(state.settings.routing.ruleSets ?? [])];
      let cnDirect = state.settings.routing.cnDirect;
      for (const geo of parsed.geosite) {
        if (geo.id === 'cn') {
          if (geo.action === 'reject') { deduped += 1; continue; }
          const want = geo.action === 'direct';
          if (cnDirect === want) deduped += 1;
          else { cnDirect = want; migrated += 1; }
          continue;
        }
        if (ruleSets.some(c => c.id === geo.id)) { deduped += 1; continue; }
        const group = geo.action === 'proxy' && geo.target ? (groupByName.get(geo.target.toLowerCase()) ?? null) : null;
        ruleSets.push({ id: geo.id as CuratedId, enabled: true, action: geo.action, group });
        migrated += 1;
      }
      state.settings.routing = { ...state.settings.routing, rules: added, ruleSets, cnDirect };
      pv.migratedRules = migrated;
      pv.dedupedRules = deduped;
      pv.truncatedRules = truncated;
    }
    if (ownSrc && !state.nodes.some(n => n.src === 'own')) state.nodes.unshift(...OWN_NODES);
    state.sources.sort((a, b) => Number(b.own) - Number(a.own));
    push();
    return pv;
  },
  refreshSources: async id => {
    await wait(500);
    let err: { code: string; msg: string } | null = null;
    state.sources.forEach(s => {
      if (!id || s.id === id) {
        if (s.origin === 'url' && s.masked?.startsWith('http://') && !state.settings.allowHttpSubscriptions) {
          s.lastError = MOCK_HTTP_DISABLED_MSG;
          err ??= { code: 'SUB_URL_NOT_HTTPS', msg: MOCK_HTTP_DISABLED_MSG };
        } else {
          s.updatedAt = now();
          s.lastError = null;
        }
      }
    });
    push();
    if (err) throw err;
  },
  removeSource: async id => {
    if (id === 'manual') throw { code: 'CANNOT_CHANGE', msg: '手动节点请在线路列表中删除' };
    state.sources = state.sources.filter(s => s.id !== id);
    state.nodes = state.nodes.filter(n => n.src !== id);
    state.settings.routing = removePolicyGroupsForSource(state.settings.routing, id);
    push();
  },
  addManualNode: async (link, node) => {
    const parsed = link && link.trim() ? parseMockShareLink(link) : node;
    if (!parsed) throw { code: 'MANUAL_NODE_INVALID', msg: '请粘贴分享链接或填写节点' };
    const name = parsed.name.trim() || `${parsed.server}:${parsed.port}`;
    const tag = manualTag(name);
    manualStore.set(tag, { ...structuredClone(parsed), name, source: 'manual' });
    syncMockManualSource();
    return tag;
  },
  getManualNode: async name => {
    const found = manualStore.get(name);
    if (!found) throw { code: 'MANUAL_NODE_INVALID', msg: '手动节点不存在' };
    return structuredClone(found);
  },
  updateManualNode: async (name, node) => {
    if (!manualStore.has(name)) throw { code: 'MANUAL_NODE_INVALID', msg: '手动节点不存在' };
    const nextName = node.name.trim();
    const tag = manualTag(nextName, name);
    updateManualRefs(name, tag);
    if (tag !== name) manualStore.delete(name);
    manualStore.set(tag, { ...structuredClone(node), name: nextName, source: 'manual' });
    syncMockManualSource();
    return tag;
  },
  deleteManualNode: async name => {
    if (!manualStore.has(name)) throw { code: 'MANUAL_NODE_INVALID', msg: '手动节点不存在' };
    updateManualRefs(name, null);
    manualStore.delete(name);
    syncMockManualSource();
  },
  duplicateManualNode: async name => {
    const existing = manualStore.get(name);
    const ui = state.nodes.find(n => n.id === name || n.name === name);
    if (!existing && !ui) throw { code: 'MANUAL_NODE_INVALID', msg: '线路不存在' };
    const base = [...(ui?.name ?? name)].slice(0, 55).join('').trimEnd();
    let candidate = `${base} 副本`;
    let i = 2;
    while ([...manualStore.values()].some(n => n.name === candidate)) { candidate = `${base} 副本 ${i++}`; }
    const cloned: ManualNode = existing
      ? { ...structuredClone(existing), name: candidate, source: 'manual' }
      : {
          name: candidate,
          server: 'node.example.invalid',
          port: 443,
          kind: { protocol: 'vless', uuid: FAKE_UUID_1, flow: null, security: { type: 'tls', sni: 'node.example.invalid', fingerprint: 'chrome', alpn: [], insecure: false }, transport: { type: 'tcp' } },
          source: 'manual',
        };
    const tag = manualTag(candidate);
    manualStore.set(tag, cloned);
    syncMockManualSource();
    return tag;
  },
  setSource: async (id, p) => {
    if (id === 'manual' && ('body' in p || 'url' in p)) throw { code: 'CANNOT_CHANGE', msg: '手动节点请在线路列表中编辑' };
    const s = state.sources.find(x => x.id === id);
    if (!s) throw { code: 'NO_SUCH_SUB', msg: '没有这个订阅' };
    const { url, body, ...switches } = p;
    if (('url' in p && s.origin !== 'url') || ('body' in p && s.origin !== 'inline')) {
      throw { code: 'CANNOT_CHANGE', msg: '不能更改订阅来源类型' };
    }
    // Validate the replacement before applying any switches in the same edit.
    const content = url ?? body;
    if (typeof content === 'string') {
      const trimmed = trimImportInput(content);
      if (!trimmed) throw { code: 'EMPTY_INPUT', msg: '请输入订阅内容' };
      if (s.origin === 'url') {
        if (/^http:\/\//i.test(trimmed)) {
          if (!state.settings.allowHttpSubscriptions) throw { code: 'SUB_URL_NOT_HTTPS', msg: MOCK_HTTP_DISABLED_MSG };
        } else if (!/^https:\/\//i.test(trimmed)) {
          throw { code: 'SUB_URL_UNSUPPORTED_SCHEME', msg: MOCK_BAD_SCHEME_MSG };
        }
        const afterHost = trimmed.indexOf('/', trimmed.indexOf('//') + 2);
        s.masked = afterHost > 0 ? `${trimmed.slice(0, afterHost + 1)}••••••••` : trimmed;
      } else if (!mockPreview(content, true).ok) {
        throw { code: 'NO_USABLE_LINES', msg: MOCK_NO_LINES_MSG };
      }
      s.updatedAt = now();
      s.lastError = null;
    }
    Object.assign(s, switches);
    markSkipped(); push();
  },
  revealOwn: async () => 'https://sub.example.invalid/s/demo-sub',
  probeHealth: async () => ({ line: state.selected ?? '自动选择',
    targets: [{ name: 'Google', ms: 186 }, { name: 'Cloudflare', ms: 187 }, { name: 'GitHub', ms: 204 }] }),
  lookupIpInfo: async ip => ({ ip, country: 'United States', city: 'Santa Clara', asn: 20473, organization: 'The Constant Company, LLC' }),
  selectGroupMember: async (id, member) => {
    const g = state.settings.routing.groups?.find(x => x.id === id);
    if (g) g.manualMember = member;
    const st = state.groupStatus.find(x => x.id === id);
    if (st) { st.state = 'manual'; st.current = member; st.pendingTo = null; }
    push();
  },
  resumeGroupAuto: async id => {
    const g = state.settings.routing.groups?.find(x => x.id === id);
    if (g) g.manualMember = null;
    const st = state.groupStatus.find(x => x.id === id);
    if (st) { st.state = 'ok'; st.current = g?.members[0] ?? st.current; st.pendingTo = null; }
    push();
  },
  confirmGroupSwitch: async (id, accept) => {
    const g = state.settings.routing.groups?.find(x => x.id === id);
    const st = state.groupStatus.find(x => x.id === id);
    if (st) {
      if (accept) { st.state = 'ok'; st.current = st.pendingTo ?? st.current; }
      else { st.state = 'manual'; if (g && st.current) g.manualMember = st.current; }
      st.pendingTo = null;
    }
    push();
  },
  revealSource: async id => { const s = state.sources.find(x => x.id === id); if (!s || !s.own) throw { code: 'NOT_SELF_SOURCE', msg: '不是自建订阅' }; return 'https://sub.example.invalid/s/demo-sub'; },
  copySourceUrl: async () => {},
  clearSubscription: async () => {
    const ownIds = state.sources.filter(s => s.own).map(s => s.id);
    state.sources = state.sources.filter(s => !s.own);
    state.nodes = state.nodes.filter(n => n.src !== 'own');
    for (const id of ownIds) state.settings.routing = removePolicyGroupsForSource(state.settings.routing, id);
    push();
  },
  selectNode: async id => { const n = state.nodes.find(x => x.id === id); if (n?.skipped) throw new Error(n.skipReason ?? '已跳过'); state.selected = id; state.settings.selected = id; state.active = id; push(); },
  connect: async () => {
    const operation = ++operationSequence;
    state.conn = 'connecting'; push();
    await wait(1600);
    if (!isCurrentAsyncOperation(operation, operationSequence) || state.conn !== 'connecting') return;
    state.conn = 'on'; state.since = Date.now();
    if (mockAiConfig.enabled) {
      mockAiRuntimeState = state.conflict ? 'conflict_blocked' : 'protected';
      mockAiObservedIp = null;
      mockAiReason = state.conflict?.message ?? null;
    }
    syncApplied(); push();
  },
  disconnect: async () => {
    operationSequence++;
    state.conn = 'off'; state.since = null; state.pendingReload = false;
    if (mockAiConfig.enabled) {
      mockAiRuntimeState = state.conflict ? 'conflict_blocked' : 'disconnected_blocked';
      mockAiObservedIp = null;
    }
    syncApplied(); push();
  },
  applyPendingReload: async () => { state.pendingReload = false; push(); },
  cancelTest: async () => { testCancelled = true; },
  testNodes: async id => {
    if (state.test === 'running' || state.nodeTest) throw new Error('已有测速在进行，请稍后再试');
    if (state.conn !== 'on' && state.conn !== 'down') throw new Error('请先连接，再测试线路延迟');
    const groupBase = id?.startsWith('group:') ? id.slice(6) : null;
    let setNames: string[] | null = null;
    if (id?.startsWith('set:')) { try { setNames = JSON.parse(id.slice(4)) as string[]; } catch { setNames = []; } }
    const set = setNames;

    const targets = state.nodes.filter(n => {
      if (n.skipped) return false;
      if (id === undefined || n.id === id || n.name === id) return true;
      if (groupBase !== null && (n.id === groupBase || n.name === groupBase || n.optimizedBase === groupBase)) return true;
      if (set !== null && (set.includes(n.id) || set.includes(n.name) || (n.optimizedBase != null && set.includes(n.optimizedBase)))) return true;
      return false;
    });
    if (!targets.length) throw new Error('没有可测试的线路');
    const progress = { pending: targets.map(n => n.id), done: 0, total: targets.length };
    state.nodeTest = progress; testCancelled = false; push();
    void (async () => {
    let failed = 0;
    for (const n of targets) {
      await wait(500);
      if (testCancelled || (state.conn !== 'on' && state.conn !== 'down')) {
        state.nodeTest = null; push();
        toast({ title: '线路测速已停止', description: '已保留完成的延迟结果', tone: 'warn' });
        return;
      }
      if (state.nodes.includes(n) && !n.skipped) {
        const failMode = q.get('nodefail');
        const failedNow = failMode === n.id || failMode === `google:${n.id}`;
        n.ms = failedNow ? null : Math.max(1, (n.ms ?? 40) + 4);
        n.delayTestFailed = failedNow;
        n.delayTestReason = failedNow ? (failMode === `google:${n.id}` ? 'google' : 'line') : null;
        n.delayFallbackMs = failedNow && failMode === `google:${n.id}` ? 88 : null;
        if (n.delayTestFailed) failed++;
      }
      progress.pending = progress.pending.filter(p => p !== n.id);
      progress.done++; push();
    }
    state.nodeTest = null; push();
    toast({ title: '线路延迟测试完成', description: failed ? `${failed} 条未测通，请重试或检查线路` : `已更新 ${targets.length} 条线路`, tone: failed ? 'warn' : 'ok' });
    })();
  },
  runTest: async () => {
    if (state.test === 'running' || state.nodeTest) throw new Error('已有测速在进行，请稍后再试');
    state.test = 'running'; state.tested = []; testCancelled = false;
    for (const n of state.nodes) { n.delayTestFailed = false; n.delayTestReason = null; n.delayFallbackMs = null; }
    push();
    const own = state.nodes.filter(n => n.src === 'own');
    for (const n of own) {
      await wait(480);
      if (testCancelled) { state.test = 'idle'; push(); toast({ title: '已取消测速', description: '已经测到的结果不会保存', tone: 'warn' }); return; }
      n.ms = Math.max(28, Math.round((n.ms ?? 50) + (Math.random() - 0.55) * 14));
      state.tested.push(n.id); push();
    }
    state.tested = state.nodes.map(n => n.id);
    state.test = 'done'; state.cfTestedAt = now(); push();
    toast({ title: '优选 IP 已更新', description: '仅测 Cloudflare 官方 IP 段，保留前 5 个', tone: 'ok' });
  },
  launchCaged: async (id, spec) => {
    const cage = state.cages.find(c => c.id === id);
    const port = cage?.port ?? 24001;
    return { program: spec.browser === 'edge' ? 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' : 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', args: [`--proxy-server=socks5://127.0.0.1:${port}`, '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', ...(spec.url ? [spec.url] : [])], env: [], port };
  },
  getCageTelemetry: async id => {
    const cfg = (state.settings.cages ?? []).find(c => c.id === id);
    if (!cfg) throw { code: 'NO_SUCH_CAGE', msg: '找不到此隔离环境，请刷新后重试' };
    const rt = state.cages.find(c => c.id === id);
    const hosts = (mockCageHosts.get(id) ?? []).map(h => ({ ...h, intel: { ...h.intel }, processes: [...h.processes] }));
    const summary = {
      total: hosts.length,
      core: hosts.filter(h => h.intel.purpose === 'core').length,
      telemetry: hosts.filter(h => h.intel.purpose === 'telemetry').length,
      errorReporting: hosts.filter(h => h.intel.purpose === 'errorReporting').length,
      infrastructure: hosts.filter(h => h.intel.purpose === 'infrastructure').length,
      unknown: hosts.filter(h => h.intel.purpose === 'unknown').length,
      unackedUnknown: hosts.filter(h => h.intel.purpose === 'unknown' && !h.acknowledged).length,
    };
    const connected = state.conn === 'on' || state.conn === 'down';
    const wfpProtected = connected && state.service === 'ok' && !state.protectionLost && state.settings.traffic.mode !== 'proxy';
    const diagnostics = [
      {
        check: 'exitPin',
        status: !cfg.enabled ? 'unverified' : !connected ? 'unverified' : rt?.state === 'open' ? 'ok' : rt?.state === 'tripped' ? 'warn' : 'unverified',
        detailCode: !cfg.enabled ? 'cages.diag.exitDisabled' : !connected ? 'cages.diag.exitNotConnected' : rt?.state === 'open' ? 'cages.diag.exitPinnedOk' : rt?.reasonCode === 'drift' ? 'cages.diag.exitDrifted' : 'cages.diag.exitWaitingProbe',
        params: { ...(cfg.pinnedIp ? { pinned: cfg.pinnedIp } : {}), ...(rt?.exitIp ? { ip: rt.exitIp } : {}) },
      },
      {
        check: 'processBinding',
        status: !cfg.processBound ? 'warn' : connected && wfpProtected ? 'ok' : 'unverified',
        detailCode: !cfg.processBound ? 'cages.diag.bindOff' : connected && wfpProtected ? 'cages.diag.bindActive' : 'cages.diag.bindWaiting',
        params: {},
      },
      {
        check: 'leakGuard',
        status: !connected ? 'unverified' : wfpProtected ? 'ok' : 'warn',
        detailCode: !connected ? 'cages.diag.leakNotConnected' : wfpProtected ? 'cages.diag.leakActive' : 'cages.diag.leakNoWfp',
        params: {},
      },
      {
        check: 'unknownTraffic',
        status: summary.unackedUnknown > 0 ? 'warn' : summary.total > 0 ? 'ok' : 'unverified',
        detailCode: summary.unackedUnknown > 0 ? 'cages.diag.unknownFound' : summary.total > 0 ? 'cages.diag.unknownClean' : 'cages.diag.unknownNone',
        params: { n: String(summary.unackedUnknown), total: String(summary.total) },
      },
      { check: 'clientFingerprint', status: 'unknown', detailCode: 'cages.diag.fingerprintUnknown', params: {} },
    ];
    const privacyGuide = cfg.preset === 'claude' ? [
      { id: 'claude-disable-telemetry', setting: 'DISABLE_TELEMETRY=1', purpose: 'telemetry' as const, descCode: 'privacy.claude.telemetryDesc', impactCode: 'privacy.claude.telemetryImpact', envSnippet: "$env:DISABLE_TELEMETRY='1'" },
      { id: 'claude-disable-error-reporting', setting: 'DISABLE_ERROR_REPORTING=1', purpose: 'errorReporting' as const, descCode: 'privacy.claude.errorDesc', impactCode: 'privacy.claude.errorImpact', envSnippet: "$env:DISABLE_ERROR_REPORTING='1'" },
      { id: 'claude-disable-nonessential', setting: 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1', purpose: 'telemetry' as const, descCode: 'privacy.claude.nonessentialDesc', impactCode: 'privacy.claude.nonessentialImpact', envSnippet: "$env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1'" },
      { id: 'claude-web-privacy', setting: 'claude.ai → Settings → Privacy', purpose: 'core' as const, descCode: 'privacy.claude.webDesc', impactCode: 'privacy.claude.webImpact', envSnippet: null },
    ] : [];
    return {
      cageId: id,
      preset: cfg.preset,
      generatedAt: now(),
      summary,
      hosts,
      diagnostics,
      privacyGuide,
      redactedReport: { schema: 'ofvpn-cage-diagnostics-v1', cageId: id, summary, diagnostics: diagnostics.map(d => ({ check: d.check, status: d.status })) },
    };
  },
  ackCageHost: async (id, host) => {
    const list = mockCageHosts.get(id);
    if (list) {
      for (const h of list) if (h.host === host) h.acknowledged = true;
      syncMockCageCounts(id);
      push();
    }
  },
  clearCageTelemetry: async id => {
    mockCageHosts.set(id, []);
    syncMockCageCounts(id);
    push();
  },
  setSettings: async p => {
    // same contract as the real backend: whole table validated, stored normalized, errors in Chinese
    if (p.routing) {
      const e = validateRouting(p.routing);
      if (e) throw e;
      p = { ...p, routing: {
        cnDirect: p.routing.cnDirect,
        groups: (p.routing.groups ?? []).map(normalizePolicyGroup),
        ...(p.routing.ruleSets ? { ruleSets: p.routing.ruleSets.map(c => ({ ...c, group: c.action === 'proxy' ? (c.group ?? null) : null })) } : {}),
        rules: p.routing.rules.map(r => {
          const n = normalizeValue(r.kind, r.action, r.value);
          return { ...r, value: 'value' in n ? n.value : r.value, note: r.note.trim().slice(0, 100) };
        }),
      } };
    }
    // Settings::patched merges these sections with the current state before validation.
    if (p.traffic) {
      const traffic = { ...state.settings.traffic, ...p.traffic };
      const e = validateTraffic(traffic);
      if (e) throw { code: 'CANNOT_CHANGE', msg: e };
      p = {
        ...p,
        traffic: {
          ...traffic,
          corpVpnManual: p.traffic.corpVpnManual
            ? {
                extraCidrs: [...p.traffic.corpVpnManual.extraCidrs],
                extraDomains: [...p.traffic.corpVpnManual.extraDomains],
              }
            : structuredClone(state.settings.traffic.corpVpnManual ?? { extraCidrs: [], extraDomains: [] }),
        },
      };
    }
    if (p.dns) {
      const dns = { ...state.settings.dns, ...p.dns };
      const e = validateDns(dns);
      if (e) throw { code: 'CANNOT_CHANGE', msg: e };
      p = { ...p, dns };
      if (mockAiConfig.enabled && dns.hijack === false) {
        throw { code: 'CANNOT_CHANGE', msg: '开启 AI 防泄露时需要启用 DNS 接管' };
      }
    }
    if (p.uploadBase !== undefined) {
      const v = validateUploadBase(p.uploadBase);
      if ('error' in v) throw { code: 'CANNOT_CHANGE', msg: v.error };
      p = { ...p, uploadBase: v.url };
    }
    if (p.nodeTestFallback !== undefined) {
      const v = validateProbeUrl(p.nodeTestFallback);
      if ('error' in v) throw { code: 'CANNOT_CHANGE', msg: v.error };
      p = { ...p, nodeTestFallback: v.url };
    }
    if (p.nodeSort !== undefined && p.nodeSort !== 'default' && p.nodeSort !== 'latency') throw { code: 'CANNOT_CHANGE', msg: 'bad nodeSort' };
    if (p.favoriteNodes !== undefined) {
      if (!Array.isArray(p.favoriteNodes)) throw { code: 'CANNOT_CHANGE', msg: 'bad favoriteNodes' };
      p = { ...p, favoriteNodes: [...new Set(p.favoriteNodes.map(f => String(f).trim()).filter(Boolean))] };
    }
    if (p.hotkeys !== undefined) {
      try { p = { ...p, hotkeys: mergeHotkeys(state.settings.hotkeys, p.hotkeys) }; }
      catch (e) { throw { code: 'CANNOT_CHANGE', msg: e instanceof Error ? e.message : 'bad hotkeys' }; }
    }
    if (p.subRefreshInterval !== undefined && !['3h', '6h', '12h', '24h', 'off'].includes(p.subRefreshInterval)) throw { code: 'CANNOT_CHANGE', msg: 'bad subRefreshInterval' };
    if (p.hy2Bandwidth) {
      const merged: Record<string, Hy2Bandwidth | null> = { ...state.settings.hy2Bandwidth };
      for (const [k, v] of Object.entries(p.hy2Bandwidth)) {
        if (v == null) delete merged[k];
        else merged[k] = v;
      }
      p = { ...p, hy2Bandwidth: merged };
    }
    Object.assign(state.settings, p); syncApplied(); push();
    if (p.hotkeys !== undefined) publishMockHotkeys();
    if (p.uiStyle || p.theme) emit('chrome', { backdrop: state.settings.uiStyle === 'classic' ? 'solid' : 'mica', accentLight: '#0067C0', accentDark: '#4CC2FF' });
  },
  saveProfile: async (name, id) => {
    const n = name.trim();
    if (!n || [...n].length > 40) throw { code: 'PROFILE_NAME', msg: '方案名字不能为空，也不要超过 40 个字' };
    const snap: Profile = {
      id: id ?? `p${Date.now()}`, name: n, createdAt: now(),
      sources: state.sources.filter(x => x.enabled).map(x => x.id),
      selected: state.settings.selected,
      routing: structuredClone(state.settings.routing),
      traffic: structuredClone(state.settings.traffic),
      dns: { ...state.settings.dns },
    };
    const at = id ? state.profiles.findIndex(p => p.id === id) : -1;
    if (at >= 0) state.profiles[at] = { ...snap, createdAt: state.profiles[at].createdAt };
    else { if (state.profiles.length >= 20) throw { code: 'PROFILE_LIMIT', msg: '方案最多 20 个' }; state.profiles.push(snap); }
    push();
  },
  applyProfile: async id => {
    const p = state.profiles.find(x => x.id === id);
    if (!p) throw { code: 'NO_SUCH_PROFILE', msg: '找不到这个方案' };
    for (const src of state.sources) src.enabled = p.sources.includes(src.id);
    state.selected = p.selected;
    state.settings.selected = p.selected;
    state.settings.routing = structuredClone(p.routing);
    state.settings.traffic = structuredClone(p.traffic);
    state.settings.dns = { ...p.dns };
    syncApplied(); push();
  },
  renameProfile: async (id, name) => {
    const n = name.trim();
    if (!n || [...n].length > 40) throw { code: 'PROFILE_NAME', msg: '方案名字不能为空，也不要超过 40 个字' };
    const p = state.profiles.find(x => x.id === id);
    if (!p) throw { code: 'NO_SUCH_PROFILE', msg: '找不到这个方案' };
    p.name = n; push();
  },
  deleteProfile: async id => {
    const at = state.profiles.findIndex(x => x.id === id);
    if (at < 0) throw { code: 'NO_SUCH_PROFILE', msg: '找不到这个方案' };
    state.profiles.splice(at, 1); push();
  },
  exportBackup: async (withSecrets, passphrase) => {
    if (withSecrets) {
      const p = passphrase ?? '';
      if (!p.trim() || [...p].length < 8) {
        throw { code: 'BACKUP_PASSPHRASE_TOO_SHORT', msg: '备份口令至少需要 8 个字符' };
      }
    }
    return {
      // the mock never writes a file: the path is what the real backend would return
      path: 'C:\\Users\\you\\AppData\\Roaming\\ofVPN\\backups\\ofvpn-backup-20261115-1146.json',
      bytes: withSecrets ? 4864 : 4096,
      sources: state.sources.length,
      profiles: state.profiles.length,
      withSecrets,
      encrypted: withSecrets,
    };
  },
  importBackup: async (json, passphrase) => {
    let parsed: {
      format?: string;
      settings?: Partial<AppState['settings']>;
      sources?: unknown[];
      profiles?: Profile[];
      mockPassphrase?: string;
      mockPayload?: { settings?: Partial<AppState['settings']>; profiles?: Profile[]; restoredSecrets?: number };
    };
    try { parsed = JSON.parse(json) as typeof parsed; } catch { throw { code: 'BACKUP_INVALID', msg: '这不是一个有效的 JSON 文件' }; }
    if (parsed.format === 'ofvpn-backup-encrypted') {
      if (!passphrase) {
        throw { code: 'BACKUP_PASSPHRASE_REQUIRED', msg: '这个备份已加密，请输入备份口令' };
      }
      if (parsed.mockPassphrase && passphrase !== parsed.mockPassphrase) {
        throw { code: 'BACKUP_WRONG_PASSPHRASE', msg: '备份口令不正确，或备份文件已损坏' };
      }
      if (!parsed.mockPassphrase) {
        throw { code: 'BACKUP_WRONG_PASSPHRASE', msg: '备份口令不正确，或备份文件已损坏' };
      }
      if (parsed.mockPayload?.settings) Object.assign(state.settings, parsed.mockPayload.settings);
      if (parsed.mockPayload?.profiles) state.profiles = parsed.mockPayload.profiles;
      push();
      return {
        sources: state.sources.length,
        profiles: state.profiles.length,
        restoredSecrets: parsed.mockPayload?.restoredSecrets ?? 1,
        missingUrls: 0,
      };
    }
    if (parsed.format !== 'ofvpn-backup') throw { code: 'BACKUP_INVALID', msg: '不是 ofVPN 的备份文件' };
    if (parsed.settings) {
      if (parsed.settings.hotkeys !== undefined) {
        try { parsed.settings.hotkeys = mergeHotkeys({}, parsed.settings.hotkeys); }
        catch { throw { code: 'BACKUP_INVALID', msg: '备份设置包含无效的选项' }; }
      }
      Object.assign(state.settings, parsed.settings);
      publishMockHotkeys();
    }
    if (parsed.profiles) state.profiles = parsed.profiles;
    push();
    return { sources: state.sources.length, profiles: state.profiles.length, restoredSecrets: 0, missingUrls: 0 };
  },
  saveIsp: async (isp, pw) => { state.isp = isp; if (pw) state.ispHasPassword = true; push(); },
  saveUploadKey: async k => { state.hasUploadKey = !!k; push(); },
  resetConfig: async () => { state.settings.allowHttpSubscriptions = false; state.settings.hotkeys = mergeHotkeys({}, {}); publishMockHotkeys(); push(); },
  clearLocalData: async () => { state.sources = []; state.nodes = []; state.settings.hotkeys = mergeHotkeys({}, {}); publishMockHotkeys(); push(); },
  clipboardCheck: async (): Promise<ClipOffer | null> => {
    if (clipShown || (q.get('clipdemo') !== '1' && q.get('clip') !== '1')) return null;
    clipShown = true;
    return { kind: 'url', hint: 'sub.xinghe.example.invalid' };
  },
  clipboardTake: async () => SAMPLE_INPUT.url,
  clipboardDismiss: async () => {},
  acceptLink: async () => { state.linkOffer = null; push(); return { format: '订阅地址', ok: 8, protos: [['vless', 8]], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: 'sub.example.com' }; },
  dismissLink: async () => { state.linkOffer = null; push(); },
  answerDnsFallback: async () => { state.dnsFallbackOffer = null; push(); },
  openMain: async () => {},
  hideWindow: async () => {},
  getHotkeyStatus: async () => mockHotkeyStatus(),
  setHotkeyRecording: async recording => { mockRecording = recording; return mockHotkeyStatus(); },
  quitApp: async () => { mockHotkeysStopped = true; },
  minimize: async () => {},
  toggleMaximize: async () => {},
  resizeWindow: async () => {},
  startDrag: async () => {},
  repairService: async () => {
    // ?uac=deny | fail: the two error paths of the real UAC flow
    state.serviceRepair = 'running'; push();
    await new Promise(r => setTimeout(r, 900));
    state.serviceRepair = 'idle';
    const uac = q.get('uac');
    if (uac === 'deny') { push(); throw { code: 'SERVICE_INSTALL_DENIED', msg: '没有得到管理员授权，核心服务没有安装或修复，电脑上什么都没改。需要时再点「安装/修复核心服务」，并在 Windows 弹窗里选「是」' }; }
    if (uac === 'fail') { push(); throw { code: 'SERVICE_INSTALL_FAILED', msg: '核心服务安装或修复失败，请再次尝试；若仍异常，请重新安装 ofVPN' }; }
    state.service = 'ok'; push();
    toast({ title: '核心服务已安装好', description: '可以连接了。', tone: 'ok' });
  },
  restoreSystemProxy: async () => { state.proxyDrift = false; push(); },
  checkUpdate: async () => {
    const cur = state.appVersion;
    state.update = { status: 'checking', hasBadge: false, currentVersion: cur, latestVersion: null, notes: null, pubDate: null, downloadedBytes: 0, totalBytes: 0, downloadedPath: null, lastCheckedAt: state.update?.lastCheckedAt ?? null, error: null, releaseUrl: 'https://github.com/ofwangzi/of-vpn/releases/latest' };
    push();
    await new Promise(r => setTimeout(r, 350));
    const checkedAt = now();
    state.settings.lastUpdateCheckAt = checkedAt;
    state.update = { status: 'latest', hasBadge: false, currentVersion: cur, latestVersion: null, notes: null, pubDate: null, downloadedBytes: 0, totalBytes: 0, downloadedPath: null, lastCheckedAt: checkedAt, error: null, releaseUrl: 'https://github.com/ofwangzi/of-vpn/releases/latest' };
    push();
    toast({ title: '已是最新版本', description: `当前版本 v${cur}`, tone: 'ok' });
    return state.update;
  },
  downloadUpdate: async () => { push(); },
  cancelUpdateDownload: async () => { push(); },
  installUpdate: async () => { toast({ title: '演示模式下不会退出或启动安装程序', tone: 'ok' }); },
  openFeedbackIssue: async () => {
    const url = 'https://github.com/ofwangzi/of-vpn/issues/new';
    toast({ title: '已准备反馈页面（演示模式）', description: url, tone: 'ok' });
    return url;
  },
  openReleasePage: async () => {
    const url = 'https://github.com/ofwangzi/of-vpn/releases/latest';
    toast({ title: '已准备发行说明页面（演示模式）', description: url, tone: 'ok' });
    return url;
  },
  syncWindowTheme: async () => {},
  aiGuardStatus: async () => structuredClone(buildMockAiGuardStatus()),
  aiGuardConfig: async () => structuredClone(mockAiConfig),
  aiGuardSetConfig: async next => {
    const clean: AiGuardConfig = {
      enabled: !!next.enabled,
      pinned_node_id: next.pinned_node_id?.trim() || null,
      pinned_egress_ip: next.pinned_egress_ip?.trim() || null,
      block_telemetry: next.block_telemetry !== false,
      services: {
        gemini: !!next.services?.gemini,
        chat_gpt: !!next.services?.chat_gpt,
        claude: false,
        cursor: !!next.services?.cursor,
        grok: !!next.services?.grok,
      },
    };
    if (clean.enabled && !clean.pinned_node_id) {
      throw { code: '', msg: '请选择一条固定的 AI 线路' };
    }
    const lineChanged = clean.pinned_node_id !== mockAiConfig.pinned_node_id;
    Object.assign(mockAiConfig, clean);
    if (clean.enabled && state.settings.dns) {
      state.settings.dns = { ...state.settings.dns, hijack: true };
    }
    if (lineChanged) {
      mockAiConfig.pinned_egress_ip = '203.0.113.42';
      mockAiObservedIp = null;
      mockAiReason = null;
      mockAiCorpConflict = null;
    }
    if (!mockAiConfig.enabled) {
      mockAiRuntimeState = 'off';
      mockAiObservedIp = null;
      mockAiReason = null;
      mockAiCorpConflict = null;
    } else if (state.conn === 'off') {
      mockAiRuntimeState = state.conflict ? 'conflict_blocked' : 'disconnected_blocked';
    } else {
      mockAiRuntimeState = state.conflict ? 'conflict_blocked' : 'protected';
      if (!mockAiConfig.pinned_egress_ip) mockAiConfig.pinned_egress_ip = '203.0.113.42';
    }
    syncMockAiGuard();
    push();
    return structuredClone(buildMockAiGuardStatus());
  },
  aiGuardCandidates: async () => {
    if (state.nodes.length === 0) return [];
    return structuredClone(MOCK_AI_CANDIDATES);
  },
  aiGuardRetry: async () => {
    if (!mockAiConfig.enabled) throw { code: '', msg: 'AI 防泄露未开启' };
    if (state.conn === 'off') {
      mockAiRuntimeState = state.conflict ? 'conflict_blocked' : 'disconnected_blocked';
    } else {
      mockAiRuntimeState = 'checking';
      syncMockAiGuard(); push();
      await wait(450);
      mockAiRuntimeState = state.conflict ? 'conflict_blocked' : 'protected';
      mockAiReason = null;
      mockAiObservedIp = null;
      mockAiCorpConflict = null;
    }
    syncMockAiGuard(); push();
    return structuredClone(buildMockAiGuardStatus());
  },
  aiGuardConfirmIp: async () => {
    if (!mockAiConfig.enabled) throw { code: '', msg: 'AI 防泄露未开启' };
    if (mockAiRuntimeState !== 'ip_changed' || !mockAiObservedIp) {
      throw { code: '', msg: '当前没有待确认的出口 IP 变更' };
    }
    mockAiConfig.pinned_egress_ip = mockAiObservedIp;
    mockAiObservedIp = null;
    mockAiReason = null;
    mockAiRuntimeState = state.conn === 'off' ? 'disconnected_blocked' : 'protected';
    syncMockAiGuard(); push();
    return structuredClone(buildMockAiGuardStatus());
  },
  aiGuardLocalePreview: async () => structuredClone(buildMockLocalePreview()),
  aiGuardAlignLocale: async (): Promise<AlignResult> => {
    const target = mockAiConfig.pinned_node_id ? (MOCK_LOCALE_TARGETS[mockAiConfig.pinned_node_id] ?? null) : null;
    if (!target) throw { code: '', msg: '未知地区不允许对齐' };
    mockLocaleState.aligned = true;
    mockLocaleState.alignedRegion = target.regionLabel;
    mockLocaleState.currentTz = target.windowsTzId;
    mockLocaleState.currentLocale = target.localeTag;
    mockLocaleState.currentBrowserLang = target.browserLang;
    return {
      alignedRegion: target.regionLabel,
      target: structuredClone(target),
      modifiedBrowsers: mockLocaleState.warnings.length ? ['Chrome'] : ['Edge', 'Chrome'],
      warnings: [...mockLocaleState.warnings],
    };
  },
  aiGuardRestoreLocale: async (): Promise<RestoreResult> => {
    if (!mockLocaleState.aligned) throw { code: '', msg: '没有可还原的时区和地区快照' };
    mockLocaleState.aligned = false;
    mockLocaleState.alignedRegion = null;
    mockLocaleState.currentTz = mockLocaleOrig.tz;
    mockLocaleState.currentLocale = mockLocaleOrig.locale;
    mockLocaleState.currentBrowserLang = mockLocaleOrig.browserLang;
    return {
      restoredTzId: mockLocaleOrig.tz,
      restoredLocale: mockLocaleOrig.locale,
      restoredBrowsers: ['Edge', 'Chrome'],
      warnings: [],
    };
  },
  getChrome: async () => ({ backdrop: state.settings.uiStyle === 'classic' ? 'solid' : 'mica', accentLight: '#0067C0', accentDark: '#4CC2FF' }),
  on(ev: string, cb: L) {
    (listeners[ev] ??= new Set()).add(cb);
    return () => listeners[ev].delete(cb);
  },
} as Api;

/** mock-only demo hooks (DemoPanel / screenshot automation) */
export const demo: Demo | null = {
  samples: SAMPLE_INPUT,
  setConn: (c: AppState['conn']) => { state.conn = c; syncApplied(); push(); },
  ispFail: () => { state.conn = 'down'; toast({ title: '所有线路都连不上，已暂停上网保护你。点「断开」可恢复普通上网。', tone: 'bad' }); push(); },
  toast,
  traffic: (up: number, down: number) => emit('traffic', { up, down }),
};

// Browser demo: simulate registered shortcuts inside the page.
if (typeof window !== 'undefined') {
  window.addEventListener('keydown', e => {
    if (mockRecording || mockHotkeysStopped || e.repeat) return;
    const rec = recordHotkey(e);
    if (rec.kind !== 'combo') return;
    const st = mockHotkeyStatus().find(x => x.registered && x.shortcut === rec.value);
    if (!st) return;
    e.preventDefault();
    if (st.action === 'toggleConnection') {
      if (state.conn === 'connecting') return;
      if (['on', 'down'].includes(state.conn)) void api.disconnect();
      else if (state.nodes.some(n => !n.skipped)) void api.connect();
    } else if (st.action === 'toggleRouting') {
      if (state.conn !== 'connecting') {
        void api.setSettings({ routing: { ...state.settings.routing, cnDirect: !state.settings.routing.cnDirect } });
      }
    } else if (st.action === 'toggleWindow') {
      toast({ title: translate('hotkeys.toggleWindow'), description: hotkeyParts(rec.value).join(' + '), tone: 'ok' });
    }
  });
}
