// Presets mirror the native policy; custom addresses stay in UI preview state.
import type { DetectedCorpVpn, DnsSettings, TrafficMode, TrafficSettings } from '../backend/types';
import { getLocale, tr, type Locale } from '../i18n/index.ts';

export const DEFAULT_PROXY_PORT = 17890;
export const MIN_PROXY_PORT = 1024;

export const MODES: { value: TrafficMode; label: string; hint: string }[] = [
  { value: 'tun', label: '虚拟网卡', hint: '接管所有应用及 UDP 流量，提供断网保护（推荐）' },
  { value: 'proxy', label: '仅系统代理', hint: '仅接管遵循系统代理的应用，不提供断网保护' },
  { value: 'both', label: '两者都开', hint: '同时开启虚拟网卡与本机代理端口，适合需手动配置代理的应用' },
];

export interface DnsPreset { id: string; label: string; server: string }
export const REMOTE_DNS: DnsPreset[] = [
  { id: 'cloudflare', label: 'Cloudflare（1.1.1.1）', server: '1.1.1.1' },
  { id: 'google', label: 'Google（8.8.8.8）', server: '8.8.8.8' },
  { id: 'quad9', label: 'Quad9（9.9.9.9）', server: '9.9.9.9' },
];
export const CN_DNS: DnsPreset[] = [
  { id: 'alidns', label: '阿里 DNS（223.5.5.5）', server: '223.5.5.5' },
  { id: 'dnspod', label: '腾讯 DNSPod（1.12.12.12）', server: '1.12.12.12' },
];

export const DEFAULT_TRAFFIC: TrafficSettings = { mode: 'tun', proxyPort: DEFAULT_PROXY_PORT, allowLan: false, ipv6: true };
export const DEFAULT_DNS: DnsSettings = { remote: 'cloudflare', cn: 'alidns', fakeip: true, hijack: true };

/** Second latency-test target (mirrors settings.rs); empty disables the re-probe. */
export const DEFAULT_NODE_TEST_FALLBACK = 'https://cp.cloudflare.com/generate_204';

export function localizedModes(locale: Locale = getLocale()): { value: TrafficMode; label: string; hint: string }[] {
  return [
    { value: 'tun', label: tr('traffic.modeTun', undefined, locale), hint: tr('traffic.modeTunHint', undefined, locale) },
    { value: 'proxy', label: tr('traffic.modeProxy', undefined, locale), hint: tr('traffic.modeProxyHint', undefined, locale) },
    { value: 'both', label: tr('traffic.modeBoth', undefined, locale), hint: tr('traffic.modeBothHint', undefined, locale) },
  ];
}

export function localizedRemoteDns(locale: Locale = getLocale()): DnsPreset[] {
  if (locale !== 'en') return REMOTE_DNS;
  return REMOTE_DNS.map(p => ({ ...p, label: p.label.replace('（', ' (').replace('）', ')') }));
}

export function localizedCnDns(locale: Locale = getLocale()): DnsPreset[] {
  return CN_DNS.map(p => ({
    ...p,
    label: tr(p.id === 'alidns' ? 'dns.presetAlidns' : 'dns.presetDnspod', undefined, locale),
  }));
}

export function formatCorpVpnSummary(vpn: DetectedCorpVpn, locale: Locale = getLocale()): string {
  const values = { name: vpn.name, count: vpn.subnets.length };
  const suffixes = vpn.dnsSuffixes.filter(Boolean).join(locale === 'zh-CN' ? '、' : ', ');
  return suffixes
    ? tr('corpVpn.detected', { ...values, suffixes }, locale)
    : tr('corpVpn.detectedNoSuffix', values, locale);
}

export function proxyOnlyWarning(locale: Locale = getLocale()): string {
  if (locale === 'en') {
    return '"Proxy Only" protects only apps that follow the Windows system proxy (most browsers). Other apps, games, UDP traffic, and their own DNS queries use your local network directly and may expose your real IP; browser WebRTC also uses UDP. Kill switch is unavailable in this mode.';
  }
  return PROXY_ONLY_WARNING;
}

export function proxyOnlyShort(locale: Locale = getLocale()): string {
  if (locale === 'en') {
    return 'Proxy Only: non-proxy apps, UDP traffic, and browser WebRTC may expose your real IP, with no kill switch.';
  }
  return PROXY_ONLY_SHORT;
}

export function firstConnectNote(locale: Locale = getLocale()): string[] {
  if (locale === 'en') {
    return [
      'On first connect, Windows will show a User Account Control prompt to install the core service. Choose "Yes" once; choosing "No" makes no changes.',
      'Default "TUN" mode creates a virtual network adapter named ofVPN to protect all traffic and restores automatically on disconnect. You can switch to "Proxy Only" under Traffic Takeover.',
    ];
  }
  return FIRST_CONNECT_NOTE;
}

export function hijackOffAsk(locale: Locale = getLocale()): string {
  if (locale === 'en') {
    return 'Disabling stops ofVPN from intercepting plain DNS queries. In TUN mode they still travel through the tunnel, while Proxy Only cannot control non-proxy apps. You can re-enable this anytime.';
  }
  return HIJACK_OFF_ASK;
}

export function allowLanAsk(locale: Locale = getLocale()): string {
  if (locale === 'en') {
    return 'Other devices on the same LAN (phones, TVs, consoles) can route through ofVPN using this computer’s IP and port. They share your subscription traffic—enable on trusted networks only.';
  }
  return ALLOW_LAN_ASK;
}

export function ipv6OffNote(locale: Locale = getLocale()): string {
  if (locale === 'en') {
    return 'When off, the virtual adapter will not assign an IPv6 address and connections use IPv4 only. Turning this off often helps if your local network has broken IPv6.';
  }
  return IPV6_OFF_NOTE;
}

export function repairAsk(locale: Locale = getLocale()): string {
  if (locale === 'en') {
    return 'A Windows administrator prompt will appear. Choose "Yes" to install or repair the core service. Active connections will not be dropped.';
  }
  return REPAIR_ASK;
}

export function validateProbeUrl(raw: string): { url: string } | { error: string } {
  const en = getLocale() === 'en';
  const value = raw.trim();
  if (!value) return { url: '' };
  if (value.length > 2048) return { error: en ? 'Probe URL is too long' : '复核目标过长' };
  if (!/^https:\/\//i.test(value)) return { error: en ? 'Probe URL must start with https://' : '复核目标必须以 https:// 开头' };
  if (/\s/.test(value)) return { error: en ? 'URL cannot contain spaces or line breaks' : '地址中不能包含空格或换行' };
  try {
    const url = new URL(value);
    if (url.username || url.password) return { error: en ? 'Probe URL cannot contain credentials' : '复核目标不能包含用户名或密码' };
    if (url.hash) return { error: en ? 'Probe URL cannot contain # fragments' : '复核目标不能包含 # 片段' };
    return { url: url.href };
  } catch {
    return { error: en ? 'Invalid URL format — enter a full https:// URL' : '复核目标格式不正确，请填写完整的 https 地址' };
  }
}

/** Write-back target: an HTTPS base URL; the client POSTs to `{base}/upload`. Caller types it. */
export function validateUploadBase(raw: string): { url: string } | { error: string } {
  const en = getLocale() === 'en';
  const value = raw.trim().replace(/\/+$/, '');
  if (!value) return { url: '' };
  if (value.length > 512) return { error: en ? 'Sync endpoint URL is too long' : '同步接口地址过长' };
  if (/\s/.test(value)) return { error: en ? 'Sync endpoint URL cannot contain whitespace' : '同步接口地址不能包含空格或换行' };
  if (!/^https:\/\//i.test(value)) return { error: en ? 'Sync endpoint must start with https://' : '同步接口地址必须以 https:// 开头' };
  try {
    const url = new URL(value);
    if (url.username || url.password) return { error: en ? 'Sync endpoint cannot contain credentials' : '同步接口地址不能包含用户名或密码' };
    if (url.search || url.hash) return { error: en ? 'Sync endpoint cannot contain ? or #' : '同步接口地址不能包含 ? 或 # 部分' };
    return { url: url.href.replace(/\/+$/, '') };
  } catch {
    return { error: en ? 'Invalid URL format — enter an https:// base URL' : '同步接口地址格式不正确，请填写完整的 https 根地址' };
  }
}

/** Shown before switching to 仅系统代理, and as a banner while it is in use. */
export const PROXY_ONLY_WARNING =
  '「仅系统代理」仅保护遵循 Windows 系统代理的应用（如主流浏览器）。其他桌面应用、游戏、UDP 流量及其自身的 DNS 请求将直接使用本地网络，可能暴露真实 IP；浏览器的 WebRTC（音视频通话与网页实时连接）同样使用 UDP，也可能暴露真实 IP。此外，该模式不提供断网保护，连接异常时流量不会被阻断。';
export const PROXY_ONLY_SHORT = '仅系统代理：未走系统代理的应用、UDP 及浏览器 WebRTC 可能暴露真实 IP，且不提供断网保护';
/** Onboarding (last step): what the first connection will ask for, before the user meets it. */
export const FIRST_CONNECT_NOTE = [
  '首次连接时，Windows 会弹出「用户账户控制」提示以安装核心服务，点击「是」授权一次即可；点击「否」不会修改系统设置。',
  '默认的「虚拟网卡」模式会创建名为 ofVPN 的虚拟网卡以接管全局流量，断开后自动恢复。如需仅代理浏览器等应用，可在「流量接管」中切换为「仅系统代理」（保护范围较小）。',
];
export const HIJACK_OFF_ASK =
  '关闭后，ofVPN 将不再统一接管应用的普通 DNS 请求。在虚拟网卡模式下，这些请求仍经由代理发送；但在仅系统代理模式下，无法约束未走代理的应用。若遇到域名无法解析，可随时重新开启。';
/** Shown before turning on 允许局域网连接 (it widens the listener beyond loopback). */
export const ALLOW_LAN_ASK =
  '开启后，同一局域网内的其他设备（手机、电视、游戏机等）可通过填写本机 IP 与端口共享 ofVPN 网络。这些设备将共用当前线路与流量，请仅在信任的网络中开启。';
export const IPV6_OFF_NOTE =
  '关闭后，虚拟网卡不再分配 IPv6 地址，所有连接仅通过 IPv4 通信。若当前网络环境 IPv6 异常导致网页加载缓慢或无法打开，关闭此项通常能改善访问体验。';
export const REPAIR_ASK =
  '即将弹出 Windows 管理员授权提示。点击「是」后，ofVPN 会自动安装或修复核心服务，当前已建立的连接不会中断。';

export function validatePort(raw: string): { port: number } | { error: string } {
  const en = getLocale() === 'en';
  const s = raw.trim();
  if (!/^\d{1,5}$/.test(s)) return { error: en ? 'Port must be numeric' : '端口只能是数字' };
  const port = Number(s);
  if (port < MIN_PROXY_PORT || port > 65535) return { error: en ? `Local proxy port must be between ${MIN_PROXY_PORT} and 65535` : `本机代理端口须在 ${MIN_PROXY_PORT}–65535 之间` };
  return { port };
}

/** Same contract as traffic::validate_traffic / validate_dns (the backend checks again). */
export function validateTraffic(t: TrafficSettings): string | null {
  const en = getLocale() === 'en';
  if (!MODES.some(m => m.value === t.mode)) return en ? 'Invalid traffic mode' : '接管方式无效';
  const p = validatePort(String(t.proxyPort));
  if ('error' in p) return p.error;
  if (t.allowLan && t.mode === 'tun') return en ? 'LAN sharing requires "Both" or "Proxy Only" mode' : '局域网共享需启用「两者都开」或「仅系统代理」模式';
  return null;
}
export function validateCustomDns(raw: string): { address: string } | { error: string } {
  const en = getLocale() === 'en';
  const value = raw.trim();
  if (!value) return { error: en ? 'Enter a DNS URL' : '请输入 DNS 查询地址' };
  if (!/^https:\/\//i.test(value)) return { error: en ? 'Enter an encrypted DNS URL starting with https://' : '请填写以 https:// 开头的加密 DNS 地址' };
  if (/\s/.test(value)) return { error: en ? 'URL cannot contain spaces or line breaks' : '地址中不能包含空格或换行' };
  try {
    const url = new URL(value);
    if (url.username || url.password) return { error: en ? 'URL cannot contain credentials' : '地址中不能包含用户名或密码' };
    if (url.hash) return { error: en ? 'Remove the # fragment from the URL' : '请移除地址中以 # 开头的部分' };
    return { address: url.href };
  } catch {
    return { error: en ? 'Incomplete URL — verify the HTTPS DNS URL from your provider' : '地址格式不完整，请核对服务商提供的 HTTPS 查询地址' };
  }
}

export function validateDns(d: DnsSettings, locale: Locale = getLocale()): string | null {
  const en = locale === 'en';
  if (!REMOTE_DNS.some(p => p.id === d.remote) && 'error' in validateCustomDns(d.remote)) {
    return en ? 'Remote DNS must be a preset or a valid HTTPS DNS URL' : '远端 DNS 需为预设或有效的 HTTPS 查询地址';
  }
  if (!CN_DNS.some(p => p.id === d.cn) && 'error' in validateCustomDns(d.cn)) {
    return en ? 'China DNS must be a preset or a valid HTTPS DNS URL' : '国内 DNS 需为预设或有效的 HTTPS 查询地址';
  }
  return null;
}

/** One-line summary for the settings row. */
export function dnsSummary(d: DnsSettings, locale: Locale = getLocale()): string {
  const en = locale === 'en';
  const presets = localizedRemoteDns(locale);
  const r = d.remote.startsWith('https://')
    ? (en ? 'Custom DNS' : '自定义 DNS')
    : presets.find(p => p.id === d.remote)?.label ?? d.remote;
  if (en) {
    return `${r} · ${d.fakeip ? 'Fast DNS On' : 'Fast DNS Off'} · ${d.hijack ? 'Unified DNS On' : 'Unified DNS Off'}`;
  }
  return `${r} · ${d.fakeip ? '加速查询开' : '加速查询关'} · ${d.hijack ? '统一查询开' : '统一查询关'}`;
}
