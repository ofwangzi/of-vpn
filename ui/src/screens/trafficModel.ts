// Presets mirror the native policy; custom addresses stay in UI preview state.
import type { DnsSettings, TrafficMode, TrafficSettings } from '../backend/types';

export const DEFAULT_PROXY_PORT = 17890;
export const MIN_PROXY_PORT = 1024;

export const MODES: { value: TrafficMode; label: string; hint: string }[] = [
  { value: 'tun', label: '虚拟网卡', hint: '所有应用和 UDP 都经过 ofVPN，有断网保护（推荐）' },
  { value: 'proxy', label: '仅系统代理', hint: '只有遵守系统代理的应用经过 ofVPN，没有断网保护' },
  { value: 'both', label: '两者都开', hint: '虚拟网卡 + 本机代理端口，给需要手动填代理的程序用' },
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

export function validateProbeUrl(raw: string): { url: string } | { error: string } {
  const value = raw.trim();
  if (!value) return { url: '' };
  if (value.length > 2048) return { error: '复核目标过长' };
  if (!/^https:\/\//i.test(value)) return { error: '复核目标必须以 https:// 开头' };
  if (/\s/.test(value)) return { error: '地址中不能包含空格或换行' };
  try {
    const url = new URL(value);
    if (url.username || url.password) return { error: '复核目标不能包含用户名或密码' };
    if (url.hash) return { error: '复核目标不能包含 # 片段' };
    return { url: url.href };
  } catch {
    return { error: '复核目标格式不正确，请填写完整的 https 地址' };
  }
}

/** Write-back target: an HTTPS base URL; the client POSTs to `{base}/upload`. Caller types it. */
export function validateUploadBase(raw: string): { url: string } | { error: string } {
  const value = raw.trim().replace(/\/+$/, '');
  if (!value) return { url: '' };
  if (value.length > 512) return { error: '写回地址过长' };
  if (!/^https:\/\//i.test(value)) return { error: '写回地址必须以 https:// 开头' };
  try {
    const url = new URL(value);
    if (url.username || url.password) return { error: '写回地址不能包含用户名或密码' };
    if (url.search || url.hash) return { error: '写回地址不能包含 ? 或 # 部分' };
    return { url: value };
  } catch {
    return { error: '写回地址格式不正确，请填写 https 根地址' };
  }
}

/** Shown before switching to 仅系统代理, and as a banner while it is in use. */
export const PROXY_ONLY_WARNING =
  '「仅系统代理」只保护遵守 Windows 系统代理的应用（多数浏览器）。其他应用、游戏、UDP 和它们自己的 DNS 查询会直接用本地网络，暴露真实 IP；浏览器的 WebRTC（视频通话、网页里的实时连接）走 UDP，也会让网站看到你的真实 IP。也没有断网保护——ofVPN 出问题时这些流量不会被拦住。';
export const PROXY_ONLY_SHORT = '仅系统代理：不走系统代理的应用、UDP 和浏览器 WebRTC 会暴露真实 IP，也没有断网保护';
/** Onboarding (last step): what the first connection will ask for, before the user meets it. */
export const FIRST_CONNECT_NOTE = [
  '第一次连接时，Windows 会弹出「用户账户控制」，询问是否允许 ofVPN 安装核心服务。选「是」即可，只需要一次；选「否」不会改动电脑。',
  '默认的「虚拟网卡」模式会添加一个名为 ofVPN 的虚拟网卡来接管全部流量，断开后自动恢复。不想用虚拟网卡，可以在「流量接管」里改成「仅系统代理」（保护范围更小）。',
];
export const HIJACK_OFF_ASK =
  '关闭后，ofVPN 不再统一应答应用的普通 DNS 查询。虚拟网卡模式下，这些查询仍经代理发送；仅系统代理模式不能约束未走代理的应用。遇到解析问题时可重新开启。';
/** Shown before turning on 允许局域网连接 (it widens the listener beyond loopback). */
export const ALLOW_LAN_ASK =
  '打开后，同一局域网里的其他设备（手机、电视、游戏机）可以把这台电脑的地址和端口填成它们的代理，通过 ofVPN 上网。它们共用你订阅的流量，别人也能用你的线路。只在自己信任的网络里打开。';
export const IPV6_OFF_NOTE =
  '关闭后，虚拟网卡不再分配 IPv6 地址，网站只走 IPv4。网络里 IPv6 有问题（打开网页要等很久、部分站点连不上）时关掉它通常更快。';
export const REPAIR_ASK =
  '会弹出 Windows 管理员授权窗口（UAC）。选「是」后，ofVPN 会安装核心服务，或者把已安装的服务修复到正确的设置；已连接的话不会断开。';

export function validatePort(raw: string): { port: number } | { error: string } {
  const s = raw.trim();
  if (!/^\d{1,5}$/.test(s)) return { error: '端口只能是数字' };
  const port = Number(s);
  if (port < MIN_PROXY_PORT || port > 65535) return { error: `本机代理端口要在 ${MIN_PROXY_PORT}–65535 之间` };
  return { port };
}

/** Same contract as traffic::validate_traffic / validate_dns (the backend checks again). */
export function validateTraffic(t: TrafficSettings): string | null {
  if (!MODES.some(m => m.value === t.mode)) return '接管方式无效';
  const p = validatePort(String(t.proxyPort));
  if ('error' in p) return p.error;
  if (t.allowLan && t.mode === 'tun') return '局域网共享要用「系统代理」接管方式';
  return null;
}
export function validateCustomDns(raw: string): { address: string } | { error: string } {
  const value = raw.trim();
  if (!value) return { error: '请输入 DNS 查询地址' };
  if (!/^https:\/\//i.test(value)) return { error: '请填写以 https:// 开头的加密 DNS 地址' };
  if (/\s/.test(value)) return { error: '地址中不能包含空格或换行' };
  try {
    const url = new URL(value);
    if (url.username || url.password) return { error: '地址中不能包含用户名或密码' };
    if (url.hash) return { error: '请移除地址中以 # 开头的部分' };
    return { address: url.href };
  } catch {
    return { error: '地址格式不完整，请核对服务商提供的 HTTPS 查询地址' };
  }
}

export function validateDns(d: DnsSettings): string | null {
  if (!REMOTE_DNS.some(p => p.id === d.remote) && 'error' in validateCustomDns(d.remote)) return '远端 DNS 需为预设或有效的 HTTPS 查询地址';
  if (!CN_DNS.some(p => p.id === d.cn) && 'error' in validateCustomDns(d.cn)) return '国内 DNS 需为预设或有效的 HTTPS 查询地址';
  return null;
}

/** One-line summary for the settings row. */
export function dnsSummary(d: DnsSettings): string {
  const r = d.remote.startsWith('https://') ? '自定义 DNS' : REMOTE_DNS.find(p => p.id === d.remote)?.label ?? d.remote;
  return `${r} · ${d.fakeip ? '加速查询开' : '加速查询关'} · ${d.hijack ? '统一查询开' : '统一查询关'}`;
}
