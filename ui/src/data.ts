// 全部为示例数据：节点名、延迟、IP（RFC 5737 文档地址段）、令牌均为虚构，不对应任何真实服务器。
export type Group = 'CF WS' | 'CF gRPC' | 'Hysteria2' | 'REALITY';
export const GROUPS: Group[] = ['CF WS', 'CF gRPC', 'Hysteria2', 'REALITY'];

export interface Node { id: string; city: string; group: Group; ms: number; exit: string; geo: [number, number] }

export const NODES: Node[] = [
  { id: 'lax-r', city: '洛杉矶', group: 'REALITY', ms: 42, exit: '203.0.113.42', geo: [-118.2, 34.0] },
  { id: 'chi-r', city: '芝加哥', group: 'REALITY', ms: 58, exit: '203.0.113.58', geo: [-87.6, 41.9] },
  { id: 'mia-r', city: '迈阿密', group: 'REALITY', ms: 71, exit: '203.0.113.71', geo: [-80.2, 25.8] },
  { id: 'sjc-w', city: '圣何塞', group: 'CF WS', ms: 38, exit: '198.51.100.38', geo: [-121.9, 37.3] },
  { id: 'sea-w', city: '西雅图', group: 'CF WS', ms: 51, exit: '198.51.100.51', geo: [-122.3, 47.6] },
  { id: 'lax-w', city: '洛杉矶', group: 'CF WS', ms: 44, exit: '198.51.100.44', geo: [-118.2, 34.0] },
  { id: 'dfw-w', city: '达拉斯', group: 'CF WS', ms: 55, exit: '198.51.100.55', geo: [-96.8, 32.8] },
  { id: 'ash-g', city: '阿什本', group: 'CF gRPC', ms: 46, exit: '198.51.100.46', geo: [-77.5, 39.0] },
  { id: 'fra-g', city: '法兰克福', group: 'CF gRPC', ms: 63, exit: '198.51.100.63', geo: [8.7, 50.1] },
  { id: 'nrt-h', city: '东京', group: 'Hysteria2', ms: 67, exit: '203.0.113.67', geo: [139.7, 35.7] },
  { id: 'sin-h', city: '新加坡', group: 'Hysteria2', ms: 74, exit: '203.0.113.74', geo: [103.8, 1.35] },
];

export const TRAY_IDS = ['lax-r', 'sjc-w', 'ash-g', 'nrt-h'];

export const DEMO_SUB_URL = 'https://sub.example.invalid/s/';
export const DEMO_TOKEN = 'ofv_DEMO7K2mxQ4pTokenNotReal_9';

export const CF_PREFERRED = ['198.51.100.12', '198.51.100.27', '198.51.100.33', '198.51.100.48', '198.51.100.61'];

// ── 多订阅（v5）：第三方订阅同样全部为虚构示例（*.example.invalid、文档 IP 段、假令牌） ──
export type SubFormat = '自建订阅' | 'Clash YAML' | '分享链接';
export interface Source {
  id: string; name: string; own: boolean; format: SubFormat; url: string; token: string;
  count: number; updated: string; traffic?: { used: number; total: number }; expire?: string;
  enabled: boolean; auto: boolean; allowInsecure: boolean; skipped?: string;
}
export const SOURCES: Source[] = [
  { id: 'own', name: 'ofVPN 自建', own: true, format: '自建订阅', url: DEMO_SUB_URL, token: DEMO_TOKEN,
    count: 11, updated: '2 分钟前', enabled: true, auto: true, allowInsecure: false },
  { id: 'xh', name: '星河机场', own: false, format: 'Clash YAML', url: 'https://sub.xinghe.example.invalid/api/v1/client/subscribe?token=', token: 'xh_FAKE3pQ9TokenNotReal',
    count: 6, updated: '1 小时前', traffic: { used: 128.4, total: 500 }, expire: '2027-03-01',
    enabled: true, auto: false, allowInsecure: false, skipped: '已跳过 2 个（WireGuard、SSR 不支持）' },
  { id: 'fr', name: '朋友分享', own: false, format: '分享链接', url: 'https://paste.example.invalid/raw/', token: 'fr_FAKE8mK2TokenNotReal',
    count: 3, updated: '昨天 21:40', enabled: true, auto: false, allowInsecure: false },
];
export interface ExtNode { id: string; src: string; city: string; proto: string; ms: number; exit: string; geo: [number, number]; insecure?: boolean }
export const EXT_NODES: ExtNode[] = [
  { id: 'xh-hk', src: 'xh', city: '香港 01', proto: 'VMess', ms: 36, exit: '203.0.113.101', geo: [114.2, 22.3] },
  { id: 'xh-tw', src: 'xh', city: '台北 02', proto: 'Trojan', ms: 48, exit: '203.0.113.102', geo: [121.5, 25.0] },
  { id: 'xh-jp', src: 'xh', city: '东京 03', proto: 'VLESS', ms: 52, exit: '203.0.113.103', geo: [139.7, 35.7] },
  { id: 'xh-sg', src: 'xh', city: '新加坡 04', proto: 'SS', ms: 61, exit: '203.0.113.104', geo: [103.8, 1.35] },
  { id: 'xh-kr', src: 'xh', city: '首尔 05', proto: 'TUIC', ms: 44, exit: '203.0.113.105', geo: [127.0, 37.6], insecure: true },
  { id: 'xh-us', src: 'xh', city: '洛杉矶 06', proto: 'Hysteria2', ms: 139, exit: '203.0.113.106', geo: [-118.2, 34.0], insecure: true },
  { id: 'fr-hk', src: 'fr', city: '香港', proto: 'Trojan', ms: 40, exit: '198.51.100.201', geo: [114.2, 22.3] },
  { id: 'fr-jp', src: 'fr', city: '大阪', proto: 'VMess', ms: 57, exit: '198.51.100.202', geo: [135.5, 34.7] },
  { id: 'fr-us', src: 'fr', city: '圣何塞', proto: 'SS', ms: 151, exit: '198.51.100.203', geo: [-121.9, 37.3] },
];

/** 添加订阅弹窗里的示例输入（虚构）。 */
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

export const SUPPORTED = ['vmess', 'vless', 'trojan', 'ss', 'hysteria2', 'hy2', 'tuic'];
const PNAME: Record<string, string> = { vmess: 'VMess', vless: 'VLESS', trojan: 'Trojan', ss: 'SS', hysteria2: 'Hysteria2', hy2: 'Hysteria2', tuic: 'TUIC', wireguard: 'WireGuard', ssr: 'SSR' };
export interface Preview { format: SubFormat | '订阅地址' | '无法识别'; ok: number; protos: [string, number][]; skipped: string[]; insecure: number; ignored: string[] }
/** 原型里的轻量识别：正式解析由全栈工程师在 Rust 端完成（另含 sing-box JSON）。 */
export function detect(text: string): Preview {
  const s = text.trim();
  const out: Preview = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [] };
  if (!s) return out;
  const tally = (types: { t: string; insecure: boolean }[]) => {
    const m = new Map<string, number>();
    for (const x of types) {
      if (SUPPORTED.includes(x.t)) { out.ok++; m.set(PNAME[x.t], (m.get(PNAME[x.t]) ?? 0) + 1); if (x.insecure) out.insecure++; }
      else out.skipped.push(PNAME[x.t] ?? x.t);
    }
    out.protos = [...m.entries()];
  };
  if (/^https?:\/\//.test(s) && !s.includes('\n')) {
    out.format = '订阅地址';
    tally(SAMPLE_INPUT.yaml.split('\n').map(l => /type: (\w+)/.exec(l)).filter(Boolean).map(r => ({ t: r![1], insecure: /skip-cert-verify: true/.test(r!.input) })));
    out.ignored = ['分流规则', 'DNS'];
    return out;
  }
  if (/^\s*proxies:/m.test(s)) {
    out.format = 'Clash YAML';
    tally(s.split('\n').map(l => /type: (\w+)/.exec(l)).filter(Boolean).map(r => ({ t: r![1], insecure: /skip-cert-verify: true/.test(r!.input) })));
    if (/^\s*rules:/m.test(s)) out.ignored.push('分流规则');
    if (/^\s*dns:/m.test(s)) out.ignored.push('DNS');
    if (/^\s*script:/m.test(s)) out.ignored.push('脚本');
    return out;
  }
  const lines = s.split(/\s+/).filter(l => /^[a-z0-9]+:\/\//i.test(l));
  if (lines.length) {
    out.format = '分享链接';
    tally(lines.map(l => ({ t: l.split('://')[0].toLowerCase(), insecure: /allowInsecure=1|insecure=1/.test(l) })));
  }
  return out;
}
