// P0-1 routing rules: labels, client-side validation (mirrors crates/ofvpn-core/src/rules.rs;
// the backend validates again and is authoritative), and list operations. No React here, so
// `npm test` can run it with plain Node.
import type { Routing, RuleAction, RuleKind, UiConn, UserRule } from '../backend/types.ts';

export const KIND_LABEL: Record<RuleKind, string> = {
  domain: '域名',
  domainSuffix: '域名后缀',
  domainKeyword: '域名关键词',
  ipCidr: 'IP / 网段',
  processName: '进程名',
  processPath: '进程路径',
};
export const KIND_HINT: Record<RuleKind, string> = {
  domain: '完全一样的域名，例如 www.example.com',
  domainSuffix: '这个域名和它所有子域名，例如 example.com',
  domainKeyword: '域名里包含这段文字，例如 example',
  ipCidr: '一个 IP 或网段，例如 10.0.0.0/8。按域名访问的连接，只有没被域名规则和「国内直连」命中时，才经远端 DNS（走代理）解析出 IP 再匹配；想让某个国内网站走代理，请加域名规则',
  processName: '程序文件名，例如 WeChat.exe',
  processPath: '程序完整路径，例如 C:\\Program Files\\App\\app.exe',
};
export const ACTION_LABEL: Record<RuleAction, string> = { direct: '直连', proxy: '走代理', reject: '拦截' };
export const KINDS = Object.keys(KIND_LABEL) as RuleKind[];
export const ACTIONS = Object.keys(ACTION_LABEL) as RuleAction[];
export const MAX_RULES = 500;

// Same lists as rules.rs (a Rust test checks that every entry is present here).
export const PUBLIC_DNS_NETS = ['1.1.1.0/24', '1.0.0.0/24', '104.16.248.0/23', '162.159.36.0/24', '162.159.46.0/24', '162.159.61.0/24', '172.64.41.0/24', '2606:4700:4700::/48', '2606:4700::6810:f800/120', '8.8.8.0/24', '8.8.4.0/24', '2001:4860:4860::/48', '9.9.9.0/24', '149.112.112.0/24', '2620:fe::/48', '208.67.216.0/21', '146.112.41.0/24', '2620:119:35::/48', '2620:119:53::/48', '94.140.14.0/23', '2a10:50c0::/32', '185.222.222.0/24', '45.11.45.0/24', '45.90.28.0/22', '185.228.168.0/22', '194.242.2.0/24', '76.76.2.0/24', '76.76.10.0/24', '223.5.5.0/24', '223.6.6.0/24', '2400:3200::/32', '1.12.12.0/24', '120.53.53.0/24', '119.29.29.0/24', '119.28.28.0/24', '114.114.114.0/24', '114.114.115.0/24', '180.76.76.0/24'];
const DOH_HOSTS = ['dns.alidns.com', 'doh.pub', 'dns.pub', 'dns.sb', 'doh.sb', 'dns.mullvad.net', 'freedns.controld.com', 'dns.adguard.com', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com', 'one.one.one.one', 'dns.google', 'dns.google.com', 'dns.quad9.net', 'doh.opendns.com', 'dns.adguard-dns.com', 'doh.cleanbrowsing.org', 'dns.nextdns.io'];
const DNS_PROCESSES = ['svchost.exe', 'system', 'dns.exe', 'dnscrypt-proxy.exe', 'cloudflared.exe', 'adguardhome.exe', 'stubby.exe', 'unbound.exe', 'coredns.exe', 'acrylicservice.exe', 'simplednscrypt.exe'];
const PRIVATE_DNS_SUFFIXES = ['lan', 'local', 'localhost', 'internal', 'home.arpa', 'in-addr.arpa', 'ip6.arpa'];
const TUNNEL_NETS = ['198.18.0.0/15', 'fc00::/18', '172.19.0.0/30', 'fdfe:dcba:9876::/126'];
const GENERIC_TLDS = ['com', 'net', 'org', 'info', 'io', 'co', 'me', 'app', 'dev', 'xyz', 'top', 'biz', 'tv', 'cc', 'us', 'uk', 'jp', 'hk', 'tw', 'sg', 'de', 'arpa'];
const RESERVED = ['sing-box.exe', 'ofvpn.exe', 'ofvpn-app.exe', 'ofvpn-service.exe'];

interface Cidr { v6: boolean; addr: bigint; prefix: number }

function parseV4(s: string): bigint | null {
  const p = s.split('.');
  if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((a, x) => (a << 8n) | BigInt(Number(x)), 0n);
}
function parseV6(s: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.split('::').length > 2) return null;
  let tail4: bigint | null = null;
  if (s.includes('.')) {
    const i = s.lastIndexOf(':');
    tail4 = parseV4(s.slice(i + 1));
    if (tail4 === null) return null;
    s = s.slice(0, i + 1) + '0:0';
  }
  const [h, t] = s.includes('::') ? s.split('::') : [s, null];
  const hs = h ? h.split(':') : [];
  const ts = t !== null && t ? t.split(':') : [];
  if (t === null && hs.length !== 8) return null;
  if (t !== null && hs.length + ts.length > 7) return null;
  const groups = [...hs, ...Array(8 - hs.length - ts.length).fill('0'), ...ts];
  if (groups.some(g => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  let v = groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n);
  if (tail4 !== null) v = (v & ~0xffffffffn) | tail4;
  return v;
}
function mask(c: Omit<Cidr, 'addr'>): bigint {
  const bits = c.v6 ? 128 : 32;
  return c.prefix === 0 ? 0n : ((1n << BigInt(bits)) - 1n) ^ ((1n << BigInt(bits - c.prefix)) - 1n);
}
export function parseCidr(s: string): Cidr | null {
  const [a, p, extra] = s.trim().split('/');
  if (extra !== undefined) return null;
  const v6 = a.includes(':');
  const addr = v6 ? parseV6(a) : parseV4(a);
  if (addr === null) return null;
  const max = v6 ? 128 : 32;
  if (p !== undefined && !/^\d+$/.test(p)) return null;
  const prefix = p === undefined ? max : Number(p);
  if (prefix > max) return null;
  return { v6, prefix, addr: addr & mask({ v6, prefix }) };
}
function overlaps(a: Cidr, b: Cidr): boolean {
  if (a.v6 !== b.v6) return false;
  const m = mask(a.prefix < b.prefix ? a : b);
  return (a.addr & m) === (b.addr & m);
}
function fmtCidr(c: Cidr): string {
  if (!c.v6) return `${[24n, 16n, 8n, 0n].map(s => (c.addr >> s) & 255n).join('.')}/${c.prefix}`;
  const g = Array.from({ length: 8 }, (_, i) => Number((c.addr >> BigInt(112 - 16 * i)) & 0xffffn));
  // longest zero run → "::" (same text as Rust's Ipv6Addr Display for ordinary addresses)
  let best = -1, len = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i; while (j < 8 && g[j] === 0) j++;
    if (j - i > len && j - i > 1) { best = i; len = j - i; }
    i = j;
  }
  const hex = g.map(x => x.toString(16));
  const s = best < 0 ? hex.join(':') : `${hex.slice(0, best).join(':')}::${hex.slice(best + len).join(':')}`;
  return `${s}/${c.prefix}`;
}

function domainMatches(kind: RuleKind, v: string, host: string): boolean {
  if (kind === 'domain') return host === v;
  if (kind === 'domainSuffix') return host === v || host.endsWith(`.${v}`);
  if (kind === 'domainKeyword') return host.includes(v);
  return false;
}

/** Leak guard for rules routed 直连 (same checks as the service-side audit). */
export function checkDirect(kind: RuleKind, v: string): string | null {
  if (kind === 'ipCidr') {
    const c = parseCidr(v);
    if (!c) return null;
    const min = c.v6 ? 16 : 8;
    if (c.prefix < min) return `${v} 范围太大（短于 /${min}），相当于全部直连`;
    if (TUNNEL_NETS.some(n => overlaps(parseCidr(n)!, c))) return `${v} 与隧道内部地址（虚拟 IP / TUN）重叠`;
    const dns = PUBLIC_DNS_NETS.map(n => parseCidr(n)!).find(n => overlaps(n, c));
    if (dns) return `${v} 和公共 DNS 的地址段 ${fmtCidr(dns)} 重叠，直连会让应用的加密 DNS 绕过隧道`;
    return null;
  }
  if (kind === 'domain' || kind === 'domainSuffix' || kind === 'domainKeyword') {
    if (kind === 'domainKeyword' && [...v].length < 3) return '直连的关键词至少 3 个字符，太短会匹配几乎所有网站';
    if (kind === 'domainSuffix' && !v.includes('.') && GENERIC_TLDS.includes(v)) return `后缀 ${v} 太宽，相当于大部分网站直连`;
    const h = DOH_HOSTS.find(h => domainMatches(kind, v, h));
    if (h) return `会匹配公共加密 DNS（${h}），直连会让应用的 DNS 绕过隧道`;
  }
  if (kind === 'processName' || kind === 'processPath') {
    const name = v.split(/[\\/]/).pop() ?? v;
    if (DNS_PROCESSES.includes(name.toLowerCase())) return `${name} 负责系统或其他程序的 DNS，直连会让所有应用的 DNS 绕过隧道`;
  }
  return null;
}

function checkDomain(v: string, partial: boolean): string | null {
  if (!v) return '请填写域名';
  if (Array.from(v).some(ch => ch.charCodeAt(0) > 0x7f)) return '域名只能用英文字母、数字和 -（中文域名请写成 xn-- 形式）';
  if (!/^[a-z0-9.-]+$/.test(v)) return '域名里有不支持的字符（不要带 http://、路径、端口或 *）';
  if (partial) return null;
  if (v.length > 253 || v.split('.').some(l => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) return '域名格式不对';
  return null;
}

/** Validates + normalizes one rule's value. Returns the stored value or an error sentence. */
export function normalizeValue(kind: RuleKind, action: RuleAction, raw: string): { value: string } | { error: string } {
  const t = raw.trim();
  if ([...t].length > 260) return { error: '内容太长' };
  let v: string;
  if (kind === 'domain') v = t.replace(/\.+$/, '').toLowerCase();
  else if (kind === 'domainSuffix') v = t.replace(/^(\*\.)+/, '').replace(/^\.+/, '').replace(/\.+$/, '').toLowerCase();
  else if (kind === 'domainKeyword') v = t.toLowerCase();
  else if (kind === 'ipCidr') {
    const c = parseCidr(t);
    if (!c) return { error: 'IP/CIDR 格式不对（例如 10.0.0.0/8 或 192.168.1.20）' };
    v = fmtCidr(c);
  } else if (kind === 'processName') {
    if (!t || /[\\/:*?"<>|]/.test(t)) return { error: '进程名只写文件名，例如 WeChat.exe（要按完整路径请选「进程路径」）' };
    v = t;
  } else {
    if (!/^[A-Za-z]:\\./.test(t) || /[/*?"<>|]/.test(t) || t.split('\\').includes('..')) return { error: '进程路径要写完整路径，例如 C:\\Program Files\\App\\app.exe' };
    v = t;
  }
  if (kind === 'domain' || kind === 'domainSuffix' || kind === 'domainKeyword') {
    const e = checkDomain(v, kind === 'domainKeyword');
    if (e) return { error: e };
  }
  if (kind === 'domain' || kind === 'domainSuffix') {
    const sfx = PRIVATE_DNS_SUFFIXES.find(p => v === p || v.endsWith(`.${p}`));
    if (sfx) return { error: `以 .${sfx} 结尾的局域网名字由 ofVPN 在本机直接答复「不存在」（防止发到公网 DNS），这条规则不会生效。局域网设备请用 IP 访问，局域网地址本来就直连` };
  }
  if (kind === 'processName' || kind === 'processPath') {
    const name = (v.split(/[\\/]/).pop() ?? '').toLowerCase();
    if (!name) return { error: '进程名不能为空' };
    if (RESERVED.includes(name)) return { error: '这是 ofVPN 自己的进程，不能加规则' };
  }
  if (action === 'direct') {
    const e = checkDirect(kind, v);
    if (e) return { error: e };
  }
  return { value: v };
}

/** Whole-table check, same messages as the backend ("第 N 条规则：…"). */
export function validateRouting(r: Routing): string | null {
  if (r.rules.length > MAX_RULES) return `规则最多 ${MAX_RULES} 条`;
  const groups = r.groups ?? [];
  if (groups.length > 32) return '策略组最多 32 个';
  const ids = new Set<string>();
  for (const [i, g] of groups.entries()) {
    if (!/^[A-Za-z0-9_-]{1,48}$/.test(g.id)) return `第 ${i + 1} 个策略组：id 无效`;
    if (ids.has(g.id)) return `第 ${i + 1} 个策略组：id 重复`;
    ids.add(g.id);
    if (!g.name.trim() || [...g.name.trim()].length > 40) return `第 ${i + 1} 个策略组：名称需为 1–40 个字`;
    if (!g.members.length || g.members.length > 100) return `策略组 ${g.name}：需选择 1–100 条线路`;
    if (new Set(g.members.map(m => m.trim())).size !== g.members.length || g.members.some(m => !m.trim())) return `策略组 ${g.name}：成员为空或重复`;
    if (g.manualMember && !g.members.some(m => m === g.manualMember)) return `策略组 ${g.name}：固定成员不在组内`;
  }
  const seen: UserRule[] = [];
  for (const [i, x] of r.rules.entries()) {
    const n = normalizeValue(x.kind, x.action, x.value);
    if ('error' in n) return `第 ${i + 1} 条规则：${n.error}`;
    if (x.group) {
      if (x.action !== 'proxy') return `第 ${i + 1} 条规则：只有「走代理」规则可以选择策略组`;
      if (!ids.has(x.group)) return `第 ${i + 1} 条规则：策略组不存在`;
    }
    if (seen.some(s => s.id === x.id)) return `第 ${i + 1} 条规则：id 重复`;
    if (seen.some(s => s.kind === x.kind && s.value.toLowerCase() === n.value.toLowerCase())) return `第 ${i + 1} 条规则：和前面的规则重复`;
    seen.push({ ...x, value: n.value });
  }
  return null;
}

export type ConnectionRuleTarget = {
  kind: 'domain' | 'domainSuffix' | 'ipCidr' | 'processName' | 'processPath';
  value: string;
};

/** 从域名提取适合作为整站后缀匹配的根域（保留双段公共后缀如 co.uk / com.cn）。 */
export function parentDomainSuffix(domain: string): string | null {
  const parts = domain.split('.').filter(Boolean);
  if (parts.length < 2) return null;
  if (parts.length === 2) return domain;
  const secondLast = parts[parts.length - 2];
  const last = parts[parts.length - 1];
  const take = (last.length === 2 && ['com', 'net', 'org', 'gov', 'edu', 'ac', 'co'].includes(secondLast) && parts.length >= 3) ? 3 : 2;
  return parts.slice(-take).join('.');
}

export function connectionRuleTargets(c: Pick<UiConn, 'host' | 'processPath' | 'process'>): ConnectionRuleTarget[] {
  const targets: ConnectionRuleTarget[] = [];
  const host = c.host.trim().replace(/^\[(.+)\]$/, '$1');
  const address = parseCidr(host);
  if (!address || !TUNNEL_NETS.some(net => overlaps(parseCidr(net)!, address))) {
    const kind = address ? 'ipCidr' : 'domain';
    const dest = normalizeValue(kind, 'proxy', host);
    if ('value' in dest) {
      targets.push({ kind, value: dest.value });
      if (kind === 'domain') {
        const suffixRaw = parentDomainSuffix(dest.value);
        if (suffixRaw) {
          const suf = normalizeValue('domainSuffix', 'proxy', suffixRaw);
          if ('value' in suf) targets.push({ kind: 'domainSuffix', value: suf.value });
        }
      }
    }
  }
  const path = normalizeValue('processPath', 'proxy', c.processPath);
  const name = normalizeValue('processName', 'proxy', c.process);
  if ('value' in path) targets.push({ kind: 'processPath', value: path.value });
  else if ('value' in name) targets.push({ kind: 'processName', value: name.value });
  return targets;
}

export function routingForConnection(
  routing: Routing,
  target: ConnectionRuleTarget,
  action: RuleAction,
  group?: string | null,
): { routing: Routing } | { error: string } {
  const effectiveAction: RuleAction = group ? 'proxy' : action;
  const normalized = normalizeValue(target.kind, effectiveAction, target.value);
  if ('error' in normalized) return normalized;
  const value = normalized.value;
  const previous = routing.rules.find(r => r.kind === target.kind && r.value.toLowerCase() === value.toLowerCase());
  const rule: UserRule = {
    id: previous?.id ?? newId(),
    kind: target.kind,
    value,
    action: effectiveAction,
    ...(group ? { group } : {}),
    enabled: true,
    note: previous?.note ?? '',
  };
  const next = { ...routing, rules: [rule, ...routing.rules.filter(r => r.id !== rule.id)] };
  const error = validateRouting(next);
  return error ? { error } : { routing: next };
}

export function newId(): string {
  return `r${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
}

/** Moves rule `i` by `d` (−1 up, +1 down). Out of range → unchanged copy. */
export function move<T>(list: T[], i: number, d: -1 | 1): T[] {
  const j = i + d;
  const out = list.slice();
  if (i < 0 || i >= list.length || j < 0 || j >= list.length) return out;
  [out[i], out[j]] = [out[j], out[i]];
  return out;
}

/** Adds (id not present) or replaces (same id) a rule; the value must already be normalized. */
export function upsert(list: UserRule[], r: UserRule): UserRule[] {
  const i = list.findIndex(x => x.id === r.id);
  if (i < 0) return [...list, r];
  const out = list.slice();
  out[i] = r;
  return out;
}

export function remove(list: UserRule[], id: string): UserRule[] {
  return list.filter(x => x.id !== id);
}

export function summary(r: Routing | undefined): string {
  if (!r) return '';
  const on = r.rules.filter(x => x.enabled).length;
  return `${r.cnDirect ? '国内直连' : '全局代理'} · ${on ? `${on} 条自定义规则` : '没有自定义规则'}`;
}
