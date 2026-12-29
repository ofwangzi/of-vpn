// P0-1 routing rules: labels, client-side validation (mirrors crates/ofvpn-core/src/rules.rs;
// the backend validates again and is authoritative), and list operations. No React here, so
// `npm test` can run it with plain Node.
import type { PolicyGroup, Routing, RuleAction, RuleKind, UiConn, UserRule } from '../backend/types.ts';
import { getLocale, type Locale } from '../i18n/index.ts';

export const KIND_LABEL: Record<RuleKind, string> = {
  domain: '域名',
  domainSuffix: '域名后缀',
  domainKeyword: '域名关键词',
  ipCidr: 'IP / 网段',
  processName: '进程名',
  processPath: '进程路径',
};
const KIND_LABEL_EN: Record<RuleKind, string> = {
  domain: 'Domain',
  domainSuffix: 'Domain Suffix',
  domainKeyword: 'Domain Keyword',
  ipCidr: 'IP / CIDR',
  processName: 'Process Name',
  processPath: 'Process Path',
};
export const KIND_HINT: Record<RuleKind, string> = {
  domain: '精确匹配完整域名，例如 www.example.com',
  domainSuffix: '匹配该域名及其所有子域名，例如 example.com',
  domainKeyword: '匹配包含该关键词的域名，例如 example',
  ipCidr: '匹配单个 IP 或网段，例如 10.0.0.0/8（按域名访问的网站请优先使用域名规则）',
  processName: '匹配程序文件名，例如 WeChat.exe',
  processPath: '匹配程序完整路径，例如 C:\\Program Files\\App\\app.exe',
};
const KIND_HINT_EN: Record<RuleKind, string> = {
  domain: 'Exact full domain match, e.g. www.example.com',
  domainSuffix: 'Match this domain and all subdomains, e.g. example.com',
  domainKeyword: 'Match domains containing this keyword, e.g. example',
  ipCidr: 'Match an IP or CIDR block, e.g. 10.0.0.0/8 (prefer domain rules for websites)',
  processName: 'Match app executable name, e.g. WeChat.exe',
  processPath: 'Match full executable path, e.g. C:\\Program Files\\App\\app.exe',
};
export const ACTION_LABEL: Record<RuleAction, string> = { direct: '直连', proxy: '走代理', reject: '拦截' };
const ACTION_LABEL_EN: Record<RuleAction, string> = { direct: 'Direct', proxy: 'Proxy', reject: 'Block' };

/** 按当前界面语言返回规则类型名称映射。 */
export function localizedKindLabel(locale: Locale = getLocale()): Record<RuleKind, string> {
  return locale === 'en' ? KIND_LABEL_EN : KIND_LABEL;
}
/** 按当前界面语言返回规则类型填写提示映射。 */
export function localizedKindHint(locale: Locale = getLocale()): Record<RuleKind, string> {
  return locale === 'en' ? KIND_HINT_EN : KIND_HINT;
}
/** 按当前界面语言返回规则动作名称映射。 */
export function localizedActionLabel(locale: Locale = getLocale()): Record<RuleAction, string> {
  return locale === 'en' ? ACTION_LABEL_EN : ACTION_LABEL;
}
export const KINDS = Object.keys(KIND_LABEL) as RuleKind[];
export const ACTIONS = Object.keys(ACTION_LABEL) as RuleAction[];
export const MAX_RULES = 2000;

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
  const en = getLocale() === 'en';
  if (kind === 'ipCidr') {
    const c = parseCidr(v);
    if (!c) return null;
    const min = c.v6 ? 16 : 8;
    if (c.prefix < min) return en ? `${v} is too broad (shorter than /${min}) and would bypass almost all traffic` : `${v} 范围太大（短于 /${min}），相当于全部直连`;
    if (TUNNEL_NETS.some(n => overlaps(parseCidr(n)!, c))) return en ? `${v} overlaps internal tunnel addresses (virtual IP / TUN)` : `${v} 与隧道内部地址（虚拟 IP / TUN）重叠`;
    const dns = PUBLIC_DNS_NETS.map(n => parseCidr(n)!).find(n => overlaps(n, c));
    if (dns) return en ? `${v} overlaps public DNS range ${fmtCidr(dns)}; routing it direct would leak encrypted DNS` : `${v} 和公共 DNS 的地址段 ${fmtCidr(dns)} 重叠，直连会让应用的加密 DNS 绕过隧道`;
    return null;
  }
  if (kind === 'domain' || kind === 'domainSuffix' || kind === 'domainKeyword') {
    if (kind === 'domainKeyword' && [...v].length < 3) return en ? 'Direct keywords must be at least 3 characters to avoid matching almost every site' : '直连的关键词至少 3 个字符，太短会匹配几乎所有网站';
    if (kind === 'domainSuffix' && !v.includes('.') && GENERIC_TLDS.includes(v)) return en ? `Suffix "${v}" is too broad and would route most websites direct` : `后缀 ${v} 太宽，相当于大部分网站直连`;
    const h = DOH_HOSTS.find(h => domainMatches(kind, v, h));
    if (h) return en ? `Matches public encrypted DNS (${h}); routing it direct would bypass the tunnel` : `会匹配公共加密 DNS（${h}），直连会让应用的 DNS 绕过隧道`;
  }
  if (kind === 'processName' || kind === 'processPath') {
    const name = v.split(/[\\/]/).pop() ?? v;
    if (DNS_PROCESSES.includes(name.toLowerCase())) return en ? `${name} handles system or app DNS; routing it direct would bypass the tunnel` : `${name} 负责系统或其他程序的 DNS，直连会让所有应用的 DNS 绕过隧道`;
  }
  return null;
}

function checkDomain(v: string, partial: boolean): string | null {
  const en = getLocale() === 'en';
  if (!v) return en ? 'Please enter a domain' : '请填写域名';
  if (Array.from(v).some(ch => ch.charCodeAt(0) > 0x7f)) return en ? 'Domains only support ASCII letters, digits, and hyphens (use punycode xn-- for IDNs)' : '域名仅支持英文字母、数字和连字符（中文域名请使用 xn-- 编码形式）';
  if (!/^[a-z0-9.-]+$/.test(v)) return en ? 'Domain contains unsupported characters (omit http://, path, port, or *)' : '域名包含不支持的字符（请勿包含 http://、路径、端口或 *）';
  if (partial) return null;
  if (v.length > 253 || v.split('.').some(l => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) return en ? 'Invalid domain format' : '域名格式不正确';
  return null;
}

/** Validates + normalizes one rule's value. Returns the stored value or an error sentence. */
export function normalizeValue(kind: RuleKind, action: RuleAction, raw: string): { value: string } | { error: string } {
  const en = getLocale() === 'en';
  const t = raw.trim();
  if ([...t].length > 260) return { error: en ? 'Input is too long' : '输入内容过长' };
  let v: string;
  if (kind === 'domain') v = t.replace(/\.+$/, '').toLowerCase();
  else if (kind === 'domainSuffix') v = t.replace(/^(\*\.)+/, '').replace(/^\.+/, '').replace(/\.+$/, '').toLowerCase();
  else if (kind === 'domainKeyword') v = t.toLowerCase();
  else if (kind === 'ipCidr') {
    const c = parseCidr(t);
    if (!c) return { error: en ? 'Invalid IP or CIDR format (e.g. 10.0.0.0/8 or 192.168.1.20)' : 'IP 或网段格式不正确（例如 10.0.0.0/8 或 192.168.1.20）' };
    v = fmtCidr(c);
  } else if (kind === 'processName') {
    if (!t || /[\\/:*?"<>|]/.test(t)) return { error: en ? 'Enter only the file name, e.g. WeChat.exe (use "Process Path" for full paths)' : '进程名仅需填写文件名，例如 WeChat.exe（按完整路径匹配请选择「进程路径」）' };
    v = t;
  } else {
    if (!/^[A-Za-z]:\\./.test(t) || /[/*?"<>|]/.test(t) || t.split('\\').includes('..')) return { error: en ? 'Enter a full process path, e.g. C:\\Program Files\\App\\app.exe' : '请填写完整进程路径，例如 C:\\Program Files\\App\\app.exe' };
    v = t;
  }
  if (kind === 'domain' || kind === 'domainSuffix' || kind === 'domainKeyword') {
    const e = checkDomain(v, kind === 'domainKeyword');
    if (e) return { error: e };
  }
  if (kind === 'domain' || kind === 'domainSuffix') {
    const sfx = PRIVATE_DNS_SUFFIXES.find(p => v === p || v.endsWith(`.${p}`));
    if (sfx) return { error: en ? `Local domains ending in .${sfx} are handled locally; use the device IP directly (LAN IPs are direct by default)` : `以 .${sfx} 结尾的局域网域名由本机直接拦截处理，无需添加规则；访问局域网设备请直接使用 IP（局域网 IP 默认直连）` };
  }
  if (kind === 'processName' || kind === 'processPath') {
    const name = (v.split(/[\\/]/).pop() ?? '').toLowerCase();
    if (!name) return { error: en ? 'Process name cannot be empty' : '进程名不能为空' };
    if (RESERVED.includes(name)) return { error: en ? 'Cannot add rules for ofVPN\'s own processes' : '这是 ofVPN 自己的进程，不能加规则' };
  }
  if (action === 'direct') {
    const e = checkDirect(kind, v);
    if (e) return { error: e };
  }
  return { value: v };
}

/** Editing the member list must not silently release a strict pin. */
export function normalizePolicyGroup(group: PolicyGroup): PolicyGroup {
  const members = group.members.map(m => m.trim());
  const pin = group.manualMember?.trim();
  const failClosed = group.failClosed ?? false;
  return {
    ...group, name: group.name.trim(), members, failClosed,
    manualMember: group.type === 'fallback' && pin && (failClosed || members.includes(pin)) ? pin : null,
  };
}

/** Keep strict blocks in place if their subscription disappears, as the client does. */
export function removePolicyGroupsForSource(routing: Routing, sourceId: string): Routing {
  const groups = routing.groups ?? [];
  const removed = new Map(groups.filter(g => g.sourceSubscription === sourceId).map(g => [g.id, g.failClosed]));
  if (!removed.size) return routing;
  const detach = (id: string): { group: null; action: RuleAction } =>
    ({ group: null, action: removed.get(id) ? 'reject' : 'proxy' });
  return {
    ...routing,
    groups: groups.filter(g => !removed.has(g.id)),
    rules: routing.rules.map(r => r.group && removed.has(r.group) ? { ...r, ...detach(r.group) } : r),
    ...(routing.ruleSets ? {
      ruleSets: routing.ruleSets.map(c => c.group && removed.has(c.group) ? { ...c, ...detach(c.group) } : c),
    } : {}),
  };
}

/** Parse the small subset of Clash proxy-groups that the UI can represent. */
export function parseImportedPolicyGroups(input: string, sourceId: string): PolicyGroup[] {
  const section = input.split(/^proxy-groups:\s*$/m)[1]?.split(/^(?:rules|dns|script|proxies):\s*$/m)[0] ?? '';
  const blocks = section.split(/(?=^\s*-\s*name:\s*)/m).filter(block => block.trim());
  return blocks.map((block, index) => {
    const name = /^\s*-\s*name:\s*([^\n]+?)\s*$/m.exec(block)?.[1]?.trim() ?? '';
    const type = /^\s*type:\s*([^\n]+?)\s*$/m.exec(block)?.[1]?.trim().toLowerCase() ?? 'select';
    const members = [...block.matchAll(/^\s*-\s*([^\n]+?)\s*$/gm)]
      .map(match => match[1].trim())
      .filter(member => !member.startsWith('name:') && !['DIRECT', 'REJECT', 'PASS', 'COMPATIBLE'].includes(member));
    const uniqueMembers = [...new Set(members)];
    if (!name || !uniqueMembers.length) return null;
    return {
      id: `g-${sourceId}-${index}`,
      name,
      type: ['url-test', 'load-balance', 'smart'].includes(type) ? 'auto' : 'fallback',
      members: uniqueMembers,
      manualMember: null,
      failClosed: false,
      sourceSubscription: sourceId,
    } as PolicyGroup;
  }).filter((group): group is PolicyGroup => group !== null);
}

/** Whole-table check, same messages as the backend ("第 N 条规则：…"). */
export function validateRouting(r: Routing): string | null {
  const en = getLocale() === 'en';
  if (r.rules.length > MAX_RULES) return en ? `Up to ${MAX_RULES} rules allowed` : `规则最多 ${MAX_RULES} 条`;
  const groups = r.groups ?? [];
  if (groups.length > 32) return en ? 'Up to 32 policy groups allowed' : '策略组最多 32 个';
  const ids = new Set<string>();
  for (const [i, g] of groups.entries()) {
    if (!/^[A-Za-z0-9_-]{1,48}$/.test(g.id)) return en ? `Policy group #${i + 1}: invalid ID` : `第 ${i + 1} 个策略组：id 无效`;
    if (ids.has(g.id)) return en ? `Policy group #${i + 1}: duplicate ID` : `第 ${i + 1} 个策略组：id 重复`;
    ids.add(g.id);
    if (!g.name.trim() || [...g.name.trim()].length > 40) return en ? `Policy group #${i + 1}: name must be 1–40 characters` : `第 ${i + 1} 个策略组：名称需为 1–40 个字`;
    if (!g.members.length || g.members.length > 100) return en ? `Policy group "${g.name}": select 1–100 lines` : `策略组 ${g.name}：需选择 1–100 条线路`;
    if (new Set(g.members.map(m => m.trim())).size !== g.members.length || g.members.some(m => !m.trim())) return en ? `Policy group "${g.name}": empty or duplicate members` : `策略组 ${g.name}：成员为空或重复`;
    const pin = g.manualMember?.trim();
    if (pin && g.type === 'auto') return en ? `Policy group "${g.name}" cannot pin a line in Fastest mode` : `策略组 ${g.name}：自动组不能固定成员`;
    if (pin && ([...pin].length > 256 || (!g.failClosed && !g.members.some(m => m.trim() === pin)))) return en ? `Policy group "${g.name}": pinned member is not in this group` : `策略组 ${g.name}：固定成员不在组内`;
  }
  const seen: UserRule[] = [];
  for (const [i, x] of r.rules.entries()) {
    const n = normalizeValue(x.kind, x.action, x.value);
    if ('error' in n) return en ? `Rule #${i + 1}: ${n.error}` : `第 ${i + 1} 条规则：${n.error}`;
    if (x.group) {
      if (x.action !== 'proxy') return en ? `Rule #${i + 1}: only "Proxy" rules can use a policy group` : `第 ${i + 1} 条规则：只有「走代理」规则可以选择策略组`;
      if (!ids.has(x.group)) return en ? `Rule #${i + 1}: policy group does not exist` : `第 ${i + 1} 条规则：策略组不存在`;
    }
    if (seen.some(s => s.id === x.id)) return en ? `Rule #${i + 1}: duplicate ID` : `第 ${i + 1} 条规则：id 重复`;
    if (seen.some(s => s.kind === x.kind && s.value.toLowerCase() === n.value.toLowerCase())) return en ? `Rule #${i + 1}: duplicates an earlier rule` : `第 ${i + 1} 条规则：和前面的规则重复`;
    seen.push({ ...x, value: n.value });
  }
  const known = new Set(['ads', 'netflix', 'youtube', 'disney', 'ai', 'telegram', 'apple', 'microsoft', 'games']);
  const seenSets = new Set<string>();
  for (const [i, c] of (r.ruleSets ?? []).entries()) {
    if (!known.has(c.id)) return en ? 'Category #' + (i + 1) + ': unknown category' : '第 ' + (i + 1) + ' 个分类规则集：未知分类';
    if (seenSets.has(c.id)) return en ? 'Category #' + (i + 1) + ': duplicate category' : '第 ' + (i + 1) + ' 个分类规则集：分类重复';
    seenSets.add(c.id);
    if (c.group) {
      if (c.action !== 'proxy') return en ? 'Category ' + c.id + ': only Proxy can use a policy group' : '分类规则集 ' + c.id + '：只有「走代理」可以选择策略组';
      if (!ids.has(c.group)) return en ? 'Category ' + c.id + ': policy group does not exist' : '分类规则集 ' + c.id + '：策略组不存在';
    }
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
  if (getLocale() === 'en') {
    return `${r.cnDirect ? 'China Direct' : 'Global Proxy'} · ${on ? `${on} custom rule${on === 1 ? '' : 's'}` : 'No custom rules'}`;
  }
  return `${r.cnDirect ? '国内直连' : '全局代理'} · ${on ? `${on} 条自定义规则` : '没有自定义规则'}`;
}
