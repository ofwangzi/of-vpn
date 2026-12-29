import type { ManualNode, ManualNodeKind, ManualWireguardPeer, ManualTls, ManualTransport, ManualVlessSecurity } from '../backend/types';
import type { DictKey } from '../i18n';

export type ManualProtocol = ManualNodeKind['protocol'];
export type TransportType = ManualTransport['type'];
export type VlessSecType = ManualVlessSecurity['type'];

export const MANUAL_PROTOCOLS: { value: ManualProtocol; label: string }[] = [
  { value: 'vless', label: 'VLESS' },
  { value: 'vmess', label: 'VMess' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'shadowsocks', label: 'Shadowsocks' },
  { value: 'hysteria2', label: 'Hysteria2' },
  { value: 'tuic', label: 'TUIC' },
  { value: 'anytls', label: 'AnyTLS' },
  { value: 'wireguard', label: 'WireGuard' },
];

export const SS_METHODS = [
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
  'aes-128-gcm',
  'aes-192-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305',
] as const;

export const VMESS_CIPHERS = ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'aes-128-ctr', 'none', 'zero'] as const;
export const TUIC_CONGESTION = ['bbr', 'cubic', 'new_reno'] as const;
export const TUIC_UDP_MODES = ['native', 'quic'] as const;

export interface ManualNodeForm {
  protocol: ManualProtocol;
  name: string;
  server: string;
  port: string;
  uuid: string;
  password: string;
  method: string;
  cipher: string;
  alterId: string;
  flow: string;
  vlessSecurity: VlessSecType;
  tlsEnabled: boolean;
  sni: string;
  fingerprint: string;
  alpn: string;
  insecure: boolean;
  realityPublicKey: string;
  realityShortId: string;
  transport: TransportType;
  wsPath: string;
  wsHost: string;
  grpcService: string;
  obfsPassword: string;
  serverPorts: string;
  hopInterval: string;
  tuicCc: string;
  tuicUdp: string;
  // Preserved advanced fields when editing existing nodes
  hy2CertSha256: string | null;
  hy2PubKeySha256: string | null;
  hy2UpMbps: number | null;
  hy2DownMbps: number | null;
  wsMaxEarlyData: number | null;
  anytlsIdleCheck: string | null;
  anytlsIdleTimeout: string | null;
  anytlsMinIdle: number | null;
  // WireGuard
  wgPrivateKey: string;
  wgPublicKey: string;
  wgPreSharedKey: string;
  wgLocalAddress: string;
  wgMtu: string;
  wgReserved: string;
  wgAllowedIps: string;
  wgKeepalive: string;
  /** Peers beyond the first (Clash multi-peer), preserved while editing. */
  wgExtraPeers: ManualWireguardPeer[];
}

export function emptyManualForm(protocol: ManualProtocol = 'vless'): ManualNodeForm {
  return {
    protocol,
    name: '',
    server: '',
    port: protocol === 'shadowsocks' ? '8388' : '443',
    uuid: '',
    password: '',
    method: 'aes-256-gcm',
    cipher: 'auto',
    alterId: '0',
    flow: '',
    vlessSecurity: 'tls',
    tlsEnabled: true,
    sni: '',
    fingerprint: 'chrome',
    alpn: '',
    insecure: false,
    realityPublicKey: '',
    realityShortId: '',
    transport: 'tcp',
    wsPath: '/',
    wsHost: '',
    grpcService: '',
    obfsPassword: '',
    serverPorts: '',
    hopInterval: '',
    tuicCc: 'bbr',
    tuicUdp: 'native',
    hy2CertSha256: null,
    hy2PubKeySha256: null,
    hy2UpMbps: null,
    hy2DownMbps: null,
    wsMaxEarlyData: null,
    anytlsIdleCheck: null,
    anytlsIdleTimeout: null,
    anytlsMinIdle: null,
    wgPrivateKey: '',
    wgPublicKey: '',
    wgPreSharedKey: '',
    wgLocalAddress: '',
    wgMtu: '',
    wgReserved: '',
    wgAllowedIps: '',
    wgKeepalive: '',
    wgExtraPeers: [],
  };
}

/** A protocol change must not carry over a password, a TLS exception, or hidden peers.
 * Keep the original draft available if the user switches back before saving. */
export function switchManualProtocol(
  current: ManualNodeForm,
  protocol: ManualProtocol,
  drafts: Partial<Record<ManualProtocol, ManualNodeForm>>,
): ManualNodeForm {
  drafts[current.protocol] = current;
  const next = drafts[protocol] ?? emptyManualForm(protocol);
  return { ...next, name: current.name, server: current.server, port: current.port };
}

function splitCsv(raw: string): string[] {
  return raw.split(',').map(s => s.trim()).filter(Boolean);
}

function optStr(raw: string): string | null {
  const s = raw.trim();
  return s ? s : null;
}

function buildTls(f: ManualNodeForm): ManualTls {
  return {
    sni: optStr(f.sni),
    fingerprint: optStr(f.fingerprint),
    alpn: splitCsv(f.alpn),
    insecure: f.insecure,
  };
}

function buildTransport(f: ManualNodeForm): ManualTransport {
  switch (f.transport) {
    case 'tcp': return { type: 'tcp' };
    case 'ws': return { type: 'ws', path: f.wsPath.trim() || '/', host: optStr(f.wsHost), max_early_data: f.wsMaxEarlyData };
    case 'httpupgrade': return { type: 'httpupgrade', path: f.wsPath.trim() || '/', host: optStr(f.wsHost) };
    case 'grpc': return { type: 'grpc', service_name: f.grpcService.trim() };
  }
}

function fillTransport(f: ManualNodeForm, tr: ManualTransport) {
  f.transport = tr.type;
  if (tr.type === 'ws') {
    f.wsPath = tr.path || '/';
    f.wsHost = tr.host ?? '';
    f.wsMaxEarlyData = tr.max_early_data ?? null;
  } else if (tr.type === 'httpupgrade') {
    f.wsPath = tr.path || '/';
    f.wsHost = tr.host ?? '';
  } else if (tr.type === 'grpc') {
    f.grpcService = tr.service_name ?? '';
  }
}

function fillTls(f: ManualNodeForm, tls: ManualTls) {
  f.sni = tls.sni ?? '';
  f.fingerprint = tls.fingerprint ?? '';
  f.alpn = (tls.alpn ?? []).join(', ');
  f.insecure = !!tls.insecure;
}

export function nodeToForm(node: ManualNode): ManualNodeForm {
  const f = emptyManualForm(node.kind.protocol);
  f.name = node.name;
  f.server = node.server;
  f.port = String(node.port);
  const k = node.kind;
  switch (k.protocol) {
    case 'vless':
      f.uuid = k.uuid;
      f.flow = k.flow ?? '';
      f.vlessSecurity = k.security.type;
      if (k.security.type === 'tls') {
        fillTls(f, { sni: k.security.sni, fingerprint: k.security.fingerprint, alpn: k.security.alpn, insecure: k.security.insecure });
      } else if (k.security.type === 'reality') {
        f.sni = k.security.sni;
        f.realityPublicKey = k.security.public_key;
        f.realityShortId = k.security.short_id;
        f.fingerprint = k.security.fingerprint;
      }
      fillTransport(f, k.transport);
      break;
    case 'vmess':
      f.uuid = k.uuid;
      f.alterId = String(k.alter_id ?? 0);
      f.cipher = k.cipher || 'auto';
      f.tlsEnabled = k.tls !== null;
      if (k.tls) fillTls(f, k.tls);
      fillTransport(f, k.transport);
      break;
    case 'trojan':
      f.password = k.password;
      fillTls(f, k.tls);
      fillTransport(f, k.transport);
      break;
    case 'shadowsocks':
      f.method = k.method;
      f.password = k.password;
      break;
    case 'hysteria2':
      f.password = k.password;
      f.sni = k.sni ?? '';
      f.obfsPassword = k.obfs_password ?? '';
      f.insecure = !!k.insecure;
      f.serverPorts = (k.server_ports ?? []).join(', ');
      f.hopInterval = k.hop_interval ?? '';
      f.hy2CertSha256 = k.certificate_sha256 ?? null;
      f.hy2PubKeySha256 = k.public_key_sha256 ?? null;
      f.hy2UpMbps = k.default_up_mbps ?? null;
      f.hy2DownMbps = k.default_down_mbps ?? null;
      break;
    case 'tuic':
      f.uuid = k.uuid;
      f.password = k.password;
      f.tuicCc = k.congestion_control ?? '';
      f.tuicUdp = k.udp_relay_mode ?? '';
      fillTls(f, k.tls);
      break;
    case 'anytls':
      f.password = k.password;
      fillTls(f, k.tls);
      f.anytlsIdleCheck = k.idle_session_check_interval ?? null;
      f.anytlsIdleTimeout = k.idle_session_timeout ?? null;
      f.anytlsMinIdle = k.min_idle_session ?? null;
      break;
    case 'wireguard': {
      const [first, ...rest] = k.peers ?? [];
      f.wgPrivateKey = k.private_key;
      f.wgLocalAddress = (k.local_address ?? []).join(', ');
      f.wgMtu = k.mtu ? String(k.mtu) : '';
      f.wgPublicKey = first?.public_key ?? '';
      f.wgPreSharedKey = first?.pre_shared_key ?? '';
      f.wgReserved = first?.reserved ? first.reserved.join(', ') : '';
      f.wgAllowedIps = (first?.allowed_ips ?? []).join(', ');
      f.wgKeepalive = first?.persistent_keepalive ? String(first.persistent_keepalive) : '';
      f.wgExtraPeers = rest;
      break;
    }
  }
  return f;
}

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

export function validateManualForm(f: ManualNodeForm): DictKey | null {
  const name = f.name.trim();
  if (!name || name === '.' || name === '..' || [...name].length > 64 || /\p{Cc}/u.test(name)) return 'manual.errName';
  const server = f.server.trim();
  if (!server || new TextEncoder().encode(server).length > 253 || /[\s/\\@?#%\p{Cc}]/u.test(server)) return 'manual.errServer';
  if (/[[\]:]/.test(server) && isIp(unbracketIp(server)) !== 6) return 'manual.errServer';
  const port = Number(f.port.trim());
  if (!/^\d+$/.test(f.port.trim()) || port < 1 || port > 65535) return 'manual.errPort';
  if (f.protocol === 'vmess' && f.alterId.trim() &&
      (!/^\d+$/.test(f.alterId.trim()) || Number(f.alterId.trim()) > 4294967295)) return 'manual.alterId';

  if (f.protocol === 'vless' || f.protocol === 'vmess' || f.protocol === 'tuic') {
    if (!UUID_RE.test(f.uuid.trim())) return 'manual.errUuid';
  }
  if (f.protocol === 'trojan' || f.protocol === 'shadowsocks' || f.protocol === 'hysteria2' || f.protocol === 'tuic' || f.protocol === 'anytls') {
    if (!f.password) return 'manual.errPassword';
  }
  if (f.protocol === 'wireguard') {
    if (!isWgKey(f.wgPrivateKey)) return 'manual.errWgPrivateKey';
    if (!isWgKey(f.wgPublicKey)) return 'manual.errWgPublicKey';
    if (f.wgPreSharedKey.trim() && !isWgKey(f.wgPreSharedKey)) return 'manual.errWgPreSharedKey';
    const addrs = f.wgLocalAddress.split(',');
    if (addrs.length > 8 || !addrs.every(isWgAddress)) return 'manual.errWgAddress';
    const ips = addrs.map(a => {
      const ip = unbracketIp(a.trim().split('/')[0]!);
      return ip.includes(':') ? new URL(`http://[${ip}]/`).hostname : ip;
    });
    if (ips.includes('255.255.255.255') || new Set(ips).size !== ips.length) return 'manual.errWgAddress';
    // A blank field means default routes. Never turn a malformed list into that default.
    const allowed = f.wgAllowedIps.trim() ? f.wgAllowedIps.split(',') : [];
    if (allowed.length > 64 || !allowed.every(isWgAddress)) return 'manual.errWgAllowedIps';
    if (f.wgMtu.trim()) {
      const m = Number(f.wgMtu.trim());
      if (!/^\d+$/.test(f.wgMtu.trim()) || m < 576 || m > 65535) return 'manual.errWgMtu';
    }
    if (f.wgReserved.trim() && !parseWgReserved(f.wgReserved)) return 'manual.errWgReserved';
    if (f.wgKeepalive.trim()) {
      const k = Number(f.wgKeepalive.trim());
      if (!/^\d+$/.test(f.wgKeepalive.trim()) || k > 65535) return 'manual.errWgKeepalive';
    }
  }
  if (f.protocol === 'vless' && f.vlessSecurity === 'reality') {
    if (!f.sni.trim()) return 'manual.errRealitySni';
    if (!f.realityPublicKey.trim()) return 'manual.errRealityPubKey';
  }
  return null;
}

export function formToNode(f: ManualNodeForm): ManualNode {
  const name = f.name.trim();
  const server = unbracketIp(f.server.trim());
  const port = Number(f.port.trim());
  let kind: ManualNodeKind;
  switch (f.protocol) {
    case 'vless': {
      let security: ManualVlessSecurity;
      if (f.vlessSecurity === 'none') {
        security = { type: 'none' };
      } else if (f.vlessSecurity === 'reality') {
        security = {
          type: 'reality',
          sni: f.sni.trim(),
          public_key: f.realityPublicKey.trim(),
          short_id: f.realityShortId.trim(),
          fingerprint: f.fingerprint.trim() || 'chrome',
        };
      } else {
        const t = buildTls(f);
        security = { type: 'tls', sni: t.sni, fingerprint: t.fingerprint, alpn: t.alpn, insecure: t.insecure };
      }
      kind = {
        protocol: 'vless',
        uuid: f.uuid.trim(),
        flow: optStr(f.flow),
        security,
        transport: buildTransport(f),
      };
      break;
    }
    case 'vmess': {
      const aid = Number(f.alterId.trim() || '0');
      kind = {
        protocol: 'vmess',
        uuid: f.uuid.trim(),
        alter_id: Number.isInteger(aid) && aid >= 0 ? aid : 0,
        cipher: f.cipher || 'auto',
        tls: f.tlsEnabled ? buildTls(f) : null,
        transport: buildTransport(f),
      };
      break;
    }
    case 'trojan':
      kind = { protocol: 'trojan', password: f.password, tls: buildTls(f), transport: buildTransport(f) };
      break;
    case 'shadowsocks':
      kind = { protocol: 'shadowsocks', method: f.method, password: f.password };
      break;
    case 'hysteria2':
      kind = {
        protocol: 'hysteria2',
        password: f.password,
        sni: optStr(f.sni),
        certificate_sha256: f.hy2CertSha256,
        public_key_sha256: f.hy2PubKeySha256,
        obfs_password: f.obfsPassword || null,
        insecure: f.insecure,
        default_up_mbps: f.hy2UpMbps,
        default_down_mbps: f.hy2DownMbps,
        server_ports: splitCsv(f.serverPorts),
        hop_interval: optStr(f.hopInterval),
      };
      break;
    case 'tuic':
      kind = {
        protocol: 'tuic',
        uuid: f.uuid.trim(),
        password: f.password,
        congestion_control: optStr(f.tuicCc),
        udp_relay_mode: optStr(f.tuicUdp),
        tls: buildTls(f),
      };
      break;
    case 'wireguard': {
      const reserved = f.wgReserved.trim() ? parseWgReserved(f.wgReserved) : null;
      const first: ManualWireguardPeer = {
        server,
        port,
        public_key: normalizeWgKey(f.wgPublicKey),
        pre_shared_key: f.wgPreSharedKey.trim() ? normalizeWgKey(f.wgPreSharedKey) : null,
        allowed_ips: splitCsv(f.wgAllowedIps).map(normalizeWgAddress),
        reserved,
        persistent_keepalive: Number(f.wgKeepalive.trim()) || null,
      };
      kind = {
        protocol: 'wireguard',
        private_key: normalizeWgKey(f.wgPrivateKey),
        local_address: splitCsv(f.wgLocalAddress).map(normalizeWgAddress),
        mtu: f.wgMtu.trim() ? Number(f.wgMtu.trim()) : null,
        peers: [first, ...f.wgExtraPeers],
      };
      break;
    }
    case 'anytls':
      kind = {
        protocol: 'anytls',
        password: f.password,
        tls: buildTls(f),
        idle_session_check_interval: f.anytlsIdleCheck,
        idle_session_timeout: f.anytlsIdleTimeout,
        min_idle_session: f.anytlsMinIdle,
      };
      break;
  }
  return { name, server, port, kind, source: 'manual' };
}

export function isWgKey(raw: string): boolean {
  // 32 bytes have 43 base64 digits and one optional padding character.
  // Match Rust's strict decoder, including the final unused bits.
  const t = raw.trim();
  if (!/^(?:[A-Za-z0-9+/]{43}|[A-Za-z0-9_-]{43})=?$/.test(t)) return false;
  const padded = normalizeWgKey(t);
  return btoa(atob(padded)) === padded;
}

export function normalizeWgKey(raw: string): string {
  const t = raw.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  return t + '='.repeat((4 - (t.length % 4)) % 4);
}

function isIp(s: string): 4 | 6 | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split('.').every(x => Number(x) <= 255 && !/^0\d/.test(x)) ? 4 : null;
  if (s.includes(':') && /^[0-9a-fA-F:.]+$/.test(s)) {
    try {
      // URL parsing validates IPv6 literals.
      return new URL(`http://[${s}]/`).hostname.startsWith('[') ? 6 : null;
    } catch {
      return null;
    }
  }
  return null;
}

function unbracketIp(ip: string): string {
  return ip.startsWith('[') && ip.endsWith(']') && ip.includes(':') ? ip.slice(1, -1) : ip;
}

export function isWgAddress(raw: string): boolean {
  const t = raw.trim();
  const [ip, prefix, extra] = t.split('/');
  if (extra !== undefined) return false;
  const fam = isIp(unbracketIp(ip ?? ''));
  if (!fam) return false;
  if (prefix === undefined) return true;
  if (!/^\d{1,3}$/.test(prefix)) return false;
  return Number(prefix) <= (fam === 4 ? 32 : 128);
}

export function normalizeWgAddress(raw: string): string {
  const [address, prefix] = raw.trim().split('/');
  const ip = unbracketIp(address ?? '');
  return `${ip}/${prefix ?? (isIp(ip) === 6 ? 128 : 32)}`;
}

export function parseWgReserved(raw: string): [number, number, number] | null {
  const t = raw.trim();
  const parts = (t.startsWith('[') && t.endsWith(']') ? t.slice(1, -1) : t).split(',').map(x => x.trim());
  if (parts.length !== 3) return null;
  const nums = parts.map(x => (/^\d{1,3}$/.test(x) ? Number(x) : NaN));
  if (nums.some(n => !Number.isInteger(n) || n > 255)) return null;
  return [nums[0]!, nums[1]!, nums[2]!];
}
