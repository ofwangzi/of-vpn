import type { ManualNode, ManualNodeKind, ManualTls, ManualTransport, ManualVlessSecurity } from '../backend/types';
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
  };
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
      f.tuicCc = k.congestion_control ?? 'bbr';
      f.tuicUdp = k.udp_relay_mode ?? 'native';
      fillTls(f, k.tls);
      break;
    case 'anytls':
      f.password = k.password;
      fillTls(f, k.tls);
      f.anytlsIdleCheck = k.idle_session_check_interval ?? null;
      f.anytlsIdleTimeout = k.idle_session_timeout ?? null;
      f.anytlsMinIdle = k.min_idle_session ?? null;
      break;
  }
  return f;
}

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

export function validateManualForm(f: ManualNodeForm): DictKey | null {
  const name = f.name.trim();
  if (!name || [...name].length > 64) return 'manual.errName';
  const server = f.server.trim();
  if (!server || server.length > 253 || /\s/.test(server)) return 'manual.errServer';
  const port = Number(f.port.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'manual.errPort';

  if (f.protocol === 'vless' || f.protocol === 'vmess' || f.protocol === 'tuic') {
    if (!UUID_RE.test(f.uuid.trim())) return 'manual.errUuid';
  }
  if (f.protocol === 'trojan' || f.protocol === 'shadowsocks' || f.protocol === 'hysteria2' || f.protocol === 'tuic' || f.protocol === 'anytls') {
    if (!f.password) return 'manual.errPassword';
  }
  if (f.protocol === 'vless' && f.vlessSecurity === 'reality') {
    if (!f.sni.trim()) return 'manual.errRealitySni';
    if (!f.realityPublicKey.trim()) return 'manual.errRealityPubKey';
  }
  return null;
}

export function formToNode(f: ManualNodeForm): ManualNode {
  const name = f.name.trim();
  const server = f.server.trim().replace(/^\[|\]$/g, '');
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
        obfs_password: optStr(f.obfsPassword),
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
