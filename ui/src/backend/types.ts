// Mirrors crates/ofvpn-client/src/ctl.rs (serde camelCase). Keep in sync.
export type Conn = 'off' | 'connecting' | 'on' | 'down';
export type TestState = 'idle' | 'running' | 'done' | 'error';

export interface UiNode {
  id: string; name: string; city: string; group: string; proto: string; ms: number | null;
  delayTestFailed: boolean;
  /** optimized local copy: 1-based index + original line name + IP dialled */
  optimizedIndex?: number | null; optimizedBase?: string | null; optimizedIp?: string | null;
  /** 'google' = line works but the primary probe target is unreachable; 'line' = both probes failed */
  delayTestReason?: 'google' | 'line' | null;
  delayFallbackMs?: number | null;
  /** Hysteria2 Brutal bandwidth key (own Hysteria2 lines only) */
  hy2BandwidthKey?: string | null;
  geo: [number, number]; src: string; insecure: boolean; skipped: boolean; skipReason: string | null;
  /** 真实订阅源 id（多个自建 VPS 来源时用于精确筛选）；旧后端可能缺省 */
  sourceId?: string;
}
export interface UserInfo { upload?: number | null; download?: number | null; total?: number | null; expire?: number | null }
export interface UiSource {
  id: string; name: string; own: boolean; kind: 'self' | 'third' | string; format: string; masked: string | null; origin: 'url' | 'inline' | string;
  count: number; skipped: number; skippedLabels: string[]; updatedAt: number | null; userinfo: UserInfo | null;
  enabled: boolean; auto: boolean; allowInsecure: boolean; insecureCount: number; lastError: string | null;
}
export interface CfIp { ip: string; ms: number; mbps: number | null }
export type TrafficPurpose = 'core' | 'telemetry' | 'errorReporting' | 'infrastructure' | 'unknown';
export type TrafficConfidence = 'confirmed' | 'likely' | 'unknown';
/** 本地只读流量情报分类（mirrors ofvpn_core::intel::TrafficIntel）。 */
export interface TrafficIntel {
  vendor: string;
  purpose: TrafficPurpose;
  confidence: TrafficConfidence;
  mixedUse: boolean;
  basisCode: string;
  verifiedAt: string;
}
/** One live connection (mirrors ofvpn_client::ctl::UiConn). */
export interface UiConn {
  id: string; host: string; dest: string; network: string; kind: string;
  process: string; processPath: string; chain: string; rule: string;
  up: number; down: number; age: number;
  cageId?: string | null;
  intel?: TrafficIntel;
}
/** Tail of the service log (mirrors ofvpn_client::ctl::UiLog). The client cannot read
 *  core-data\service.log itself, so the service hands over the tail. */
export interface UiLog {
  /** oldest first */
  lines: string[];
  path: string;
  /** older lines exist that are not included */
  truncated: boolean;
}
/** 优选 IP, per line (mirrors ofvpn_client::ctl::UiCfLine). */
export interface UiProbe { name: string; ms: number | null }
export interface UiHealth { line: string; targets: UiProbe[] }
export interface UiGroupStatus { id: string; current: string | null; state: 'ok' | 'manual' | 'pending' | 'dead' | 'blocked' | string; pendingTo: string | null; fromIp: string | null; toIp: string | null }
export interface IpInfo { ip: string; country?: string | null; city?: string | null; asn?: number | null; organization?: string | null }
export interface UiCfLine {
  node: string; server: string; port: number;
  /** VLESS + TLS + WS/gRPC with a domain server — the only shape a 优选 IP can be swapped into */
  capable: boolean;
  /** ... and this run actually fronts it (cfMode) */
  active: boolean;
  /** why not; empty when active */
  reason: string;
  /** latency the line uses today (last test's number, else the live delay) */
  baseMs: number | null;
  /** rank-1 优选 IP it was compared against */
  bestIp: string | null;
  bestMs: number | null;
  /** when the comparison was measured (unix seconds) */
  at: number | null;
  /** the subscription name, or "自建 VPS" */
  sourceName: string;
  selfHosted: boolean;
}
export type IspExitKind = 'server' | 'node';
export type IspScope = 'own' | 'sources' | 'all';
export interface IspSettings {
  enabled: boolean;
  exitKind?: IspExitKind;
  exitNode?: string | null;
  scope?: IspScope;
  entrySources?: string[];
  entryGroup?: string | null;
  protocol: 'socks' | 'http' | string;
  server: string;
  port: number;
  username: string;
}
export type UiStyle = 'win11' | 'classic';
/** P0-1 routing rules (settings.routing). Order = priority; first enabled match wins. */
export type RuleKind = 'domain' | 'domainSuffix' | 'domainKeyword' | 'ipCidr' | 'processName' | 'processPath';
export type RuleAction = 'direct' | 'proxy' | 'reject';
export type GroupKind = 'auto' | 'fallback';
export interface PolicyGroup {
  id: string;
  name: string;
  type: GroupKind;
  members: string[];
  manualMember: string | null;
  failClosed?: boolean;
  sourceSubscription?: string;
}
export interface UserRule { id: string; kind: RuleKind; value: string; action: RuleAction; group?: string | null; enabled: boolean; note: string }
/** cnDirect = system rule 国内直连 (off = global mode). */
export type CuratedId = 'ads' | 'netflix' | 'youtube' | 'disney' | 'ai' | 'telegram' | 'apple' | 'microsoft' | 'games';
export interface CuratedRuleSet { id: CuratedId; enabled: boolean; action: RuleAction; group?: string | null }
export interface Routing { cnDirect: boolean; rules: UserRule[]; groups?: PolicyGroup[]; ruleSets?: CuratedRuleSet[] }
/** P0-2 takeover mode (settings.traffic). proxyPort: loopback mixed listener (127.0.0.1 only). */
export type TrafficMode = 'tun' | 'proxy' | 'both';
export type ConflictKind = 'defaultRouteTakeover' | 'fullTunnelCorpVpn' | 'systemProxyTakeover';
export interface ConflictInfo {
  kind: ConflictKind;
  program: string;
  adapter?: string | null;
  detail: string;
  message: string;
}
export interface DetectedCorpVpn {
  name: string;
  interface: string;
  subnets: string[];
  dnsServers: string[];
  dnsSuffixes: string[];
  endpointIps: string[];
}
export interface CorpVpnManualOverrides {
  extraCidrs: string[];
  extraDomains: string[];
}
export interface SplitTunnelSettings {
  interface: string;
  cidrs: string[];
  dnsServer?: string | null;
  dnsSuffixes: string[];
}
export interface TrafficSettings {
  mode: TrafficMode;
  proxyPort: number;
  allowLan: boolean;
  ipv6: boolean;
  preserveConnections?: boolean;
  splitTunnel?: SplitTunnelSettings | null;
  corpVpnManual?: CorpVpnManualOverrides;
}
/** P0-2 DNS policy (settings.dns): preset ids only. */
export interface DnsSettings { remote: string; cn: string; fakeip: boolean; hijack: boolean; realIpDomains?: string[] }
export interface Hy2Bandwidth { upMbps: number; downMbps: number }
/** 主题自动切换计划（theme === 'auto' 时生效） */
export interface ThemeSchedule { mode: 'custom' | 'sun'; darkStart: string; darkEnd: string; lat: number | null; lon: number | null; city: string | null }
export type ThemeMode = 'system' | 'light' | 'dark' | 'auto';
export type LanguageMode = 'system' | 'zh-CN' | 'en';
/** 严格出口笼（mirrors ofvpn_core::cage::Cage）。`egress`: `{ node: '<线路名>' }` 或 `"ispExit"`。 */
export interface Cage {
  id: string; preset: string | null; enabled: boolean;
  egress: { node: string } | 'ispExit';
  /** 钉定的唯一出口 IP；null = 还没钉（首次探活通过时自动钉定） */
  pinnedIp: string | null;
  /** 进程级绑定：只有跑在本笼 AppContainer 里的进程能连笼口；关掉就退回"同用户任意进程可达" */
  processBound: boolean;
}
/** 笼的运行期状态（mirrors ofvpn_client::ctl::UiCage）。 */
export interface UiCage {
  id: string; port: number | null;
  state: 'blocked' | 'open' | 'tripped' | 'unavailable' | string;
  reasonCode: string; exitIp: string | null; pinnedIp: string | null; egress: string | null; checkedAt: number | null;
  observedHosts?: number;
  unknownHosts?: number;
}
/** 笼内单条主机观测记录（mirrors ofvpn_client::ctl::UiObservedHost）。 */
export interface UiObservedHost {
  host: string;
  firstSeen: number;
  lastSeen: number;
  hits: number;
  upload: number;
  download: number;
  processes: string[];
  intel: TrafficIntel;
  acknowledged: boolean;
}
export interface CageSummary {
  total: number;
  core: number;
  telemetry: number;
  errorReporting: number;
  infrastructure: number;
  unknown: number;
  unackedUnknown: number;
}
export interface CageDiagItem {
  check: string;
  status: 'ok' | 'warn' | 'unverified' | 'unknown' | string;
  detailCode: string;
  params: Record<string, string>;
}
export interface PrivacyGuideItem {
  id: string;
  setting: string;
  purpose: TrafficPurpose;
  descCode: string;
  impactCode: string;
  envSnippet: string | null;
}
export interface CageTelemetryReport {
  cageId: string;
  preset: string | null;
  generatedAt: number;
  summary: CageSummary;
  hosts: UiObservedHost[];
  diagnostics: CageDiagItem[];
  privacyGuide: PrivacyGuideItem[];
  redactedReport: Record<string, unknown>;
}
export type AiServiceId = 'gemini' | 'chat_gpt' | 'claude' | 'cursor' | 'grok';
export type LineType = 'residential' | 'datacenter' | 'unknown';
export type AiGuardState =
  | 'off'
  | 'checking'
  | 'protected'
  | 'line_dropped'
  | 'disconnected_blocked'
  | 'conflict_blocked'
  | 'ip_changed';
export interface AiGuardConfig {
  enabled: boolean;
  pinned_node_id: string | null;
  pinned_egress_ip: string | null;
  block_telemetry: boolean;
  services: Record<AiServiceId, boolean>;
}
export interface AiGuardStatus {
  state: AiGuardState;
  enabled: boolean;
  pinned_node_id: string | null;
  pinned_node_name: string | null;
  pinned_line_type: LineType;
  pinned_egress_ip: string | null;
  observed_egress_ip: string | null;
  enabled_services: AiServiceId[];
  block_telemetry: boolean;
  reason: string | null;
  corp_vpn_conflict: string | null;
}
export interface AiGuardAlert {
  title: string;
  body: string;
}
export interface AiLineCandidate {
  id: string;
  name: string;
  lineType: LineType;
  uptime24hPct: number | null;
  jitterMs: number | null;
  currentLatencyMs: number | null;
  insufficientData: boolean;
  recommended: boolean;
  regionHint: string | null;
}
export interface LocaleTarget {
  regionLabel: string;
  windowsTzId: string;
  tzDisplay: string;
  localeTag: string;
  localeDisplay: string;
  browserLang: string;
  browserLangDisplay: string;
}
export interface LocalePreview {
  aligned: boolean;
  alignedRegion: string | null;
  currentTz: string;
  currentLocale: string;
  currentBrowserLang: string | null;
  target: LocaleTarget | null;
  canAlign: boolean;
  canRestore: boolean;
  warnings: string[];
}
export interface AlignResult {
  alignedRegion: string;
  target: LocaleTarget;
  modifiedBrowsers: string[];
  warnings: string[];
}
export interface RestoreResult {
  restoredTzId: string;
  restoredLocale: string;
  restoredBrowsers: string[];
  warnings: string[];
}

/** 启动器实际执行的命令与环境（mirrors ofvpn_client::ctl::Launched）。 */
export interface Launched { program: string; args: string[]; env: [string, string][]; port: number }
export interface Settings { hy2Bandwidth?: Record<string, Hy2Bandwidth | null>; theme: ThemeMode; themeSchedule?: ThemeSchedule; uiStyle: UiStyle; language?: LanguageMode; syncSub: boolean; schedule: 'off' | 'daily' | 'weekly'; autostart: boolean;
  autoConnectOnStart?: boolean; lastConnectedLine?: string | null;
  cfMode: string; cfNames: string[]; cfTestedAt: number | null; coreVersion: string; selected: string | null;
  routing: Routing; traffic: TrafficSettings; dns: DnsSettings; nodeDnsFallback?: 'ask' | 'allow' | 'never'; nodeTestFallback?: string; uploadBase?: string;
  autoCheckUpdate?: boolean; lastUpdateCheckAt?: number | null; skippedUpdateVersion?: string | null;
  /** 严格出口笼；空 = 不启用 */
  cages?: Cage[]; cagePorts?: Record<string, number>; cageProbePort?: number | null;
  /** AI 防泄露配置 */
  aiGuard?: AiGuardConfig;
  /** 线路页排序：'default' 订阅顺序 | 'latency' 延迟升序 */
  nodeSort?: 'default' | 'latency';
  /** 收藏（置顶）的线路 tag */
  favoriteNodes?: string[];
  /** 订阅自动刷新间隔：'3h' | '6h' | '12h'（默认）| '24h' | 'off' */
  subRefreshInterval?: SubRefreshInterval;
  /** 允许未加密的 HTTP 订阅链接（默认关闭） */
  allowHttpSubscriptions?: boolean;
  /** 全局快捷键，默认全部关闭 */
  hotkeys?: import('../screens/hotkeysModel').Hotkeys }
export type SubRefreshInterval = '3h' | '6h' | '12h' | '24h' | 'off';
/** 应用更新状态（对应 ofvpn_client::updater::UiUpdateState） */
export interface UiUpdateState {
  status: 'idle' | 'checking' | 'latest' | 'downloading' | 'ready' | 'error' | string;
  hasBadge: boolean;
  currentVersion: string;
  latestVersion: string | null;
  notes: string | null;
  pubDate: string | null;
  downloadedBytes: number;
  totalBytes: number;
  downloadedPath: string | null;
  lastCheckedAt: number | null;
  error: string | null;
  releaseUrl: string;
}
/** 配置方案: a named bundle of what is in effect — enabled subscriptions, line, rules, mode, DNS. */
export interface Profile {
  id: string; name: string; createdAt: number;
  /** ids of the sources enabled in this profile */
  sources: string[]; selected: string | null;
  routing: Routing; traffic: TrafficSettings; dns: DnsSettings;
}
/** 导出备份 (mirrors ofvpn_client::backup::ExportReport). `withSecrets`: the file holds the
 *  subscription URLs / upload key / ISP password (passphrase-encrypted when `encrypted` is true). */
export interface ExportReport { path: string; bytes: number; sources: number; profiles: number; withSecrets: boolean; encrypted?: boolean }
/** 恢复备份 (mirrors ofvpn_client::backup::ImportReport). `missingUrls`: sources that came back
 *  without a link and were left disabled. */
export interface ImportReport { sources: number; profiles: number; restoredSecrets: number; missingUrls: number }
export interface AppState {
  conn: Conn; since: number | null; selected: string | null; active: string | null; exitIp: string | null;
  nodes: UiNode[]; sources: UiSource[]; test: TestState; tested: string[];
  cfIps: CfIp[]; prevCfIps: CfIp[]; cfTestedAt: number | null;
  settings: Settings; isp: IspSettings; ispHasPassword: boolean; hasUploadKey: boolean;
  service: 'ok' | 'missing' | 'unknown' | string; protectionLost: boolean; coreVersion: string; pinnedCoreVersion: string; appVersion: string;
  /** saved 配置方案, oldest first */
  profiles: Profile[];
  /** the profile that is in effect (derived by matching); null = 已修改 */
  activeProfile: string | null;
  /** 优选 IP per line (own subscription only), most relevant first */
  cfLines: UiCfLine[];
  groupStatus: UiGroupStatus[];
  /** 严格出口笼的运行期状态 */
  cages: UiCage[];
  /** third-party lines that would qualify but are never optimized */
  /** a deep link waiting for the user to confirm it; never imported by itself */
  linkOffer: LinkOffer | null;
  /** foreign DoH unreachable, no pins: one-time consent to disclosed domestic node-name resolution */
  dnsFallbackOffer: DnsFallbackOffer | null;
  /** what the connect is doing right now (解析节点地址/启动内核/接管流量); '' unless connecting */
  connStage: string;
  /** speed-test progress of the current stage; null unless running */
  testProgress: { stage: string; done: number; total: number } | null;
  nodeTest: { pending: string[]; done: number; total: number } | null;
  /** takeover of the running core; null while off */
  appliedMode: TrafficMode | null; proxyDrift: boolean; serviceRepair: 'idle' | 'running';
  pendingReload?: boolean;
  /** 网络接管冲突检测结果 */
  conflict?: ConflictInfo | null;
  /** 自动检测到的分流模式企业 VPN 列表 */
  corpVpns?: DetectedCorpVpn[];
  /** AI 防泄露实时状态快照 */
  aiGuard?: AiGuardStatus;
  /** 应用更新状态 */
  update?: UiUpdateState;
}
export interface Preview { format: '订阅地址' | 'Clash YAML' | '分享链接' | '无法识别' | string; ok: number; protos: [string, number][];
  skipped: string[]; insecure: number; ignored: string[];
  migratableRules?: number; skippedRuleTypes?: [string, number][]; truncatedRules?: number;
  migratedRules?: number; dedupedRules?: number;
  error: string | null; errorCode?: string | null; suggestedName: string | null }
export interface ClipOffer { kind: 'url' | 'links' | 'clash'; hint: string }
/** A clash:// / ofvpn:// link waiting for confirmation (mirrors ofvpn_client::ctl::LinkOffer).
 *  Carries no token: `masked` is the URL with its secret part replaced. */
export interface LinkOffer { host: string; masked: string; name: string | null; own: boolean }
/** Mirrors ofvpn_client::ctl::DnsFallbackOffer: how many node names need the domestic fallback. */
export interface DnsFallbackOffer { hosts: number }
export interface ToastMsg { title: string; description?: string; tone: 'ok' | 'warn' | 'bad' }
export interface Hour { h: number; up: number; down: number; latSum: number; latN: number }
export interface Failover { at: number; from: string; to: string; why: string }
export interface Stats { hours: Hour[]; groupSecs: Record<string, number>; failover: Failover[] }

export interface Chrome { backdrop: 'mica' | 'solid'; accentLight: string; accentDark: string }
export interface Events {
  state: AppState; toast: ToastMsg; traffic: { up: number; down: number }; visibility: boolean;
  chrome: Chrome; 'snap-hover': boolean; maximized: boolean; 'tray-confirm-proxy-only': null; 'tray-open-settings': null;
  'hotkeys-status': import('../screens/hotkeysModel').HotkeyStatus[];
  'ai-guard-alert': AiGuardAlert;
}


export interface ManualTls {
  sni: string | null;
  fingerprint: string | null;
  alpn: string[];
  insecure: boolean;
}
export type ManualTransport =
  | { type: 'tcp' }
  | { type: 'ws'; path: string; host: string | null; max_early_data: number | null }
  | { type: 'grpc'; service_name: string }
  | { type: 'httpupgrade'; path: string; host: string | null };
export type ManualVlessSecurity =
  | { type: 'none' }
  | { type: 'tls'; sni: string | null; fingerprint: string | null; alpn: string[]; insecure: boolean }
  | { type: 'reality'; sni: string; public_key: string; short_id: string; fingerprint: string };
export type ManualNodeKind =
  | { protocol: 'vless'; uuid: string; flow: string | null; security: ManualVlessSecurity; transport: ManualTransport }
  | { protocol: 'vmess'; uuid: string; alter_id: number; cipher: string; tls: ManualTls | null; transport: ManualTransport }
  | { protocol: 'trojan'; password: string; tls: ManualTls; transport: ManualTransport }
  | { protocol: 'shadowsocks'; method: string; password: string }
  | {
      protocol: 'hysteria2';
      password: string;
      sni: string | null;
      certificate_sha256: string | null;
      public_key_sha256: string | null;
      obfs_password: string | null;
      insecure: boolean;
      default_up_mbps: number | null;
      default_down_mbps: number | null;
      server_ports: string[];
      hop_interval: string | null;
    }
  | { protocol: 'tuic'; uuid: string; password: string; congestion_control: string | null; udp_relay_mode: string | null; tls: ManualTls }
  | {
      protocol: 'anytls';
      password: string;
      tls: ManualTls;
      idle_session_check_interval: string | null;
      idle_session_timeout: string | null;
      min_idle_session: number | null;
    }
  | {
      protocol: 'wireguard';
      private_key: string;
      local_address: string[];
      mtu?: number | null;
      peers: ManualWireguardPeer[];
    };
export interface ManualWireguardPeer {
  server: string;
  port: number;
  public_key: string;
  pre_shared_key?: string | null;
  allowed_ips: string[];
  reserved?: [number, number, number] | null;
  persistent_keepalive?: number | null;
}
export interface ManualNode {
  name: string;
  server: string;
  port: number;
  kind: ManualNodeKind;
  source?: string;
}

export interface Api {
  readonly kind: 'tauri' | 'mock';
  getState(): Promise<AppState>;
  getStats(): Promise<Stats>;
  /** live connection list; rejects with NOT_CONNECTED while off */
  getConnections(): Promise<UiConn[]>;
  closeConnection(id: string): Promise<void>;
  closeAllConnections(): Promise<void>;
  /** tail of the service log; works whether or not the tunnel is up */
  getLogs(lines?: number): Promise<UiLog>;
  /** 客户端本地应用日志（已脱敏） */
  getAppLogs(lines?: number): Promise<UiLog>;
  /** 导出脱敏后的运行诊断报告并返回保存路径 */
  exportDiagnostics(): Promise<string>;
  previewImport(input: string, own: boolean, inlineOnly?: boolean): Promise<Preview>;
  importSource(input: string, own: boolean, name?: string, migrateRules?: boolean, inlineOnly?: boolean): Promise<Preview>;
  refreshSources(id?: string): Promise<void>;
  removeSource(id: string): Promise<void>;
  /** `url` / `body` replace the subscription's content in place (编辑订阅), keeping its id and switches. */
  setSource(id: string, patch: Partial<{ name: string; enabled: boolean; auto: boolean; allowInsecure: boolean; url: string; body: string }>): Promise<void>;
  addManualNode(link: string | null, node: ManualNode | null): Promise<string>;
  getManualNode(name: string): Promise<ManualNode>;
  updateManualNode(name: string, node: ManualNode): Promise<string>;
  deleteManualNode(name: string): Promise<void>;
  duplicateManualNode(name: string): Promise<string>;
  revealOwn(): Promise<string>;
  revealSource(id: string): Promise<string>;
  probeHealth(): Promise<UiHealth>;
  lookupIpInfo(ip: string): Promise<IpInfo>;
  selectGroupMember(id: string, member: string): Promise<void>;
  resumeGroupAuto(id: string): Promise<void>;
  confirmGroupSwitch(id: string, accept: boolean): Promise<void>;
  copySourceUrl(id: string): Promise<void>;
  clearSubscription(): Promise<void>;
  selectNode(id: string | null): Promise<void>;
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  applyPendingReload(): Promise<void>;
  runTest(): Promise<void>;
  testNodes(id?: string): Promise<void>;
  cancelTest(): Promise<void>;
  setSettings(patch: Omit<Partial<Settings>, 'traffic' | 'dns'> & {
    traffic?: Partial<TrafficSettings>;
    dns?: Partial<DnsSettings>;
  }): Promise<void>;
  getHotkeyStatus(retry?: boolean): Promise<import('../screens/hotkeysModel').HotkeyStatus[]>;
  setHotkeyRecording(recording: boolean): Promise<import('../screens/hotkeysModel').HotkeyStatus[]>;
  /** 在笼里启动浏览器：入口指向笼的 loopback 端口。只接受 Chrome / Edge。 */
  launchCaged(id: string, spec: { kind: 'browser'; browser: 'chrome' | 'edge'; url?: string }): Promise<Launched>;
  /** 读取单个笼的当次会话流量情报、未知连接发现与诚实诊断报告。 */
  getCageTelemetry(id: string): Promise<CageTelemetryReport>;
  /** 将指定笼内观测到的未知主机在本次会话中标为已知。 */
  ackCageHost(id: string, host: string): Promise<void>;
  /** 清空指定笼本次会话的内存观测记录。 */
  clearCageTelemetry(id: string): Promise<void>;
  /** 配置方案: snapshot the current setup; `id` overwrites that profile (更新) */
  saveProfile(name: string, id?: string | null): Promise<void>;
  applyProfile(id: string): Promise<void>;
  renameProfile(id: string, name: string): Promise<void>;
  deleteProfile(id: string): Promise<void>;
  /** 导出备份: the backend writes the file and returns where; secrets require a passphrase */
  exportBackup(withSecrets: boolean, passphrase?: string | null): Promise<ExportReport>;
  /** 恢复备份: replaces the whole setup with the file's; encrypted backups require a passphrase */
  importBackup(json: string, passphrase?: string | null): Promise<ImportReport>;
  saveIsp(isp: IspSettings, password?: string | null): Promise<void>;
  saveUploadKey(key: string | null): Promise<void>;
  resetConfig(): Promise<void>;
  clearLocalData(): Promise<void>;
  clipboardCheck(): Promise<ClipOffer | null>;
  clipboardTake(): Promise<string | null>;
  clipboardDismiss(): Promise<void>;
  /** 深链: "添加" on the prompt — fetches and saves the subscription */
  acceptLink(): Promise<Preview>;
  dismissLink(): Promise<void>;
  answerDnsFallback(allow: boolean, remember: boolean): Promise<void>;
  openMain(settings?: boolean): Promise<void>;
  hideWindow(): Promise<void>;
  quitApp(): Promise<void>;
  minimize(): Promise<void>;
  toggleMaximize(): Promise<void>;
  resizeWindow(width: number, height: number): Promise<void>;
  startDrag(): Promise<void>;
  getChrome(): Promise<Chrome>;
  /** 安装/修复核心服务 (UAC). Rejects with { code, msg } (SERVICE_INSTALL_DENIED / _FAILED). */
  repairService(): Promise<void>;
  /** 恢复系统代理 after another program changed it while connected. */
  restoreSystemProxy(): Promise<void>;
  /** 检查应用更新 */
  checkUpdate(): Promise<UiUpdateState>;
  /** 下载更新安装包 */
  downloadUpdate(): Promise<void>;
  /** 取消更新下载 */
  cancelUpdateDownload(): Promise<void>;
  /** 校验签名、断开连接并安装更新 */
  installUpdate(): Promise<void>;
  /** 组装脱敏摘要并打开 GitHub 反馈 Issue 页面 */
  openFeedbackIssue(category?: string, summary?: string): Promise<string>;
  /** 打开 GitHub 发行说明页面 */
  openReleasePage(): Promise<string>;
  /** 自动主题切换时同步原生窗口底色与标题栏明暗 */
  syncWindowTheme(mode: 'light' | 'dark'): Promise<void>;
  /** AI 防泄露（AI Guard）状态、配置、候选线路、重试、确认 IP 与时区地区对齐/还原 */
  aiGuardStatus(): Promise<AiGuardStatus>;
  aiGuardConfig(): Promise<AiGuardConfig>;
  aiGuardSetConfig(config: AiGuardConfig): Promise<AiGuardStatus>;
  aiGuardCandidates(): Promise<AiLineCandidate[]>;
  aiGuardRetry(): Promise<AiGuardStatus>;
  aiGuardConfirmIp(): Promise<AiGuardStatus>;
  aiGuardLocalePreview(): Promise<LocalePreview>;
  aiGuardAlignLocale(): Promise<AlignResult>;
  aiGuardRestoreLocale(): Promise<RestoreResult>;
  on<K extends keyof Events>(ev: K, cb: (x: Events[K]) => void): () => void;
}

/** mock-only demo hooks (DemoPanel / screenshot automation); `null` in production */
export interface Demo {
  samples: { yaml: string; links: string; url: string };
  setConn(c: Conn): void;
  ispFail(): void;
  toast(t: ToastMsg): void;
  traffic(up: number, down: number): void;
}
