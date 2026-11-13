// Mirrors crates/ofvpn-client/src/ctl.rs (serde camelCase). Keep in sync.
export type Conn = 'off' | 'connecting' | 'on' | 'down';
export type TestState = 'idle' | 'running' | 'done' | 'error';

export interface UiNode {
  id: string; name: string; city: string; group: string; proto: string; ms: number | null;
  geo: [number, number]; src: string; insecure: boolean; skipped: boolean; skipReason: string | null;
}
export interface UserInfo { upload?: number | null; download?: number | null; total?: number | null; expire?: number | null }
export interface UiSource {
  id: string; name: string; own: boolean; format: string; masked: string | null; origin: 'url' | 'inline' | string;
  count: number; skipped: number; skippedLabels: string[]; updatedAt: number | null; userinfo: UserInfo | null;
  enabled: boolean; auto: boolean; allowInsecure: boolean; insecureCount: number; lastError: string | null;
}
export interface CfIp { ip: string; ms: number; mbps: number | null }
export interface IspSettings { enabled: boolean; protocol: 'socks' | 'http' | string; server: string; port: number; username: string }
export type UiStyle = 'win11' | 'classic';
/** P0-1 routing rules (settings.routing). Order = priority; first enabled match wins. */
export type RuleKind = 'domain' | 'domainSuffix' | 'domainKeyword' | 'ipCidr' | 'processName' | 'processPath';
export type RuleAction = 'direct' | 'proxy' | 'reject';
export interface UserRule { id: string; kind: RuleKind; value: string; action: RuleAction; enabled: boolean; note: string }
/** cnDirect = system rule 国内直连 (off = global mode). */
export interface Routing { cnDirect: boolean; rules: UserRule[] }
/** P0-2 takeover mode (settings.traffic). proxyPort: loopback mixed listener (127.0.0.1 only). */
export type TrafficMode = 'tun' | 'proxy' | 'both';
export interface TrafficSettings { mode: TrafficMode; proxyPort: number }
/** P0-2 DNS policy (settings.dns): preset ids only. */
export interface DnsSettings { remote: string; cn: string; fakeip: boolean; hijack: boolean }
export interface Settings { theme: 'system' | 'light' | 'dark'; uiStyle: UiStyle; syncSub: boolean; schedule: 'off' | 'daily' | 'weekly'; autostart: boolean;
  cfMode: string; cfNames: string[]; cfTestedAt: number | null; coreVersion: string; selected: string | null;
  routing: Routing; traffic: TrafficSettings; dns: DnsSettings }
export interface AppState {
  conn: Conn; since: number | null; selected: string | null; active: string | null; exitIp: string | null;
  nodes: UiNode[]; sources: UiSource[]; test: TestState; tested: string[];
  cfIps: CfIp[]; prevCfIps: CfIp[]; cfTestedAt: number | null;
  settings: Settings; isp: IspSettings; ispHasPassword: boolean; hasUploadKey: boolean;
  service: 'ok' | 'missing' | 'unknown' | string; protectionLost: boolean; coreVersion: string; pinnedCoreVersion: string; appVersion: string;
  /** takeover of the running core; null while off */
  appliedMode: TrafficMode | null; proxyDrift: boolean; serviceRepair: 'idle' | 'running';
}
export interface Preview { format: '订阅地址' | 'Clash YAML' | '分享链接' | '无法识别' | string; ok: number; protos: [string, number][];
  skipped: string[]; insecure: number; ignored: string[]; error: string | null; errorCode?: string | null; suggestedName: string | null }
export interface ClipOffer { kind: 'url' | 'links' | 'clash'; hint: string }
export interface ToastMsg { title: string; description?: string; tone: 'ok' | 'warn' | 'bad' }
export interface Hour { h: number; up: number; down: number; latSum: number; latN: number }
export interface Failover { at: number; from: string; to: string; why: string }
export interface Stats { hours: Hour[]; groupSecs: Record<string, number>; failover: Failover[] }

export interface Chrome { backdrop: 'mica' | 'solid'; accentLight: string; accentDark: string }
export interface Events {
  state: AppState; toast: ToastMsg; traffic: { up: number; down: number }; visibility: boolean;
  chrome: Chrome; 'snap-hover': boolean; maximized: boolean;
}

export interface Api {
  readonly kind: 'tauri' | 'mock';
  getState(): Promise<AppState>;
  getStats(): Promise<Stats>;
  previewImport(input: string, own: boolean): Promise<Preview>;
  importSource(input: string, own: boolean, name?: string): Promise<Preview>;
  refreshSources(id?: string): Promise<void>;
  removeSource(id: string): Promise<void>;
  setSource(id: string, patch: Partial<{ name: string; enabled: boolean; auto: boolean; allowInsecure: boolean }>): Promise<void>;
  revealOwn(): Promise<string>;
  copySourceUrl(id: string): Promise<void>;
  clearSubscription(): Promise<void>;
  selectNode(id: string | null): Promise<void>;
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  runTest(): Promise<void>;
  setSettings(patch: Partial<Settings>): Promise<void>;
  saveIsp(isp: IspSettings, password?: string | null): Promise<void>;
  saveUploadKey(key: string | null): Promise<void>;
  resetConfig(): Promise<void>;
  clearLocalData(): Promise<void>;
  clipboardCheck(): Promise<ClipOffer | null>;
  clipboardTake(): Promise<string | null>;
  clipboardDismiss(): Promise<void>;
  openMain(): Promise<void>;
  hideWindow(): Promise<void>;
  quitApp(): Promise<void>;
  minimize(): Promise<void>;
  toggleMaximize(): Promise<void>;
  startDrag(): Promise<void>;
  getChrome(): Promise<Chrome>;
  /** 安装/修复核心服务 (UAC). Rejects with { code, msg } (SERVICE_INSTALL_DENIED / _FAILED). */
  repairService(): Promise<void>;
  /** 恢复系统代理 after another program changed it while connected. */
  restoreSystemProxy(): Promise<void>;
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
