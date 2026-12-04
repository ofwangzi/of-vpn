// UI view models. In the app they are derived from the backend AppState (see store.tsx);
// there are no built-in nodes, tokens or addresses here. Mock data lives in backend/mock.ts.
export type Group = string;
/** display order of our own node groups */
export const GROUPS: Group[] = ['CF WS', 'CF gRPC', 'Hysteria2', 'REALITY'];

export interface Node {
  id: string; name: string; city: string; proto: string; group: Group; ms: number | null; exit: string; geo: [number, number];
  delayTestFailed?: boolean; delayTestReason?: 'google' | 'line' | null; delayFallbackMs?: number | null; optimizedIndex?: number | null; optimizedBase?: string | null; optimizedIp?: string | null; skipped?: boolean; skipReason?: string | null;
  /** 真实订阅源 id */
  sourceId?: string;
}

export type SubFormat = '自建订阅' | 'Clash YAML' | '分享链接' | string;
export interface Source {
  id: string; name: string; own: boolean; kind: 'self' | 'third' | string; format: SubFormat;
  /** masked URL ("https://host/path/••••") or null for inline imports */
  url: string | null; origin: string;
  count: number; updated: string; traffic?: { used: number; total: number }; expire?: string;
  enabled: boolean; auto: boolean; allowInsecure: boolean; skipped?: string; insecureCount: number; lastError: string | null;
}
export interface ExtNode {
  id: string; name: string; src: string; city: string; proto: string; ms: number | null; exit: string; geo: [number, number];
  delayTestFailed?: boolean; delayTestReason?: 'google' | 'line' | null; delayFallbackMs?: number | null; optimizedIndex?: number | null; optimizedBase?: string | null; optimizedIp?: string | null; insecure?: boolean; skipped?: boolean; skipReason?: string | null;
  /** 真实订阅源 id */
  sourceId?: string;
}

/** own node groups in display order (known groups first, then any others present) */
export const grp = (g: string) => { const i = GROUPS.indexOf(g); return i < 0 ? GROUPS.length : i; };
export const groupsOf = (ns: { group: string }[]) => [...new Set(ns.map(n => n.group))].sort((a, b) => grp(a) - grp(b) || a.localeCompare(b));
