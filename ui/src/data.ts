// UI view models. In the app they are derived from the backend AppState (see store.tsx);
// there are no built-in nodes, tokens or addresses here. Mock data lives in backend/mock.ts.
import type { UiNode } from './backend/types.ts';
import { trBackendText, type Locale } from './i18n/index.ts';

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

/** 入口选线、测速使用同一个可用性判断。出口选择只看线路本身是否可用。 */
export function lineChoices(lines: readonly UiNode[], locale: Locale) {
  const nodes: Node[] = [];
  const extNodes: ExtNode[] = [];
  const exitNodes: UiNode[] = [];
  for (const line of lines) {
    const reason = line.skipped ? line.skipReason : line.entryExcluded ? '这条线路不在当前链式代理的入口范围内' : null;
    const entry = {
      ...line, sourceId: line.sourceId ?? line.src, exit: '—',
      skipped: line.skipped || line.entryExcluded,
      skipReason: reason ? trBackendText(reason, locale) : null,
    };
    if (line.src === 'own') nodes.push(entry);
    else {
      extNodes.push(entry);
      if (!line.skipped) exitNodes.push(line);
    }
  }
  return { nodes, extNodes, exitNodes };
}

/** own node groups in display order (known groups first, then any others present) */
export const grp = (g: string) => { const i = GROUPS.indexOf(g); return i < 0 ? GROUPS.length : i; };
