import type { SubRefreshInterval } from '../backend';

export type { SubRefreshInterval };

export const SUB_REFRESH_OPTIONS: readonly SubRefreshInterval[] = ['3h', '6h', '12h', '24h', 'off'];
export const SUB_REFRESH_LABEL: Record<SubRefreshInterval, 'settings.subRefresh3h' | 'settings.subRefresh6h' | 'settings.subRefresh12h' | 'settings.subRefresh24h' | 'settings.subRefreshOff'> = {
  '3h': 'settings.subRefresh3h', '6h': 'settings.subRefresh6h', '12h': 'settings.subRefresh12h', '24h': 'settings.subRefresh24h', off: 'settings.subRefreshOff',
};

export function normalizeSubRefreshInterval(v: unknown): SubRefreshInterval {
  return SUB_REFRESH_OPTIONS.includes(v as SubRefreshInterval) ? (v as SubRefreshInterval) : '12h';
}
