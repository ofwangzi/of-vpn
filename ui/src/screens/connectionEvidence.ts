import type { Cage, TrafficMode, UiCage } from '../backend/types';
import type { Observation } from './desktopObservation';

/** Neither a configured TUN nor the absence of a failure is a firewall acknowledgement. */
export function interruptionNotice(mode: TrafficMode | null, lost: boolean) {
  if (lost) return { title: 'banner.protLostTitle', description: 'banner.protLostDesc' } as const;
  if (mode === 'proxy') return { title: 'banner.downProxyTitle', description: 'banner.downProxyDesc' } as const;
  return { title: 'banner.blockUnconfirmedTitle', description: 'banner.blockUnconfirmedDesc' } as const;
}

export function mainCheckAvailable(mode: TrafficMode | null, drift: boolean) {
  return !drift && (mode === 'proxy' || mode === 'both');
}

/** Prefer the scope of a probe, not a blanket claim about application traffic. */
export function cageState(cage: Cage, rt: UiCage | undefined, connected: boolean) {
  if (!cage.enabled) return 'disabled';
  if (rt?.reasonCode === 'sealUnconfirmed') return 'unavailable';
  if (rt?.state === 'closing' || rt?.state === 'unavailable') return rt.state;
  if (!connected) return 'offline';
  if (!rt || rt.state === 'blocked') return 'blocked';
  if (rt.state === 'tripped') return 'tripped';
  if (rt.state === 'open' && rt.checkedAt && cage.pinnedIp && rt.exitIp === cage.pinnedIp && rt.pinnedIp === cage.pinnedIp) return 'open';
  return 'unavailable';
}

export function cageOverview(cages: Cage[], runtime: UiCage[], connected: boolean, observations?: Map<string, Observation> | null) {
  const totals = { enabled: 0, open: 0, tripped: 0, pending: 0, observed: 0, unknown: 0, otherRoutes: 0 };
  for (const cage of cages) {
    if (!cage.enabled) continue;
    totals.enabled++;
    const rt = runtime.find(r => r.id === cage.id);
    const state = cageState(cage, rt, connected);
    if (state === 'open') totals.open++;
    else if (state === 'tripped') totals.tripped++;
    else totals.pending++;
    if (!connected) continue;
    totals.observed += rt?.observedHosts ?? 0;
    totals.unknown += rt?.unknownHosts ?? 0;
    if (cage.mode === 'desktopApp') totals.otherRoutes += observations?.get(cage.id)?.elsewhere ?? 0;
  }
  return totals;
}
