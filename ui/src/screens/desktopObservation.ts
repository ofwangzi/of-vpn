type Route = { processPath: string; chain: string; cageRouteId?: string | null };
export type Binding = { id: string; appPath?: string | null };
export type Observation = { matched: number; elsewhere: number; unknown: number };

function localExe(path: string): string {
  const win = path.replaceAll('/', '\\').replace(/^\\\\\?\\/, '');
  return /^[a-z]:\\.+\.exe$/i.test(win) ? win : '';
}

export function observedApps(connections: Route[]): string[] {
  const unique = new Map<string, string>();
  for (const { processPath } of connections) {
    const path = localExe(processPath);
    if (path) unique.set(path.toLowerCase(), path);
  }
  return [...unique.values()].sort((a, b) => a.localeCompare(b));
}

/** These are controller observations, never a statement about unobserved OS traffic or public IP. */
export function sampleBindings<T extends Route>(
  bindings: Binding[], connections: T[],
  onMatch?: (id: string, route: T, outcome: keyof Observation) => void,
): Map<string, Observation> {
  const result = new Map<string, Observation>();
  for (const { id, appPath } of bindings) {
    const expected = localExe(appPath ?? '').toLowerCase();
    if (!expected) continue;
    const sample = { matched: 0, elsewhere: 0, unknown: 0 };
    for (const c of connections) {
      if (localExe(c.processPath).toLowerCase() !== expected) continue;
      const outcome = c.cageRouteId === id ? 'matched' : c.chain.trim() ? 'elsewhere' : 'unknown';
      sample[outcome]++;
      onMatch?.(id, c, outcome);
    }
    result.set(id, sample);
  }
  return result;
}

export interface RouteDetail {
  host: string; network: string; chain: string; outcome: keyof Observation;
}

/** Bounded, in-memory sample for the details dialog. Prioritize anomalies;
 * never keep unrelated paths or the entire connections response. */
export function sampleDesktopRoutes(bindings: Binding[], rows: (Route & { host: string; network: string })[]) {
  const details = new Map<string, RouteDetail[]>();
  const counts = sampleBindings(bindings, rows, (id, { host, network, chain }, outcome) => {
    const routes = details.get(id) ?? [];
    if (routes.length >= 100 && (outcome !== 'elsewhere' || routes[99].outcome === 'elsewhere')) return;
    const detail = { host, network, chain, outcome };
    if (outcome === 'elsewhere') routes.unshift(detail);
    else routes.push(detail);
    if (routes.length > 100) routes.pop();
    details.set(id, routes);
  });
  return { counts, details };
}
