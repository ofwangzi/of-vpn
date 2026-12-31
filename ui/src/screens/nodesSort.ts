/** 线路页排序与收藏（P1-1）：纯函数，便于单测。 */

export type NodeSort = 'default' | 'latency';

export const normNodeSort = (v: unknown): NodeSort => (v === 'latency' ? 'latency' : 'default');

export interface SortableLine {
  id: string;
  ms: number | null;
  delayTestFailed?: boolean;
  /** 优选副本：收藏跟随其原线路 */
  optimizedBase?: string | null;
  /** 不可用（跳过）的线路同样排在最后 */
  skipped?: boolean;
}

/** 收藏键 = 节点 tag（与后端 selected 同一口径，订阅刷新后保持稳定）。优选副本归到原线路。 */
export function favoriteKey(line: { id: string; optimizedBase?: string | null }): string {
  return line.optimizedBase || line.id;
}

/** 用于排序的延迟：未测速、超时/不可达返回 null（排在最后）。 */
export function sortLatency(line: SortableLine): number | null {
  if (line.skipped || line.delayTestFailed || line.ms === null || !Number.isFinite(line.ms)) return null;
  return line.ms;
}

/**
 * 收藏的线路始终置顶（两组内部各自按所选排序）。
 * default：保持订阅顺序；latency：延迟升序，未测速、超时与不可用排在该组最后。相同键保持原顺序（稳定排序）。
 */
export function sortNodeRows<T extends SortableLine>(
  rows: readonly T[],
  mode: NodeSort,
  favorites: ReadonlySet<string>,
  displayed: (row: T) => SortableLine = row => row,
): T[] {
  return rows
    .map((row, index) => ({
      row, index,
      fav: favorites.has(favoriteKey(row)) ? 0 : 1,
      ms: mode === 'latency' ? sortLatency(displayed(row)) : null,
    }))
    .sort((a, b) => {
      if (a.fav !== b.fav) return a.fav - b.fav;
      if (mode === 'latency') {
        if (a.ms === null && b.ms !== null) return 1;
        if (a.ms !== null && b.ms === null) return -1;
        if (a.ms !== null && b.ms !== null && a.ms !== b.ms) return a.ms - b.ms;
      }
      return a.index - b.index;
    })
    .map(d => d.row);
}

/** 切换收藏，返回新的收藏列表（保持已有顺序，新收藏追加在末尾）。 */
export function toggleFavorite(favorites: readonly string[], key: string): string[] {
  return favorites.includes(key) ? favorites.filter(f => f !== key) : [...favorites, key];
}
