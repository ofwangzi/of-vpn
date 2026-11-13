/** Approved user-facing sentences. Keep these exact. */

export const DOWN_COPY = '所有线路都连不上，已暂停上网保护你。点「断开」可恢复普通上网。';
export const DISCONNECT_ASK = '断开后会用本地网络直接上网';
/** Sentinel for the automatic-selection row. Never sent as a line id. */
export const AUTO_ID = '__auto__';

const TECH = /parse error:|unsupported:|http error:|io error:|json error:|secret store error:|invalid input:|https?:\/\/|panicked/i;

function msgOf(e: unknown): string | null {
  if (!e || typeof e !== 'object' || !('msg' in e) || typeof (e as { msg: unknown }).msg !== 'string') return null;
  const m = (e as { msg: string }).msg.trim();
  return m || null;
}

/** Toast / inline error text. Only the Chinese `msg` is shown. */
export function userMsg(e: unknown, fallback = '出了点问题，请再试一次'): string {
  const direct = msgOf(e);
  if (direct) return direct;
  if (typeof e === 'string') {
    const m = e.trim();
    if (m.startsWith('{')) {
      try {
        const parsed = msgOf(JSON.parse(m) as unknown);
        if (parsed) return parsed;
      } catch { /* not json */ }
    }
    // Tauri may surface `Display`, which is the Chinese sentence. Never pass a technical string through.
    if (m && !TECH.test(m)) return m;
  }
  return fallback;
}
