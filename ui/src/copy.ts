export const DOWN_COPY = '连接中断时，断开 ofVPN 可改用本地网络上网。';
/** Sentinel for the automatic-selection row. Never sent as a line id. */
export const AUTO_ID = '__auto__';

const TECH = /parse error:|unsupported:|http error:|io error:|json error:|secret store error:|invalid input:|https?:\/\/|panicked/i;

function msgOf(e: unknown): string | null {
  if (!e || typeof e !== 'object' || !('msg' in e) || typeof (e as { msg: unknown }).msg !== 'string') return null;
  const m = (e as { msg: string }).msg.trim();
  return m || null;
}

/** Toast / inline error text. Only the Chinese `msg` is shown. The fallback always says what to do next. */
export function userMsg(e: unknown, fallback = '出了点问题，请再试一次；如果一直这样，可在「设置 → 诊断与日志」导出诊断报告'): string {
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
