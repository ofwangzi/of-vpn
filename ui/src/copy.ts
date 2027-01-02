import { tr, trBackendText, trErrorCode, type Locale } from './i18n/index.ts';

export const downCopy = () => tr('conn.downCopy');
/** Sentinel for the automatic-selection row. Never sent as a line id. */
export const AUTO_ID = '__auto__';

const TECH = /parse error:|unsupported:|http error:|io error:|json error:|secret store error:|invalid input:|https?:\/\/|panicked/i;

function parsedErrorOf(e: unknown): { code?: string; msg?: string } | null {
  if (!e || typeof e !== 'object') return null;
  const o = e as { code?: unknown; msg?: unknown };
  const code = typeof o.code === 'string' && o.code.trim() ? o.code.trim() : undefined;
  const msg = typeof o.msg === 'string' && o.msg.trim() ? o.msg.trim() : undefined;
  return code || msg ? { code, msg } : null;
}

function formatParsed(p: { code?: string; msg?: string }, locale?: Locale): string | null {
  // These codes also cover export validation and restore rollback. Preserve
  // recognized recovery guidance while keeping the code fallback for unknown errors.
  if ((p.code === 'BACKUP_INVALID' || p.code === 'BACKUP_WRITE') && p.msg) {
    const localized = trBackendText(p.msg, locale);
    if (localized !== p.msg) return localized;
  }
  if (p.code) {
    const byCode = trErrorCode(p.code, locale);
    if (byCode) return byCode;
  }
  return p.msg ? trBackendText(p.msg, locale) : null;
}

/** Toast / inline error text. The fallback always says what to do next in the active locale. */
export function userMsg(e: unknown, fallback?: string, locale?: Locale): string {
  const direct = parsedErrorOf(e);
  if (direct) {
    const out = formatParsed(direct, locale);
    if (out) return out;
  }
  if (typeof e === 'string') {
    const m = e.trim();
    if (m.startsWith('{')) {
      try {
        const parsed = parsedErrorOf(JSON.parse(m) as unknown);
        if (parsed) {
          const out = formatParsed(parsed, locale);
          if (out) return out;
        }
      } catch { /* not json */ }
    }
    // Tauri may surface `Display`, which is the Chinese sentence. Never pass a technical string through.
    if (m && !TECH.test(m)) return trBackendText(m, locale);
  }
  return fallback ?? tr('err.default', undefined, locale);
}
