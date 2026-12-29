/** Return whether a log viewport is close enough to its end to follow new lines. */
export function isAtLogTail(scrollHeight: number, scrollTop: number, clientHeight: number, threshold = 40): boolean {
  return scrollHeight - scrollTop - clientHeight < threshold;
}

export type LogLevel = 'err' | 'warn' | 'info';
export type LogLevelFilter = 'all' | LogLevel;

export const LOG_LEVEL_FILTERS: readonly LogLevelFilter[] = ['all', 'info', 'warn', 'err'];

/**
 * Level of one log line. ofvpn writes `2026-11-21 09:30:05Z WARN  target: message`; the level is
 * the token right after the timestamp. Continuation lines (no timestamp) return null so the
 * caller can inherit the level of the entry they belong to.
 */
export function logLineLevel(line: string): LogLevel | null {
  const m = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+(ERROR|WARN|INFO|DEBUG|TRACE)\b/.exec(line);
  if (!m) {
    // Defensive: lines from other writers that still carry a level token.
    if (/\sERROR\s/.test(line)) return 'err';
    if (/\sWARN\s/.test(line)) return 'warn';
    return /^\d{4}-\d{2}-\d{2} /.test(line) ? 'info' : null;
  }
  return m[1] === 'ERROR' ? 'err' : m[1] === 'WARN' ? 'warn' : 'info';
}

/** Client-side level filter. Continuation lines follow the level of the preceding entry. */
export function filterLogsByLevel(lines: readonly string[], filter: LogLevelFilter): string[] {
  if (filter === 'all') return [...lines];
  let current: LogLevel = 'info';
  const out: string[] = [];
  for (const line of lines) {
    current = logLineLevel(line) ?? current;
    if (current === filter) out.push(line);
  }
  return out;
}

export function normalizeLogLevelFilter(v: unknown): LogLevelFilter {
  return LOG_LEVEL_FILTERS.includes(v as LogLevelFilter) ? (v as LogLevelFilter) : 'all';
}

// Remembered for the session only (module state survives screen unmounts, not app restarts).
let sessionLevelFilter: LogLevelFilter = 'all';
export function getSessionLogLevelFilter(): LogLevelFilter {
  return sessionLevelFilter;
}
export function setSessionLogLevelFilter(v: LogLevelFilter): void {
  sessionLevelFilter = normalizeLogLevelFilter(v);
}

/**
 * Keyword search combined with the level filter. Levels are resolved on the full list first, so a
 * continuation line (e.g. a stack trace) that matches the keyword keeps the level of its entry
 * even when the entry's first line does not match the keyword.
 */
export function filterLogs(lines: readonly string[], query: string, filter: LogLevelFilter): string[] {
  const needle = query.trim().toLowerCase();
  if (filter === 'all') return needle ? lines.filter(l => l.toLowerCase().includes(needle)) : [...lines];
  let current: LogLevel = 'info';
  const out: string[] = [];
  for (const line of lines) {
    current = logLineLevel(line) ?? current;
    if (current === filter && (!needle || line.toLowerCase().includes(needle))) out.push(line);
  }
  return out;
}
