import type { Preview, RuleAction, RuleKind } from '../backend/types.ts';
import { MAX_RULES } from '../screens/rulesModel.ts';

export interface CachedPreview {
  key: string;
  pv: Preview;
}

export const MAX_IMPORT_FILE_BYTES = 5 * 1024 * 1024;
export const ALLOWED_IMPORT_EXTENSIONS = ['.yaml', '.yml', '.txt'] as const;

export type ImportFileErrorCode = 'unsupported_ext' | 'too_large' | 'empty' | 'not_text';

export function importPreviewKey(input: string, asOwn: boolean): string {
  return `${asOwn ? '1' : '0'}:${input.trim()}`;
}

/**
 * Resolve the preview state for the current textarea input + subscription kind.
 * Prevents stale previews from an earlier input or kind from remaining importable
 * while a debounced preview request is still pending.
 */
export function resolveImportPreview(
  input: string,
  asOwn: boolean,
  cached: CachedPreview | null,
  empty: Preview,
): { pv: Preview; checking: boolean } {
  const trimmed = input.trim();
  if (!trimmed) return { pv: empty, checking: false };
  const key = importPreviewKey(trimmed, asOwn);
  if (cached && cached.key === key) {
    return { pv: cached.pv, checking: false };
  }
  return { pv: empty, checking: true };
}

/** Validate file extension and byte size before reading a local subscription file. */
export function validateImportFileMeta(name: string, size: number): ImportFileErrorCode | null {
  const lower = name.trim().toLowerCase();
  if (!ALLOWED_IMPORT_EXTENSIONS.some(ext => lower.endsWith(ext))) {
    return 'unsupported_ext';
  }
  if (size <= 0) {
    return 'empty';
  }
  if (size > MAX_IMPORT_FILE_BYTES) {
    return 'too_large';
  }
  return null;
}

/** Decode file bytes as strict UTF-8 text and reject binary / NUL-containing files. */
export function decodeImportFileBytes(bytes: Uint8Array): { ok: true; text: string } | { ok: false; code: ImportFileErrorCode } {
  if (bytes.byteLength === 0) return { ok: false, code: 'empty' };
  if (bytes.byteLength > MAX_IMPORT_FILE_BYTES) return { ok: false, code: 'too_large' };
  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] === 0) return { ok: false, code: 'not_text' };
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return { ok: false, code: 'not_text' };
  }
  if (!text.trim()) return { ok: false, code: 'empty' };
  return { ok: true, text };
}

/** Derive a clean default subscription name from a local filename. */
export function suggestedNameFromFile(fileName: string): string {
  const base = fileName.trim().replace(/^.*[\\/]/, '').replace(/\.(yaml|yml|txt)$/i, '').trim();
  return base.slice(0, 40);
}

export interface ParsedClashRule {
  kind: RuleKind;
  value: string;
  action: RuleAction;
  target: string | null;
}

export interface ClashRulesPreview {
  rules: ParsedClashRule[];
  skippedTypes: [string, number][];
  truncated: number;
  geosite: { id: string; action: RuleAction; target: string | null }[];
}

const CLASH_RULE_KIND: Record<string, RuleKind> = {
  DOMAIN: 'domain',
  'DOMAIN-SUFFIX': 'domainSuffix',
  'DOMAIN-KEYWORD': 'domainKeyword',
  'IP-CIDR': 'ipCidr',
  'IP-CIDR6': 'ipCidr',
  'PROCESS-NAME': 'processName',
};


const GEOSITE_CATEGORY: Record<string, string> = {
  'category-ads-all': 'ads', 'category-ads': 'ads', netflix: 'netflix', youtube: 'youtube', disney: 'disney',
  openai: 'ai', anthropic: 'ai', 'google-gemini': 'ai', 'category-ai-!cn': 'ai', 'category-ai': 'ai',
  telegram: 'telegram', apple: 'apple', microsoft: 'microsoft', 'category-games': 'games', 'category-games-!cn': 'games', cn: 'cn',
};
export function clashGeositeCategory(name: string): string | null {
  return GEOSITE_CATEGORY[name.trim().toLowerCase().split('@')[0]] ?? null;
}

/** Parse Clash YAML `rules:` lines for mock preview & UI-side unit tests. */
export function parseClashRulesPreview(yaml: string): ClashRulesPreview {
  const match = /^rules:\s*$/m.exec(yaml);
  if (!match) return { rules: [], skippedTypes: [], truncated: 0, geosite: [] };
  const after = yaml.slice(match.index + match[0].length);
  const lines = after.split(/\r?\n/);
  const rules: ParsedClashRule[] = [];
  const seen = new Set<string>();
  const skipped = new Map<string, number>();
  const geosite: ClashRulesPreview['geosite'] = [];
  let truncated = 0;

  for (const rawLine of lines) {
    if (/^\S/.test(rawLine) && !rawLine.startsWith('#') && !rawLine.startsWith('-')) break;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!trimmed.startsWith('-')) continue;
    let body = trimmed.slice(1).trim();
    if ((body.startsWith("'") && body.endsWith("'")) || (body.startsWith('"') && body.endsWith('"'))) {
      body = body.slice(1, -1).trim();
    }
    if (!body) continue;
    const parts = body.split(',').map(p => p.trim());
    if (parts.length < 2) {
      skipped.set('INVALID', (skipped.get('INVALID') ?? 0) + 1);
      continue;
    }
    const ty = parts[0].toUpperCase();
    if (ty === 'GEOSITE') {
      const cat = parts.length >= 3 && parts[1] && parts[2] ? clashGeositeCategory(parts[1]) : null;
      const t = (parts[2] ?? '').toUpperCase();
      if (!cat || t === 'PASS' || t === 'COMPATIBLE') {
        skipped.set('GEOSITE', (skipped.get('GEOSITE') ?? 0) + 1);
        continue;
      }
      if (geosite.some(g => g.id === cat)) continue;
      const action: RuleAction = t === 'DIRECT' ? 'direct' : t === 'REJECT' || t === 'REJECT-DROP' ? 'reject' : 'proxy';
      geosite.push({ id: cat, action, target: action === 'proxy' ? parts[2] : null });
      continue;
    }
    const kind = CLASH_RULE_KIND[ty];
    if (!kind) {
      const label = ty || 'INVALID';
      skipped.set(label, (skipped.get(label) ?? 0) + 1);
      continue;
    }
    if (parts.length < 3 || !parts[1] || !parts[2]) {
      skipped.set(ty, (skipped.get(ty) ?? 0) + 1);
      continue;
    }
    const val = kind === 'processName' ? parts[1] : parts[1].toLowerCase();
    const targetRaw = parts[2];
    const upperTarget = targetRaw.toUpperCase();
    let action: RuleAction;
    let target: string | null = null;
    if (upperTarget === 'DIRECT') {
      action = 'direct';
    } else if (upperTarget === 'REJECT' || upperTarget === 'REJECT-DROP') {
      action = 'reject';
    } else if (upperTarget === 'PASS' || upperTarget === 'COMPATIBLE') {
      skipped.set(ty, (skipped.get(ty) ?? 0) + 1);
      continue;
    } else {
      action = 'proxy';
      target = targetRaw;
    }
    const dedupeKey = `${kind}:${kind === 'processName' ? val.toLowerCase() : val}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    if (rules.length >= MAX_RULES) {
      truncated += 1;
      continue;
    }
    rules.push({ kind, value: val, action, target });
  }

  const skippedTypes = [...skipped.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return { rules, skippedTypes, truncated, geosite };

}

/** Tally skipped protocol/reason labels while preserving first-seen order. */
export function summarizeSkipped(skipped: readonly string[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const raw of skipped) {
    const label = raw.trim() || '未知';
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  return [...counts.entries()];
}

/** Format a localized breakdown of skipped labels (e.g. "xhttp 传输暂不支持 ×2、WireGuard"). */
export function formatSkippedBreakdown(
  skipped: readonly string[],
  translateLabel: (label: string) => string,
  separator: string,
): string {
  return summarizeSkipped(skipped)
    .map(([label, n]) => {
      const name = translateLabel(label);
      return n > 1 ? `${name} ×${n}` : name;
    })
    .join(separator);
}
