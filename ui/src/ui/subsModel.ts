import type { Preview, RuleAction, RuleKind } from '../backend/types.ts';
import { MAX_RULES } from '../screens/rulesModel.ts';

export interface CachedPreview {
  key: string;
  pv: Preview;
}

export const MAX_IMPORT_FILE_BYTES = 5 * 1024 * 1024;
export const ALLOWED_IMPORT_EXTENSIONS = ['.yaml', '.yml', '.txt'] as const;

export type ImportFileErrorCode = 'unsupported_ext' | 'too_large' | 'empty' | 'not_text' | 'url';

// Union of Rust `str::trim()` (Unicode White_Space, including U+0085 NEXT LINE)
// and JS `String.prototype.trim()` (which additionally strips U+FEFF BOM).
const IMPORT_EDGE_WS = /^[\p{White_Space}\uFEFF]+|[\p{White_Space}\uFEFF]+$/gu;

export function trimImportInput(input: string): string {
  return input.replace(IMPORT_EDGE_WS, '');
}

interface ImportInput {
  text: string;
  fileName: string | null;
  inlineOnly: boolean;
}

type ImportInputAction =
  | { type: 'file'; fileName: string; text: string }
  | { type: 'edit' | 'replace'; text: string };

/** Editing dismisses the filename chip. File content stays local until cleared or replaced. */
export function reduceImportInput(state: ImportInput, action: ImportInputAction): ImportInput {
  const { text } = action;
  if (action.type === 'file') return { text, fileName: action.fileName, inlineOnly: true };
  const inlineOnly = action.type === 'edit' && state.inlineOnly && trimImportInput(text) !== '';
  return { text, fileName: null, inlineOnly };
}

/** True when trimmed input is a single http(s) URL that the backend treats as remote. */
export function isSingleHttpUrl(input: string): boolean {
  return /^https?:\/\/[^\n]*$/i.test(trimImportInput(input));
}

/** True when mock preview/import should treat input as a remote http(s) URL. */
export function isMockRemoteUrl(input: string, inlineOnly = false): boolean {
  if (inlineOnly) return false;
  return /^https?:\/\/[^\p{White_Space}\uFEFF]+$/iu.test(trimImportInput(input));
}

export function importPreviewKey(input: string, asOwn: boolean, inlineOnly = false): string {
  return `${asOwn ? '1' : '0'}:${inlineOnly ? '1' : '0'}:${trimImportInput(input)}`;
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
  inlineOnly = false,
): { pv: Preview; checking: boolean } {
  const trimmed = trimImportInput(input);
  if (!trimmed) return { pv: empty, checking: false };
  const key = importPreviewKey(trimmed, asOwn, inlineOnly);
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
  const trimmed = trimImportInput(text);
  if (!trimmed) return { ok: false, code: 'empty' };
  // Preview treats a single URL as a request to fetch a remote subscription.
  // A local file must stay local, even when surrounded by Unicode whitespace (e.g. U+0085) or a BOM.
  if (isSingleHttpUrl(trimmed)) return { ok: false, code: 'url' };
  return { ok: true, text };
}

/** Entering a child fires another enter before leaving the previous target.
 * The last leave can bubble from any descendant of the drop zone. */
export function fileDragDepth(depth: number, event: 'enter' | 'leave' | 'drop'): number {
  if (event === 'drop') return 0;
  return event === 'enter' ? depth + 1 : Math.max(0, depth - 1);
}

/** File.arrayBuffer() isn't cancellable. Only the latest selection may publish
 * text or an error, and editing the input invalidates any unfinished read. */
export function createImportFileReader() {
  let current: symbol | null = null;
  return {
    get pending() { return current !== null; },
    cancel() { current = null; },
    async read(
      file: Pick<File, 'name' | 'size' | 'arrayBuffer'>,
      publish: (result: ReturnType<typeof decodeImportFileBytes>) => void,
    ) {
      const request = Symbol();
      current = request;
      const error = validateImportFileMeta(file.name, file.size);
      let result: ReturnType<typeof decodeImportFileBytes>;
      if (error) {
        result = { ok: false, code: error };
      } else {
        try {
          const buffer = await file.arrayBuffer();
          if (request !== current) return;
          result = decodeImportFileBytes(new Uint8Array(buffer));
        } catch {
          result = { ok: false, code: 'not_text' };
        }
      }
      if (request !== current) return;
      current = null;
      publish(result);
    },
  };
}

/** Derive a clean default subscription name from a local filename. */
export function suggestedNameFromFile(fileName: string): string {
  const base = fileName.trim().replace(/^.*[\\/]/, '').replace(/\.(yaml|yml|txt)$/i, '').trim();
  return [...base].slice(0, 40).join('');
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
  const key = name.trim().toLowerCase().split('@')[0];
  return Object.prototype.hasOwnProperty.call(GEOSITE_CATEGORY, key) ? GEOSITE_CATEGORY[key] : null;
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
      if (!cat || t === 'PASS' || t === 'COMPATIBLE' || (cat === 'cn' && (t === 'REJECT' || t === 'REJECT-DROP'))) {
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
