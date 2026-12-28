import type { Preview } from '../backend/types.ts';

export interface CachedPreview {
  key: string;
  pv: Preview;
}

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
