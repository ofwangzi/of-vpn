import type { Locale } from '../i18n/types';

export type InlineToken =
  | { kind: 'text'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'bold'; children: InlineToken[] };

export type ReleaseNotesBlock =
  | { kind: 'heading'; level: number; text: string }
  | { kind: 'list'; items: InlineToken[][] }
  | { kind: 'paragraph'; tokens: InlineToken[] };

const HEADING_ZH: Record<string, string> = {
  added: '新增',
  changed: '变更',
  fixed: '修复',
  security: '安全',
  removed: '移除',
  deprecated: '弃用',
  'security & fixed': '安全与修复',
  'security and fixed': '安全与修复',
};

function parseCodeTokens(input: string): InlineToken[] {
  const tokens: InlineToken[] = [];
  const rx = /`([^`\n]+?)`/g;
  let last = 0;
  for (const m of input.matchAll(rx)) {
    const idx = m.index ?? 0;
    if (idx > last) tokens.push({ kind: 'text', text: input.slice(last, idx) });
    tokens.push({ kind: 'code', text: m[1] });
    last = idx + m[0].length;
  }
  if (last < input.length) tokens.push({ kind: 'text', text: input.slice(last) });
  return tokens.length > 0 ? tokens : [{ kind: 'text', text: input }];
}

/** 解析行内 **加粗**（支持内部嵌套 `行内代码`）与 `行内代码` 标记，输出纯文本 token（绝不生成 HTML）。 */
export function parseInlineTokens(input: string): InlineToken[] {
  const tokens: InlineToken[] = [];
  const rx = /\*\*([^*\n]+?)\*\*/g;
  let last = 0;
  for (const m of input.matchAll(rx)) {
    const idx = m.index ?? 0;
    if (idx > last) tokens.push(...parseCodeTokens(input.slice(last, idx)));
    tokens.push({ kind: 'bold', children: parseCodeTokens(m[1]) });
    last = idx + m[0].length;
  }
  if (last < input.length) tokens.push(...parseCodeTokens(input.slice(last)));
  return tokens.length > 0 ? tokens : [{ kind: 'text', text: input }];
}

function localizeHeading(raw: string, locale: Locale): string {
  const clean = raw.trim();
  if (locale === 'zh-CN') {
    const mapped = HEADING_ZH[clean.toLowerCase()];
    if (mapped) return mapped;
  }
  return clean;
}

/** 将 CHANGELOG 风格的轻量 Markdown 文本安全解析为结构化块列表。 */
export function parseReleaseNotes(raw: string, locale: Locale = 'zh-CN'): ReleaseNotesBlock[] {
  const lines = raw.replace(/\r\n?/g, '\n').split('\n');
  const blocks: ReleaseNotesBlock[] = [];
  let listItems: string[] | null = null;
  let paraLines: string[] = [];

  const flushList = () => {
    if (!listItems || listItems.length === 0) return;
    blocks.push({ kind: 'list', items: listItems.map(item => parseInlineTokens(item)) });
    listItems = null;
  };
  const flushPara = () => {
    if (paraLines.length === 0) return;
    blocks.push({ kind: 'paragraph', tokens: parseInlineTokens(paraLines.join(' ')) });
    paraLines = [];
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      flushList();
      flushPara();
      continue;
    }
    const heading = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (heading) {
      flushList();
      flushPara();
      blocks.push({ kind: 'heading', level: heading[1].length, text: localizeHeading(heading[2], locale) });
      continue;
    }
    const bullet = trimmed.match(/^[-*•]\s+(.+)$/);
    if (bullet) {
      flushPara();
      if (!listItems) listItems = [];
      listItems.push(bullet[1].trim());
      continue;
    }
    if (listItems && listItems.length > 0 && /^\s{2,}/.test(line)) {
      listItems[listItems.length - 1] = `${listItems[listItems.length - 1]} ${trimmed}`;
      continue;
    }
    flushList();
    paraLines.push(trimmed);
  }
  flushList();
  flushPara();
  return blocks;
}
