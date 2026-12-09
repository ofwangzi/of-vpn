import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseInlineTokens, parseReleaseNotes } from '../src/ui/releaseNotesModel.ts';

test('parseReleaseNotes 解析标准 CHANGELOG 章节并在中文下本地化常见标题', () => {
  const md = [
    '### Security',
    '',
    '- **升级 Rust 传递依赖 `cookie`（`0.18.2` → `0.18.3`）。** 消除告警 `CVE-2026-140014`。',
    '',
    '### Changed',
    '',
    '- 同步版本号至 `0.5.1`',
    '  并产出正式安装包。',
  ].join('\n');

  const zh = parseReleaseNotes(md, 'zh-CN');
  assert.equal(zh.length, 4);
  assert.deepEqual(zh[0], { kind: 'heading', level: 3, text: '安全' });
  assert.equal(zh[1].kind, 'list');
  if (zh[1].kind === 'list') {
    assert.deepEqual(zh[1].items[0], [
      {
        kind: 'bold',
        children: [
          { kind: 'text', text: '升级 Rust 传递依赖 ' },
          { kind: 'code', text: 'cookie' },
          { kind: 'text', text: '（' },
          { kind: 'code', text: '0.18.2' },
          { kind: 'text', text: ' → ' },
          { kind: 'code', text: '0.18.3' },
          { kind: 'text', text: '）。' },
        ],
      },
      { kind: 'text', text: ' 消除告警 ' },
      { kind: 'code', text: 'CVE-2026-140014' },
      { kind: 'text', text: '。' },
    ]);
  }
  assert.deepEqual(zh[2], { kind: 'heading', level: 3, text: '变更' });
  assert.equal(zh[3].kind, 'list');
  if (zh[3].kind === 'list') {
    assert.equal(zh[3].items.length, 1);
    assert.deepEqual(zh[3].items[0], [
      { kind: 'text', text: '同步版本号至 ' },
      { kind: 'code', text: '0.5.1' },
      { kind: 'text', text: ' 并产出正式安装包。' },
    ]);
  }

  const en = parseReleaseNotes(md, 'en');
  assert.deepEqual(en[0], { kind: 'heading', level: 3, text: 'Security' });
  assert.deepEqual(en[2], { kind: 'heading', level: 3, text: 'Changed' });
});

test('parseInlineTokens 正确拆分加粗与代码，且保留原始尖括号文本防 XSS', () => {
  const tokens = parseInlineTokens('支持 **加粗** 与 `sing-box` 以及 <script>alert(1)</script>');
  assert.deepEqual(tokens, [
    { kind: 'text', text: '支持 ' },
    { kind: 'bold', children: [{ kind: 'text', text: '加粗' }] },
    { kind: 'text', text: ' 与 ' },
    { kind: 'code', text: 'sing-box' },
    { kind: 'text', text: ' 以及 <script>alert(1)</script>' },
  ]);
});
