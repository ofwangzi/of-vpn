import assert from 'node:assert/strict';
import test from 'node:test';
import { formatSkippedBreakdown, summarizeSkipped } from '../src/ui/subsModel.ts';
import { trSkippedLabel } from '../src/i18n/backendText.ts';

test('summarizeSkipped groups repeated labels preserving first-seen order', () => {
  assert.deepEqual(
    summarizeSkipped(['xhttp 传输暂不支持', 'WireGuard', 'xhttp 传输暂不支持', 'SSR', '']),
    [
      ['xhttp 传输暂不支持', 2],
      ['WireGuard', 1],
      ['SSR', 1],
      ['未知', 1],
    ],
  );
});

test('formatSkippedBreakdown formats zh-CN and en labels cleanly', () => {
  const skipped = ['xhttp 传输暂不支持', 'xhttp 传输暂不支持', 'WireGuard', '未知'];
  assert.equal(
    formatSkippedBreakdown(skipped, l => trSkippedLabel(l, 'zh-CN'), '、'),
    'xhttp 传输暂不支持 ×2、WireGuard、未知',
  );
  assert.equal(
    formatSkippedBreakdown(skipped, l => trSkippedLabel(l, 'en'), ', '),
    'xhttp transport not supported ×2, WireGuard, Unknown',
  );
});
