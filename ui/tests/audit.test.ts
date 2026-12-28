import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isAtLogTail } from '../src/screens/logsModel.ts';
import { rollbackFailedOverride } from '../src/storeModel.ts';
import { isCurrentAsyncOperation } from '../src/backend/mockModel.ts';
import { importPreviewKey, resolveImportPreview } from '../src/ui/subsModel.ts';
import { clampContextMenuPos } from '../src/ui/menuPos.ts';

test('log tail threshold follows only a viewport that is at its end', () => {
  assert.equal(isAtLogTail(500, 400, 100), true);
  assert.equal(isAtLogTail(500, 359, 100), false);
  assert.equal(isAtLogTail(500, 400, 100, 0), false);
});

test('failed optimistic setting writes roll back only the still-current attempt', () => {
  assert.equal(rollbackFailedOverride('dark', 'dark', false), null);
  assert.equal(rollbackFailedOverride('light', 'dark', false), 'light');
  assert.equal(rollbackFailedOverride('dark', 'dark', true), 'dark');
});

test('a delayed mock operation cannot publish after a newer operation starts', () => {
  assert.equal(isCurrentAsyncOperation(2, 2), true);
  assert.equal(isCurrentAsyncOperation(1, 2), false);
});

test('resolveImportPreview rejects stale previews when input or kind changes', () => {
  const empty = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: null };
  const samplePv = { ...empty, format: 'Clash YAML', ok: 3, suggestedName: 'sample-sub' };
  const cached = { key: importPreviewKey('demo-node', false), pv: samplePv };

  assert.deepEqual(resolveImportPreview('', false, cached, empty), { pv: empty, checking: false });
  assert.deepEqual(resolveImportPreview('  demo-node  ', false, cached, empty), { pv: samplePv, checking: false });
  // Changing text or subscription kind immediately invalidates stale cached preview
  assert.deepEqual(resolveImportPreview('demo-node-2', false, cached, empty), { pv: empty, checking: true });
  assert.deepEqual(resolveImportPreview('demo-node', true, cached, empty), { pv: empty, checking: true });
});

test('clampContextMenuPos keeps menu coordinates positive on narrow Mini viewports', () => {
  const narrow = clampContextMenuPos(120, 40, 160, 40, 180, 48, 8);
  assert.equal(narrow.left, 8);
  assert.equal(narrow.top, 8);
  assert.equal(narrow.flipX, true);
  assert.equal(narrow.flipY, true);

  const mini = clampContextMenuPos(350, 550, 360, 560, 180, 48, 8);
  assert.equal(mini.left, 180);
  assert.equal(mini.top, 512);
  assert.equal(mini.flipX, true);
  assert.equal(mini.flipY, true);

  const normal = clampContextMenuPos(100, 120, 1100, 720, 180, 48, 8);
  assert.equal(normal.left, 100);
  assert.equal(normal.top, 120);
  assert.equal(normal.flipX, false);
  assert.equal(normal.flipY, false);
});
