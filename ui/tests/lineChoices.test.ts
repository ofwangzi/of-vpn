import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { UiNode } from '../src/backend/types.ts';
import { lineChoices } from '../src/data.ts';

const line: UiNode = {
  id: 'A', name: 'A', city: 'A', group: 'CF WS', proto: 'VLESS', ms: null,
  src: 'sub', geo: [0, 0], delayTestFailed: false, insecure: false,
  skipped: false, skipReason: null, entryExcluded: false,
};

test('入口限制不影响出口候选，优选副本按各自的入口资格显示', () => {
  const excluded = { ...line, entryExcluded: true };
  const copy = { ...line, id: 'A-优选1', name: 'A-优选1', optimizedBase: 'A', optimizedIndex: 1 };
  const own = { ...excluded, id: 'own-B', src: 'own', sourceId: 'own-source' };
  const { nodes, extNodes, exitNodes } = lineChoices([own, excluded, copy], 'zh-CN');
  assert.equal(nodes[0].skipped, true);
  assert.equal(nodes[0].sourceId, 'own-source');
  assert.equal(extNodes[0].skipped, true);
  assert.equal(extNodes[0].skipReason, '这条线路不在当前链式代理的入口范围内');
  assert.equal(extNodes[1].skipped, false);
  assert.deepEqual(exitNodes.map(n => n.id), ['A', 'A-优选1']);
  assert.equal(excluded.skipped, false);
  assert.equal(exitNodes[0].skipped, false);
});

test('线路自身不可用时，不能选作出口，优先展示原始原因', () => {
  const bad = { ...line, entryExcluded: true, skipped: true, skipReason: '需要更新 ofVPN 才能用这条线路' };
  const { extNodes, exitNodes } = lineChoices([bad, { ...line, id: 'B', entryExcluded: true }], 'en');
  assert.equal(extNodes[0].skipReason, 'Update ofVPN to use this line.');
  assert.equal(extNodes[1].skipReason, 'This line cannot be used as an entry for the current proxy chain.');
  assert.deepEqual(exitNodes.map(n => n.id), ['B']);
});
