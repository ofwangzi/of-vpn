// npm test -> node --experimental-strip-types --test (Node 22.6+; no extra deps)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decideIspToggle, ispFormValid, type IspForm } from '../src/screens/ispForm.ts';
import type { IspSettings } from '../src/backend/types.ts';

const baseForm: IspForm = {
  exitKind: 'server',
  exitNode: '',
  scope: 'own',
  entrySources: [],
  entryGroup: '',
  proto: 'SOCKS5',
  server: '',
  port: '1080',
  user: '',
};

const ownCtx = { enabledSourceIds: ['own', 'third-1'], hasOwn: true, availableNodeNames: ['US-A', 'JP-B'] };
const thirdOnlyCtx = { enabledSourceIds: ['third-1', 'third-2'], hasOwn: false, availableNodeNames: ['US-A', 'JP-B'] };

const saved: IspSettings = {
  enabled: true,
  exitKind: 'server',
  exitNode: null,
  scope: 'own',
  entrySources: [],
  entryGroup: null,
  protocol: 'socks',
  server: '203.0.113.7',
  port: 1081,
  username: 'u',
};

test('fresh install: empty form refuses to enable', () => {
  const d = decideIspToggle(true, baseForm, ownCtx, null);
  assert.equal(d.kind, 'warn');
});

test('regression: fill form while switch is off, then enable -> saves values with enabled=true', () => {
  const filled: IspForm = { ...baseForm, server: ' 203.0.113.7 ', port: '1081', user: ' u ' };
  const d = decideIspToggle(true, filled, ownCtx, null);
  assert.equal(d.kind, 'save');
  if (d.kind !== 'save') return;
  assert.deepEqual(d.isp, saved);
});

test('HTTP protocol maps to http', () => {
  const d = decideIspToggle(true, { ...baseForm, proto: 'HTTP', server: 'h.example', port: '8080' }, ownCtx, null);
  assert.equal(d.kind === 'save' && d.isp.protocol, 'http');
});

test('scope=own without own subscription warns and guides user to switch scope', () => {
  const d = decideIspToggle(true, { ...baseForm, scope: 'own', server: '203.0.113.7', port: '1080' }, thirdOnlyCtx, null);
  assert.equal(d.kind, 'warn');
});

test('third-party only user can enable fixed exit with scope=all or scope=sources', () => {
  const dAll = decideIspToggle(true, { ...baseForm, scope: 'all', server: '203.0.113.7', port: '1080' }, thirdOnlyCtx, null);
  assert.equal(dAll.kind, 'save');
  if (dAll.kind === 'save') assert.equal(dAll.isp.scope, 'all');

  const dSrc = decideIspToggle(
    true,
    { ...baseForm, scope: 'sources', entrySources: ['third-1'], server: '203.0.113.7', port: '1080' },
    thirdOnlyCtx,
    null,
  );
  assert.equal(dSrc.kind, 'save');
  if (dSrc.kind === 'save') assert.deepEqual(dSrc.isp.entrySources, ['third-1']);
});

test('chained subscription exit node validates node availability and entry sources', () => {
  const missingNode = decideIspToggle(
    true,
    { ...baseForm, exitKind: 'node', exitNode: '', scope: 'sources', entrySources: ['third-1'] },
    thirdOnlyCtx,
    null,
  );
  assert.equal(missingNode.kind, 'warn');

  const okChain = decideIspToggle(
    true,
    { ...baseForm, exitKind: 'node', exitNode: 'JP-B', scope: 'sources', entrySources: ['third-1'] },
    thirdOnlyCtx,
    null,
  );
  assert.equal(okChain.kind, 'save');
  if (okChain.kind === 'save') {
    assert.equal(okChain.isp.exitKind, 'node');
    assert.equal(okChain.isp.exitNode, 'JP-B');
    assert.deepEqual(okChain.isp.entrySources, ['third-1']);
  }
});

test('turning off only flips enabled; saved config is kept and form ignored', () => {
  const halfEdited: IspForm = { ...baseForm, proto: 'HTTP', server: '198.51.', port: 'abc', user: 'other' };
  const d = decideIspToggle(false, halfEdited, ownCtx, saved);
  assert.equal(d.kind, 'save');
  if (d.kind !== 'save') return;
  assert.deepEqual(d.isp, { ...saved, enabled: false });
  assert.ok(Number.isInteger(d.isp.port), 'never NaN/null');
});

test('turning off is always allowed (no own subscription, empty form)', () => {
  const d = decideIspToggle(false, baseForm, thirdOnlyCtx, saved);
  assert.equal(d.kind === 'save' && d.isp.enabled, false);
});

test('turning off with nothing saved does nothing', () => {
  assert.equal(decideIspToggle(false, baseForm, ownCtx, null).kind, 'none');
});

test('port and form validation', () => {
  for (const p of ['0', '65536', '', 'abc']) {
    assert.equal(ispFormValid({ ...baseForm, server: 'x', port: p }), false, p);
  }
  assert.equal(ispFormValid({ ...baseForm, server: 'x', port: '65535' }), true);
  assert.equal(ispFormValid({ ...baseForm, exitKind: 'node', exitNode: 'JP-B', scope: 'all' }), true);
  assert.equal(ispFormValid({ ...baseForm, exitKind: 'node', exitNode: 'JP-B', scope: 'sources', entrySources: [] }), false);
});
