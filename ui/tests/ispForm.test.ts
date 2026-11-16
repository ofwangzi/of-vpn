// npm test -> node --experimental-strip-types --test (Node 22.6+; no extra deps)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decideIspToggle, ispFormValid } from '../src/screens/ispForm.ts';

const empty = { proto: 'SOCKS5', server: '', port: '1080', user: '' };
const saved = { enabled: true, protocol: 'socks', server: '203.0.113.7', port: 1081, username: 'u' };

test('fresh install: empty form refuses to enable, but the form is the thing to fill', () => {
  const d = decideIspToggle(true, empty, true, null);
  assert.equal(d.kind, 'warn');
});

test('regression: fill the form while switch is off, then enable -> saves form values with enabled=true', () => {
  const filled = { ...empty, server: ' 203.0.113.7 ', port: '1081', user: ' u ' };
  const d = decideIspToggle(true, filled, true, null);
  assert.equal(d.kind, 'save');
  if (d.kind !== 'save') return;
  assert.deepEqual(d.isp, { enabled: true, protocol: 'socks', server: '203.0.113.7', port: 1081, username: 'u' });
});

test('HTTP protocol maps to http', () => {
  const d = decideIspToggle(true, { proto: 'HTTP', server: 'h.example', port: '8080', user: '' }, true, null);
  assert.equal(d.kind === 'save' && d.isp.protocol, 'http');
});

test('no own subscription -> warn, never saves', () => {
  assert.equal(decideIspToggle(true, { ...empty, server: 'x', port: '1' }, false, null).kind, 'warn');
});

test('turning off only flips enabled; the saved address is kept, the form ignored', () => {
  const halfEdited = { proto: 'HTTP', server: '198.51.', port: 'abc', user: 'other' };
  const d = decideIspToggle(false, halfEdited, true, saved);
  assert.equal(d.kind, 'save');
  if (d.kind !== 'save') return;
  assert.deepEqual(d.isp, { ...saved, enabled: false });
  assert.ok(Number.isInteger(d.isp.port), 'never NaN/null');
});

test('turning off is always allowed (no own subscription, empty form)', () => {
  const d = decideIspToggle(false, empty, false, saved);
  assert.equal(d.kind === 'save' && d.isp.enabled, false);
});

test('turning off with nothing saved does nothing', () => {
  assert.equal(decideIspToggle(false, empty, true, null).kind, 'none');
});

test('port validation', () => {
  for (const p of ['0', '65536', '', 'abc']) assert.equal(ispFormValid({ ...empty, server: 'x', port: p }), false, p);
  assert.equal(ispFormValid({ ...empty, server: 'x', port: '65535' }), true);
});
