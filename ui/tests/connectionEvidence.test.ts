import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Cage, UiCage } from '../src/backend/types.ts';
import { interruptionNotice, cageOverview, cageState, mainCheckAvailable } from '../src/screens/connectionEvidence.ts';
import { sampleDesktopRoutes } from '../src/screens/desktopObservation.ts';

const cage: Cage = {
  id: 'edit', mode: 'desktopApp', appPath: 'C:/test/Editor.exe', enabled: true, egress: { node: 'test' },
  preset: 'custom', pinnedIp: '203.0.113.5', processBound: true,
};
const rt: UiCage = {
  id: cage.id, state: 'open', port: 1, reasonCode: '', checkedAt: 5,
  pinnedIp: cage.pinnedIp, exitIp: cage.pinnedIp, egress: 'test',
};

test('a dropped link and a configured mode never imply a verified block', () => {
  for (const mode of ['proxy', 'tun', 'both', null] as const) {
    const regular = interruptionNotice(mode, false);
    assert.equal(regular.title, mode === 'proxy' ? 'banner.downProxyTitle' : 'banner.blockUnconfirmedTitle');
    assert.equal(interruptionNotice(mode, true).title, 'banner.protLostTitle');
    assert.equal(mainCheckAvailable(mode, true), false);
    assert.equal(mainCheckAvailable(mode, false), mode === 'both' || mode === 'proxy');
  }
});

test('pending, no response, unconfirmed seal, disabled and offline cannot inflate a successful exit count', () => {
  assert.equal(cageState(cage, rt, true), 'open');
  assert.equal(cageState(cage, rt, false), 'offline');
  assert.equal(cageState(cage, undefined, true), 'blocked');
  assert.equal(cageState(cage, { ...rt, checkedAt: null }, true), 'unavailable');
  assert.equal(cageState(cage, { ...rt, exitIp: '203.0.113.6' }, true), 'unavailable');
  assert.equal(cageState(cage, { ...rt, state: 'tripped', reasonCode: 'sealUnconfirmed' }, true), 'unavailable');
  for (const state of ['blocked', 'closing', 'unavailable', 'tripped']) {
    const row = { ...rt, state };
    assert.equal(cageState(cage, row, true), state);
    const summary = cageOverview([cage], [row], true);
    assert.equal(summary.open, 0);
    assert.equal(summary.tripped, Number(state === 'tripped'));
  }
  const disabled = { ...cage, enabled: false };
  assert.equal(cageState(disabled, rt, true), 'disabled');
  assert.deepEqual(cageOverview([disabled], [{ ...rt, observedHosts: 8, unknownHosts: 1 }], true), {
    enabled: 0, open: 0, tripped: 0, pending: 0, observed: 0, unknown: 0, otherRoutes: 0,
  });
});

test('a successful IP probe cannot suppress other-route evidence; details are scoped and bounded', () => {
  const line = { host: 'valid.test', network: 'tcp', chain: 'B', cageRouteId: 'edit', processPath: 'c:/test/editor.exe' };
  const rows = [
    ...Array(115).fill(line),
    { ...line, processPath: 'C:/unrelated/Editor.exe', host: 'other.test' },
    { ...line, cageRouteId: null, chain: 'A', host: 'miss.test' },
  ];
  const { counts, details } = sampleDesktopRoutes([cage], rows);
  const summary = cageOverview([cage], [rt], true, counts);
  assert.equal(summary.open, 1);
  assert.equal(summary.otherRoutes, 1);
  assert.equal(summary.observed, 0);
  assert.deepEqual(counts.get('edit'), { matched: 115, elsewhere: 1, unknown: 0 });
  assert.equal(details.get('edit')?.length, 100);
  assert.deepEqual(details.get('edit')?.[0], { host: 'miss.test', network: 'tcp', chain: 'A', outcome: 'elsewhere' });
  assert.equal(details.get('edit')?.some(r => r.host === 'other.test'), false);
  assert.equal(cageOverview([cage], [rt], false, counts).otherRoutes, 0);
});
