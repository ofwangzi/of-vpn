import { test } from 'node:test';
import assert from 'node:assert/strict';
import { downState } from '../src/screens/downNotice.ts';
import { importOnce } from '../src/screens/importOnce.ts';

test('only an armed TUN takeover may claim that traffic is blocked', () => {
  assert.equal(downState('tun', false), 'protected');
  assert.equal(downState('both', false), 'protected');
  assert.equal(downState('proxy', false), 'proxy');
  assert.equal(downState(null, false), 'proxy');
  for (const m of ['tun', 'both', 'proxy', null] as const) assert.equal(downState(m, true), 'lost');
});

test('re-entering the import step reuses the running or finished import', async () => {
  const cache = new Map<string, Promise<number>>();
  let calls = 0;
  let finish: (n: number) => void = () => {};
  const run = () => { calls++; return new Promise<number>(r => { finish = r; }); };
  const a = importOnce(cache, 'k', run);
  assert.equal(importOnce(cache, 'k', run), a);
  finish(7);
  assert.equal(await a, 7);
  assert.equal(await importOnce(cache, 'k', run), 7);
  assert.equal(calls, 1);
});

test('a failed import can be retried', async () => {
  const cache = new Map<string, Promise<number>>();
  await assert.rejects(importOnce(cache, 'k', () => Promise.reject(new Error('x'))));
  assert.equal(await importOnce(cache, 'k', () => Promise.resolve(1)), 1);
});
