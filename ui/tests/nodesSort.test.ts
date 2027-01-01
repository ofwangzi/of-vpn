import assert from 'node:assert/strict';
import test from 'node:test';
import { favoriteKey, normNodeSort, sortNodeRows, toggleFavorite } from '../src/screens/nodesSort.ts';

const rows = [
  { id: 'a', ms: 120 },
  { id: 'b', ms: null },
  { id: 'c', ms: 45 },
  { id: 'd', ms: null, delayTestFailed: true },
  { id: 'e', ms: 45 },
  { id: 'f', ms: 300, delayTestFailed: true },
];
const ids = (list: { id: string }[]) => list.map(r => r.id);

test('default sort keeps subscription order', () => {
  assert.deepEqual(ids(sortNodeRows(rows, 'default', new Set())), ['a', 'b', 'c', 'd', 'e', 'f']);
});

test('latency sort is ascending and puts untested / timed-out lines last in original order', () => {
  assert.deepEqual(ids(sortNodeRows(rows, 'latency', new Set())), ['c', 'e', 'a', 'b', 'd', 'f']);
});

test('skipped (unavailable) lines sort last even when they carry a latency', () => {
  const list = [{ id: 'a', ms: 80 }, { id: 's', ms: 10, skipped: true }, { id: 'b', ms: 90 }];
  assert.deepEqual(ids(sortNodeRows(list, 'latency', new Set())), ['a', 'b', 's']);
  assert.deepEqual(ids(sortNodeRows(list, 'default', new Set())), ['a', 's', 'b']);
});

test('favorites float to the top in either sort mode', () => {
  const fav = new Set(['e', 'b']);
  assert.deepEqual(ids(sortNodeRows(rows, 'default', fav)), ['b', 'e', 'a', 'c', 'd', 'f']);
  assert.deepEqual(ids(sortNodeRows(rows, 'latency', fav)), ['e', 'b', 'c', 'a', 'd', 'f']);
});

test('optimized copies follow the favorite of their base line', () => {
  const list = [{ id: 'x', ms: 90 }, { id: 'y-优选1', ms: 10, optimizedBase: 'y' }, { id: 'y', ms: 80 }];
  assert.equal(favoriteKey(list[1]), 'y');
  assert.deepEqual(ids(sortNodeRows(list, 'latency', new Set(['y']))), ['y-优选1', 'y', 'x']);
});

test('folded lines sort by the displayed copy but retain the original measurements', () => {
  const base = { id: 'base', ms: 90, skipped: true };
  const copy = { id: 'copy', optimizedBase: 'base', ms: 20 };
  const other = { id: 'other', ms: 55 };
  const sorted = sortNodeRows([other, base], 'latency', new Set(), row => row === base ? copy : row);
  assert.deepEqual(ids(sorted), ['base', 'other']);
  assert.equal(sorted[0], base);
  assert.equal(sorted[0].ms, 90);
});

test('sort does not mutate its input and ignores stale favorites', () => {
  const copy = rows.map(r => ({ ...r }));
  sortNodeRows(rows, 'latency', new Set(['gone']));
  assert.deepEqual(rows, copy);
  assert.deepEqual(ids(sortNodeRows(rows, 'default', new Set(['gone']))), ids(rows));
});

test('toggleFavorite adds and removes without touching other entries', () => {
  const one = toggleFavorite(['a'], 'b');
  assert.deepEqual(one, ['a', 'b']);
  assert.deepEqual(toggleFavorite(one, 'a'), ['b']);
  assert.deepEqual(toggleFavorite([], 'a'), ['a']);
});

test('normNodeSort falls back to default', () => {
  assert.equal(normNodeSort('latency'), 'latency');
  assert.equal(normNodeSort('name'), 'default');
  assert.equal(normNodeSort(undefined), 'default');
});
