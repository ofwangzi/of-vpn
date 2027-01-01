import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lineTail, quickSourceLabel } from '../src/ui/lineTail.ts';

test('quick switch keeps prefixed names and removes only a repeated city prefix', () => {
  const name = '【1.5x】中转|加拿大家宽CA';
  assert.equal(lineTail('加拿大', name), name);
  assert.equal(lineTail('美国', '美国 01'), '01');
});

test('only shorten a long URL-derived subdomain in a source chip', () => {
  const url = 'https://relay-west.example.invalid/';
  assert.equal(quickSourceLabel('relay-west.example.invalid', url), 'example.invalid');
  assert.equal(quickSourceLabel('我的订阅', url), '我的订阅');
  assert.equal(quickSourceLabel('sub.example.com', 'https://sub.example.com/'), 'sub.example.com');
  assert.equal(quickSourceLabel('relay-west.example.invalid', null), 'relay-west.example.invalid');
  assert.equal(quickSourceLabel('relay-west.example.invalid', 'invalid'), 'relay-west.example.invalid');
});
