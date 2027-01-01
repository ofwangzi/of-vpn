import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lineTail, quickSourceLabel } from '../src/ui/lineTail.ts';

test('quick switch keeps prefixed names and removes only a repeated city prefix', () => {
  const name = '【1.5x】中转|加拿大家宽CA';
  assert.equal(lineTail('加拿大', name), name);
  assert.equal(lineTail('美国', '美国 01'), '01');
});

test('only replace a long URL-derived hostname with the localized source kind', () => {
  const url = 'https://relay-west.example.invalid/';
  assert.equal(quickSourceLabel('relay-west.example.invalid', url, '第三方'), '第三方');
  assert.equal(quickSourceLabel('relay-west.example.invalid', url, 'Self-hosted'), 'Self-hosted');
  assert.equal(quickSourceLabel('我的订阅', url, '第三方'), '我的订阅');
  assert.equal(quickSourceLabel('sub.example.com', url, '第三方'), 'sub.example.com');
  assert.equal(quickSourceLabel('sub.example.com', 'https://sub.example.com/', '第三方'), 'sub.example.com');
  assert.equal(quickSourceLabel('relay-west.example.invalid', null, '第三方'), 'relay-west.example.invalid');
  assert.equal(quickSourceLabel('relay-west.example.invalid', 'invalid', '第三方'), 'relay-west.example.invalid');
});
