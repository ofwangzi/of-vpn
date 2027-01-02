import test from 'node:test';
import assert from 'node:assert/strict';
import { computeSunTimes, fmtMinutes, isInDarkRange, resolveAutoTheme } from '../src/themeSchedule.ts';

test('跨午夜与日间深色时段判定准确', () => {
  // 19:00 -> 07:00
  assert.equal(isInDarkRange(22 * 60, 19 * 60, 7 * 60), true);
  assert.equal(isInDarkRange(2 * 60, 19 * 60, 7 * 60), true);
  assert.equal(isInDarkRange(7 * 60, 19 * 60, 7 * 60), false);
  assert.equal(isInDarkRange(12 * 60, 19 * 60, 7 * 60), false);
  // 同日起止 08:00 -> 18:00
  assert.equal(isInDarkRange(12 * 60, 8 * 60, 18 * 60), true);
  assert.equal(isInDarkRange(20 * 60, 8 * 60, 18 * 60), false);
});

test('北京与上海离线日出日落时间处于合理天文区间', () => {
  // 2026-06-21 夏至，北京 UTC+8
  const summer = computeSunTimes(new Date(2026, 5, 21, 12, 0), 39.9, 116.41, 8);
  assert.ok(summer.sunriseMin >= 4 * 60 + 30 && summer.sunriseMin <= 5 * 60 + 15, fmtMinutes(summer.sunriseMin));
  assert.ok(summer.sunsetMin >= 19 * 60 + 15 && summer.sunsetMin <= 20 * 60 + 15, fmtMinutes(summer.sunsetMin));

  // 2026-12-21 冬至，上海 UTC+8
  const winter = computeSunTimes(new Date(2026, 11, 21, 12, 0), 31.23, 121.47, 8);
  assert.ok(winter.sunriseMin >= 6 * 60 + 30 && winter.sunriseMin <= 7 * 60 + 15, fmtMinutes(winter.sunriseMin));
  assert.ok(winter.sunsetMin >= 16 * 60 + 40 && winter.sunsetMin <= 17 * 60 + 30, fmtMinutes(winter.sunsetMin));
});

test('resolveAutoTheme 按 custom 与 sun 模式返回正确明暗外观', () => {
  const custom = { mode: 'custom' as const, darkStart: '20:00', darkEnd: '06:30', lat: null, lon: null, city: null };
  assert.equal(resolveAutoTheme(custom, new Date(2026, 5, 1, 21, 0)).mode, 'dark');
  assert.equal(resolveAutoTheme(custom, new Date(2026, 5, 1, 10, 0)).mode, 'light');

  const sun = { mode: 'sun' as const, darkStart: '19:00', darkEnd: '07:00', lat: 31.23, lon: 121.47, city: '上海' };
  assert.equal(resolveAutoTheme(sun, new Date(2026, 5, 21, 12, 0), 8).mode, 'light');
  assert.equal(resolveAutoTheme(sun, new Date(2026, 5, 21, 23, 0), 8).mode, 'dark');

  const nyc = { mode: 'sun' as const, darkStart: '19:00', darkEnd: '07:00', lat: 40.71, lon: -74.01, city: '纽约' };
  assert.equal(resolveAutoTheme(nyc, new Date(2026, 5, 21, 12, 0), -4).mode, 'light');
  assert.equal(resolveAutoTheme(nyc, new Date(2026, 5, 21, 23, 0), -4).mode, 'dark');
});

test('sun schedule uses the local calendar day across DST and leap years, like the shell', () => {
  const previous = process.env.TZ;
  try {
    process.env.TZ = 'America/New_York';
    const nyc = { mode: 'sun' as const, darkStart: '19:00', darkEnd: '07:00', lat: 40.71, lon: -74.01, city: '纽约' };
    // Midnight on April 1 is an hour closer to January 1 after the spring clock change.
    assert.deepEqual(resolveAutoTheme(nyc, new Date(2026, 3, 1, 6, 41), -4),
      { mode: 'light', sunrise: '06:41', sunset: '19:19' });
    assert.deepEqual(resolveAutoTheme(nyc, new Date(2024, 11, 1, 7), -5),
      { mode: 'light', sunrise: '07:00', sunset: '16:30' });
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

test('sun schedule distinguishes polar night from midnight sun', () => {
  const north = { mode: 'sun' as const, darkStart: '19:00', darkEnd: '07:00', lat: 78, lon: 0, city: null };
  const winter = new Date(2026, 11, 21, 12);
  const summer = new Date(2026, 5, 21, 0);
  assert.equal(resolveAutoTheme(north, winter, 0).mode, 'dark');
  assert.equal(resolveAutoTheme(north, summer, 0).mode, 'light');
  assert.equal(resolveAutoTheme({ ...north, lat: -78 }, summer, 0).mode, 'dark');
});
