import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import {
  filterLogsByLevel, getSessionLogLevelFilter, logLineLevel, normalizeLogLevelFilter,
  setSessionLogLevelFilter,
} from '../src/screens/logsModel.ts';
import { settingsForPage, settingsLocation } from '../src/screens/settingsModel.ts';
import { fixedExitLabel } from '../src/screens/fixedExitEntry.ts';
import { normalizeSubRefreshInterval, SUB_REFRESH_OPTIONS } from '../src/screens/subRefreshModel.ts';

const LOGS = [
  '2026-11-15 09:12:03Z INFO  ofvpn_service: ofVPN service 0.2.0 starting',
  '2026-11-15 09:12:10Z WARN  ofvpn_service::core: outbound/vless[美国-优选1]: connection reset by peer',
  '  caused by: connection reset',
  '2026-12-03 08:11:30Z ERROR ofvpn_client::ctl: reload rejected: generated config failed validation',
  '2026-12-03 08:11:31Z INFO  ofvpn_client::ctl: message mentions ERROR in text',
];

test('log level is read from the token after the timestamp', () => {
  assert.equal(logLineLevel(LOGS[0]), 'info');
  assert.equal(logLineLevel(LOGS[1]), 'warn');
  assert.equal(logLineLevel(LOGS[3]), 'err');
  // a level word inside the message does not change the level
  assert.equal(logLineLevel(LOGS[4]), 'info');
  assert.equal(logLineLevel('2026-12-03 08:11:31Z DEBUG ofvpn: detail'), 'info');
  assert.equal(logLineLevel('  caused by: connection reset'), null);
});

test('level filter keeps only the chosen level and carries continuation lines', () => {
  assert.deepEqual(filterLogsByLevel(LOGS, 'all'), LOGS);
  assert.deepEqual(filterLogsByLevel(LOGS, 'warn'), [LOGS[1], LOGS[2]]);
  assert.deepEqual(filterLogsByLevel(LOGS, 'err'), [LOGS[3]]);
  assert.deepEqual(filterLogsByLevel(LOGS, 'info'), [LOGS[0], LOGS[4]]);
  assert.deepEqual(filterLogsByLevel([], 'err'), []);
});

test('log level filter choice is remembered for the session and rejects junk', () => {
  assert.equal(getSessionLogLevelFilter(), 'all');
  setSessionLogLevelFilter('warn');
  assert.equal(getSessionLogLevelFilter(), 'warn');
  setSessionLogLevelFilter('bogus' as never);
  assert.equal(getSessionLogLevelFilter(), 'all');
  assert.equal(normalizeLogLevelFilter('err'), 'err');
  assert.equal(normalizeLogLevelFilter(undefined), 'all');
});

test('logs screen wires the level filter, keeps live region and combines with keyword search', () => {
  const src = fs.readFileSync(new URL('../src/screens/Logs.tsx', import.meta.url), 'utf8');
  assert.match(src, /data-testid="logs-level"/);
  assert.match(src, /filterLogs\(all, q, level\)/);
  assert.match(src, /aria-live="polite"/);
  assert.match(src, /getSessionLogLevelFilter/);
});

test('fixed exit entry summarizes the configured exit without exposing credentials', () => {
  assert.equal(fixedExitLabel(null, 'x'), 'x');
  assert.equal(fixedExitLabel({ exitKind: 'server', protocol: 'socks', server: '203.0.113.10', port: 1080 }, 'x'), 'SOCKS5 203.0.113.10:1080');
  assert.equal(fixedExitLabel({ exitKind: 'server', protocol: 'http', server: ' exit.example ', port: 8080 }, 'x'), 'HTTP exit.example:8080');
  assert.equal(fixedExitLabel({ exitKind: 'server', protocol: 'socks', server: '' }, 'x'), 'x');
  assert.equal(fixedExitLabel({ exitKind: 'node', exitNode: '东京 Hysteria2', server: '203.0.113.10' }, 'x'), '东京 Hysteria2');
  assert.equal(fixedExitLabel({ exitKind: 'node', exitNode: '  ' }, 'x'), 'x');
});

test('rules page shows the fixed exit entry and opens its Network settings panel', () => {
  const src = fs.readFileSync(new URL('../src/screens/Rules.tsx', import.meta.url), 'utf8');
  assert.match(src, /<FixedExitEntry /);
  assert.match(src, /<FixedExitEntry [^\n]*onOpen=\{\(\) => openSettings\('isp'\)\}/);
  assert.match(src, /data-testid="rules-fixed-exit"/);
  assert.deepEqual(settingsLocation('isp'), { section: 'network', panel: 'isp' });
  assert.deepEqual(settingsForPage('isp'), { section: 'network', panel: 'isp' });
  const settings = fs.readFileSync(new URL('../src/screens/Settings.tsx', import.meta.url), 'utf8');
  assert.match(settings, /<Entry panel="isp"[\s\S]*?<Isp embedded \/>/);
});

test('subscription refresh interval presets normalize unknown values to 12h', () => {
  assert.deepEqual([...SUB_REFRESH_OPTIONS], ['3h', '6h', '12h', '24h', 'off']);
  for (const v of SUB_REFRESH_OPTIONS) assert.equal(normalizeSubRefreshInterval(v), v);
  assert.equal(normalizeSubRefreshInterval(undefined), '12h');
  assert.equal(normalizeSubRefreshInterval('1h'), '12h');
  const settings = fs.readFileSync(new URL('../src/screens/Settings.tsx', import.meta.url), 'utf8');
  assert.match(settings, /data-testid="sub-refresh-interval"/);
  assert.match(settings, /setSettings\(\{ subRefreshInterval: v \}\)/);
});
