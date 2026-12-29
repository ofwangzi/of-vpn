import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import { filterLogs } from '../src/screens/logsModel.ts';

const LOGS = [
  '2026-11-15 09:12:03Z INFO  ofvpn_service: ofVPN service 0.2.0 starting',
  '2026-11-15 09:12:10Z WARN  ofvpn_service::core: outbound failed',
  '  caused by: connection reset',
  '2026-12-03 08:11:30Z ERROR ofvpn_client::ctl: reload rejected',
  '  caused by: generated config failed validation',
  '2026-12-03 08:11:31Z INFO  ofvpn_client::ctl: message mentions ERROR in text',
];

test('keyword + level filter keeps the level of continuation lines whose entry header does not match', () => {
  assert.deepEqual(filterLogs(LOGS, 'caused by', 'err'), ['  caused by: generated config failed validation']);
  assert.deepEqual(filterLogs(LOGS, 'caused by', 'warn'), ['  caused by: connection reset']);
  assert.deepEqual(filterLogs(LOGS, 'caused by', 'info'), []);
  assert.deepEqual(filterLogs(LOGS, '', 'err'), [LOGS[3], LOGS[4]]);
  assert.deepEqual(filterLogs(LOGS, 'ERROR', 'info'), [LOGS[5]]);
  assert.deepEqual(filterLogs(LOGS, 'caused', 'all'), [LOGS[2], LOGS[4]]);
});

test('tray 仅系统代理 asks the main window to confirm before switching', () => {
  const store = fs.readFileSync(new URL('../src/store.tsx', import.meta.url), 'utf8');
  assert.match(store, /api\.on\('tray-confirm-proxy-only'/);
  assert.match(store, /askConfirm\(proxyOnlyWarning\(/);
  const rust = fs.readFileSync(new URL('../../src-tauri/src/main.rs', import.meta.url), 'utf8');
  assert.match(rust, /Action::ConfirmProxyOnly/);
  assert.match(rust, /emit_to\("main", tray_menu::EV_CONFIRM_PROXY_ONLY/);
  const menu = fs.readFileSync(new URL('../../src-tauri/src/tray_menu.rs', import.meta.url), 'utf8');
  assert.match(menu, /ID_MODE_PROXY => Action::ConfirmProxyOnly/);
});

test('main window accepts HTML5 file drops and stray file drops do not navigate the webview', () => {
  const conf = JSON.parse(fs.readFileSync(new URL('../../src-tauri/tauri.conf.json', import.meta.url), 'utf8')) as { app: { windows: { label: string; dragDropEnabled?: boolean }[] } };
  assert.equal(conf.app.windows.find(w => w.label === 'main')?.dragDropEnabled, false);
  const main = fs.readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8');
  assert.match(main, /includes\('Files'\)\) e\.preventDefault\(\)/);
});
