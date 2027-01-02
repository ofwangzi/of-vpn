import assert from 'node:assert/strict';
import test from 'node:test';
import { SETTINGS_SECTIONS, initialSettingsLocation, settingsForPage, settingsLocation } from '../src/screens/settingsModel.ts';
import { captionLayout } from '../src/ui/captionLayout.ts';
import { zhCN } from '../src/i18n/zh-CN.ts';
import { en } from '../src/i18n/en.ts';
import { runMockBrowser } from './mockBrowser.ts';

test('settings categories and legacy shortcuts resolve to a single modal location', () => {
  for (const [section, key] of Object.entries(SETTINGS_SECTIONS)) {
    assert.ok(zhCN[key] && en[key]);
    assert.deepEqual(settingsForPage('settings', section), { section });
  }
  for (const target of ['home', 'nodes', 'network', 'rules', 'cf', 'analysis', 'connections']) {
    assert.equal(settingsForPage(target), null);
  }
  assert.deepEqual(settingsForPage('cages'), { section: 'cages' });
  assert.deepEqual(settingsForPage('logs'), { section: 'advanced', panel: 'logs' });
  for (const [target, section] of Object.entries({
    hotkeys: 'general', schedule: 'appearance', dns: 'network', ports: 'network', bandwidth: 'network',
    split: 'network', isp: 'network', scope: 'cages', profiles: 'data', backup: 'data', faq: 'about', privacy: 'about',
  })) {
    assert.deepEqual(settingsForPage('settings', target), { section, panel: target });
  }
  assert.deepEqual(settingsLocation('reset'), { section: 'advanced', panel: 'reset' });
  assert.deepEqual(settingsLocation('diagnostics'), { section: 'advanced' });
  assert.deepEqual(settingsLocation('aiGuard'), { section: 'network', panel: 'aiGuard' });
  for (const unknown of [null, 'constructor', 'other']) assert.deepEqual(settingsLocation(unknown), { section: 'general' });
});

test('isolation links and corporate VPN shortcuts preserve their destination on first load', () => {
  const route = (query: string) => initialSettingsLocation(new URLSearchParams(query));
  for (const query of ['page=cages', 'section=cages', 'page=settings&section=cages', 'page=settings&section=advanced&expand=cages']) {
    assert.deepEqual(route(query), { section: 'cages' });
  }
  assert.equal(route('page=nodes&section=cages'), null);
  assert.deepEqual(route('page=settings&section=advanced'), { section: 'advanced' });
  assert.deepEqual(route('page=settings&section=network&advcorp=1'), { section: 'network', panel: 'split' });
});

test('caption geometry reserves a non-scrolling gap and clears native controls', () => {
  for (const win11 of [false, true]) {
    const c = captionLayout(win11);
    assert.equal(c.contentTop - (c.top + c.height), 16);
    assert.ok(c.contentTop - c.dragHeight >= 12);
    assert.ok(c.dragRight >= c.buttonWidth * 3 + c.inset * 2 + c.right);
    if (win11) assert.deepEqual([c.top, c.right, c.buttonWidth, c.buttonHeight], [0, 0, 46, 32]);
  }
});

test('settings layers, navigation and caption spacing in the rendered app', { timeout: 60000 }, async t => {
  const checks = await runMockBrowser(t, 'settingsModal.browser.ts');
  const failed = checks.filter(([, ok]) => !ok).map(([label]) => label);
  assert.deepEqual(failed, []);
  assert.ok(checks.length >= 700, 'incomplete modal and layout checks');
  t.diagnostic(checks.length + ' browser assertions');
});
