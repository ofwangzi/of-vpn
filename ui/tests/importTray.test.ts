import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runMockBrowser } from './mockBrowser.ts';

for (const [flow, name, expectedChecks] of [
  ['startup', 'Startup respects saved language and newer state pushes over stale data', 10],
  ['theme', 'Auto theme uses the current time on selection and window restore', 5],
  ['home', 'Home discards obsolete health results and closes the AI line picker on recovery', 9],
  ['entries', 'Settings shortcut and AI Guard Add Line preserve the current task', 14],
  ['logs', 'Log auto-refresh respects pauses and slow reads from each source', 13],
  ['connections', 'Connections keep slow polls and preserve the paused list on a late error', 8],
  ['hotkeys', 'Hotkey registration alerts survive stale status reads, failed retries and navigation', 54],
  ['notifications', 'Toasts respect desktop visibility and keep backend warnings in the selected language', 29],
  ['feedback', 'Dialog feedback follows the active layer and keeps the diagnostic path', 16],
  ['prompts', 'Window prompts wait for active dialogs and retain independent decisions', 21],
  ['menus', 'Opaque menus stay in view and yield keyboard focus to a modal', 28],
  ['onboard', 'Onboarding keeps import results and prevents skipping a required preview', 22],
  ['files', 'Pick, drop, cancel and import local files with optional Clash rule migration', 42],
  ['edits', 'File edits stay inline-only across late previews until explicitly cleared', 14],
  ['replace', 'Editing a self-hosted subscription hides old and late URL reveals', 8],
  ['traffic', 'Settings confirmations preserve concurrent traffic and DNS changes', 8],
  ['confirm', 'Tray Proxy Only confirmation protects the main window in English and Chinese', 17],
  ['popover', 'Tray popover toggles connection and switches between a line and Auto', 9],
  ['transparency', 'The open tray follows Reduce Transparency changes in another window', 7],
] as const) {
  test(name, { timeout: 45000 }, async t => {
    const checks = await runMockBrowser(t, 'importTray.browser.ts?flow=' + flow, [{
      name: 'import-tray-fixture',
      transform(source, id) {
        if (!id.endsWith('/src/backend/mock.ts')) return;
        // Only this Vite test server can drive the mock's private event dispatcher.
        return source + `
          import { act } from 'react';
          window.__testBackend = {
            api, act, requestProxyOnly: () => emit('tray-confirm-proxy-only', null),
            requestSettings: () => emit('tray-open-settings', null),
            visibility: value => emit('visibility', value),
            pushState: value => emit('state', value),
            notify: message => emit('toast', message),
            status: value => emit('hotkeys-status', value),
          };
          if (${flow === 'theme'}) Date.now = () => new Date(2026, 5, 21, 12).getTime();
          if (${flow === 'startup'}) {
            state.settings.language = 'en';
            if (q.has('pushOnly')) {
              api.getState = async () => {
                const pushState = () => emit('state', structuredClone(state));
                if (q.get('pushOnly') === 'late') setTimeout(pushState, 0);
                else pushState();
                throw new Error('initial read failed');
              };
            }
            if (q.has('pushFirst')) {
              const pending = Promise.withResolvers();
              window.__testBackend.finishStartup = pending.resolve;
              api.getState = async () => {
                emit('state', structuredClone(state));
                await pending.promise;
                return { ...state, sources: [], settings: { ...state.settings, language: 'zh-CN' } };
              };
            }
          }
        `;
      },
    }]);
    for (const [label, passed] of checks) assert.ok(passed, label);
    assert.equal(checks.length, expectedChecks, 'Incomplete browser scenario');
    t.diagnostic(checks.length + ' browser assertions');
  });
}
