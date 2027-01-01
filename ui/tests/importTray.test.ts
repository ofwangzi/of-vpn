import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runMockBrowser } from './mockBrowser.ts';

for (const [flow, name, expectedChecks] of [
  ['files', 'Pick, drop, cancel and import local files with optional Clash rule migration', 35],
  ['edits', 'File edits stay inline-only across late previews until explicitly cleared', 12],
  ['replace', 'Editing a self-hosted subscription hides old and late URL reveals', 5],
  ['traffic', 'Settings confirmations preserve concurrent traffic and DNS changes', 7],
  ['confirm', 'Tray Proxy Only confirmation protects the main window in English and Chinese', 13],
  ['popover', 'Tray popover toggles connection and switches between a line and Auto', 6],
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
          };
        `;
      },
    }]);
    for (const [label, passed] of checks) assert.ok(passed, label);
    assert.equal(checks.length, expectedChecks, 'Incomplete browser scenario');
    t.diagnostic(checks.length + ' browser assertions');
  });
}
