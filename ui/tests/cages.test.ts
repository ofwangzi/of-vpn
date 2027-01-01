import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome, runMockBrowser } from './mockBrowser.ts';

test('Isolation in advanced settings', { skip: !chrome && 'Set CHROME_BIN to run browser regressions', timeout: 45000 }, async t => {
  const checks = await runMockBrowser(t, 'cages.browser.ts');
  for (const [label, passed] of checks) assert.ok(passed, label);
  assert.ok(checks.length);
  t.diagnostic(checks.length + ' browser assertions');
});
