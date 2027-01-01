import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runMockBrowser } from './mockBrowser.ts';

test('Chinese desktop layout and node states', { timeout: 45000 }, async t => {
  const checks = await runMockBrowser(t, 'desktopLayout.browser.ts');
  for (const [label, passed] of checks) assert.ok(passed, label);
  assert.ok(checks.length);
  t.diagnostic(checks.length + ' browser assertions');
});
