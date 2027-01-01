import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runMockBrowser } from './mockBrowser.ts';

test('Chinese desktop layout and node states', { timeout: 45000 }, async t => {
  const checks = await runMockBrowser(t, 'desktopLayout.browser.ts', [{
    name: 'desktop-fixtures',
    transform(code, id) {
      if (!id.endsWith('/src/backend/mock.ts')) return;
      // Inject the same UI snapshot the controller emits. Keep production and demo defaults unchanged.
      return code + `
        const name = '【1.5x】中转|加拿大家宽CA';
        const source = state.sources.find(s => s.id === 'xh');
        Object.assign(source, { name: 'relay-west.example.invalid', masked: 'https://relay-west.example.invalid/' });
        const pinned = ext(name, source.id, name, 'VLESS', null, [-106.3, 56.1]);
        pinned.city = '加拿大';
        state.nodes.push(pinned);
        state.selected = state.settings.selected = state.active = name;
      `;
    },
  }]);
  for (const [label, passed] of checks) assert.ok(passed, label);
  assert.ok(checks.length);
  t.diagnostic(checks.length + ' browser assertions');
});
