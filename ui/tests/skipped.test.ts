import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runMockBrowser } from './mockBrowser.ts';

test('skipped pinned lines and optimized copies', { timeout: 45000 }, async t => {
  const checks = await runMockBrowser(t, 'skipped.browser.ts', [{
    name: 'skipped-fixtures',
    transform(code, id) {
      if (!id.endsWith('/src/backend/mock.ts')) return;
      return code + `
        const base = ext('Office', 'xh', 'Office', 'VLESS', null, [0, 0]);
        const skip = { skipped: true, skipReason: '这条线路不安全（无法确认对方服务器身份），已略过' };
        state.sources.find(s => s.id === 'xh').name = 'Long subscription name '.repeat(8);
        state.selected = state.settings.selected = state.active = base.id;
        state.nodes = q.get('page') === 'home' ? [{ ...base, ...skip }] : [
          base,
          { ...base, ...skip, id: 'skip', name: 'Copy 1', optimizedIndex: 1, optimizedBase: base.name, optimizedIp: '192.0.2.1' },
          { ...base, id: 'test', name: 'Copy 2', optimizedIndex: 2, optimizedBase: base.name, optimizedIp: '192.0.2.2' },
        ];
      `;
    },
  }]);
  assert.ok(checks.length);
  for (const [label, passed] of checks) assert.ok(passed, label);
});
