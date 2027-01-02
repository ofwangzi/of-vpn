import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runMockBrowser } from './mockBrowser.ts';

test('Chinese desktop layout and node states', { timeout: 180000 }, async t => {
  const checks = await runMockBrowser(t, 'desktopLayout.browser.ts', [{
    name: 'desktop-fixtures',
    transform(code, id) {
      if (!id.endsWith('/src/backend/mock.ts')) return;
      // Inject the same UI snapshot the controller emits. Keep production and demo defaults unchanged.
      return code + `
        const name = '【1.5x】中转|加拿大家宽CA';
        const source = state.sources.find(s => s.id === 'xh');
        Object.assign(source, { name: q.has('renamed') ? '加拿大专线' : 'relay-west.example.invalid', masked: 'https://relay-west.example.invalid/' });
        state.sources.find(s => s.own).name = 'sub.example.com';
        state.nodes = ['01', '02', '03', '04', '05'].map(i => own(i, '美国', i + ' · 原生', null, [-98.5, 39.8]));
        const pinned = ext(name, source.id, name, 'VLESS', null, [-106.3, 56.1]);
        pinned.city = '加拿大';
        state.nodes.push(pinned);
        if (q.get('page') === 'nodes') {
          state.nodes = ['01', '02', '03', '04', '05'].map(id => {
            const n = ext(id, source.id, '香港', 'Hysteria2', null, [114.2, 22.3]);
            n.name = '[1x] HY2|香港动态家宽-' + id + 'HK';
            if (id === '01' || id === '05') Object.assign(n, { insecure: true, skipped: true, skipReason: '这条线路不安全（无法确认对方服务器身份），已略过' });
            if (id >= '03') Object.assign(n, { delayTestFailed: true, delayTestReason: id === '04' ? 'google' : 'line' });
            return n;
          });
        }
        state.selected = state.settings.selected = state.active = name;
      `;
    },
  }]);
  for (const [label, passed] of checks) assert.ok(passed, label);
  assert.ok(checks.length);
  t.diagnostic(checks.length + ' browser assertions');
});
