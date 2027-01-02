// Exercise the mock app with real browser layout, focus and scroll events.
// Set CHROME_BIN to run with a Chromium executable outside the default paths.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'vite';
import { chrome, runMockBrowser } from './mockBrowser.ts';

test('Mini, Standard and Wide interactions', { skip: !chrome && 'Set CHROME_BIN to run browser regressions', timeout: 45000 }, async t => {
  const checks = await runMockBrowser(t, 'responsive.browser.ts');
  assert.ok(checks.length);
  for (const [name, passed] of checks) {
    await t.test(name, () => assert.ok(passed, name));
  }
});

test('WebGL canvases aria-hidden and OS prefers-reduced-transparency / prefers-contrast fallback', { skip: !chrome && 'Set CHROME_BIN to run browser regressions', timeout: 45000 }, async t => {
  const profile = mkdtempSync(join(tmpdir(), 'ofvpn-ui-a11y-'));
  process.env.VITE_BACKEND = 'mock';
  const server = await createServer({
    root: import.meta.dirname + '/..',
    cacheDir: join(profile, 'vite-cache'),
    server: { host: '127.0.0.1', port: 0, hmr: false },
  });
  await server.listen();
  const chromeArgs = [
    '--headless', '--disable-gpu', '--no-first-run', '--disable-dev-shm-usage', '--disable-background-networking',
    '--remote-debugging-port=0',
    ...(process.env.CI ? ['--no-sandbox'] : []),
    '--user-data-dir=' + profile,
    'about:blank',
  ];
  const proc = spawn(chrome!, chromeArgs, { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise<string>((resolve, reject) => {
    let buf = '';
    proc.stderr!.on('data', chunk => {
      buf += String(chunk);
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) resolve(m[1]);
    });
    proc.on('error', reject);
    proc.on('exit', code => reject(new Error('Chrome exited before CDP ready: ' + code)));
  });

  // Find the page target websocket
  const port = new URL(wsUrl).port;
  const targets = await fetch(`http://127.0.0.1:${port}/json/list`).then(r => r.json()) as { type: string; webSocketDebuggerUrl: string }[];
  const pageTarget = targets.find(x => x.type === 'page');
  assert.ok(pageTarget?.webSocketDebuggerUrl, 'CDP page target found');

  const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
  await new Promise<void>((resolve, reject) => {
    ws.addEventListener('open', () => resolve(), { once: true });
    ws.addEventListener('error', reject, { once: true });
  });

  let nextId = 1;
  const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  const exceptions: string[] = [];
  ws.addEventListener('message', ev => {
    const msg = JSON.parse(String(ev.data)) as { id?: number; result?: unknown; error?: { message: string }; method?: string; params?: { exceptionDetails?: { text: string }; type?: string; args?: { value?: unknown }[] } };
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id)!;
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message));
      else p.resolve(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      exceptions.push(msg.params?.exceptionDetails?.text ?? 'exception');
    } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
      exceptions.push('console.error: ' + (msg.params.args ?? []).map(a => String(a.value ?? '')).join(' '));
    }
  });

  const cdp = (method: string, params: Record<string, unknown> = {}) => new Promise<Record<string, unknown>>((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });

  const evalJs = async <T>(expression: string): Promise<T> => {
    const res = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }) as { result?: { value: T }; exceptionDetails?: { text: string } };
    if (res.exceptionDetails) throw new Error(res.exceptionDetails.text);
    return res.result!.value;
  };

  t.after(async () => {
    ws.close();
    if (proc.kill()) await once(proc, 'close');
    await server.close();
    rmSync(profile, { recursive: true, force: true, maxRetries: 3 });
  });

  await cdp('Page.enable');
  await cdp('Runtime.enable');
  await cdp('Emulation.setDeviceMetricsOverride', { width: 1100, height: 720, deviceScaleFactor: 1, mobile: false });
  const until = async (condition: string, message: string) => {
    const passed = await evalJs<boolean>(`(async () => {
      const deadline = performance.now() + 7500;
      do {
        if (${condition}) return true;
        await new Promise(requestAnimationFrame);
      } while (performance.now() < deadline);
      return false;
    })()`);
    assert.ok(passed, message);
  };
  const open = async (params = '') => {
    const loaded = new Promise<void>(resolve => {
      function onLoad(event: MessageEvent) {
        if (JSON.parse(String(event.data)).method !== 'Page.loadEventFired') return;
        ws.removeEventListener('message', onLoad);
        resolve();
      }
      ws.addEventListener('message', onLoad);
    });
    const url = server.resolvedUrls!.local[0] + '?view=main&frame=client&freeze=1&lang=en' + params;
    await cdp('Page.navigate', { url });
    await loaded;
    await until(`window.__app?.nodes?.length && document.querySelector('[data-viewport-tier="wide"]')`, 'wide mock app loaded');
  };
  const media = async (reduce: boolean, contrast: boolean) => {
    await cdp('Emulation.setEmulatedMedia', { features: [
      { name: 'prefers-reduced-transparency', value: reduce ? 'reduce' : 'no-preference' },
      { name: 'prefers-contrast', value: contrast ? 'more' : 'no-preference' },
    ] });
    await until(`matchMedia('(prefers-reduced-transparency: reduce)').matches === ${reduce}
      && matchMedia('(prefers-contrast: more)').matches === ${contrast}`, 'browser applied the requested media features');
  };
  const toggle = `document.querySelector('[data-testid="reduce-transparency"] [role="switch"]')`;
  const saved = `localStorage.getItem('ofvpn.reducedTransparency')`;
  const checkTransparency = async (expected: boolean, reason: string) => {
    // MediaQueryList change events and React commits can span several frames under load.
    await until(`document.documentElement.dataset.reducedTransparency === '${expected}'
      && window.__app.reducedTransparency === ${expected}
      && ${toggle}?.getAttribute('aria-checked') === '${expected}'`, reason);
    const sidebarFilter = await evalJs<string | null>(`(() => {
      const sidebar = document.querySelector('.apple-sidebar-glass');
      return sidebar && getComputedStyle(sidebar).backdropFilter;
    })()`);
    assert.equal(sidebarFilter, expected ? 'none' : null, reason + ' (wide sidebar fallback)');
    const material = await evalJs<{ frame: boolean; solid: boolean; plain: boolean }>(`(() => {
      const detail = document.querySelector('.settings-detail');
      const frame = detail.closest('.dialog-panel');
      const solid = [detail, ...detail.querySelectorAll('.card, [role=switch], [role=radiogroup]')].every(node => {
        const style = getComputedStyle(node);
        return !style.backgroundColor.includes('rgba') && !style.backgroundColor.includes('/') && style.backdropFilter === 'none' && style.backgroundImage === 'none';
      });
      return { frame: getComputedStyle(frame).backdropFilter !== 'none', solid, plain: !detail.querySelector('canvas') };
    })()`);
    assert.deepEqual(material, { frame: !expected, solid: true, plain: true }, reason + ' (settings material layers)');
  };
  const checkCanvases = async () => {
    const canvases = await evalJs<{ count: number; bad: number }>(`(() => {
      const all = [...document.querySelectorAll('canvas')];
      return { count: all.length, bad: all.filter(c => c.getAttribute('aria-hidden') !== 'true' || c.tabIndex !== -1).length };
    })()`);
    assert.ok(canvases.count >= 1, 'expected decorative canvases in normal mode');
    assert.equal(canvases.bad, 0, 'all decorative canvases carry aria-hidden="true" and tabIndex=-1');
  };

  await media(false, false);
  await open();
  assert.equal(await evalJs('document.documentElement.dataset.reducedTransparency'), 'false');
  await checkCanvases();
  await evalJs("window.__app.openSettings('appearance')");
  await checkTransparency(false, 'Appearance reflects the system default');
  await checkCanvases();

  await media(true, false);
  await checkTransparency(true, 'prefers-reduced-transparency: reduce activates the fallback');
  await media(false, false);
  await checkTransparency(false, 'clearing reduced transparency restores glass');
  await media(false, true);
  await checkTransparency(true, 'prefers-contrast: more activates the fallback');
  await evalJs("document.querySelector('.settings-nav button').focus()");
  for (const type of ['keyDown', 'keyUp']) {
    await cdp('Input.dispatchKeyEvent', { type, key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
  }
  await until(`(() => {
    const active = document.querySelector('.settings-nav [aria-current]');
    const selected = getComputedStyle(active);
    const normal = getComputedStyle(document.querySelector('.settings-nav button:not([aria-current])'));
    return active === document.activeElement && selected.backgroundColor !== normal.backgroundColor
      && selected.fontWeight !== normal.fontWeight && selected.outlineStyle === 'solid' && parseFloat(selected.outlineWidth) >= 2;
  })()`, 'Increase Contrast keeps focus and selection distinct');
  await media(true, true);
  await checkTransparency(true, 'both system preferences activate the fallback');
  await media(true, false);
  await checkTransparency(true, 'one remaining system preference keeps the fallback active');
  assert.equal(await evalJs(saved), null, 'system preferences are never persisted as a manual choice');

  const appearance = '&page=settings&section=appearance';
  await open(appearance);
  await checkTransparency(true, 'system reduce applies on first render without a saved preference');
  await evalJs(`${toggle}.focus()`);
  for (const type of ['keyDown', 'keyUp']) {
    await cdp('Input.dispatchKeyEvent', { type, key: ' ', code: 'Space', windowsVirtualKeyCode: 32 });
  }
  await checkTransparency(false, 'manual off overrides system reduce');
  assert.ok(await evalJs(`document.activeElement === ${toggle}`), 'Space keeps focus on the switch when glass returns');
  assert.equal(await evalJs(saved), '0');
  await media(false, false);
  await open(appearance + '&rt=1');
  await checkTransparency(true, 'rt=1 overrides saved off');
  assert.equal(await evalJs(saved), '0', 'rt=1 does not change the saved choice');
  await media(true, false);
  await open(appearance);
  await checkTransparency(false, 'saved off overrides system reduce on reload');
  const point = await evalJs<{ x: number; y: number }>(`(async () => {
    const button = ${toggle};
    await Promise.all(button.closest('.dialog-panel').getAnimations().map(a => a.finished));
    const r = button.getBoundingClientRect();
    return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
  })()`);
  for (const type of ['mousePressed', 'mouseReleased']) {
    await cdp('Input.dispatchMouseEvent', { type, ...point, button: 'left', clickCount: 1 });
  }
  await checkTransparency(true, 'manual on enables the fallback');
  assert.ok(await evalJs(`document.activeElement === ${toggle}`), 'clicking the solid switch keeps focus after fallback');
  assert.equal(await evalJs(saved), '1');
  await open(appearance + '&rt=0');
  await checkTransparency(false, 'rt=0 overrides saved on and system reduce');
  assert.equal(await evalJs(saved), '1', 'rt=0 does not change the saved choice');
  await media(false, false);
  await open(appearance + '&rt=invalid');
  await checkTransparency(true, 'invalid rt falls through to saved on');

  assert.deepEqual(exceptions, [], 'zero uncaught exceptions or console.error in CDP a11y test');
});
