// Exercise the mock app with real browser layout, focus and scroll events.
// Set CHROME_BIN to run with a Chromium executable outside the default paths.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'vite';

const chrome = process.env.CHROME_BIN ?? ['/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find(existsSync);

test('Mini, Standard and Wide interactions', { skip: !chrome && 'Set CHROME_BIN to run browser regressions', timeout: 45000 }, async t => {
  const profile = mkdtempSync(join(tmpdir(), 'ofvpn-ui-'));
  const result = Promise.withResolvers<string>();
  process.env.VITE_BACKEND = 'mock';
  const server = await createServer({
    root: import.meta.dirname + '/..',
    server: { host: '127.0.0.1', port: 0, hmr: false },
    plugins: [{
      name: 'browser-checks',
      configureServer(server) {
        server.middlewares.use('/checks', (req, res) => {
          if (req.method === 'POST') {
            let text = '';
            req.on('data', chunk => { text += chunk; });
            req.on('end', () => { res.end(); result.resolve(text); });
          } else {
            res.setHeader('Content-Type', 'text/html');
            res.end('<iframe width="360" height="560"></iframe><script type="module" src="/tests/responsive.browser.ts"></script>');
          }
        });
      },
    }],
  });
  await server.listen();
  const chromeArgs = ['--headless', '--disable-gpu', '--no-first-run', '--disable-dev-shm-usage', '--disable-background-networking', ...(process.env.CI ? ['--no-sandbox'] : []),
    '--user-data-dir=' + profile, server.resolvedUrls!.local[0] + 'checks'];
  const proc = spawn(chrome!, chromeArgs, { stdio: 'ignore' });
  proc.on('error', result.reject);
  proc.on('exit', code => result.reject(new Error('Chrome exited early with code ' + code)));
  t.after(async () => {
    if (proc.kill()) await once(proc, 'close');
    await server.close();
    rmSync(profile, { recursive: true, force: true, maxRetries: 3 });
  });
  const checks: [string, boolean][] = JSON.parse(await result.promise);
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
  await cdp('Emulation.setEmulatedMedia', { features: [] });
  await cdp('Page.navigate', { url: server.resolvedUrls!.local[0] + '?view=main&freeze=1&lang=en' });

  await evalJs(`(async () => {
    for (let i = 0; i < 150; i++) {
      if (window.__app?.nodes?.length) return true;
      await new Promise(r => setTimeout(r, 50));
    }
    throw new Error('Timed out waiting for mock app');
  })()`);

  // 1. Normal mode: reducedTransparency is false, decorative canvases have aria-hidden="true" and tabIndex === -1
  const normalState = await evalJs<{ rt: string | undefined; canvasCount: number; badCanvases: string[] }>(`(() => {
    const canvases = [...document.querySelectorAll('canvas')];
    const badCanvases = canvases
      .filter(c => c.getAttribute('aria-hidden') !== 'true' || c.tabIndex !== -1)
      .map(c => c.outerHTML.slice(0, 120));
    return { rt: document.documentElement.dataset.reducedTransparency, canvasCount: canvases.length, badCanvases };
  })()`);
  assert.equal(normalState.rt, 'false', 'normal mode starts with reducedTransparency=false');
  assert.ok(normalState.canvasCount >= 1, `expected decorative canvases in normal mode, got ${normalState.canvasCount}`);
  assert.deepEqual(normalState.badCanvases, [], 'all normal-mode canvases carry aria-hidden="true" and tabIndex=-1');

  // Check Settings page too (renders LiquidSwitch / LiquidSegmented canvases)
  await evalJs(`(async () => {
    window.__app.openSettings('general');
    await new Promise(r => setTimeout(r, 150));
  })()`);
  const settingsCanvases = await evalJs<{ count: number; bad: string[] }>(`(() => {
    const canvases = [...document.querySelectorAll('canvas')];
    return {
      count: canvases.length,
      bad: canvases.filter(c => c.getAttribute('aria-hidden') !== 'true' || c.tabIndex !== -1).map(c => c.outerHTML.slice(0, 120)),
    };
  })()`);
  assert.deepEqual(settingsCanvases.bad, [], 'all Settings canvases carry aria-hidden="true" and tabIndex=-1');

  // 2. Emulate prefers-reduced-transparency: reduce
  await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-transparency', value: 'reduce' }] });
  const rtReduce = await evalJs<{ rt: string | undefined; sidebarBf: string }>(`(async () => {
    await new Promise(r => setTimeout(r, 100));
    const sidebar = document.querySelector('.apple-sidebar-glass');
    return {
      rt: document.documentElement.dataset.reducedTransparency,
      sidebarBf: sidebar ? getComputedStyle(sidebar).backdropFilter : 'none',
    };
  })()`);
  assert.equal(rtReduce.rt, 'true', 'prefers-reduced-transparency: reduce activates data-reduced-transparency="true"');
  assert.equal(rtReduce.sidebarBf, 'none', 'prefers-reduced-transparency: reduce clears backdrop-filter');

  // 3. Reset back to normal
  await cdp('Emulation.setEmulatedMedia', { features: [] });
  const rtReset = await evalJs<string | undefined>(`(async () => {
    await new Promise(r => setTimeout(r, 100));
    return document.documentElement.dataset.reducedTransparency;
  })()`);
  assert.equal(rtReset, 'false', 'clearing emulated media restores data-reduced-transparency="false"');

  // 4. Emulate prefers-contrast: more
  await cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-contrast', value: 'more' }] });
  const contrastMore = await evalJs<{ rt: string | undefined; sidebarBf: string }>(`(async () => {
    await new Promise(r => setTimeout(r, 100));
    const sidebar = document.querySelector('.apple-sidebar-glass');
    return {
      rt: document.documentElement.dataset.reducedTransparency,
      sidebarBf: sidebar ? getComputedStyle(sidebar).backdropFilter : 'none',
    };
  })()`);
  assert.equal(contrastMore.rt, 'true', 'prefers-contrast: more activates data-reduced-transparency="true"');
  assert.equal(contrastMore.sidebarBf, 'none', 'prefers-contrast: more clears backdrop-filter');

  assert.deepEqual(exceptions, [], 'zero uncaught exceptions or console.error in CDP a11y test');
});
