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
