// Run: node scripts/verify-ui-accessibility.mjs (Node 22+, ui dependencies, optional
// playwright-core on NODE_PATH, Edge on Windows or PLAYWRIGHT_EXECUTABLE_PATH).
// No dev server, installed app or Tauri commands: serve only the in-memory mock build.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { extname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ui = new URL('../ui/', import.meta.url);
const require = createRequire(new URL('package.json', ui));
const { chromium } = require('playwright-core');
const { build } = await import(pathToFileURL(require.resolve('vite')).href);
process.env.VITE_BACKEND = 'mock';
const bundle = await build({ root: fileURLToPath(ui), build: { write: false }, logLevel: 'error' });
const files = new Map([bundle].flat().flatMap(b => b.output.map(o => ['/' + o.fileName, o.code ?? o.source])));
const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2' };
const executablePath = process.env.PLAYWRIGHT_EXECUTABLE_PATH;
const browser = await chromium.launch({
  executablePath, channel: !executablePath && process.platform === 'win32' ? 'msedge' : undefined,
});
try {
  const page = await browser.newPage({ locale: 'zh-CN', reducedMotion: 'reduce', serviceWorkers: 'block' });
  const cdp = await page.context().newCDPSession(page);
  const origin = 'https://ofvpn-mock.invalid';
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    const file = url.pathname === '/' ? '/index.html' : url.pathname;
    if (url.origin !== origin || !files.has(file)) return route.abort();
    return route.fulfill({ body: Buffer.from(files.get(file)), contentType: mime[extname(file)] });
  });
  const by = id => page.getByTestId(id);
  const press = key => page.keyboard.press(key);
  const go = (name, style = 'classic') => page.goto(origin + '/?lang=zh-CN&theme=light&page=' + name + '&style=' + style);
  const focused = el => el.evaluate(e => e === document.activeElement);
  const checkCancel = async opener => {
    for (const [open, cancel] of [['Enter', 'Escape'], ['Space', 'Enter']]) {
      await opener.press(open);
      await by('confirm-cancel').waitFor();
      assert(await focused(by('confirm-cancel')), 'Cancel must initially have focus');
      const warning = await by('confirm-dialog').locator('p').innerText();
      const { nodes } = await cdp.send('Accessibility.getFullAXTree');
      const dialog = nodes.find(n => !n.ignored && n.role.value === 'dialog');
      assert.equal(dialog?.description?.value, warning, 'Expose the consequence as the dialog description');
      await press(cancel);
      await by('confirm-dialog').waitFor({ state: 'detached' });
      assert(await focused(opener), 'Dismissal must restore focus to the opener');
    }
  };

  await go('settings');
  await page.getByRole('tab', { name: '高级' }).click();
  await checkCancel(by('reset-preferences'));
  await checkCancel(by('clear-local-data'));
  await by('nav-nodes').click();
  await page.getByRole('tab', { name: /来源/ }).click();
  await by('source-toggle').first().click();
  await checkCancel(by('delete-subscription').first());
  assert.equal(await by('source-card').count(), 3);
  await by('delete-subscription').first().press('Enter');
  await by('confirm-ok').click();
  await by('source-card').nth(2).waitFor({ state: 'detached' });
  assert.equal(await by('source-card').count(), 2);
  console.log('PASS: three cancel-safe destructive dialogs; explicit mock deletion only');

  for (const style of ['classic', 'win11']) {
    await go('network', style);
    const group = by('conns-scope-filter');
    const buttons = group.getByRole('button');
    await buttons.first().focus();
    assert.equal(await buttons.count(), 4);
    for (let i = 0; i < 4; i++) {
      if (i) await press('Tab');
      await press(i % 2 ? 'Space' : 'Enter');
      const selected = group.getByRole('button', { pressed: true });
      assert.equal(await selected.count(), 1);
      assert(await focused(selected) && await focused(buttons.nth(i)), 'Filter must keep keyboard focus');
    }
    console.log('PASS: all four filters expose a single selection and keep focus (' + style + ')');
  }
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
