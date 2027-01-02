// Loaded by importTray.test.ts inside the mock Vite server.
import type { act } from 'react';
import type { Api, Preview, ToastMsg } from '../src/backend/types';
import type { useApp } from '../src/store';

const checks: [string, boolean][] = [];
const frame = document.querySelector('iframe')!;
const pageErrors: string[] = [];
const doc = () => frame.contentDocument!;
const win = () => frame.contentWindow! as Window & typeof globalThis;
const el = <T extends HTMLElement = HTMLElement>(selector: string) => doc().querySelector<T>(selector);
const byId = <T extends HTMLElement = HTMLElement>(id: string) => el<T>(`[data-testid="${id}"]`);
const app = () => Reflect.get(win(), '__app') as ReturnType<typeof useApp>;
const backend = () => Reflect.get(win(), '__testBackend') as {
  api: Api;
  act: typeof act;
  finishStartup(): void;
  visibility(visible: boolean): void;
  notify(message: ToastMsg): void;
  status(value: import('../src/screens/hotkeysModel').HotkeyStatus[]): void;
  requestProxyOnly(): void;
};

// Flush React updates before checking that an event left the UI unchanged.
async function render(action: () => void | Promise<void>) {
  const w = win();
  Reflect.set(w, 'IS_REACT_ACT_ENVIRONMENT', true);
  try { await backend().act(action); }
  finally { Reflect.deleteProperty(w, 'IS_REACT_ACT_ENVIRONMENT'); }
}

function check(ok: unknown, message: string) {
  checks.push([message, Boolean(ok)]);
}

async function until(predicate: () => unknown, message: string) {
  const deadline = performance.now() + 10000;
  while (!predicate()) {
    if (performance.now() >= deadline) throw new Error('Timed out waiting for ' + message);
    await new Promise(requestAnimationFrame);
  }
}

function makeFile(name: string, content: string | Uint8Array, type = 'text/plain'): File {
  const { File } = win();
  const part: BlobPart = typeof content === 'string' ? content : new Uint8Array(content);
  return new File([part], name, { type });
}

function makeDataTransfer(file: File): DataTransfer {
  const { DataTransfer } = win();
  const dt = new DataTransfer();
  dt.items.add(file);
  return dt;
}

function dispatchFileEvent(target: EventTarget, type: 'dragenter' | 'dragover' | 'dragleave' | 'drop', file: File): DragEvent {
  const { DragEvent } = win();
  const ev = new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: makeDataTransfer(file) });
  target.dispatchEvent(ev);
  return ev;
}

function pickFile(input: HTMLInputElement, file: File) {
  const dt = makeDataTransfer(file);
  input.files = dt.files;
  input.dispatchEvent(new (win().Event)('change', { bubbles: true }));
}

function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const WinInput = input instanceof win().HTMLTextAreaElement ? win().HTMLTextAreaElement : win().HTMLInputElement;
  const setter = Object.getOwnPropertyDescriptor(WinInput.prototype, 'value')!.set!;
  setter.call(input, value);
  input.dispatchEvent(new (win().Event)('input', { bubbles: true }));
}

function key(target: HTMLElement, keyName: string) {
  const { KeyboardEvent } = win();
  target.dispatchEvent(new KeyboardEvent('keydown', { key: keyName, bubbles: true, cancelable: true }));
}

function dialogButtons(): { cancel: HTMLButtonElement; submit: HTMLButtonElement } {
  const dlg = el('[role="dialog"][aria-modal="true"]')!;
  const [cancel, submit] = dlg.querySelectorAll<HTMLButtonElement>('.dialog-footer button');
  return { cancel, submit };
}

const LOCAL_YAML = [
  'proxies:',
  '  - { name: HK-Edge-1, type: trojan, server: 192.0.2.41, port: 443, password: example }',
  '  - { name: SG-Edge-2, type: trojan, server: 192.0.2.42, port: 443, password: example }',
  '  - { name: Legacy-SSR, type: ssr, server: 192.0.2.43, port: 443, password: example }',
  'proxy-groups:',
  '  - name: Streaming',
  '    type: select',
  '    proxies:',
  '      - HK-Edge-1',
  '      - SG-Edge-2',
  'rules:',
  '  - DOMAIN,video.example.com,Streaming',
  '  - DOMAIN-SUFFIX,direct.example.com,DIRECT',
  '  - DOMAIN-KEYWORD,ads-demo,REJECT',
  '  - IP-CIDR,203.0.113.0/24,Streaming,no-resolve',
  '  - PROCESS-NAME,MediaApp.exe,Streaming',
  '  - GEOSITE,netflix,Streaming',
  '  - GEOIP,CN,DIRECT',
  '  - RULE-SET,ads,REJECT',
  '  - MATCH,Streaming',
].join('\n');

const LOCAL_TXT = [
  '\uFEFFtrojan://example@192.0.2.44:443#Example',
  'anytls://example@192.0.2.45:443#Sample',
  'ssr://unsupported',
].join('\n');

async function loadFrame(src: string, width: number, height: number) {
  frame.width = String(width);
  frame.height = String(height);
  const loaded = Promise.withResolvers<void>();
  frame.addEventListener('load', () => {
    const w = win();
    const origErr = w.console.error.bind(w.console);
    w.console.error = (...args: unknown[]) => {
      pageErrors.push('console.error: ' + args.map(String).join(' '));
      origErr(...args);
    };
    w.addEventListener('error', e => pageErrors.push('error: ' + (e.message || String(e.error))));
    w.addEventListener('unhandledrejection', e => pageErrors.push('unhandledrejection: ' + String(e.reason)));
    loaded.resolve();
  }, { once: true });
  frame.src = src;
  await loaded.promise;
  await until(() => app()?.ready && backend()?.api, 'mock app ready');
  const style = doc().createElement('style');
  style.textContent = '[data-win-frame]{position:fixed!important;inset:0;width:100vw!important;height:100vh!important;max-height:none!important;border:0!important}';
  doc().head.append(style);
  await doc().fonts.ready;
}

async function openAddDialog() {
  app().openNodes('sources');
  const findAddBtn = () => [...doc().querySelectorAll<HTMLButtonElement>('button')].find(b => b.textContent?.trim() === 'Add Subscription');
  await until(() => findAddBtn(), 'Add Subscription button');
  findAddBtn()!.click();
  await until(() => byId('sub-dropzone'), 'AddSubDialog dropzone');
}

// The demo backend has no self-hosted file or redirect failure fixtures. Supply
// controller error codes at the API boundary and verify how the dialog handles them.
function rejectedPreview(errorCode: string): Preview {
  return {
    format: '订阅地址', ok: 0, protos: [], skipped: [], insecure: 0,
    ignored: [], error: 'Preview rejected', errorCode, suggestedName: null,
  };
}

async function replaceSource() {
  const { api } = backend();
  const { setSource } = api;
  let current = 'https://example.com/first';
  api.revealSource = async () => current;
  api.setSource = async (id, patch) => {
    await setSource(id, patch);
    if (typeof patch.url === 'string') current = patch.url;
  };
  app().openNodes('sources');
  const card = () => el('[data-testid="source-card"][data-source-id="own"]')!;
  await until(card, 'self-hosted source');
  card().querySelector<HTMLButtonElement>('[data-testid="source-toggle"]')!.click();
  const button = (label: string) => [...card().querySelectorAll('button')].find(b => b.textContent?.trim() === label);
  const revealed = () => card().querySelector('[data-copy]')?.getAttribute('data-copy');
  const replace = async (next: string) => {
    button('Edit')!.click();
    await until(() => el('[role="dialog"] input'), 'edit source dialog');
    setInputValue(el<HTMLInputElement>('[role="dialog"] input')!, next);
    await until(() => !dialogButtons().submit.disabled, 'valid replacement');
    dialogButtons().submit.click();
    await until(() => current === next && !el('[role="dialog"]'), 'replacement saved');
  };
  await until(() => button('Show'), 'reveal button');
  await render(() => button('Show')!.click());
  check(revealed() === current, 'the original URL can be revealed');
  await replace('https://example.com/second');
  check(!revealed() && button('Show'), 'a saved replacement masks the old URL and removes its copy target');
  if (button('Hide')) await render(() => button('Hide')!.click());
  await render(() => button('Show')!.click());
  check(revealed() === current, 'a new reveal reads the saved replacement');
  await render(() => button('Hide')!.click());

  const pending = Promise.withResolvers<string>();
  api.revealSource = () => pending.promise;
  const previous = current;
  await render(() => button('Show')!.click());
  await replace('https://example.com/third');
  await render(() => pending.resolve(previous));
  check(!revealed() && button('Show'), 'a reveal started before saving cannot republish the old URL');
}

async function edits() {
  const { api } = backend();
  const { previewImport, importSource } = api;
  const downgrade = 'https://example.com/redirect-downgrade';
  const earlierUrl = 'https://example.com/earlier-preview';
  const earlier = Promise.withResolvers<Preview>();
  const previews: boolean[] = [];
  const imports: boolean[] = [];
  api.previewImport = (...args) => {
    previews.push(args[2] === true);
    if (args[0] === earlierUrl) return earlier.promise;
    if (args[0] === downgrade && !args[2]) return Promise.resolve(rejectedPreview('SUB_URL_HTTPS_DOWNGRADE'));
    return previewImport(...args);
  };
  api.importSource = (...args) => {
    imports.push(args[4] === true);
    return importSource(...args);
  };

  const sourceCount = app().sources.length;
  await openAddDialog();
  const text = byId('sub-dropzone')!.querySelector('textarea')!;
  setInputValue(text, earlierUrl);
  await until(() => previews.length === 1 && !previews[0], 'earlier URL preview in flight');
  previews.length = 0;
  pickFile(byId<HTMLInputElement>('sub-file-input')!, makeFile('edits.yml', LOCAL_YAML));
  await until(() => byId('sub-file-chip') && !dialogButtons().submit.disabled, 'editable local YAML');
  byId<HTMLInputElement>('migrate-rules-checkbox')!.click();
  setInputValue(text, LOCAL_YAML + '\n# Edited locally');
  await until(() => !byId('sub-file-chip') && !dialogButtons().submit.disabled, 'file edit preview');
  check(!byId<HTMLInputElement>('migrate-rules-checkbox')!.checked, 'editing hides the chip and resets migration');
  check(previews.length >= 2 && previews.every(Boolean), 'file preview and subsequent edits stay inline-only');
  await render(async () => {
    earlier.resolve(await previewImport(earlierUrl, false));
    await earlier.promise;
  });
  check(!dialogButtons().submit.disabled && byId('migrate-rules-checkbox'), 'a late remote preview cannot displace an edited file preview');

  const beforeUrl = previews.length;
  // Drain any debounce callbacks scheduled by this edit before checking for
  // unexpected previews. No assumptions about the length of either debounce.
  const w: Window = win();
  const schedule = w.setTimeout;
  const pending: (() => void)[] = [];
  w.setTimeout = (callback, _delay, ...args) => {
    if (typeof callback !== 'function') throw new Error('Unexpected string timer');
    pending.push(() => callback(...args));
    return -pending.length;
  };
  try {
    await render(() => setInputValue(text, '\u0085\uFEFF' + downgrade + '\u0085'));
  } finally {
    w.setTimeout = schedule;
  }
  await render(() => pending.forEach(run => run()));
  await until(() => byId('sub-file-error')?.textContent?.includes('URLs from local files'), 'edited file URL blocked');
  check(previews.length === beforeUrl && dialogButtons().submit.disabled, 'editing a local file down to a URL never starts a remote preview');

  // A whitespace-only clear releases file origin. Pasting the same URL now reaches the mock fetcher.
  setInputValue(text, '\u0085\uFEFF');
  await until(() => !byId('sub-file-error'), 'file origin cleared');
  setInputValue(text, downgrade);
  const alert = () => el('[role="dialog"] [role="alert"]')?.textContent ?? '';
  await until(() => alert().includes('redirected from HTTPS'), 'HTTPS downgrade warning');
  check(previews.at(-1) === false && dialogButtons().submit.disabled, 'a pasted HTTPS downgrade is previewed but cannot be imported');
  check(alert().includes('blocked for security') && !alert().includes('Settings') && !alert().includes('example.com'),
    'downgrade warning omits the URL and does not suggest enabling HTTP');

  const plain = 'http://example.com/plain';
  setInputValue(text, plain);
  await until(() => alert().includes('Only HTTPS'), 'plain HTTP blocked');
  check(dialogButtons().submit.disabled, 'plain HTTP is blocked by default');
  await app().setSettings({ allowHttpSubscriptions: true });
  setInputValue(text, plain + '/allowed');
  await until(() => !dialogButtons().submit.disabled, 'HTTP allowed after opt-in');
  check(!alert(), 'the mock HTTP opt-in permits a plain HTTP URL');
  setInputValue(text, downgrade);
  await until(() => alert().includes('redirected from HTTPS'), 'downgrade blocked after HTTP opt-in');
  check(dialogButtons().submit.disabled, 'HTTP opt-in does not make a rejected downgrade importable');
  check(!imports.length && app().sources.length === sourceCount, 'rejected previews never submit or add a source');
  await app().setSettings({ allowHttpSubscriptions: false });

  pickFile(byId<HTMLInputElement>('sub-file-input')!, makeFile('edited.txt', LOCAL_TXT));
  await until(() => byId('sub-file-chip') && !dialogButtons().submit.disabled, 'local replacement after URL error');
  setInputValue(text, LOCAL_TXT + '\n# Local edit');
  await until(() => !byId('sub-file-chip') && !dialogButtons().submit.disabled, 'edited text ready for import');
  dialogButtons().submit.click();
  await until(() => !byId('sub-dropzone') && app().sources.length === sourceCount + 1, 'edited local import');
  check(previews.at(-1) && imports.length === 1 && imports[0], 'edited text uses inline-only preview and import requests');
  api.previewImport = previewImport;
  api.importSource = importSource;
}

async function files() {
  await openAddDialog();

  // Stray file drop outside the dropzone must be prevented (no webview navigation).
  const strayHrefBefore = win().location.href;
  const strayFile = makeFile('stray.yaml', LOCAL_YAML);
  const strayOver = dispatchFileEvent(doc().body, 'dragover', strayFile);
  const strayDrop = dispatchFileEvent(doc().body, 'drop', strayFile);
  check(strayOver.defaultPrevented && strayDrop.defaultPrevented, 'stray file dragover/drop outside dropzone is prevented');
  check(win().location.href === strayHrefBefore, 'stray file drop does not navigate webview');

  // Invalid files show alert error and keep Import disabled.
  const dropzone = () => byId('sub-dropzone')!;
  const fileInput = () => byId<HTMLInputElement>('sub-file-input')!;
  let pickerOpened = false;
  fileInput().addEventListener('click', event => {
    event.preventDefault();
    pickerOpened = true;
  }, { once: true });
  byId('sub-file-pick')!.click();
  check(pickerOpened, 'the file picker button activates the file input');

  dispatchFileEvent(dropzone(), 'drop', makeFile('archive.zip', 'zip-data'));
  await until(() => byId('sub-file-error'), 'unsupported extension error');
  check(byId('sub-file-error')!.textContent!.includes('.yaml'), 'unsupported extension error is shown');
  check(dialogButtons().submit.disabled, 'Import stays disabled on unsupported extension');

  pickFile(fileInput(), makeFile('empty.yaml', ''));
  await until(() => byId('sub-file-error')?.textContent?.toLowerCase().includes('empty'), 'empty file error');
  check(dialogButtons().submit.disabled, 'Import stays disabled on empty file');

  dispatchFileEvent(dropzone(), 'drop', makeFile('binary.txt', new Uint8Array([0x70, 0x00, 0x72])));
  await until(() => byId('sub-file-error')?.textContent?.includes('UTF-8'), 'binary file error');
  check(dialogButtons().submit.disabled, 'Import stays disabled on binary/NUL file');

  dispatchFileEvent(dropzone(), 'drop', makeFile('remote-link.txt', '\uFEFF\u0085https://example.com/file\u0085'));
  await until(() => byId('sub-file-error')?.textContent?.includes('URLs from local files'), 'URL-only local file error');
  check(dialogButtons().submit.disabled, 'Import stays disabled on URL-only local file');

  const big = new Uint8Array(5 * 1024 * 1024 + 16);
  big.fill(0x61);
  dispatchFileEvent(dropzone(), 'drop', makeFile('oversized.yaml', big));
  await until(() => byId('sub-file-error')?.textContent?.includes('5 MB'), 'oversized file error');
  check(dialogButtons().submit.disabled, 'Import stays disabled on >5 MB file');

  // Drag highlight stays active across nested child elements and clears on drop.
  const yamlFile = makeFile('alpha-airport.yaml', LOCAL_YAML);
  const textarea = dropzone().querySelector<HTMLTextAreaElement>('textarea')!;
  dispatchFileEvent(dropzone(), 'dragenter', yamlFile);
  await until(() => dropzone().textContent?.includes('Drop file to load configuration'), 'drop highlight');
  check(dropzone().textContent!.includes('Drop file to load configuration'), 'dragenter activates drop highlight');
  await render(() => {
    dispatchFileEvent(textarea, 'dragenter', yamlFile);
    dispatchFileEvent(dropzone(), 'dragleave', yamlFile);
  });
  check(dropzone().textContent!.includes('Drop file to load configuration'), 'nested child enter/leave keeps drop highlight active');

  dispatchFileEvent(dropzone(), 'drop', yamlFile);
  await until(() => byId('sub-file-chip') && byId('migrate-rules-checkbox') && !dialogButtons().submit.disabled, 'yaml drop preview ready');
  check(!dropzone().textContent!.includes('Drop file to load configuration'), 'drop clears the drag highlight');
  check(byId('sub-file-chip')!.textContent!.includes('alpha-airport.yaml'), 'file chip displays dropped filename');
  check(dropzone().textContent!.includes('will not auto-refresh'), 'local file notice explains no auto-refresh');
  const nameInput = el<HTMLInputElement>('[role="dialog"] input:not([type="file"]):not([type="checkbox"])')!;
  check(nameInput.value === 'alpha-airport', 'filename suggestion populates subscription name');
  check(byId('add-kind-third')!.getAttribute('aria-pressed') === 'true', 'local file defaults kind to third-party');
  const migCheck = byId<HTMLInputElement>('migrate-rules-checkbox')!;
  check(migCheck.checked === false, 'Clash rule migration checkbox starts unchecked by default');
  check(byId('sub-rule-migration')!.textContent!.includes('GEOIP ×1') && byId('sub-rule-migration')!.textContent!.includes('MATCH ×1'), 'skipped unsupported Clash rule types are summarized');

  // Switching kind to Self-hosted blocks local file import with OWN_NEEDS_URL, then Third-party restores it.
  const { api } = backend();
  const original = api.previewImport;
  api.previewImport = (text, own, inlineOnly) => own && inlineOnly
    ? Promise.resolve(rejectedPreview('OWN_NEEDS_URL'))
    : original(text, own, inlineOnly);
  byId('add-kind-self')!.click();
  await until(() => dialogButtons().submit.disabled && el('[role="dialog"] [role="alert"]'), 'self-hosted blocks local file');
  check(el('[role="dialog"] [role="alert"]')!.textContent!.includes('subscription URL'), 'self-hosted kind shows URL-required error for local file');
  api.previewImport = original;
  byId('add-kind-third')!.click();
  await until(() => !dialogButtons().submit.disabled, 'switching back to third-party re-enables import');

  // Clear chip resets file & preview; Cancel closes dialog without mutating sources/groups/rules.
  byId<HTMLInputElement>('migrate-rules-checkbox')!.click();
  await until(() => byId<HTMLInputElement>('migrate-rules-checkbox')?.checked, 'migration selected');
  check(byId<HTMLInputElement>('migrate-rules-checkbox')!.checked === true, 'migration checkbox toggles on');
  byId('sub-file-chip')!.querySelector<HTMLButtonElement>('button')!.click();
  await until(() => !byId('sub-file-chip') && dialogButtons().submit.disabled, 'clear button resets local file');
  check(!byId('migrate-rules-checkbox'), 'clearing local file removes migration option');

  const sourcesBefore = app().sources.length;
  const groupsBefore = (app().routing.groups ?? []).length;
  const rulesBefore = app().routing.rules.length;
  const ruleSetsBefore = (app().routing.ruleSets ?? []).length;

  pickFile(fileInput(), makeFile('cancel-test.yaml', LOCAL_YAML));
  await until(() => byId('migrate-rules-checkbox') && !dialogButtons().submit.disabled, 'picked file ready before cancel');
  byId<HTMLInputElement>('migrate-rules-checkbox')!.click();
  await until(() => byId<HTMLInputElement>('migrate-rules-checkbox')?.checked, 'migration selected');
  dialogButtons().cancel.click();
  await until(() => !byId('sub-dropzone'), 'dialog closed on Cancel');
  check(
    app().sources.length === sourcesBefore &&
      (app().routing.groups ?? []).length === groupsBefore &&
      app().routing.rules.length === rulesBefore &&
      (app().routing.ruleSets ?? []).length === ruleSetsBefore,
    'cancelling after picking file & checking migration mutates nothing',
  );

  // Default import (migration OFF): imports inline source + proxy group, leaves rules & ruleSets untouched.
  await openAddDialog();
  check(!byId('sub-file-chip') && !byId('sub-file-error'), 'reopened AddSubDialog starts clean');
  dispatchFileEvent(dropzone(), 'drop', makeFile('alpha-airport.yaml', LOCAL_YAML));
  await until(() => !dialogButtons().submit.disabled, 'alpha-airport ready');
  dialogButtons().submit.click();
  await until(() => !byId('sub-dropzone') && app().sources.length === sourcesBefore + 1, 'default yaml imported');

  const alphaSrc = app().sources.find(s => s.name === 'alpha-airport')!;
  check(Boolean(alphaSrc) && alphaSrc.origin === 'inline' && alphaSrc.url === null, 'default local YAML saved as inline source without URL');
  check((app().routing.groups ?? []).some(g => g.sourceSubscription === alphaSrc.id && g.name === 'Streaming'), 'Clash proxy group imported with sourceSubscription');
  check(app().routing.rules.length === rulesBefore && (app().routing.ruleSets ?? []).length === ruleSetsBefore, 'default import does not migrate rules or curated ruleSets');

  // An inline source cannot be refreshed.
  const alphaToggle = el<HTMLButtonElement>(`[data-testid="source-toggle"][data-source-id="${alphaSrc.id}"]`)!;
  alphaToggle.click();
  await until(() => el(`[data-source-id="${alphaSrc.id}"] [data-testid="source-details"]`), 'alpha source expanded');
  const alphaDetails = el(`[data-source-id="${alphaSrc.id}"] [data-testid="source-details"]`)!;
  check(!alphaDetails.textContent!.includes('Update Now'), 'local inline source card hides Update Now button');

  // File picker import with custom name + migration ON, then repeated import dedupe.
  await openAddDialog();
  pickFile(fileInput(), makeFile('beta-airport.yml', LOCAL_YAML));
  await until(() => byId('migrate-rules-checkbox') && !dialogButtons().submit.disabled, 'beta yaml ready');
  const customNameInput = el<HTMLInputElement>('[role="dialog"] input:not([type="file"]):not([type="checkbox"])')!;
  setInputValue(customNameInput, 'Custom Migrated Sub');
  byId<HTMLInputElement>('migrate-rules-checkbox')!.click();
  await until(() => byId<HTMLInputElement>('migrate-rules-checkbox')?.checked, 'migration selected');
  dialogButtons().submit.click();
  await until(() => !byId('sub-dropzone') && app().sources.some(s => s.name === 'Custom Migrated Sub'), 'migrated yaml imported');

  const betaSrc = app().sources.find(s => s.name === 'Custom Migrated Sub')!;
  const betaGroup = (app().routing.groups ?? []).find(g => g.sourceSubscription === betaSrc.id && g.name === 'Streaming')!;
  const videoRule = app().routing.rules.find(r => r.value === 'video.example.com');
  const netflixSet = (app().routing.ruleSets ?? []).find(c => c.id === 'netflix');
  check(Boolean(betaGroup), 'custom-named YAML import adds its Clash proxy group');
  check(Boolean(videoRule) && videoRule!.group === betaGroup.id && videoRule!.note.includes('Custom Migrated Sub'), 'migrated custom rule links to imported group and carries source note');
  check(Boolean(netflixSet) && netflixSet!.group === betaGroup.id, 'migrated curated GEOSITE ruleSet links to imported group');

  const rulesAfterFirstMigration = app().routing.rules.length;
  const setsAfterFirstMigration = (app().routing.ruleSets ?? []).length;

  // Repeated import of the same YAML with migration ON must dedupe rules cleanly.
  await openAddDialog();
  dispatchFileEvent(dropzone(), 'drop', makeFile('beta-repeat.yaml', LOCAL_YAML));
  await until(() => byId('migrate-rules-checkbox') && !dialogButtons().submit.disabled, 'repeat yaml ready');
  byId<HTMLInputElement>('migrate-rules-checkbox')!.click();
  await until(() => byId<HTMLInputElement>('migrate-rules-checkbox')?.checked, 'migration selected');
  dialogButtons().submit.click();
  await until(() => !byId('sub-dropzone') && app().sources.some(s => s.name === 'beta-repeat'), 'repeat yaml imported');
  check(
    app().routing.rules.length === rulesAfterFirstMigration && (app().routing.ruleSets ?? []).length === setsAfterFirstMigration,
    'repeated YAML import with migration dedupes existing rules and ruleSets',
  );

  // Local .txt share-link file import (with skipped protocol breakdown, no rule migration section).
  await openAddDialog();
  pickFile(fileInput(), makeFile('my-links.txt', LOCAL_TXT));
  await until(() => byId('sub-file-chip') && !dialogButtons().submit.disabled, 'txt share-link preview ready');
  const dlgText = el('[role="dialog"]')!.textContent!;
  check(dlgText.includes('Share Links') && dlgText.includes('SSR'), 'local .txt preview identifies Share Links and skipped protocol');
  check(!byId('sub-rule-migration'), 'local .txt share-link file does not show Clash rule migration option');
  dialogButtons().submit.click();
  await until(() => !byId('sub-dropzone') && app().sources.some(s => s.name === 'my-links'), 'txt source imported');
  check(app().sources.find(s => s.name === 'my-links')!.origin === 'inline', 'local .txt saved as inline source');
}

async function trafficSettings() {
  await app().saveTraffic({ ...app().traffic, mode: 'both', allowLan: true });
  app().openSettings('network');
  await until(() => byId('traffic-mode')?.dataset.mode === 'both', 'network settings');
  const toggle = (id: string) => byId(id)!.querySelector<HTMLElement>('input, button, [role="checkbox"], [role="switch"]')!.click();
  toggle('dns-hijack');
  await until(() => byId('confirm-dialog'), 'DNS warning');
  check(app().dns.hijack, 'the DNS warning precedes disabling interception');
  await app().saveDns({ ...app().dns, fakeip: false, realIpDomains: ['example.com'] });
  await until(() => !app().dns.fakeip, 'new DNS configuration');
  byId('confirm-ok')!.click();
  await until(() => !app().dns.hijack && !byId('confirm-dialog'), 'interception disabled');
  check(!app().dns.fakeip && app().dns.realIpDomains?.[0] === 'example.com',
    'confirming DNS interception change preserves the new address policy');

  const proxy = [...byId('traffic-mode')!.querySelectorAll('button')].find(b => b.textContent?.trim() === 'Proxy Only');
  proxy!.click();
  await until(() => byId('confirm-dialog'), 'Proxy Only warning');
  check(app().traffic.mode === 'both' && byId('confirm-ok')!.textContent!.includes('Use Proxy Only Anyway'),
    'settings require explicit confirmation before switching to Proxy Only');

  // Another window disables LAN sharing and changes the listener while the dialog is open.
  await app().saveTraffic({ ...app().traffic, allowLan: false, proxyPort: 19000 });
  await until(() => !app().traffic.allowLan && app().traffic.proxyPort === 19000, 'LAN sharing disabled');
  byId('confirm-ok')!.click();
  await until(() => app().traffic.mode === 'proxy' && !byId('confirm-dialog'), 'mode change accepted');
  check(!app().traffic.allowLan && app().traffic.proxyPort === 19000,
    'confirming Proxy Only neither reopens LAN access nor reverts the port');

  await app().saveTraffic({ ...app().traffic, allowLan: false });
  await until(() => !app().traffic.allowLan, 'ready for LAN confirmation');
  toggle('allow-lan');
  await until(() => byId('confirm-dialog'), 'LAN warning');
  check(!app().traffic.allowLan, 'LAN sharing remains off until explicitly confirmed');
  // A tray mode change must survive the open LAN dialog.
  await app().saveTraffic({ ...app().traffic, mode: 'both' });
  await until(() => app().traffic.mode === 'both', 'tray mode change');
  byId('confirm-ok')!.click();
  await until(() => app().traffic.allowLan && !byId('confirm-dialog'), 'LAN sharing accepted');
  check(app().traffic.mode === 'both', 'enabling LAN sharing cannot silently switch back to Proxy Only');
}

async function confirmProxyOnly() {
  // Set mode=both with allowLan=true & custom proxyPort to verify sibling settings survive confirmation.
  await app().saveTraffic({ ...app().traffic, mode: 'both', allowLan: true, proxyPort: 18999 });
  await until(() => app().traffic.mode === 'both' && app().traffic.proxyPort === 18999, 'both mode setup');

  // Trigger tray-confirm-proxy-only -> opens danger ConfirmDialog with focus on Cancel.
  await render(backend().requestProxyOnly);
  await until(() => byId('confirm-dialog'), 'tray proxy-only confirmation dialog');
  const confirmDlg = byId('confirm-dialog')!;
  check(
    confirmDlg.textContent!.includes('Incomplete Protection in Proxy Only Mode') &&
      byId('confirm-ok')!.textContent!.includes('Use Proxy Only Anyway'),
    'tray proxy-only dialog shows Incomplete Protection title and button (en)',
  );
  check(byId('confirm-ok')!.className.includes('btn-danger'), 'tray proxy-only confirm button uses danger styling');
  await until(() => doc().activeElement === byId('confirm-cancel'), 'initial Cancel focus');
  check(doc().activeElement === byId('confirm-cancel'), 'tray proxy-only dialog places initial focus on Cancel');

  // Cancelling via Cancel button keeps mode unchanged.
  byId('confirm-cancel')!.click();
  await until(() => !byId('confirm-dialog'), 'dialog closed after Cancel');
  check(app().traffic.mode === 'both', 'cancelling tray proxy-only dialog keeps current takeover mode');

  // Repeated rapid events while dialog is open do not cancel or duplicate confirmation; Escape cancels cleanly.
  await render(backend().requestProxyOnly);
  await until(() => byId('confirm-dialog'), 'second tray proxy-only dialog');
  const firstRequest = app().ask;
  await render(backend().requestProxyOnly);
  check(
    firstRequest && app().ask === firstRequest && doc().querySelectorAll('[data-testid="confirm-dialog"]').length === 1,
    'duplicate tray-confirm-proxy-only events keep a single dialog',
  );
  key(doc().activeElement as HTMLElement, 'Escape');
  await until(() => !byId('confirm-dialog'), 'dialog closed on Escape');
  check(app().traffic.mode === 'both', 'pressing Escape cancels tray proxy-only switch');

  // Confirming switches mode to proxy while preserving allowLan and proxyPort, and shows warning banner.
  await render(backend().requestProxyOnly);
  await until(() => byId('confirm-dialog'), 'third tray proxy-only dialog');
  // A settings update may arrive from another window while confirmation is open.
  await app().saveTraffic({ ...app().traffic, proxyPort: 19000 });
  await until(() => app().traffic.proxyPort === 19000, 'new port while confirmation is open');
  check(app().traffic.mode === 'both' && byId('confirm-dialog'), 'mode remains unchanged until confirmation');
  byId('confirm-ok')!.click();
  await until(() => !byId('confirm-dialog') && app().traffic.mode === 'proxy', 'confirmed switch to proxy mode');
  check(app().traffic.allowLan === true && app().traffic.proxyPort === 19000, 'confirmed tray proxy-only switch preserves allowLan and proxyPort');
  app().setPage('home');
  await until(() => byId('proxy-only-banner'), 'proxy-only banner visible on Home');
  check(Boolean(byId('proxy-only-banner')), 'proxy-only warning banner renders after confirmed switch');

  // Triggering tray-confirm-proxy-only while already in proxy mode does not open a dialog.
  await render(backend().requestProxyOnly);
  check(!app().ask && !byId('confirm-dialog'), 'tray-confirm-proxy-only is a no-op when already in proxy mode');

  // Chinese warning and confirmation button.
  await app().saveTraffic({ ...app().traffic, allowLan: false, mode: 'tun' });
  await app().setLanguage('zh-CN');
  await until(() => app().locale === 'zh-CN' && app().traffic.mode === 'tun', 'zh-CN tun mode');
  await render(backend().requestProxyOnly);
  await until(() => byId('confirm-dialog'), 'zh-CN tray proxy-only dialog');
  check(
    byId('confirm-dialog')!.textContent!.includes('保护不完整') && byId('confirm-ok')!.textContent!.includes('仍然只用系统代理'),
    'tray proxy-only dialog localizes title and confirm button in zh-CN',
  );
  byId('confirm-cancel')!.click();
  await until(() => !byId('confirm-dialog'), 'zh-CN dialog cancelled');
  check(app().traffic.mode === 'tun', 'cancelling zh-CN tray proxy-only dialog keeps TUN mode');
}

async function popover() {
  await until(() => byId('tray-card-content'), 'tray popover card');
  await render(backend().requestProxyOnly);
  check(!app().ask && !byId('confirm-dialog'), 'tray popover view ignores tray-confirm-proxy-only (main window only)');

  const connSwitch = el<HTMLButtonElement>('[data-testid="tray-card-content"] [role="switch"]')!;
  const initialConn = app().conn;
  connSwitch.click();
  await until(() => app().conn === 'off', 'tray popover disconnected');
  const toggledConn = app().conn;
  connSwitch.click();
  await until(() => app().conn === initialConn, 'tray popover second toggle restored connection');
  check(toggledConn !== initialConn, 'tray popover ConnSwitch toggles connection cleanly');

  const options = () => doc().querySelectorAll<HTMLElement>('[data-testid="tray-quick"] [role="option"]');
  const selected = (index: number) => options()[index]?.getAttribute('aria-selected') === 'true';
  check(options().length >= 2, 'tray popover quick switch lists Auto and lines');
  // The mock starts with a pinned line. Establish Auto first so a no-op click cannot pass.
  options()[0].click();
  await until(() => app().selectedId === null && selected(0), 'tray popover starts in Auto');
  options()[1].click();
  await until(() => app().selectedId !== null && selected(1), 'tray popover selected specific line');
  check(!selected(0), 'selecting a line clears Auto');
  options()[0].click();
  await until(() => app().selectedId === null && selected(0), 'tray popover returned to Auto');
  check(app().selectedId === null && !selected(1), 'tray popover quick switch toggles between line and Auto');
}

async function onboarding() {
  const { api } = backend();
  const button = (label: string) => [...doc().querySelectorAll('button')].find(b => b.textContent?.trim() === label);
  const step = (index: number) => doc().querySelectorAll<HTMLButtonElement>('button[data-status]')[index - 1];
  const input = () => el<HTMLTextAreaElement>('textarea')!;
  const pending = Promise.withResolvers<Preview>();
  let imports = 0;
  api.importSource = () => { imports++; return pending.promise; };
  const url = 'https://example.invalid/subscription';
  const valid = await api.previewImport(url, false);
  setInputValue(input(), url);
  await until(() => byId('onboard-preview') && !button('Next')?.disabled, 'valid preview');
  await render(() => button(app().tr('onboard.hasBackup'))!.click());
  const restore = () => byId<HTMLButtonElement>('backup-import')!;
  const file = () => byId<HTMLInputElement>('backup-file')!;
  const skip = () => button(app().tr('onboard.skipBtn'))!;
  const pendingFile = Promise.withResolvers<string>();
  const backup = makeFile('backup.json', '{}');
  let reads = 0;
  backup.text = () => { reads++; return pendingFile.promise; };
  await render(() => pickFile(file(), backup));
  await render(() => button('Next')!.click());
  await render(() => button('Next')!.click());
  await until(() => imports === 1, 'pending import');
  check(step(1).disabled && step(2).disabled && restore().disabled && file().disabled && skip().disabled,
    'expanded backup panel and navigation stay disabled during a pending import');
  await render(() => pickFile(file(), backup));
  await render(async () => { pendingFile.resolve('{}'); });
  check(reads === 1 && !app().ask, 'neither a late file read nor a new file selection can start a restore during import');
  // A quick return to the same step must not discard the in-flight result.
  await render(() => button('Back')!.click());
  if (button('Next')) await render(() => button('Next')!.click());
  await render(async () => { pending.resolve(valid); await pending.promise; });
  check(imports === 1 && button('Get Started')?.disabled === false, 'successful import still completes exactly once');

  await render(() => step(1).click());
  await render(() => setInputValue(input(), ' ' + url + ' '));
  await render(() => step(3).click());
  check(imports === 1 && button('Get Started')?.disabled === false, 'whitespace-only edits preserve the successful import');

  await render(() => step(1).click());
  await render(() => setInputValue(input(), ''));
  check(button('Next')?.disabled && step(2).disabled && step(3).disabled, 'clearing the input blocks all forward paths');
  await render(() => step(3).click());
  check(step(1).getAttribute('aria-current') === 'step', 'cannot enter Finish without a preview');

  await render(() => step(1).click());
  await render(() => setInputValue(input(), url));
  await until(() => byId('onboard-preview'), 'restored valid preview');
  api.previewImport = async value => {
    if (value !== url) throw new Error('preview failed');
    return valid;
  };
  await render(() => setInputValue(input(), url + '/other'));
  await until(() => el('[role="alert"]'), 'preview failure');
  const denied = { code: 'SUB_TEMP_DENIED', msg: '订阅服务器暂时拒绝访问，请稍后再试' };
  await render(() => setInputValue(input(), url));
  await until(() => !doc().body.textContent?.includes(app().tr('subs.detecting')), 'preview settled');
  check(byId('onboard-preview') && !button('Next')?.disabled, 'restoring valid input clears the failed preview');

  api.previewImport = async () => { throw denied; };
  await render(() => setInputValue(input(), url + '/denied'));
  const alert = () => el('[role="alert"]')?.textContent;
  await until(() => alert()?.includes('temporarily denied'), 'English preview error');
  await render(async () => { await app().setLanguage('zh-CN'); });
  check(alert() === denied.msg, 'a failed preview follows the onboarding language switch');
  await render(async () => { await app().setLanguage('en'); });
  await render(() => setInputValue(input(), url));
  await until(() => byId('onboard-preview'), 'cached valid preview after switching language');
  const secondImport = Promise.withResolvers<Preview>();
  const restoring = Promise.withResolvers<never>();
  let restores = 0;
  api.importSource = () => secondImport.promise;
  api.importBackup = () => { restores++; return restoring.promise; };
  await render(() => button('Next')!.click());
  await render(async () => { pickFile(file(), backup); });
  await until(() => byId('confirm-ok'), 'restore confirmation');
  await render(() => button('Next')!.click());
  await render(async () => { byId('confirm-ok')!.click(); });
  check(restores === 0 && restore().disabled && skip().disabled, 'a late confirmation cannot restore over an import');
  await render(async () => { secondImport.reject(denied); });
  await until(() => alert()?.includes('temporarily denied'), 'English import error');
  check(!restore().disabled && !file().disabled && !skip().disabled && !step(1).disabled && !step(2).disabled,
    'failed import restores backup and navigation controls');
  await render(async () => { await app().setLanguage('zh-CN'); });
  const retry = () => button(app().tr('onboard.retryImport'))!;
  check(alert() === denied.msg && retry(), 'a failed import and Retry use the same language');
  await render(async () => { pickFile(file(), backup); });
  await render(async () => { byId('confirm-ok')!.click(); });
  check(restores === 1 && retry().disabled && skip().disabled && step(1).disabled,
    'a confirmed restore prevents overlapping imports and navigation');
  await render(async () => { restoring.reject(new Error('restore unavailable')); });
  check(!restore().disabled && !skip().disabled && !retry().disabled, 'failed restore releases onboarding controls');
}

async function notifications() {
  const { visibility } = backend();
  await render(() => visibility(false));
  await render(() => app().toast({ title: 'Saved', tone: 'ok' }));
  const timer = el('.glass-toast')!.getAnimations({ subtree: true })
    .find(animation => animation.effect?.getTiming().duration === 4000)!;
  check(timer.playState === 'paused', 'a success toast received while hidden waits until the window opens');
  await render(() => visibility(true));
  check(timer.playState === 'running', 'showing the window starts the visible countdown');
  await render(() => visibility(false));
  check(timer.playState === 'paused', 'hiding without a document visibility change pauses the countdown');
  const documentHidden = (hidden: boolean) => {
    Object.defineProperty(doc(), 'hidden', { configurable: true, value: hidden });
    doc().dispatchEvent(new (win().Event)('visibilitychange'));
  };
  await render(() => documentHidden(true));
  await render(() => documentHidden(false));
  check(!app().visible && timer.playState === 'paused', 'document visibility cannot reopen a window hidden to the tray');
  await render(() => documentHidden(true));
  await render(() => visibility(true));
  check(!app().visible && timer.playState === 'paused', 'the shell cannot resume background work while the document is hidden');
  await render(() => documentHidden(false));
  check(app().visible && timer.playState === 'running', 'both visibility signals must recover to resume the toast');

  const warning = { title: 'AI 已断开', description: '东京线路掉线。线路恢复前，AI 服务不会切换线路，也不会直连。', tone: 'bad' } as const;
  await render(() => backend().notify(warning));
  const alert = el('.glass-toast [role="alert"]')!;
  check(alert.textContent?.includes('AI Disconnected') && alert.textContent.includes('东京 is down'), 'backend warning starts in English');
  await render(async () => { await app().setLanguage('zh-CN'); });
  check(alert.isConnected && alert.textContent?.includes(warning.title) && alert.textContent.includes(warning.description), 'persistent warning switches to the original Chinese');
  check(alert.querySelector('button')?.getAttribute('aria-label') === app().tr('common.close'), 'notification dismissal follows the selected language');

  const saveSettings = backend().api.setSettings;
  backend().api.setSettings = async () => { throw { code: 'CANNOT_CHANGE', msg: '设置无法按请求修改' }; };
  await render(async () => { await app().setSettings({}); });
  const commandError = () => [...doc().querySelectorAll<HTMLElement>('.glass-toast [role="alert"]')].at(-1)?.textContent ?? '';
  check(commandError().includes('设置无法按请求修改'), 'a command error starts in the selected language');
  backend().api.setSettings = saveSettings;
  await render(async () => { await app().setLanguage('en'); });
  check(commandError().includes('This setting cannot be changed as requested.'), 'a persistent command error follows a language switch');

  const verifyCommandError = async (name: string, invoke: () => Promise<boolean>, generic = false) => {
    backend().api.setSettings = async () => {
      if (generic) throw new Error('command unavailable');
      throw { code: 'CANNOT_CHANGE', msg: '设置无法按请求修改' };
    };
    await render(async () => { await invoke(); });
    backend().api.setSettings = saveSettings;
    const id = app().toasts.at(-1)!.id;
    const message = [...doc().querySelectorAll<HTMLElement>('.glass-toast [role="alert"]')].at(-1)!;
    const english = generic ? 'Failed to save rules' : 'This setting cannot be changed as requested.';
    const chinese = generic ? '规则保存失败' : '设置无法按请求修改';
    check(message.textContent?.includes(english), name + ' starts in English');
    await render(async () => { await app().setLanguage('zh-CN'); });
    check(message.isConnected && message.textContent?.includes(chinese) && app().toasts.at(-1)?.id === id,
      name + ' retranslates to Chinese without replacing the toast');
    await render(async () => { await app().setLanguage('en'); });
    check(message.isConnected && message.textContent?.includes(english) && app().toasts.at(-1)?.id === id,
      name + ' retranslates back to English without replacing the toast');
    message.querySelector('button')!.click();
    await until(() => !message.isConnected, name + ' dismissal');
    check(!app().toasts.some(t => t.id === id), name + ' dismisses the original toast');
  };
  await verifyCommandError('routing', () => app().saveRouting(app().routing));
  await verifyCommandError('traffic', () => app().saveTraffic(app().traffic));
  await verifyCommandError('DNS', () => app().saveDns(app().dns));
  await verifyCommandError('generic routing failure', () => app().saveRouting(app().routing), true);
}

async function transparency() {
  const setting = 'ofvpn.reducedTransparency';
  localStorage.setItem(setting, '0');
  await loadFrame('/?view=tray&freeze=1&lang=en', 360, 560);
  check(!app().reducedTransparency, 'tray reads the saved setting on startup');
  const change = async (value: string) => {
    const changed = Promise.withResolvers<void>();
    win().addEventListener('storage', () => changed.resolve(), { once: true });
    // The parent and tray share storage, like the two desktop webviews.
    await render(async () => { localStorage.setItem(setting, value); await changed.promise; });
  };
  await change('1');
  check(app().reducedTransparency && doc().documentElement.dataset.reducedTransparency === 'true', 'tray applies Reduce Transparency without restarting');
  await change('0');
  check(!app().reducedTransparency, 'tray also follows turning the setting off');
}

async function connections() {
  const { api } = backend();
  const rows = await api.getConnections();
  const initial = Promise.withResolvers<void>();
  api.getConnections = async () => { await initial.promise; return rows; };
  app().setPage('network');
  await until(() => byId('conns-loading'), 'first connection read');
  const pause = () => byId('conns-pause')!.click();
  check(byId<HTMLButtonElement>('conns-pause')!.disabled, 'a pending first read cannot be frozen as an empty snapshot');
  await render(async () => { initial.resolve(); await initial.promise; });
  await until(() => byId('close-all-conns'), 'live connection list');
  await render(() => pause());

  let reads = 0;
  const slow = Promise.withResolvers<void>();
  const subsequent = Promise.withResolvers<void>();
  api.getConnections = async () => {
    await (++reads === 1 ? slow.promise : subsequent.promise);
    return rows.slice(0, 1);
  };
  await render(() => pause());
  check(reads === 1, 'resuming starts just one immediate read');
  await new Promise(resolve => setTimeout(resolve, 2200));
  check(reads === 1, 'the two-second poll does not supersede a slow connection read');
  await render(async () => { slow.resolve(); await slow.promise; });
  check(app().conns?.length === 1, 'the delayed list reaches the screen');
  await render(async () => { subsequent.resolve(); await subsequent.promise; });

  const failed = Promise.withResolvers<void>();
  api.getConnections = async () => { await failed.promise; throw new Error('unavailable'); };
  await render(() => pause());
  await render(() => pause());
  await render(() => pause());
  await render(async () => { failed.resolve(); await failed.promise; });
  check(!byId('conns-error') && byId('close-all-conns'), 'a late polling error cannot hide the frozen list');
  await render(async () => { pause(); });
  check(byId('conns-error'), 'resuming still reports a live read failure');
  await render(() => pause());
  check(byId('conns-error') && byId('conns-pause')?.textContent === app().tr('conns.pause'), 'a failed read cannot be frozen as an empty snapshot');
}

async function hotkeys() {
  const { api } = backend();
  const original = api.getHotkeyStatus;
  const initial = await original(false);
  const pending = Promise.withResolvers<void>();
  let requested = false;
  api.getHotkeyStatus = async () => { requested = true; await pending.promise; return initial; };
  app().openSettings('general');
  const alert = () => el('[data-testid="hotkeys-panel"] [role="alert"]')?.textContent;
  const retry = () => el<HTMLButtonElement>('.hotkey-retry')?.click();
  await until(() => requested, 'hotkey status request');
  const update = () => api.setSettings({ hotkeys: { toggleWindow: 'Ctrl+Alt+X' } });
  await render(update);
  check(alert()?.includes('used by another app'), 'a new conflict is reported immediately');
  await render(async () => { pending.resolve(); await pending.promise; });
  check(alert()?.includes('used by another app'), 'late initial status cannot remove a newer conflict');

  await render(update);
  api.getHotkeyStatus = async () => { throw new Error('status unavailable'); };
  await render(async () => { retry(); });
  check(alert()?.includes(app().tr('hotkeys.statusFailed')), 'failed retries explain why the status could not be read');
  api.getHotkeyStatus = async () => (await original(true)).map(s => ({ ...s, registered: !!s.shortcut, error: null }));
  await render(async () => { retry(); });
  check(!alert(), 'a successful retry clears the status error');

  const afterClear = Promise.withResolvers<void>();
  requested = false;
  api.getHotkeyStatus = async () => { requested = true; await afterClear.promise; return initial; };
  byId('hotkey-clear-toggleWindow')!.click();
  await until(() => requested, 'status after clearing shortcut');
  await render(update);
  await render(async () => { afterClear.resolve(); await afterClear.promise; });
  check(alert()?.includes('used by another app'), 'late post-save status cannot remove a newer conflict');

  const cancel = Promise.withResolvers<void>();
  const record = api.setHotkeyRecording;
  requested = false;
  api.setHotkeyRecording = async active => {
    const snapshot = await record(active);
    if (!active) { requested = true; await cancel.promise; }
    return snapshot;
  };
  await render(() => api.setSettings({ hotkeys: { toggleWindow: null } }));
  const recorder = byId('hotkey-toggleWindow')!;
  await render(async () => { recorder.click(); });
  key(recorder, 'Escape');
  await until(() => requested, 'recording cancelled');
  await render(update);
  await render(async () => { cancel.resolve(); await cancel.promise; });
  check(alert()?.includes('used by another app'), 'late cancellation cannot remove a newer conflict');

  api.getHotkeyStatus = original;
  const windowShortcut = 'Ctrl+Alt+W';
  const configure = () => api.setSettings({ hotkeys: { toggleWindow: windowShortcut } });
  const windowStatus = (registered: boolean, shortcut = windowShortcut) =>
    backend().status([{ action: 'toggleWindow', shortcut, registered, error: null }]);
  const warning = () => alert()?.includes(app().tr('hotkeys.statusFailed'));
  const canRetry = () => el<HTMLButtonElement>('.hotkey-retry')?.disabled === false;
  const leaveGeneral = async () => {
    await render(async () => { app().openSettings('network'); });
    await until(() => !byId('hotkeys-panel'), 'hotkeys panel unmounted');
  };
  const returnToGeneral = async () => {
    await render(async () => { app().openSettings('general'); });
    await until(() => byId('hotkeys-panel'), 'hotkeys panel remounted');
  };
  const cancelRecording = async () => {
    await render(async () => { recorder.click(); });
    await render(async () => { key(recorder, 'Escape'); });
  };

  // Leave a matching, registered snapshot in the panel before recording.
  // No suspension push is needed to reproduce stale recovery on a settings update.
  await render(configure);
  api.setHotkeyRecording = async active => {
    if (!active) throw new Error('recording stop unavailable');
    return record(true);
  };
  await cancelRecording();
  check(warning() && canRetry(), 'cancellation failure exposes recovery controls');
  await render(() => api.setSettings({ language: 'en' }));
  check(warning() && canRetry(), 'unrelated settings cannot reuse pre-recording registration evidence');
  await render(() => windowStatus(false));
  check(warning() && canRetry(), 'a matching suspended status after cancellation keeps the warning');
  await render(() => windowStatus(true, 'Ctrl+Alt+Y'));
  check(warning() && canRetry(), 'registration of another binding cannot clear the current warning');

  const calls: string[] = [];
  api.getHotkeyStatus = async force => {
    calls.push(force ? 'retry' : 'read');
    return original(force);
  };
  await render(async () => { retry(); });
  check(!calls.length && warning() && canRetry(), 'a rejected stop preserves Retry without querying a suspended registry');

  const resume = Promise.withResolvers<void>();
  api.setHotkeyRecording = async active => {
    calls.push(active ? 'start' : 'stop');
    await resume.promise;
    return record(active);
  };
  const read = Promise.withResolvers<void>();
  api.getHotkeyStatus = async force => {
    calls.push(force ? 'retry' : 'read');
    await read.promise;
    return original(force);
  };
  await render(async () => { retry(); });
  check(calls.join() === 'stop' && warning() && !canRetry(), 'Retry waits for recording to end before checking registration');
  await render(async () => { resume.resolve(); });
  await render(() => windowStatus(true));
  check(calls.join() === 'stop,retry' && warning(), 'a stop and its status push cannot clear the warning before Retry finishes');
  await render(async () => { read.resolve(); });
  check(!alert() && (await original(false)).some(s => s.shortcut === windowShortcut && s.registered),
    'Retry actually resumes the suspended registry and confirms registration');

  const rejectStop = Promise.withResolvers<void>();
  api.setHotkeyRecording = async active => {
    if (active) return record(true);
    await rejectStop.promise;
    throw new Error('late recording failure');
  };
  await cancelRecording();
  await render(() => windowStatus(false));
  await render(async () => { rejectStop.resolve(); });
  check(warning() && canRetry(), 'an inconclusive push before rejection cannot hide a failed cancellation');

  api.setHotkeyRecording = record;
  api.getHotkeyStatus = async () => {
    windowStatus(true);
    throw new Error('registration check unavailable');
  };
  await render(async () => { retry(); });
  check(warning() && canRetry(), 'a rejected registration check leaves recovery available');
  api.getHotkeyStatus = async () => (await original(false)).map(s => ({ ...s, registered: false, error: null }));
  await render(async () => { retry(); });
  check(warning() && canRetry(), 'continued suspension after Retry keeps the warning');
  await render(() => windowStatus(true));
  check(!alert(), 'a fresh registration event confirms recovery');

  const late = Promise.withResolvers<void>();
  api.setHotkeyRecording = async active => {
    const snapshot = await record(active);
    if (!active) { await late.promise; throw new Error('late cancellation failure'); }
    return snapshot;
  };
  await cancelRecording();
  await render(() => windowStatus(true));
  await render(async () => { late.resolve(); });
  check(!alert(), 'a late cancellation rejection cannot recreate a resolved warning');

  // Hold the save follow-up read so the intermediate stop response is observable.
  const stopSave = Promise.withResolvers<void>();
  const readSave = Promise.withResolvers<void>();
  let stopping = false;
  let reading = false;
  api.setHotkeyRecording = async active => {
    const snapshot = await record(active);
    if (!active) { stopping = true; await stopSave.promise; }
    return snapshot;
  };
  api.getHotkeyStatus = async () => { reading = true; await readSave.promise; return original(false); };
  await render(async () => { recorder.click(); });
  await render(async () => { key(recorder, 'Backspace'); });
  await until(() => stopping, 'pending recording stop during save');
  await render(update);
  await render(async () => { stopSave.resolve(); });
  await until(() => reading, 'post-save registration read');
  check(alert()?.includes('used by another app'), 'a delayed recording stop cannot overwrite a newer conflict');
  await render(update);
  await render(async () => { readSave.reject(new Error('late read failure')); });
  check(alert()?.includes('used by another app'), 'a stale post-save failure cannot obscure a newer conflict');

  api.setHotkeyRecording = record;
  api.getHotkeyStatus = original;
  const save = api.setSettings;
  api.setSettings = async () => { throw new Error('save failed'); };
  await render(async () => { byId('hotkey-clear-toggleWindow')!.click(); });
  api.setSettings = save;
  await render(update);
  check(alert()?.includes(app().tr('hotkeys.saveFailed')), 'registration updates do not conceal a failed save');
  await render(async () => { recorder.click(); });
  await render(() => key(recorder, 'a'));
  await render(() => windowStatus(true, 'Ctrl+Alt+X'));
  check(alert()?.includes(app().tr('hotkeys.invalid')), 'registration updates do not conceal a validation error');
  await render(async () => { key(recorder, 'Escape'); });
  check(alert()?.includes('used by another app') && canRetry(), 'a later conflict remains actionable');

  await render(configure);
  api.setSettings = async () => { throw new Error('save unavailable'); };
  api.setHotkeyRecording = async active => {
    if (!active) throw new Error('recording stop unavailable');
    return record(true);
  };
  await render(async () => { recorder.click(); });
  await render(async () => { key(recorder, 'Backspace'); });
  check(alert()?.includes(app().tr('hotkeys.saveFailed')) && warning() && canRetry(),
    'simultaneous save and stop failures keep both messages and recovery available');
  api.setSettings = save;
  api.setHotkeyRecording = record;
  await render(async () => { retry(); });
  check(alert()?.includes(app().tr('hotkeys.saveFailed')) && !warning() && !canRetry(),
    'successful registration recovery leaves an independent save error intact');

  await render(() => api.setSettings({ hotkeys: { toggleConnection: 'Ctrl+Alt+C', toggleWindow: windowShortcut } }));
  api.setHotkeyRecording = async active => {
    if (!active) throw new Error('recording stop unavailable');
    return record(true);
  };
  await render(async () => { recorder.click(); });
  await render(async () => { key(recorder, 'Backspace'); });
  const suspended = await original(false);
  check(!app().raw?.settings.hotkeys?.toggleWindow && suspended.some(s => s.shortcut === 'Ctrl+Alt+C' && !s.registered)
    && warning() && canRetry(), 'clearing one of two shortcuts and failing to stop exposes Retry');
  await render(() => backend().status(suspended));
  check(warning() && canRetry(), 'an empty shortcut row does not prove the other shortcut resumed');
  await leaveGeneral();
  await returnToGeneral();
  check(warning() && canRetry(), 'a failed stop after clearing stays actionable when General reopens');
  api.setHotkeyRecording = async () => suspended;
  await render(async () => { retry(); });
  check(warning() && canRetry(), 'Retry after clearing needs confirmation for the remaining shortcut');
  api.setHotkeyRecording = record;
  await render(async () => { retry(); });
  check(!alert() && (await original(false)).some(s => s.shortcut === 'Ctrl+Alt+C' && s.registered),
    'Retry restores the remaining shortcut after clearing');

  await render(update);
  const other = byId('hotkey-toggleConnection')!;
  await render(async () => { other.click(); });
  await render(async () => { retry(); });
  check(other.getAttribute('aria-pressed') === 'true' && !canRetry() && !(await original(false)).some(s => s.registered),
    'Retry cannot interrupt a newer recording on another row');
  await render(async () => { key(other, 'Escape'); });
  await render(configure);

  await leaveGeneral();
  api.getHotkeyStatus = async () => { throw new Error('initial status unavailable'); };
  await returnToGeneral();
  await until(warning, 'initial status failure');
  check(warning() && canRetry(), 'an initial status-read failure exposes Retry');
  api.getHotkeyStatus = original;
  await render(async () => { retry(); });
  check(!alert(), 'Retry recovers from an initially failed status read');

  await render(() => api.setSettings({ hotkeys: { toggleWindow: null } }));
  api.setHotkeyRecording = async active => {
    if (!active) throw new Error('recording stop unavailable');
    return record(true);
  };
  const last = byId('hotkey-toggleConnection')!;
  await render(async () => { last.click(); });
  await render(async () => { key(last, 'Backspace'); });
  check(warning() && canRetry(), 'a failed stop remains actionable with no shortcuts left');
  await leaveGeneral();
  await returnToGeneral();
  check(warning() && canRetry(), 'reopening an empty registry cannot confirm that recording stopped');
  api.setHotkeyRecording = record;
  await render(async () => { retry(); });
  check(!alert(), 'an explicit successful stop and read recover an empty registry');

  const windowButton = () => byId<HTMLButtonElement>('hotkey-toggleWindow')!;
  const connectionButton = () => byId<HTMLButtonElement>('hotkey-toggleConnection')!;
  await render(() => save({ hotkeys: { toggleConnection: 'Ctrl+Alt+C', toggleWindow: windowShortcut } }));
  const delayedStop = Promise.withResolvers<void>();
  api.setHotkeyRecording = async active => {
    if (active) return record(true);
    await delayedStop.promise;
    throw new Error('stop failed away from General');
  };
  await render(async () => { windowButton().click(); });
  await render(async () => { key(windowButton(), 'Escape'); });
  await leaveGeneral();
  await render(async () => { delayedStop.resolve(); });
  await returnToGeneral();
  check(warning() && canRetry() && !(await original(false)).some(s => s.registered),
    'a cancellation rejected while away still offers Retry on return');
  api.setHotkeyRecording = record;
  await render(async () => { retry(); });
  check(!alert() && (await original(false)).filter(s => s.registered).length === 2,
    'Retry after navigation restores both shortcuts');

  api.setHotkeyRecording = async active => {
    if (!active) throw new Error('stop failed on unmount');
    return record(true);
  };
  await render(async () => { windowButton().click(); });
  await leaveGeneral();
  await returnToGeneral();
  check(warning() && canRetry(), 'leaving during recording also preserves a failed cleanup stop');
  api.setHotkeyRecording = record;
  await render(async () => { retry(); });

  // The first start has suspended the registry, but its reply still blocks
  // the unmount cancellation when the next panel starts recording.
  const bothRegistered = async () => (await original(false)).filter(s => s.registered).length === 2;
  for (const failStop of [false, true]) {
    const firstStart = Promise.withResolvers<void>();
    let starts = 0;
    api.setHotkeyRecording = async active => {
      if (!active) {
        if (failStop) throw new Error('cleanup stop failed');
        return record(false);
      }
      if (++starts === 2) throw new Error('second start failed');
      const suspended = await record(true);
      await firstStart.promise;
      return suspended;
    };
    await render(async () => { windowButton().click(); });
    await leaveGeneral();
    await returnToGeneral();
    await render(async () => { connectionButton().click(); });
    check(starts === 1 && connectionButton().getAttribute('aria-pressed') === 'true'
      && !(await original(false)).some(s => s.registered), 'the second start queues while shortcuts are suspended');
    await render(async () => { firstStart.resolve(); });
    check(starts === 2 && connectionButton().getAttribute('aria-pressed') === 'false'
      && alert()?.includes(app().tr('hotkeys.saveFailed')), 'the rejected second start ends recording and reports the error');
    check(failStop ? warning() && canRetry() : await bothRegistered(),
      'the rejected start immediately restores both shortcuts or offers Retry');
    api.setHotkeyRecording = record;
    await leaveGeneral();
    await returnToGeneral();
    if (failStop) {
      check(warning() && canRetry() && !(await original(false)).some(s => s.registered),
        'a failed cleanup after the rejected start still offers Retry on return');
      await render(async () => { retry(); });
    }
    check(!alert() && await bothRegistered(),
      'both shortcuts resume after the rejected start' + (failStop ? ' and Retry' : ' without Retry'));
  }

  // A save started by the previous panel still owns the suspended registry.
  const delayedSave = Promise.withResolvers<void>();
  api.setSettings = async patch => { await delayedSave.promise; return save(patch); };
  const transitions: string[] = [];
  api.setHotkeyRecording = async active => {
    transitions.push(active ? 'start' : 'stop');
    return record(active);
  };
  await render(async () => { windowButton().click(); });
  await render(async () => { key(windowButton(), 'Backspace'); });
  await leaveGeneral();
  await returnToGeneral();
  check(connectionButton().disabled && byId<HTMLButtonElement>('hotkey-clear-toggleConnection')!.disabled,
    'returning during a pending save keeps recording and clearing disabled');
  await render(async () => { connectionButton().click(); });
  check(connectionButton().getAttribute('aria-pressed') === 'false' && transitions.join() === 'start',
    'the remounted panel cannot start recording before the previous save finishes');
  await render(async () => { delayedSave.resolve(); });
  api.setSettings = save;
  await render(async () => { connectionButton().click(); });
  check(connectionButton().getAttribute('aria-pressed') === 'true' && transitions.join() === 'start,stop,start'
    && !app().raw?.settings.hotkeys?.toggleWindow && !(await original(false)).some(s => s.registered),
    'the previous save stops once before a new recording suspends the registry');
  await render(async () => { key(connectionButton(), 'Escape'); });
  check(!alert() && (await original(false)).some(s => s.shortcut === 'Ctrl+Alt+C' && s.registered),
    'ending the new recording restores the remaining shortcut');
}

async function logs() {
  let service = 0, client = 0;
  const { api, visibility } = backend();
  const initialReads: Array<ReturnType<typeof Promise.withResolvers<void>>> = [];
  const initialAppReads: Array<ReturnType<typeof Promise.withResolvers<void>>> = [];
  api.getLogs = async () => {
    const n = ++service;
    const read = Promise.withResolvers<void>();
    initialReads.push(read);
    await read.promise;
    return { lines: ['service ' + n], path: '', truncated: false };
  };
  api.getAppLogs = async () => {
    const n = ++client;
    const read = Promise.withResolvers<void>();
    initialAppReads.push(read);
    await read.promise;
    return { lines: ['app ' + n], path: '', truncated: false };
  };
  app().setPage('logs');
  const body = () => byId('logs-body')?.textContent;
  const toggle = () => el<HTMLButtonElement>('[role="switch"][aria-label="Auto-refresh"]')!.click();
  await until(() => initialReads.length >= 1 && initialAppReads.length >= 1, 'first log reads');
  const baselineReads = initialReads.length;
  await render(() => visibility(false));
  await render(() => visibility(true));
  await until(() => initialReads.length > baselineReads && initialAppReads.length > baselineReads, 'replacement log reads');
  const replacementReads = initialReads.length;
  await render(async () => {
    initialReads.slice(0, baselineReads).forEach(read => read.resolve());
    initialAppReads.slice(0, baselineReads).forEach(read => read.resolve());
  });
  await render(() => visibility(false));
  await render(() => visibility(true));
  await until(() => initialReads.length > replacementReads && initialAppReads.length > replacementReads, 'second replacement log reads');
  await render(() => toggle());
  await render(async () => {
    initialReads.slice(baselineReads).forEach(read => read.resolve());
    initialAppReads.slice(baselineReads).forEach(read => read.resolve());
  });
  const latestService = 'service ' + service;
  const latestApp = 'app ' + client;
  await until(() => body() === latestService, 'latest service snapshot after overlapping reads');
  check(!app().logsAuto && body() === latestService && !byId('logs-error'), 'obsolete service reads never mark a paused source as loaded');
  const appTab = () => [...doc().querySelectorAll<HTMLButtonElement>('[role="radio"]')].find(b => b.textContent?.trim() === app().tr('logs.appTab'))!;
  await render(() => appTab().click());
  await until(() => body() === latestApp, 'latest app snapshot after overlapping reads');
  check(body() === latestApp && !byId('logs-error'), 'obsolete application reads never mark a paused source as loaded');
  await render(() => [...doc().querySelectorAll<HTMLButtonElement>('[role="radio"]')].find(b => b.textContent?.trim() === app().tr('logs.serviceTab'))!.click());
  api.getLogs = async () => ({ lines: ['service ' + ++service], path: '', truncated: false });
  api.getAppLogs = async () => ({ lines: ['app ' + ++client], path: '', truncated: false });
  await render(async () => { toggle(); });
  await until(() => body() && app().appLogs, 'both log snapshots');
  const before = body(), calls = client;
  await render(async () => { toggle(); });
  check(!app().logsAuto && body() === before && client === calls, 'switching off does not refresh either log');
  await render(() => visibility(false));
  await render(async () => { visibility(true); });
  check(body() === before && client === calls, 'restoring the window leaves paused logs alone');
  await render(async () => { byId('logs-refresh')!.click(); });
  check(body() !== before && client === calls, 'manual refresh still updates only the active source');
  const refreshed = body();
  await render(async () => { toggle(); });
  check(app().logsAuto && body() !== refreshed && client === calls + 1, 'resuming refreshes both sources');
  await render(async () => { toggle(); });
  app().setPage('home');
  await until(() => !byId('logs-refresh'), 'logs unmounted');
  const last = service;
  await render(async () => { app().setPage('logs'); });
  await until(() => byId('logs-refresh'), 'logs remounted');
  check(!app().logsAuto && service > last, 'a newly opened page still reads logs with auto-refresh off');

  // A delayed service response must still reach the screen after the next app log poll.
  const slow = Promise.withResolvers<void>();
  const previous = client;
  let reads = 0;
  api.getLogs = async () => {
    const n = ++reads;
    await slow.promise;
    return { lines: ['delayed ' + n], path: '', truncated: false };
  };
  await render(async () => { toggle(); });
  await until(() => client >= previous + 2, 'app logs continue while service is slow');
  await render(async () => { slow.resolve(); await slow.promise; });
  check(body() === 'delayed 1', 'a slow service response is not superseded by its own timer');

  await render(() => toggle());
  const snapshot = app().appLogs;
  const inFlight = Promise.withResolvers<void>();
  api.getLogs = async () => {
    await inFlight.promise;
    return { lines: ['new service snapshot'], path: '', truncated: false };
  };
  api.getAppLogs = async () => { await inFlight.promise; throw new Error('read failed'); };
  await render(() => toggle());
  await render(() => toggle());
  await render(async () => { inFlight.resolve(); await inFlight.promise; });
  check(!app().logsAuto && body() === 'delayed 1', 'a late automatic response cannot replace paused log lines');
  check(app().appLogs === snapshot && !app().appLogsErr, 'a late automatic error cannot cover the paused app log');
  await render(async () => { byId('logs-refresh')!.click(); });
  check(body() === 'new service snapshot', 'manual refresh still works after discarding a late automatic response');

  await render(async () => { toggle(); });
  app().setPage('home');
  await until(() => !byId('logs-refresh'), 'leave cached logs');
  const reopen = Promise.withResolvers<void>();
  api.getLogs = async () => {
    await reopen.promise;
    return { lines: ['replacement'], path: '', truncated: false };
  };
  await render(async () => { app().setPage('logs'); });
  await until(() => body() === 'new service snapshot', 'cached logs when reopening');
  await render(() => toggle());
  await render(async () => { reopen.resolve(); await reopen.promise; });
  check(body() === 'new service snapshot', 'pausing on return preserves the snapshot already on screen');
}

async function theme() {
  const synced: string[] = [];
  backend().api.syncWindowTheme = async mode => { synced.push(mode); };
  // The app opened at noon in fixed mode. Select Auto after the 19:00 transition.
  win().Date.now = () => new Date(2026, 5, 21, 20).getTime();
  const save = backend().api.setSettings;
  const pending = Promise.withResolvers<void>();
  backend().api.setSettings = async patch => { await pending.promise; return save(patch); };
  let saved: Promise<boolean>;
  await render(() => { saved = app().setThemeMode('auto'); });
  check(app().mode === 'dark' && synced.join() === 'dark', 'Auto starts with the current evening theme before save completes');
  await render(async () => { pending.resolve(); await saved; });
  check(doc().documentElement.classList.contains('theme-dark') && synced.join() === 'dark', 'the shell receives only the current theme');
  await render(() => backend().visibility(false));
  win().Date.now = () => new Date(2026, 5, 22, 8).getTime();
  await render(() => backend().visibility(true));
  check(app().mode === 'light' && synced.at(-1) === 'light', 'restoring a suspended window picks up the morning transition');
  await render(() => save({ theme: 'light' }));
  win().Date.now = () => new Date(2026, 5, 22, 20).getTime();
  await render(() => save({ theme: 'auto' }));
  check(app().mode === 'dark', 'enabling Auto in another window also uses the current time');
}

async function startup() {
  localStorage.setItem('ofvpn.language', 'zh-CN');
  await loadFrame('/?freeze=1&rt=1', 1100, 720);
  check(app().locale === 'en' && doc().documentElement.lang === 'en', 'saved language supersedes the startup cache');
  check(localStorage.getItem('ofvpn.language') === 'en', 'saved language updates the cache');

  await loadFrame('/?freeze=1&rt=1&pushFirst=1', 1100, 720);
  check(app().raw?.sources.length && app().view === 'main', 'initial push has sources');
  await render(() => backend().finishStartup());
  check(app().raw?.sources.length && app().view === 'main', 'late empty snapshot cannot open onboarding');
  check(localStorage.getItem('ofvpn.language') === 'en', 'late snapshot cannot replace the cached language');

  localStorage.removeItem('ofvpn.onboard.skipped');
  await loadFrame('/?stress=empty&freeze=1&rt=1', 1100, 720);
  check(app().view === 'onboard', 'empty startup opens onboarding');
  win().Storage.prototype.setItem = () => { throw new Error('storage unavailable'); };
  const skip = [...doc().querySelectorAll('button')].find(b => b.textContent?.trim() === app().tr('onboard.skipBtn'))!;
  await render(async () => { skip.click(); });
  check(app().view === 'main', 'Skip works for this session even when storing the preference fails');

  for (const timing of ['early', 'late']) {
    await loadFrame('/?stress=empty&freeze=1&rt=1&pushOnly=' + timing, 1100, 720);
    check(app().view === 'onboard' && !app().loadErr, timing + ' state push can start onboarding even when the initial read fails');
  }
}

async function run() {
  const flow = new URL(import.meta.url).searchParams.get('flow');
  if (flow === 'transparency') {
    await transparency();
  } else if (flow === 'theme') {
    await loadFrame('/?theme=light&freeze=1&rt=1', 1100, 720);
    await theme();
  } else if (flow === 'onboard') {
    await loadFrame('/?view=onboard&freeze=1&lang=en&rt=1', 1100, 820);
    await onboarding();
  } else if (flow === 'startup') {
    await startup();
  } else if (flow === 'popover') {
    await loadFrame('/?view=tray&freeze=1&lang=en&rt=1', 360, 560);
    await popover();
  } else {
    await loadFrame('/?view=main&freeze=1&lang=en&rt=1', 1100, 720);
    if (flow === 'notifications') await notifications();
    else if (flow === 'connections') await connections();
    else if (flow === 'hotkeys') await hotkeys();
    else if (flow === 'logs') await logs();
    else if (flow === 'files') await files();
    else if (flow === 'edits') await edits();
    else if (flow === 'replace') await replaceSource();
    else if (flow === 'traffic') await trafficSettings();
    else if (flow === 'confirm') await confirmProxyOnly();
    else throw new Error('Unknown browser flow');
  }
  check(pageErrors.length === 0, 'zero console/page errors during import & tray browser tests' + (pageErrors.length ? ': ' + pageErrors.join(' | ') : ''));
}

run().catch(e => { checks.push([String(e.stack ?? e), false]); })
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
