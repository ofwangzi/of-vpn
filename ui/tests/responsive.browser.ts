// Loaded by responsive.test.ts inside the mock Vite server.
import { fixtureValue } from './fixtureValue.ts';
import type { useApp } from '../src/store';

const checks: [string, boolean][] = [];
const frame = document.querySelector('iframe')!;
const pause = (ms = 50) => new Promise(resolve => setTimeout(resolve, ms));
const el = (selector: string) => frame.contentDocument!.querySelector<HTMLElement>(selector);
const byId = (id: string) => el(`[data-testid="${id}"]`)!;
const app = () => Reflect.get(frame.contentWindow!, '__app') as ReturnType<typeof useApp>;
function check(ok: unknown, message: string) {
  checks.push([frame.width + 'px ' + message, Boolean(ok)]);
}
async function until(predicate: () => unknown, message: string) {
  for (let attempt = 0; attempt < 150; attempt++) {
    if (predicate()) return;
    await pause();
  }
  throw new Error('Timed out waiting for ' + message);
}
async function resize(width: number, tier: string) {
  frame.width = String(width);
  await until(() => el(`[data-viewport-tier="${tier}"]`), tier);
  await pause();
}
function key(target: HTMLElement, key: string) {
  target.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
}

// Hold a whole-table save open while trying to start another draft in the inspector.
async function checkSaveRace(prefix: string, edit: HTMLElement) {
  const store = app();
  const save = store.saveRouting;
  const pending = Promise.withResolvers<void>();
  store.saveRouting = async routing => { await pending.promise; return save(routing); };
  edit.click();
  await until(() => byId(prefix + '-save'), prefix + ' editor');
  byId(prefix + '-save').click();
  await pause();
  const add = byId(prefix + '-add');
  add.focus();
  check(frame.contentDocument!.activeElement !== add, prefix + ' blocks new drafts during a pending save');
  store.saveRouting = save;
  pending.resolve();
  await until(() => !byId(prefix + '-form'), prefix + ' save');
}

async function run() {
  const pageErrors: string[] = [];
  frame.addEventListener('load', () => {
    const win = frame.contentWindow as (Window & typeof globalThis) | null;
    if (!win) return;
    const origErr = win.console.error.bind(win.console);
    win.console.error = (...args: unknown[]) => {
      pageErrors.push('console.error: ' + args.map(String).join(' '));
      origErr(...args);
    };
    win.addEventListener('error', e => pageErrors.push('error: ' + (e.message || String(e.error))));
    win.addEventListener('unhandledrejection', e => pageErrors.push('unhandledrejection: ' + String(e.reason)));
  }, { once: true });
  frame.src = '/?view=main&freeze=1&lang=en&rt=1&mode=proxy&protlost=1&drift=1&dnsfall=1';
  await until(() => app()?.nodes.length, 'mock nodes');
  const doc = frame.contentDocument!;
  // The mock desktop adds a decorative margin around the native-sized frame.
  const style = doc.createElement('style');
  style.textContent = '[data-win-frame]{position:fixed!important;inset:0;width:100vw!important;height:100vh!important;max-height:none!important;border:0!important}';
  doc.head.append(style);
  await doc.fonts.ready;
  await resize(360, 'mini');

  await until(() => byId('dns-fallback-prompt'), 'DNS fallback decision');
  const dnsPrompt = byId('dns-fallback-prompt');
  check(dnsPrompt.getAttribute('aria-modal') === 'true' && dnsPrompt.contains(doc.activeElement),
    'the startup DNS decision owns focus before quick switching');
  key(dnsPrompt, 'Escape');
  await until(() => !byId('dns-fallback-prompt'), 'DNS fallback declined');

  const copy = app().nodes.find(n => n.optimizedIndex)!;
  app().setNodeId(copy.id);
  await until(() => app().selectedId === copy.id, 'selected copy');
  const list = el('[role=listbox]')!;
  const selected = list.querySelector('[aria-selected=true]')!;
  check(selected.textContent!.includes(copy.name.slice(copy.city.length).trim()), 'quick switch shows the selected optimized line');
  check(byId('tray-quick').clientHeight >= list.clientHeight, 'quick switch remains usable below warnings');
  list.focus();
  key(list, 'ArrowUp');
  await pause();
  const active = doc.getElementById(list.getAttribute('aria-activedescendant')!);
  check(active && active !== selected && list.contains(active), 'listbox exposes the active option after ArrowUp');
  check(list.getAttribute('aria-label') === 'Quick Switch', 'tray quick switch list is named like its visible heading');
  check(active!.getBoundingClientRect().bottom <= byId('mini-bottom-nav').getBoundingClientRect().top, 'focused line stays above navigation');

  check(doc.documentElement.scrollWidth <= doc.documentElement.clientWidth, 'mini layout has zero horizontal overflow');
  for (const [width, tier] of [[680, 'standard'], [1040, 'wide']] as const) {
    await resize(width, tier);
    check(doc.documentElement.scrollWidth <= doc.documentElement.clientWidth, tier + ' layout has zero horizontal overflow');
    const quick = byId('quick-auto');
    check(quick.parentElement!.clientHeight >= quick.clientHeight, 'quick switch has room for its controls');
    check(quick.parentElement!.textContent!.includes(copy.name.slice(copy.city.length).trim()), 'Home includes the pinned optimized line');
    const status = el('main [role=status]')!;
    const action = status.parentElement!.nextElementSibling!;
    check(status.firstElementChild!.getBoundingClientRect().right <= action.getBoundingClientRect().left, 'clock clears the disconnect button');
  }

  // The native backend uses the tag as the ID, so a copy starts with its base ID.
  const raw = app().raw!;
  raw.nodes.push({ ...raw.nodes[0], name: 'demo', id: 'demo' },
    { ...raw.nodes[0], name: 'demo-优选1', id: 'demo-优选1', optimizedIndex: 1, optimizedBase: 'demo' });
  raw.active = 'demo-优选1';
  app().setPage('rules');
  await until(() => byId('rule-row'), 'rule list');
  check(app().node.id === raw.active, 'an exact active ID wins over a matching base');
  const value = el('[data-testid=rule-row] .tnum[title]')!;
  check(value.clientWidth >= 80, 'rule values keep readable width');
  await checkSaveRace('rule', byId('rule-edit'));

  const routing = app().routing;
  const first = routing.groups![0];
  await app().saveRouting({ ...routing, groups: [first, { ...first, id: 'other', name: 'Other' }] });
  app().setPage('network');
  await until(() => byId('network-page'), 'network');
  await resize(360, 'mini');
  await until(() => byId('close-all-conns'), 'connections');
  check(byId('close-all-conns').getBoundingClientRect().right <= 360, 'Close All fits inside the window');
  check(!byId('conns-loading'), 'connections finish loading instead of staying on the reading state');
  const scopeButtons = [...byId('conns-scope-filter').querySelectorAll('button')];
  check(scopeButtons.length === 4 && scopeButtons.filter(b => b.getAttribute('aria-pressed') === 'true').length === 1, 'connection scope filters expose the pressed state');
  scopeButtons[1].click();
  await pause();
  check(scopeButtons[1].getAttribute('aria-pressed') === 'true' && scopeButtons[0].getAttribute('aria-pressed') === 'false', 'pressed state follows the selected connection scope');
  scopeButtons[0].click();
  await pause();
  check(byId('network-page').scrollWidth <= byId('network-page').clientWidth, 'connections fit the panel');
  el('[role=tab]:last-of-type')!.click();
  await until(() => byId('group-add'), 'groups');
  const row = el('[data-testid^=group-row]')!;
  check(row.firstElementChild!.clientWidth >= 100, 'group details have room beside controls');
  await resize(1040, 'wide');
  row.querySelectorAll('button')[1].click();
  await until(() => byId('group-form'), 'group inspector');
  const member = byId('group-form').querySelector('.tnum + .truncate')!;
  check(member.clientWidth >= 50, 'ordered members have readable names');
  await checkSaveRace('group', row.querySelectorAll('button')[1]);
  check(app().routing.groups![0].id === first.id, 'group edits preserve the primary group');

  // Clash imported policy-group origin badge & failClosed strict-pin toggle rendering
  const srcSub = app().sources[0];
  await app().saveRouting({
    ...app().routing,
    groups: [
      ...app().routing.groups!,
      { ...first, id: 'clash-media', name: 'Streaming', sourceSubscription: srcSub.id, failClosed: false },
    ],
  });
  await until(() => byId('group-source-clash-media'), 'Clash group origin badge');
  check(byId('group-source-clash-media').textContent!.includes(srcSub.name), 'Clash imported policy group displays subscription origin badge');
  const clashRow = byId('group-row-clash-media');
  clashRow.querySelectorAll('button')[1].click();
  await until(() => byId('group-fail-closed'), 'failClosed strict-pin switch');
  const failSwitch = byId('group-fail-closed').querySelector<HTMLButtonElement>('[role=switch]')!;
  check(failSwitch && failSwitch.getAttribute('aria-checked') === 'false', 'failClosed strict-pin switch starts unchecked');
  failSwitch.click();
  await pause();
  check(failSwitch.getAttribute('aria-checked') === 'true', 'failClosed strict-pin switch toggles aria-checked');
  byId('group-save').click();
  await until(() => !byId('group-form'), 'Clash group save');
  check(app().routing.groups!.find(g => g.id === 'clash-media')?.failClosed === true, 'failClosed strict-pin persists after save');

  // Dialog keyboard accessibility in 360px Mini mode (aria-labelledby, aria-describedby, focus move & Escape restoration)
  await resize(360, 'mini');
  const addGroupBtn = byId('group-add');
  addGroupBtn.focus();
  addGroupBtn.click();
  await until(() => byId('group-dialog'), 'group modal dialog');
  const dlg = byId('group-dialog');
  const titleId = dlg.getAttribute('aria-labelledby');
  const descId = dlg.getAttribute('aria-describedby');
  check(dlg.getAttribute('role') === 'dialog' && dlg.getAttribute('aria-modal') === 'true', 'modal exposes dialog role and aria-modal');
  check(Boolean(titleId && doc.getElementById(titleId)?.textContent?.trim()), 'modal aria-labelledby resolves to visible title');
  check(Boolean(descId && doc.getElementById(descId)?.textContent?.trim()), 'modal aria-describedby resolves to description');
  check(dlg.contains(doc.activeElement), 'modal moves initial focus inside dialog');
  key(doc.activeElement as HTMLElement, 'Escape');
  await until(() => !byId('group-dialog'), 'group modal closed on Escape');
  check(doc.activeElement === addGroupBtn, 'modal Escape restores focus to trigger');

  await resize(360, 'mini');
  app().openSettings('network');
  await until(() => byId('traffic-mode'), 'settings');
  const scroll = byId('settings-content');
  check(scroll.scrollWidth <= scroll.clientWidth, 'network settings fit without horizontal scrolling');

  app().openSettings('advanced');
  await until(() => byId('settings-open-logs'), 'advanced settings');
  byId('settings-open-logs').click();
  await until(() => byId('logs-body'), 'runtime logs page');
  const advScroll = byId('settings-panel-logs').querySelector('.settings-scroll')!;
  check(advScroll.scrollWidth <= advScroll.clientWidth, 'advanced settings and logs fit at 360px without horizontal scrolling');
  const logsBody = byId('logs-body');
  check(logsBody?.getAttribute('role') === 'region' && logsBody?.getAttribute('aria-live') === 'polite', 'logs region exposes polite live updates');
  const logTab = (label: string) => [...doc.querySelectorAll<HTMLElement>('[role="radio"]')].find(b => b.textContent?.trim() === label)!;
  await until(() => logsBody.scrollTop > 100 && app().appLogs, 'service log tail');
  logsBody.scrollTop = 50;
  await new Promise<void>(resolve => logsBody.addEventListener('scroll', () => resolve(), { once: true }));
  logTab('App Logs').click();
  await until(() => byId('logs-body').textContent?.includes('ofvpn_client::ctl'), 'app log tab');
  await new Promise(requestAnimationFrame);
  logTab('Service Logs').click();
  await until(() => byId('logs-body').textContent?.includes('ofvpn_service::core'), 'service log tab');
  await new Promise(requestAnimationFrame);
  check(byId('logs-body').scrollTop === 50, 'switching log sources preserves the paused service log position');

  // Exercise the longest supported optimized list and an unavailable base.
  const nodes = app().nodes;
  const sample = nodes.find(n => n.optimizedIndex)!;
  const original = nodes.find(n => n.name === sample.optimizedBase)!;
  original.skipped = true;
  for (let i = 3; i <= 5; i++) {
    nodes.push({ ...sample, id: 'demo' + i, name: 'demo' + i, optimizedIndex: i });
  }
  app().setPage('nodes');
  await until(() => byId('node-copies-toggle'), 'optimized nodes');
  const trigger = byId('node-copies-toggle');
  trigger.scrollIntoView({ block: 'center' });
  trigger.click();
  await pause(200);
  const menu = byId('node-copies-popover');
  check(menu, 'queued scroll keeps the anchored menu open');
  check(menu?.getAttribute('aria-label') && trigger.getAttribute('aria-label'), 'menu and trigger have accessible names');
  check(menu.querySelector('button')?.disabled, 'the unavailable base is disabled');
  check(app().selectedId === sample.id && byId('node-test-group').textContent?.includes(`${sample.ms} ms`),
    'the folded row shows the selected optimized latency');
  check(menu.querySelector('button')?.textContent?.includes(`${original.ms} ms`),
    'the original line keeps its own latency when an optimized copy is selected');
  check(byId('node-copy-delta').textContent === `-${original.ms! - sample.ms!} ms`,
    'optimized latency savings are measured against the original line');
  key(menu, 'End');
  await pause();
  check(doc.activeElement?.getAttribute('data-testid') === 'node-copy-test', 'End reaches the last latency test');
  const bounds = menu.getBoundingClientRect();
  const focused = doc.activeElement!.getBoundingClientRect();
  check(bounds.top >= 0 && bounds.bottom <= 560 && focused.bottom <= bounds.bottom, 'the long menu scrolls to the focused action');
  key(menu, 'Escape');
  await pause();
  check(doc.activeElement === trigger && !byId('node-copies-popover'), 'Escape returns focus to the trigger');

  // Manual node add / edit (masked secret + reveal toggle) / duplicate in Mini (360px) and Wide (1040px)
  await resize(360, 'mini');
  byId('nodes-add-manual').click();
  await until(() => byId('manual-node-page'), 'manual node add page');
  const linkBox = byId('manual-link-input') as HTMLTextAreaElement;
  const nativeTaSet = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!;
  nativeTaSet.call(linkBox, `anytls://${fixtureValue()}@198.51.100.50:443?sni=edge.example#Manual%20Demo`);
  linkBox.dispatchEvent(new Event('input', { bubbles: true }));
  await pause();
  byId('manual-node-save').click();
  await until(() => !byId('manual-node-page'), 'manual node saved');
  await until(() => byId('node-edit-manual'), 'manual node edit button rendered');
  const nodesScroll360 = el('main [data-scrolled]')!;
  check(nodesScroll360.scrollWidth <= nodesScroll360.clientWidth, 'Nodes with manual node fits 360px without horizontal overflow');

  byId('node-edit-manual').click();
  await until(() => byId('manual-field-password'), 'manual edit dialog loaded password');
  const pwdField = byId('manual-field-password') as HTMLInputElement;
  check(pwdField.type === 'password', 'saved manual node password starts masked');
  byId('manual-reveal-password').click();
  await pause();
  check((byId('manual-field-password') as HTMLInputElement).type === 'text', 'reveal toggle unmasks saved manual node password');
  key(doc.activeElement as HTMLElement, 'Escape');
  await until(() => !byId('manual-node-page'), 'manual edit page closes on Escape');

  await resize(1040, 'wide');
  await until(() => byId('node-inspector'), 'wide node inspector');
  const dupBtn = byId('node-duplicate-manual');
  check(Boolean(dupBtn), 'wide inspector shows duplicate-to-manual action for subscription nodes');

  // Every rendered decorative canvas must remain hidden from assistive tech and keyboard focus
  const canvases = [...doc.querySelectorAll('canvas')];
  check(canvases.every(c => c.getAttribute('aria-hidden') === 'true' && c.tabIndex === -1), 'all rendered canvases are aria-hidden and non-focusable');

  // Subscription replacement uses the same whitespace rules as preview and import.
  const remote = app().sources.find(s => s.origin === 'url' && !s.own)!;
  app().openNodes('sources');
  const toggle = () => el('[data-testid="source-toggle"][data-source-id="' + remote.id + '"]');
  await until(toggle, 'subscription list');
  toggle()!.click();
  await until(() => byId('source-details'), 'subscription details');
  const button = (label: string) => [...doc.querySelectorAll('button')].find(b => b.textContent?.trim() === label);
  button(app().tr('common.edit'))!.click();
  const save = () => button(app().tr('subs.saveAndUpdate'));
  await until(save, 'subscription editor');
  const urlInput = el('input[aria-label="' + app().tr('subs.newUrlAria') + '"]')!;
  const enterUrl = (value: string) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(urlInput, value);
    urlInput.dispatchEvent(new Event('input', { bubbles: true }));
  };
  enterUrl('\u0085\uFEFF ');
  await pause();
  check(save()?.disabled, 'a whitespace-only subscription edit cannot be saved');
  enterUrl('\u0085\uFEFF https://example.com/subscription\uFEFF\u0085');
  await until(() => !save()?.disabled, 'valid subscription URL');
  save()!.click();
  await until(() => !save(), 'subscription edit saved');
  check(app().sources.find(s => s.id === remote.id)?.url?.startsWith('https://example.com/'), 'a wrapped URL updates the same subscription');
  check(pageErrors.length === 0, 'zero console/page errors during E2E run' + (pageErrors.length ? ': ' + pageErrors.join(' | ') : ''));
}

run().catch(e => { checks.push([String(e.stack ?? e), false]); })
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
