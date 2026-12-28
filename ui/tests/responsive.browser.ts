// Loaded by responsive.test.ts inside the mock Vite server.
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
  frame.src = '/?view=main&freeze=1&lang=en&rt=1&mode=proxy&protlost=1&drift=1&dnsfall=1';
  await until(() => app()?.nodes.length, 'mock nodes');
  const doc = frame.contentDocument!;
  // The mock desktop adds a decorative margin around the native-sized frame.
  const style = doc.createElement('style');
  style.textContent = '[data-win-frame]{position:fixed!important;inset:0;width:100vw!important;height:100vh!important;max-height:none!important;border:0!important}';
  doc.head.append(style);
  await doc.fonts.ready;
  await resize(360, 'mini');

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

  for (const [width, tier] of [[680, 'standard'], [1040, 'wide']] as const) {
    await resize(width, tier);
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

  await resize(360, 'mini');
  app().openSettings('network');
  await until(() => byId('traffic-mode'), 'settings');
  const scroll = el('main [data-scrolled]')!;
  check(scroll.scrollWidth <= scroll.clientWidth, 'network settings fit without horizontal scrolling');

  app().openSettings('advanced');
  await until(() => byId('logs-body'), 'embedded logs in advanced settings');
  const advScroll = el('main [data-scrolled]')!;
  check(advScroll.scrollWidth <= advScroll.clientWidth, 'advanced settings and logs fit at 360px without horizontal scrolling');
  const logsBody = byId('logs-body');
  check(logsBody?.getAttribute('role') === 'region' && logsBody?.getAttribute('aria-live') === 'polite', 'logs region exposes polite live updates');

  // Exercise the longest supported optimized list and an unavailable base.
  const nodes = app().nodes;
  const sample = nodes.find(n => n.optimizedIndex)!;
  nodes.find(n => n.name === sample.optimizedBase)!.skipped = true;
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
  key(menu, 'End');
  await pause();
  check(doc.activeElement?.getAttribute('data-testid') === 'node-copy-test', 'End reaches the last latency test');
  const bounds = menu.getBoundingClientRect();
  const focused = doc.activeElement!.getBoundingClientRect();
  check(bounds.top >= 0 && bounds.bottom <= 560 && focused.bottom <= bounds.bottom, 'the long menu scrolls to the focused action');
  key(menu, 'Escape');
  await pause();
  check(doc.activeElement === trigger && !byId('node-copies-popover'), 'Escape returns focus to the trigger');
}

run().catch(e => { checks.push([String(e.stack ?? e), false]); })
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
