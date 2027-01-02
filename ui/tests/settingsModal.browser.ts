import type { useApp } from '../src/store';
import type { SettingsSection } from '../src/screens/settingsModel';

const frame = document.querySelector('iframe')!;
const doc = () => frame.contentDocument!;
const current = () => Reflect.get(frame.contentWindow!, '__app') as ReturnType<typeof useApp>;
const el = (selector: string) => doc().querySelector<HTMLElement>(selector);
const byId = (name: string) => el(`[data-testid="${name}"]`)!;
const top = () => el('.dialog-layer:not([inert]) [aria-modal=true]');
const checks: [string, boolean][] = [];
const check = (condition: unknown, name: string) => checks.push([frame.width + 'px ' + name, Boolean(condition)]);
const pause = (ms = 30) => new Promise(resolve => setTimeout(resolve, ms));

async function until(predicate: () => unknown, name: string) {
  for (let i = 0; i < 180; ++i) {
    if (predicate()) return;
    await pause();
  }
  throw new Error('Missing ' + name);
}

function click(name: string) {
  const button = byId(name);
  if (!button || button.closest('[inert]')) throw new Error('Inaccessible ' + name);
  button.focus();
  button.click();
}

function press(key: string, extra: KeyboardEventInit = {}) {
  doc().activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key, cancelable: true, bubbles: true, ...extra }));
}

async function dismiss(name: string, scrim = false) {
  if (scrim) top()!.parentElement!.querySelector<HTMLElement>('.dialog-scrim')!.click();
  else press('Escape');
  await until(() => !byId(name), 'dismiss ' + name);
}

function fits(node: Element, label: string) {
  check(node.clientWidth > 0 && node.scrollWidth <= node.clientWidth + 1, label + ' fits horizontally');
}

async function category(section: SettingsSection) {
  const name = 'settings-category-' + section;
  click(name);
  await until(() => byId(name).getAttribute('aria-current') === 'page', section);
  const nav = byId('settings-master-nav');
  const detail = byId('settings-content');
  check(byId(name).getAttribute('aria-label') === el('#settings-heading')?.textContent, section + ' label matches detail title');
  check(nav.getBoundingClientRect().right <= detail.getBoundingClientRect().left + 1, section + ' has a fixed left column');
  check(nav.querySelectorAll('[aria-current]').length === 1, section + ' is the only active category');
  fits(detail, section);
  check(detail.scrollTop === 0, section + ' starts at the top');
}

async function open(id: string, target = id + '-dialog') {
  click(id);
  await until(() => byId(target) && top() === byId(target), target);
  const panel = byId(target);
  check(panel.contains(doc().activeElement), target + ' has focus');
  check(doc().querySelectorAll('.dialog-layer:not([inert])').length === 1, target + ' is the only interactive layer');
  fits(panel.querySelector('.dialog-body')!, target);
}

async function resize(width: number) {
  frame.width = String(width);
  const tier = width < 680 ? 'mini' : width < 1040 ? 'standard' : 'wide';
  await until(() => el(`[data-viewport-tier="${tier}"]`)?.clientWidth === width, tier);
  await pause();
}

async function load(page: string, reduced = true) {
  frame.width = '360';
  frame.height = '560';
  await new Promise<void>(resolve => {
    frame.onload = () => resolve();
    frame.src = '/?view=main&frame=client&freeze=1&lang=en&rt=' + (reduced ? '1' : '0') + '&conn=on&cagebound=1&page=' + page;
  });
  await until(() => current()?.ready, 'store');
  await doc().fonts.ready;
  await resize(360);
}

async function captions() {
  for (const style of ['classic', 'win11'] as const) {
    await current().setUiStyle(style);
    for (const theme of ['dark', 'light'] as const) {
      await current().setThemeMode(theme);
      await until(() => current().uiStyle === style && current().mode === theme, 'theme');
      for (const width of [360, 679, 680, 1040]) {
        await resize(width);
        const label = style + ' ' + theme;
        const cap = byId('caption-buttons').getBoundingClientRect();
        const drag = el('[data-tauri-drag-region]')!.getBoundingClientRect();
        check(drag.right <= cap.left && drag.left === (width < 680 ? 0 : width < 1040 ? 72 : 212),
          label + ' drag region avoids the sidebar and caption buttons');
        const scroll = el('main [data-scrolled]')!;
        scroll.scrollTop = 100;
        check(scroll.getBoundingClientRect().top - cap.bottom >= 15.5, label + ' caption safe area survives scrolling');
        scroll.scrollTop = 0;
        if (width < 680) {
          const expand = byId('mini-expand').getBoundingClientRect();
          const toggle = byId('mini-home-card').querySelector('[role=switch]')!.getBoundingClientRect();
          check(expand.top - cap.bottom >= 16 && toggle.top - cap.bottom >= 16, label + ' caption clears expand and toggle');
          check(toggle.left - expand.right >= 11.5, label + ' expand clears toggle');
        } else {
          const action = el('main [role=status]')!.parentElement!.nextElementSibling!;
          check(action.getBoundingClientRect().top - cap.bottom >= 16, label + ' caption clears connection button');
        }
      }
    }
  }
  await resize(360);
  click('mini-nav-network');
  await until(() => byId('network-page'), 'network');
  check(byId('mini-expand').getBoundingClientRect().top - byId('caption-buttons').getBoundingClientRect().bottom >= 16,
    'non-home expand clears caption');
}

async function settings() {
  const page = byId('network-page');
  const trigger = byId('mini-nav-settings');
  await open('mini-nav-settings', 'settings-dialog');
  await until(() => byId('settings-master-nav'), 'navigation');
  check(current().page === 'network' && page.isConnected && page.closest('[inert]'), 'keeps the original page mounted and inert');
  check(byId('settings-master-nav').querySelectorAll('button').length === 7, 'all categories available in Mini');
  const close = top()!.querySelector<HTMLElement>('.dialog-header button')!;
  close.focus();
  press('Tab', { shiftKey: true });
  check(doc().activeElement !== close && top()!.contains(doc().activeElement), 'Shift+Tab wraps within settings');
  press('Tab');
  check(doc().activeElement === close, 'Tab returns from the last control to the first');
  await category('general');
  await open('settings-open-hotkeys', 'settings-panel-hotkeys');
  press('Escape', { isComposing: true });
  await pause();
  check(top() === byId('settings-panel-hotkeys'), 'IME composition has first refusal of Escape');
  press('Escape', { repeat: true });
  await pause();
  check(top() === byId('settings-panel-hotkeys'), 'holding Escape cannot dismiss another layer');
  await dismiss('settings-panel-hotkeys');
  check(top() === byId('settings-dialog') && doc().activeElement === byId('settings-open-hotkeys'), 'Escape returns focus to the settings row');
  await category('appearance');
  await current().setThemeMode('auto');
  await until(() => byId('settings-open-schedule'), 'schedule entry');
  await open('settings-open-schedule', 'settings-panel-schedule');
  top()!.querySelectorAll<HTMLButtonElement>('[role=radio]')[1].click();
  await until(() => top()?.querySelector('[role=combobox]'), 'city choices');
  await pause(320);
  top()!.querySelector<HTMLElement>('[role=combobox]')!.focus();
  press('Enter');
  await until(() => el('[data-gs=menu]'), 'city selector');
  await pause(180);
  const menu = el('[data-gs=menu]')!;
  const bounds = menu.getBoundingClientRect();
  check(bounds.top >= 0 && bounds.bottom <= Number(frame.height) && menu.contains(doc().elementFromPoint(bounds.left + 15, bounds.top + 15)),
    'city menu is visible and clickable beyond the dialog body');
  press('End');
  await pause();
  check(menu.scrollHeight <= menu.clientHeight || menu.scrollTop > 0, 'last city scrolls into view');
  press('Escape');
  await until(() => !el('[data-gs=menu]'), 'close city choices');
  check(top() === byId('settings-panel-schedule'), 'first Escape closes the active combobox');
  await dismiss('settings-panel-schedule', true);
  check(!byId('theme-auto-panel') && top() === byId('settings-dialog'), 'scrim only dismisses schedule');
  await category('data');
  await open('settings-open-profiles', 'settings-panel-profiles');
  await dismiss('settings-panel-profiles');
  await open('settings-open-backup', 'settings-panel-backup');
  check(byId('backup-export') && byId('backup-import'), 'backup actions are available');
  await dismiss('settings-panel-backup');
  await category('advanced');
  await open('settings-open-reset', 'settings-panel-reset');
  await dismiss('settings-panel-reset');
  await category('about');
  await open('settings-open-faq', 'settings-panel-faq');
  check(top()!.querySelectorAll('dt').length === 3, 'FAQ answers are accessible');
  await dismiss('settings-panel-faq');
  await open('settings-open-privacy', 'settings-panel-privacy');
  await dismiss('settings-panel-privacy', true);
  await open('help-feedback');
  check(byId('open-release') && byId('open-feedback'), 'release and feedback actions available');
  await dismiss('help-feedback-dialog');
  await category('network');
  for (const id of ['isp', 'split', 'aiGuard', 'bandwidth', 'dns']) {
    await open('settings-open-' + id, 'settings-panel-' + id);
    if (id === 'isp') {
      await open('isp-entry');
      await dismiss('isp-entry-dialog');
    }
    if (id === 'split') {
      await open('corp-vpn-advanced-toggle', 'corp-vpn-advanced');
      await dismiss('corp-vpn-advanced');
      await open('split-tunnel-edit', 'split-tunnel-dialog');
      await dismiss('split-tunnel-dialog');
      check(doc().activeElement === byId('split-tunnel-edit'), 'adapter editor restores its trigger');
    }
    if (id === 'dns') {
      await open('dns-advanced');
      await dismiss('dns-advanced-dialog');
      check(top() === byId('settings-panel-dns'), 'Escape leaves the DNS parent open');
      await open('dns-help');
      await dismiss('dns-help-dialog');
    }
    if (id === 'bandwidth') {
      await open('hy2-help');
      await dismiss('hy2-help-dialog');
    }
    await dismiss('settings-panel-' + id);
  }
  await open('traffic-options');
  await dismiss('traffic-options-dialog', true);
  await category('cages');
  await open('cage-add', 'cage-add-dialog');
  check(top()!.querySelectorAll('[aria-pressed]').length === 6, 'all six presets');
  const cages = current().raw!.settings.cages!.length;
  click('cage-create');
  await until(() => !byId('cage-add-dialog'), 'cage creation');
  check(current().raw!.settings.cages!.length === cages + 1, 'creating a cage updates backend state');
  await open('cage-manage', 'cage-dialog');
  const enabled = current().raw!.settings.cages![0].enabled;
  click('cage-toggle');
  await until(() => current().raw!.settings.cages![0].enabled !== enabled, 'cage toggle');
  check(byId('cage-toggle').textContent?.includes(current().tr(enabled ? 'cages.enable' : 'cages.disable')), 'cage toggle follows backend state');
  await open('cage-intel-open', 'cage-intel-dialog');
  await until(() => top()?.querySelector('[role=tab]'), 'diagnostics');
  for (const tab of top()!.querySelectorAll<HTMLButtonElement>('[role=tab]')) {
    tab.click();
    await pause();
    fits(top()!.querySelector('.dialog-body')!, 'telemetry tab');
  }
  await dismiss('cage-intel-dialog');
  check(top() === byId('cage-dialog'), 'telemetry closes independently');
  await open('cage-remove', 'confirm-dialog');
  await dismiss('confirm-dialog', true);
  check(byId('cage-manage') && top() === byId('cage-dialog'), 'cancel deletion preserves the cage');
  await dismiss('cage-dialog');
  await dismiss('settings-dialog', true);
  check(doc().activeElement === trigger && !page.closest('[inert]') && page.isConnected, 'scrim restores the page and keyboard focus');
  await resize(1040);
  await current().setLanguage('zh-CN');
  check(!byId('nav-cages'), 'isolation lives in settings without a duplicate sidebar item');
  await open('nav-settings', 'settings-dialog');
  check(current().settings?.section === 'general', 'normal entry opens General');
  await until(() => byId('settings-master-nav'), 'wide settings');
  for (const section of ['general', 'appearance', 'network', 'cages', 'data', 'advanced', 'about'] as const) {
    await category(section);
  }
  top()!.querySelector<HTMLElement>('.dialog-header button')!.click();
  await until(() => !top(), 'close button');
  current().setPage('cages');
  await until(() => byId('cage-list'), 'legacy page');
  check(current().page === 'network', 'legacy cage navigation preserves the base page');
  await dismiss('settings-dialog');
  current().setPage('cf');
  await until(() => byId('opt-sync'), 'optimization');
  await open('opt-sync');
  check(byId('upload-base') && byId('upload-base-save'), 'optimization sync settings accessible');
  await dismiss('opt-sync-dialog');
  await open('cf-gains');
  await dismiss('cf-gains-dialog');
}

async function glassAndIsolation() {
  await load('settings&section=advanced&expand=cages&cagetrip=1', false);
  await until(() => byId('cage-manage'), 'legacy isolation link');
  check(!byId('mini-nav-cages') && current().settings?.section === 'cages', 'legacy isolation link selects Cages');
  check(byId('cage-manage').textContent?.includes(current().tr('cages.state.tripped'))
    && byId('cage-manage').textContent?.includes('Exit IP drifted'), 'trip and reason are visible before opening the cage');
  await open('cage-scope');
  check(top()!.textContent?.includes('WSL2'), 'cage limitations are available');
  await dismiss('cage-scope-dialog');
  await open('cage-manage', 'cage-dialog');
  const exit = top()!.querySelector('select')!;
  const other = [...exit.options].find(o => !o.disabled && o.value !== exit.value && o.value !== 'ispExit')!;
  exit.value = other.value;
  exit.dispatchEvent(new Event('change', { bubbles: true }));
  await until(() => {
    const egress = current().raw!.settings.cages![0].egress;
    return typeof egress === 'object' && egress.node === other.value && !exit.disabled;
  }, 'cage exit saved');
  check(!current().raw!.settings.cages![0].pinnedIp, 'switching exit clears the previous pin');
  top()!.querySelector<HTMLElement>('[role=switch]')!.click();
  await until(() => current().raw!.settings.cages![0].processBound === false, 'process binding changed');
  await open('cage-cli');
  check(top()!.querySelectorAll('[data-copy]').length >= 2, 'both command formats can be copied');
  await dismiss('cage-cli-dialog');
  await open('cage-remove', 'confirm-dialog');
  click('confirm-ok');
  await until(() => !byId('cage-dialog') && !byId('cage-list'), 'last cage removed');
  check(top()!.textContent?.includes(current().tr('cages.emptyTitle')), 'empty state remains in Settings');
  await current().setUiStyle('classic');
  await current().setThemeMode('dark');
  await until(() => !current().reducedTransparency && !current().win11 && current().mode === 'dark', 'glass mode');
  for (const width of [360, 680, 1100]) {
    frame.height = width === 1100 ? '720' : '560';
    await resize(width);
    for (const section of ['general', 'appearance', 'network', 'cages', 'data', 'advanced', 'about'] as const) {
      await category(section);
      await pause();
      const content = byId('settings-content');
      fits(content, section + ' with glass effects');
      check(content.scrollHeight <= content.clientHeight + 1, section + ' fits the default state without vertical scrolling');
    }
    check(byId('settings-master-nav').offsetWidth === (width === 360 ? 54 : width === 680 ? 152 : 188),
      'navigation column follows the dialog width');
    check(byId('settings-master-nav').scrollHeight <= byId('settings-master-nav').clientHeight, 'categories fit without scrolling');
  }
}

async function run() {
  await load('home');
  await captions();
  await settings();
  await load('settings&section=logs');
  await until(() => byId('settings-panel-logs'), 'initial nested route');
  await dismiss('settings-panel-logs');
  check(top() === byId('settings-dialog'), 'a direct nested link mounts parent below child');
  await dismiss('settings-dialog');
  check(byId('mini-home-card') && !top(), 'deep link closes to Home');
  await glassAndIsolation();
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
