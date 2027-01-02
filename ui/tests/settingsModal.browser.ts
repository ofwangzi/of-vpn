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
  if (!button || button.closest('[inert], [hidden]')) throw new Error('Inaccessible ' + name);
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
  standardSurface(detail.closest<HTMLElement>('.settings-detail')!, section);
  check(detail.scrollTop === 0, section + ' starts at the top');
}

async function open(id: string, target = id + '-dialog') {
  click(id);
  await until(() => byId(target) && top() === byId(target), target);
  const panel = byId(target);
  check(panel.contains(doc().activeElement), target + ' has focus');
  check(doc().querySelectorAll('.dialog-layer:not([inert])').length === 1, target + ' is the only interactive layer');
  check(doc().querySelectorAll('[aria-modal="true"]').length === (target === 'settings-dialog' ? 1 : 2), target + ' respects the modal limit');
  fits(panel.querySelector('.dialog-body')!, target);
}

function standardSurface(node: HTMLElement, label: string) {
  const style = (child: Element) => frame.contentWindow!.getComputedStyle(child);
  const solid = (child: Element) => {
    const css = style(child);
    return css.backdropFilter === 'none' && css.backgroundImage === 'none'
      && !css.backgroundColor.includes('rgba') && !css.backgroundColor.includes('/');
  };
  check(solid(node), label + ' has a solid background');
  check(!node.querySelector('canvas, [data-liquid-switch], [data-liquid-segmented], [data-glass-host]'), label + ' avoids glass views');
  const controls = node.querySelectorAll('.card, .fld, .btn, .btn-accent, .navigation-row, .app-switch, [role=radiogroup], [data-gs=trigger]');
  const failure = [...controls].find(child => !solid(child));
  const detail = failure ? [failure.tagName, failure.classList[0], style(failure).backgroundColor, style(failure).backgroundImage.slice(0, 20), style(failure).backdropFilter].join(' ') : '';
  check(!failure, label + ' cards and controls are solid ' + detail);
}

async function drill(id: string, target = id + '-page') {
  const entry = byId(id);
  const modal = top();
  click(id);
  await until(() => byId(target)?.getBoundingClientRect().width, target);
  const page = byId(target);
  const inSettings = !!page.closest('.settings-detail');
  const back = page.querySelector('[data-back]');
  const crumb = page.querySelector('.detail-breadcrumb')!;
  check(!entry.hasAttribute('aria-haspopup') && entry.closest('[hidden]'), target + ' replaces its parent in place');
  check(doc().activeElement === back && back?.getAttribute('aria-label'), target + ' focuses the labeled back button');
  check(crumb?.textContent?.includes('›') && crumb.querySelector('[aria-current=page]'), target + ' includes a breadcrumb');
  check(top() === modal && doc().querySelectorAll('[aria-modal=true]').length === (inSettings ? 1 : 0), target + ' adds no modal');
  if (inSettings) {
    check(byId('settings-master-nav').getBoundingClientRect().width > 0 &&
      crumb.textContent?.startsWith(el('.settings-nav [aria-current]')!.getAttribute('aria-label')!), target + ' retains the active category');
    const scroll = page.querySelector<HTMLElement>('.settings-scroll')!;
    fits(scroll, target);
    standardSurface(scroll, target);
  }
  fits(page, target + ' page');
}

async function backFrom(target: string, id: string) {
  const back = byId(target).querySelector<HTMLButtonElement>('[data-back]')!;
  back.focus();
  back.click();
  await until(() => !byId(target), 'back from ' + target);
  check(doc().activeElement === byId(id), target + ' returns focus to its entry');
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
        const gear = byId(width < 680 ? 'mini-nav-settings' : 'nav-settings');
        check(!gear.closest('nav') && gear.getAttribute('aria-haspopup') === 'dialog', label + ' settings is outside page navigation');
        if (width < 680) {
          const expand = byId('mini-expand').getBoundingClientRect();
          check(gear.closest('[role=group]')?.contains(byId('mini-expand')) && expand.left - gear.getBoundingClientRect().right === 12,
            label + ' groups Settings and Expand with a 12px gap');
          const toggle = byId('mini-home-card').querySelector('[role=switch]')!.getBoundingClientRect();
          check(expand.top - cap.bottom >= 16 && toggle.top - cap.bottom >= 16, label + ' caption clears expand and toggle');
          check(toggle.left - expand.right >= 11.5, label + ' expand clears toggle');
        } else {
          const sidebar = gear.closest('aside')!;
          check(gear.getBoundingClientRect().top >= sidebar.querySelector('nav')!.getBoundingClientRect().bottom,
            label + ' settings sits below the sidebar navigation');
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
  click('hotkey-toggleConnection');
  await until(() => byId('hotkey-toggleConnection').getAttribute('aria-pressed') === 'true', 'recording');
  const pending = current().askConfirm('Confirm');
  await pause();
  check(!byId('confirm-dialog') && doc().querySelectorAll('[aria-modal=true]').length === 2, 'a concurrent request cannot add a third modal');
  press('Escape');
  await until(() => byId('hotkey-toggleConnection')?.getAttribute('aria-pressed') === 'false', 'recording cancelled');
  check(top() === byId('settings-panel-hotkeys'), 'recording consumes Escape before the shortcut dialog');
  await dismiss('settings-panel-hotkeys');
  await until(() => top() === byId('confirm-dialog') && byId('confirm-dialog'), 'pending confirmation');
  check(doc().querySelectorAll('[aria-modal=true]').length === 2, 'pending confirmation uses the released slot');
  await dismiss('confirm-dialog');
  check(!(await pending), 'deferred confirmation is cancellable');
  check(top() === byId('settings-dialog') && doc().activeElement === byId('settings-open-hotkeys'), 'Escape returns focus to the settings row');
  await category('appearance');
  await current().setThemeMode('auto');
  await until(() => byId('settings-open-schedule'), 'schedule entry');
  await drill('settings-open-schedule', 'settings-panel-schedule');
  byId('theme-auto-panel').querySelectorAll<HTMLButtonElement>('[role=radio]')[1].click();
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
  check(byId('settings-panel-schedule') && top() === byId('settings-dialog'), 'first Escape closes the active combobox');
  await backFrom('settings-panel-schedule', 'settings-open-schedule');
  check(!byId('theme-auto-panel') && top() === byId('settings-dialog'), 'back only dismisses schedule');
  await category('data');
  await drill('settings-open-profiles', 'settings-panel-profiles');
  await dismiss('settings-panel-profiles');
  await drill('settings-open-backup', 'settings-panel-backup');
  check(byId('backup-export') && byId('backup-import'), 'backup actions are available');
  byId('backup-import').focus();
  const win = frame.contentWindow! as Window & typeof globalThis;
  const dt = new win.DataTransfer();
  dt.items.add(new win.File(['{}'], 'backup.json', { type: 'application/json' }));
  const input = byId('backup-file') as HTMLInputElement;
  input.files = dt.files;
  input.dispatchEvent(new win.Event('change', { bubbles: true }));
  await until(() => byId('confirm-dialog'), 'backup overwrite confirmation');
  check(doc().querySelectorAll('[aria-modal=true]').length === 2 && doc().activeElement === byId('confirm-cancel'),
    'restore confirmation is the only child and defaults to cancel');
  await dismiss('confirm-dialog');
  check(doc().activeElement === byId('backup-import') && top() === byId('settings-dialog'), 'first Escape only cancels restore');
  await dismiss('settings-panel-backup');
  check(doc().activeElement === byId('settings-open-backup'), 'next Escape returns to the Backup row');
  await category('advanced');
  await open('settings-open-reset', 'settings-panel-reset');
  check(top()?.querySelectorAll('.hb-root').length === 2, 'destructive actions still require a hold');
  await dismiss('settings-panel-reset');
  await category('about');
  await drill('settings-open-faq', 'settings-panel-faq');
  check(top()!.querySelectorAll('dt').length === 3, 'FAQ answers are accessible');
  await dismiss('settings-panel-faq');
  await drill('settings-open-privacy', 'settings-panel-privacy');
  await backFrom('settings-panel-privacy', 'settings-open-privacy');
  await drill('help-feedback');
  check(byId('open-release') && byId('open-feedback'), 'release and feedback actions available');
  await dismiss('help-feedback-page');
  await category('network');
  for (const id of ['isp', 'split', 'aiGuard', 'bandwidth', 'dns']) {
    await drill('settings-open-' + id, 'settings-panel-' + id);
    if (id === 'isp') {
      await drill('isp-entry');
      await dismiss('isp-entry-page');
    }
    if (id === 'split') {
      await drill('corp-vpn-advanced-toggle', 'corp-vpn-advanced');
      await dismiss('corp-vpn-advanced');
      await drill('split-tunnel-edit', 'split-tunnel-page');
      await dismiss('split-tunnel-page');
      check(doc().activeElement === byId('split-tunnel-edit'), 'adapter editor restores its trigger');
    }
    if (id === 'dns') {
      await drill('dns-advanced');
      await dismiss('dns-advanced-page');
      check(doc().activeElement === byId('dns-advanced'), 'Escape leaves the DNS parent open');
      await drill('dns-help');
      await dismiss('dns-help-page');
    }
    if (id === 'bandwidth') {
      await drill('hy2-help');
      await dismiss('hy2-help-page');
    }
    await dismiss('settings-panel-' + id);
  }
  await drill('traffic-options', 'settings-panel-ports');
  await backFrom('settings-panel-ports', 'traffic-options');
  await category('cages');
  await open('cage-add', 'cage-add-dialog');
  check(top()!.querySelectorAll('[aria-pressed]').length === 6, 'all six presets');
  const cages = current().raw!.settings.cages!.length;
  click('cage-create');
  await until(() => !byId('cage-add-dialog'), 'cage creation');
  check(current().raw!.settings.cages!.length === cages + 1, 'creating a cage updates backend state');
  await drill('cage-manage', 'cage-page');
  const enabled = current().raw!.settings.cages![0].enabled;
  click('cage-toggle');
  await until(() => current().raw!.settings.cages![0].enabled !== enabled, 'cage toggle');
  check(byId('cage-toggle').textContent?.includes(current().tr(enabled ? 'cages.enable' : 'cages.disable')), 'cage toggle follows backend state');
  const management = byId('settings-content');
  management.scrollTop = management.scrollHeight;
  const position = management.scrollTop;
  await drill('cage-intel-open', 'cage-intel-page');
  await until(() => top()?.querySelector('[role=tab]'), 'diagnostics');
  for (const tab of top()!.querySelectorAll<HTMLButtonElement>('[role=tab]')) {
    tab.click();
    await pause();
    fits(top()!.querySelector('.dialog-body')!, 'telemetry tab');
  }
  await dismiss('cage-intel-page');
  check(doc().activeElement === byId('cage-intel-open'), 'telemetry closes independently');
  check(position > 0 && management.scrollTop === position, 'returning to the cage preserves its scroll position');
  await open('cage-remove', 'confirm-dialog');
  await dismiss('confirm-dialog', true);
  check(byId('cage-page') && doc().activeElement === byId('cage-remove'), 'cancel deletion preserves the cage');
  await dismiss('cage-page');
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
  standardSurface(byId('cf-run'), 'optimization speed test');
  await drill('opt-sync');
  check(byId('upload-base') && byId('upload-base-save'), 'optimization sync settings accessible');
  const sync = byId('opt-sync-page');
  await open('nav-settings', 'settings-dialog');
  await category('network');
  await drill('settings-open-dns', 'settings-panel-dns');
  top()!.querySelector<HTMLElement>('.dialog-header button')!.click();
  await until(() => !top(), 'close directly from a drill-down');
  check(sync.isConnected && sync.clientWidth > 0 && doc().activeElement === byId('nav-settings'),
    'closing settings leaves the underlying optimization page and its focus intact');
  await dismiss('opt-sync-page');
  await drill('cf-gains');
  if (byId('cf-unsupported')) {
    await drill('cf-unsupported');
    await backFrom('cf-unsupported-page', 'cf-unsupported');
  }
  await dismiss('cf-gains-page');
}

async function glassAndIsolation() {
  await load('settings&section=advanced&expand=cages&cagetrip=1', false);
  await until(() => byId('cage-manage'), 'legacy isolation link');
  check(!byId('mini-nav-cages') && current().settings?.section === 'cages', 'legacy isolation link selects Cages');
  check(byId('cage-manage').textContent?.includes(current().tr('cages.state.tripped'))
    && byId('cage-manage').textContent?.includes('Exit IP drifted'), 'trip and reason are visible before opening the cage');
  await drill('cage-scope', 'settings-panel-scope');
  check(top()!.textContent?.includes('WSL2'), 'cage limitations are available');
  await dismiss('settings-panel-scope');
  await drill('cage-manage', 'cage-page');
  const exit = byId('cage-page').querySelector('select')!;
  const other = [...exit.options].find(o => !o.disabled && o.value !== exit.value && o.value !== 'ispExit')!;
  exit.value = other.value;
  exit.dispatchEvent(new Event('change', { bubbles: true }));
  await until(() => {
    const egress = current().raw!.settings.cages![0].egress;
    return typeof egress === 'object' && egress.node === other.value && !exit.disabled;
  }, 'cage exit saved');
  check(!current().raw!.settings.cages![0].pinnedIp, 'switching exit clears the previous pin');
  byId('cage-page').querySelector<HTMLElement>('[role=switch]')!.click();
  await until(() => current().raw!.settings.cages![0].processBound === false, 'process binding changed');
  await drill('cage-cli');
  check(top()!.querySelectorAll('[data-copy]').length >= 2, 'both command formats can be copied');
  await dismiss('cage-cli-page');
  await open('cage-remove', 'confirm-dialog');
  click('confirm-ok');
  await until(() => !byId('cage-page') && !byId('cage-list'), 'last cage removed');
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

async function directLinksAndMaterials() {
  await load('settings&section=dns', false);
  await until(() => byId('settings-panel-dns'), 'DNS direct link');
  const display = (node: Element) => frame.contentWindow!.getComputedStyle(node);
  const dns = byId('settings-panel-dns');
  check(top() === byId('settings-dialog') && doc().querySelectorAll('[aria-modal=true]').length === 1, 'DNS link opens one dialog');
  check(byId('settings-breadcrumb').textContent === 'Network › DNS Settings', 'English DNS breadcrumb');
  await current().setLanguage('zh-CN');
  await until(() => byId('settings-breadcrumb').textContent === '网络 › DNS 设置', 'Chinese DNS breadcrumb');
  check(byId('settings-back').getAttribute('aria-label') === '返回网络', 'localized back button announces its destination');
  for (const style of ['classic', 'win11'] as const) {
    await current().setUiStyle(style);
    for (const reduced of [false, true]) {
      current().setReducedTransparency(reduced);
      await until(() => doc().documentElement.dataset.reducedTransparency === String(reduced), 'reduced transparency');
      await pause(300);
      const glass = !reduced && style === 'classic';
      const label = style + ' rt=' + reduced;
      check((display(top()!).backdropFilter !== 'none') === glass, label + ' dialog backing');
      check((display(byId('caption-buttons')).backdropFilter !== 'none') === glass, label + ' caption material');
      check(!!el('.settings-nav [aria-current=page]') && display(el('.settings-nav [aria-current]')!).fontWeight === '600',
        label + ' selected category has a non-color cue');
      if (reduced) standardSurface(byId('settings-master-nav'), label + ' navigation');
      standardSurface(el('.settings-detail')!, label + ' DNS content');
      check(dns.getBoundingClientRect().width > 0, label + ' retains the drill-down');
    }
  }
  press('Escape', { repeat: true });
  press('Escape', { isComposing: true });
  await pause();
  check(dns.isConnected, 'repeated and composing Escape cannot navigate');
  await drill('dns-advanced');
  const advanced = byId('settings-content');
  advanced.scrollTop = advanced.scrollHeight;
  const combo = advanced.querySelector<HTMLElement>('[role=combobox]')!;
  combo.focus({ preventScroll: true });
  press('Enter');
  await until(() => el('[data-gs=menu]'), 'DNS fallback menu');
  await pause(220);
  const menu = el('[data-gs=menu]')!;
  // The menu may flip from below to above the control at the window edge.
  const gap = () => {
    const trigger = combo.getBoundingClientRect(), popup = menu.getBoundingClientRect();
    return Math.max(trigger.top - popup.bottom, popup.top - trigger.bottom);
  };
  const previousGap = gap();
  const previousTop = advanced.scrollTop;
  advanced.scrollTop -= 12;
  await pause(200);
  check(previousTop > advanced.scrollTop && previousGap > 0 && Math.abs(gap() - previousGap) < 1.5, 'DNS menu follows the right pane when it scrolls');
  standardSurface(menu, 'DNS popup');
  press('Escape');
  await until(() => !el('[data-gs=menu]'), 'close DNS fallback menu');
  const toggle = byId('dns-hijack').querySelector<HTMLButtonElement>('[role=checkbox]')!;
  toggle.focus();
  toggle.click();
  await until(() => byId('confirm-dialog'), 'DNS confirm');
  check(doc().querySelectorAll('[aria-modal=true]').length === 2 && top() === byId('confirm-dialog'), 'only one dialog over nested DNS');
  await dismiss('confirm-dialog');
  check(doc().activeElement === toggle && current().dns.hijack, 'Escape restores the DNS control without changing it');
  toggle.blur();
  await dismiss('dns-advanced-page');
  check(doc().activeElement === byId('dns-advanced'), 'Escape returns from a page after the focused control loses focus');
  await dismiss('settings-panel-dns');
  check(doc().activeElement === byId('settings-open-dns'), 'even a direct link returns to its matching row');
  check(!byId('settings-breadcrumb') && el('#settings-heading')?.textContent === '网络', 'Escape returns to the category');
  await dismiss('settings-dialog');
  check(current().page === 'home' && !top() && doc().activeElement === byId('mini-nav-settings'),
    'final Escape closes settings and focuses the available navigation entry');

  await load('settings&section=network&advcorp=1');
  await until(() => byId('corp-vpn-advanced'), 'legacy corporate VPN form');
  check(byId('corp-vpn-advanced').clientWidth > 0 && byId('settings-panel-split').hidden, 'legacy nested link lands on the innermost page');
  await dismiss('corp-vpn-advanced');
  check(byId('settings-panel-split').clientWidth > 0, 'back from legacy link returns to coexistence');
  await category('about');
  check(!byId('settings-panel-split'), 'category switch clears the drill-down');
  await dismiss('settings-dialog');
}

async function run() {
  await load('home');
  await captions();
  await settings();
  await load('settings&section=logs');
  await until(() => byId('settings-panel-logs'), 'initial log route');
  await dismiss('settings-panel-logs');
  check(top() === byId('settings-dialog'), 'a direct log link returns to the Advanced category');
  await dismiss('settings-dialog');
  check(byId('mini-home-card') && !top(), 'deep link closes to Home');
  await glassAndIsolation();
  await directLinksAndMaterials();
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
