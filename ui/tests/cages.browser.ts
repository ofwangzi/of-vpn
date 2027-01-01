import type { useApp } from '../src/store';

const frame = document.querySelector('iframe')!;
const checks: [string, boolean][] = [];
const doc = () => frame.contentDocument!;
const app = () => Reflect.get(frame.contentWindow!, '__app') as ReturnType<typeof useApp>;
const el = (selector: string) => doc().querySelector<HTMLElement>(selector);
const settings = () => el('[data-testid="nav-settings"], [data-testid="mini-nav-settings"]');
const section = () => el('[data-accordion-item="cages"]');
const trigger = () => section()?.querySelector<HTMLButtonElement>('button[aria-expanded]');
const cards = () => section()?.querySelectorAll('.card').length;
// Liquid Glass adds an accessible text copy when it animates a label change.
const action = (label: string) => Array.from(section()!.querySelectorAll('button'))
  .find(b => (b.querySelector('.sr-only')?.textContent ?? b.innerText).trim() === label);
const scroll = () => el('main [data-scrolled]')!;

function check(label: string, ok: unknown) {
  checks.push([frame.width + 'px ' + label, Boolean(ok)]);
}

async function until(label: string, ready: () => unknown) {
  for (let i = 0; i < 120; i++) {
    if (ready()) return;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error('Missing ' + label);
}

async function load(width: number, params: string, lang = 'zh-CN') {
  frame.width = String(width);
  frame.height = '800';
  await new Promise<void>(resolve => {
    frame.onload = () => resolve();
    frame.src = '/?view=main&freeze=1&demo=0&conn=off&lang=' + lang + '&' + params;
  });
  await until('main navigation', settings);
  await doc().fonts.ready;
}

async function checkTarget(label: string) {
  await until(label, () => trigger()?.getAttribute('aria-expanded') === 'true' && scroll().scrollTop > 0);
  check(label + ' selects Settings and Advanced', app().page === 'settings' && app().settingsSection === 'advanced'
    && settings()?.getAttribute('aria-current') === 'page');
  const top = section()!.getBoundingClientRect().top - scroll().getBoundingClientRect().top;
  check(label + ' scrolls to the disclosure clear of the title bar', top >= 40 && top < 50);
}

async function run() {
  for (const width of [1280, 816, 360]) {
    await load(width, 'page=home');
    check('no standalone isolation tab', !el('[data-testid="nav-cages"], [data-testid="mini-nav-cages"]'));
    settings()!.click();
    const advanced = () => Array.from(doc().querySelectorAll<HTMLButtonElement>('[data-testid="settings-master-nav"] button, [role="tab"]'))
      .find(b => b.innerText.startsWith('高级'));
    await until('advanced category', advanced);
    // The wide settings category list stays pinned while its content scrolls.
    if (width === 1280) scroll().scrollTop = 600;
    advanced()!.click();
    await until('isolation disclosure', trigger);
    check('visible and collapsed on entry', scroll().scrollTop === 0 && trigger()!.innerText.includes('应用出口隔离')
      && trigger()!.getAttribute('aria-expanded') === 'false' && cards() === 1);
    trigger()!.click();
    await until('existing controls', () => action('流量情报与诊断'));
    check('shows warnings, status and disconnected launch controls', section()!.innerText.includes('WSL2')
      && section()!.innerText.includes('已打开') && action('Chrome')?.disabled && action('Edge')?.disabled);
    action('流量情报与诊断')!.click();
    await until('diagnostics', () => el('[data-testid="cage-intel-claude"]'));
    const select = section()!.querySelector('select')!;
    const longName = new Option('Example route with a long descriptive name from a subscription'.repeat(2));
    select.add(longName);
    check('isolation and diagnostics fit without horizontal scrolling', scroll().scrollWidth <= scroll().clientWidth
      && section()!.scrollWidth <= section()!.clientWidth + 1 && select.offsetWidth <= select.closest('.row')!.clientWidth);
    longName.remove();
    if (width === 1280) {
      action('添加')!.click();
      await until('second isolation environment', () => section()?.querySelectorAll('select').length === 2);
    }
    trigger()!.click();
    await until('collapse', () => trigger()?.getAttribute('aria-expanded') === 'false');
    check('collapsing hides every card, including diagnostics and warnings', cards() === 1
      && section()!.querySelectorAll('button').length === 1 && !section()!.querySelector('select, li')
      && !el('[data-testid="cage-intel-claude"]'));
    app().setPage('cages');
    await checkTarget('legacy page navigation');
    trigger()!.click();
    await until('collapse after redirect', () => trigger()?.getAttribute('aria-expanded') === 'false');
    scroll().scrollTop = 0;
    app().openSettings('cages');
    await checkTarget('repeat in-app link');
    app().setPage('home');
    await until('leave settings', () => app().page === 'home' && !section());
    app().openSettings('cages');
    await checkTarget('link from another page');
  }

  await load(816, 'page=cages&cagetrip=1');
  await checkTarget('old page URL');
  check('preserves trip status and reason', section()!.innerText.includes('已熔断') && section()!.innerText.includes('出口 IP 漂移'));
  const egress = section()!.querySelector('select')!;
  const other = Array.from(egress.options).find(o => !o.disabled && !o.selected)!;
  egress.value = other.value;
  egress.dispatchEvent(new Event('change', { bubbles: true }));
  await until('exit change clears the pin', () => app().raw?.settings.cages?.[0]?.pinnedIp === null);
  const exit = app().raw!.settings.cages![0].egress;
  check('saved exit matches the selection', (exit === 'ispExit' ? exit : exit.node) === other.value);
  section()!.querySelector<HTMLButtonElement>('[role="switch"]')!.click();
  await until('manual commands after switching binding off', () => section()?.querySelectorAll('[data-copy]').length === 2);
  check('binding choice saved', app().raw?.settings.cages?.[0]?.processBound === false);
  action('流量情报与诊断')!.click();
  await until('unknown host', () => action('标为已知'));
  action('标为已知')!.click();
  await until('host acknowledged', () => section()?.innerText.includes('已确认'));
  action('清空观测')!.click();
  await until('cleared observations', () => section()?.innerText.includes('尚未观测'));

  await load(360, 'page=settings&section=advanced&expand=cages&cagebound=0', 'en');
  await checkTarget('advanced URL');
  check('English heading and copyable commands', trigger()!.innerText.includes('Strict exit cages')
    && section()!.querySelectorAll('[data-copy]').length === 2);
  action('Traffic intel & diagnostics')!.click();
  await until('English diagnostics', () => el('[data-testid="cage-intel-claude"]'));
  check('English diagnostics fit', scroll().scrollWidth <= scroll().clientWidth);

  await load(816, 'section=cages');
  await checkTarget('section-only link');

  await load(1280, 'page=settings&section=cages&cages=0');
  await checkTarget('settings shortcut');
  check('empty state', section()!.innerText.includes('还没有隔离环境'));
  action('添加')!.click();
  await until('created cage', () => action('停用'));
  action('停用')!.click();
  await until('disabled cage', () => action('启用'));
  app().openSettings('general');
  await until('leave Advanced', () => !section());
  app().openSettings('advanced');
  await until('return to Advanced', trigger);
  check('ordinary navigation clears the link', trigger()!.getAttribute('aria-expanded') === 'false');
  trigger()!.click();
  await until('saved cage', () => action('启用'));
  const saved = app().raw?.settings.cages?.[0];
  check('mock settings survive navigation', saved?.id === 'claude' && !saved.enabled);
  action('启用')!.click();
  await until('re-enabled cage', () => action('停用'));
  action('删除')!.click();
  await until('deleted cage', () => section()?.innerText.includes('还没有隔离环境'));
  check('removing the last cage restores the empty list', app().raw?.settings.cages?.length === 0);
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
