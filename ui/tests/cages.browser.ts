import type { useApp } from '../src/store';

const frame = document.querySelector('iframe')!;
const checks: [string, boolean][] = [];
const doc = () => frame.contentDocument!;
const app = () => Reflect.get(frame.contentWindow!, '__app') as ReturnType<typeof useApp>;
const el = (selector: string) => doc().querySelector<HTMLElement>(selector);
const settings = () => el('[data-testid="nav-settings"], [data-testid="mini-nav-settings"]');
const section = () => el('[data-accordion-item="cages"]');
const trigger = () => section()?.querySelector<HTMLButtonElement>('button[aria-expanded]');
const action = (label: string) => Array.from(section()!.querySelectorAll('button')).find(b => b.innerText.trim() === label);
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
      && trigger()!.getAttribute('aria-expanded') === 'false' && !section()!.querySelector('select'));
    trigger()!.click();
    await until('existing controls', () => action('流量情报与诊断'));
    check('shows warnings, status and disconnected launch controls', section()!.innerText.includes('WSL2')
      && section()!.innerText.includes('已打开') && action('Chrome')?.disabled && action('Edge')?.disabled);
    action('流量情报与诊断')!.click();
    await until('diagnostics', () => el('[data-testid="cage-intel-claude"]'));
    check('isolation and diagnostics fit without horizontal scrolling', scroll().scrollWidth <= scroll().clientWidth
      && section()!.scrollWidth <= section()!.clientWidth + 1);
    trigger()!.click();
    await until('collapse', () => trigger()?.getAttribute('aria-expanded') === 'false');
    app().setPage('cages');
    await checkTarget('legacy page navigation');
    trigger()!.click();
    await until('collapse after redirect', () => trigger()?.getAttribute('aria-expanded') === 'false');
    scroll().scrollTop = 0;
    app().openSettings('cages');
    await checkTarget('repeat in-app link');
  }

  await load(816, 'page=cages&cagetrip=1');
  await checkTarget('old page URL');
  check('preserves trip status and reason', section()!.innerText.includes('已熔断') && section()!.innerText.includes('出口 IP 漂移'));

  await load(360, 'page=settings&section=advanced&expand=cages&cagebound=0', 'en');
  await checkTarget('advanced URL');
  check('English heading and copyable commands', trigger()!.innerText.includes('Strict exit cages')
    && section()!.querySelectorAll('[data-copy]').length === 2);
  action('Traffic intel & diagnostics')!.click();
  await until('English diagnostics', () => el('[data-testid="cage-intel-claude"]'));
  check('English diagnostics fit', scroll().scrollWidth <= scroll().clientWidth);

  await load(1280, 'page=settings&section=cages&cages=0');
  await checkTarget('settings shortcut');
  check('empty state', section()!.innerText.includes('还没有隔离环境'));
  action('添加')!.click();
  await until('created cage', () => action('停用'));
  app().openSettings('general');
  await until('leave Advanced', () => !section());
  app().openSettings('advanced');
  await until('return to Advanced', trigger);
  check('ordinary navigation clears the link', trigger()!.getAttribute('aria-expanded') === 'false');
  trigger()!.click();
  await until('saved cage', () => action('停用'));
  check('mock settings survive navigation', app().raw?.settings.cages?.[0]?.id === 'claude');
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
