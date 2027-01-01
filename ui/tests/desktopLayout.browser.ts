// Check the actual text boxes after the CJK font and the responsive layout settle.
const frame = document.querySelector('iframe')!;
const checks: [string, boolean][] = [];
const doc = () => frame.contentDocument!;
const pause = () => new Promise(resolve => setTimeout(resolve, 50));

async function load(width: number, params: string, ready: () => unknown) {
  frame.width = String(width);
  frame.height = '800';
  await new Promise<void>(resolve => {
    frame.onload = () => resolve();
    frame.src = '/?view=main&lang=zh-CN&conn=off&freeze=1&demo=0&' + params;
  });
  for (let i = 0; i < 120 && !ready(); i++) await pause();
  if (!ready()) throw new Error('Missing ' + params);
  await doc().fonts.ready;
  await pause();
}

async function checkCages() {
  const label = () => Array.from(doc().querySelectorAll<HTMLElement>('.row-label'))
    .find(el => el.textContent?.includes('命令行应用'));
  for (const [width, bound] of [[1280, 1], [816, 1], [816, 0]] as const) {
    await load(width, 'page=cages&cagebound=' + bound, label);
    const title = label()!;
    const card = title.closest<HTMLElement>('.card')!;
    const bottom = bound
      ? Array.from(card.querySelectorAll('p')).find(p => p.textContent?.includes('手动启动'))!
      : card.querySelector<HTMLElement>('[data-copy]')!;
    checks.push([width + 'px CLI heading reads horizontally', title.clientWidth > 160 && title.clientHeight < 40]);
    checks.push([width + 'px CLI details wrap within the panel',
      bottom.getBoundingClientRect().top >= title.getBoundingClientRect().bottom
      && bottom.scrollWidth <= bottom.clientWidth + 1 && bottom.getBoundingClientRect().right <= card.getBoundingClientRect().right]);
  }
}

async function run() {
  await checkCages();
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
