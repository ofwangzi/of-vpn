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

async function checkQuickSwitch() {
  const name = '【1.5x】中转|加拿大家宽CA';
  const row = () => doc().querySelector<HTMLElement>(`button[title="${name}"]`);
  for (const width of [1280, 900]) {
    await load(width, 'page=home', row);
    const city = row()!.querySelector<HTMLElement>('[data-testid="node-location"]')!;
    const tail = row()!.querySelector<HTMLElement>('[data-testid="node-original-name"]')!;
    const source = row()!.querySelector<HTMLElement>('.tag')!;
    checks.push([width + 'px region fits', city.textContent === '加拿大' && city.clientWidth >= city.scrollWidth]);
    checks.push([width + 'px full pinned name fits', tail.textContent === name
      && tail.clientHeight >= tail.scrollHeight && tail.clientWidth >= tail.scrollWidth]);
    checks.push([width + 'px compact source fits', source.textContent === 'example.invalid'
      && source.firstElementChild!.clientWidth >= source.firstElementChild!.scrollWidth]);
    checks.push([width + 'px full name retained in status and pinned hint',
      doc().body.textContent!.includes('点击右侧开始保护流量 · 已固定 ' + name) && doc().body.textContent!.includes('已固定 ' + name + '，不会自动换线')]);
  }
}

async function checkLatency() {
  const rows = () => doc().querySelectorAll<HTMLElement>('[data-testid="node-row"]');
  await load(1280, 'page=nodes', () => rows().length === 4);
  const [skipped, eligible, failed, limited] = rows();
  const pill = (row: HTMLElement) => row.querySelector<HTMLButtonElement>('.ms-pill')!;
  checks.push(['Skipped HY2 is untested and cannot be selected or tested',
    pill(skipped).textContent === '—' && pill(skipped).disabled
    && skipped.querySelector<HTMLButtonElement>('[data-testid="node-select"]')!.disabled]);
  checks.push(['Skip reason is available separately from the latency',
    !!skipped.querySelector('[data-testid="node-skipped"]') && pill(skipped).title.includes('服务器身份')]);
  checks.push(['Eligible HY2 is untested and selectable',
    pill(eligible).textContent === '—' && !eligible.querySelector<HTMLButtonElement>('[data-testid="node-select"]')!.disabled]);
  checks.push(['Probe failures remain distinct', pill(failed).textContent === '线路不通' && pill(limited).textContent === '目标受限']);
}

async function run() {
  await checkCages();
  await checkQuickSwitch();
  await checkLatency();
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
