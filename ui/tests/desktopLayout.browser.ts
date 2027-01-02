// Check the actual text boxes after the CJK font and the responsive layout settle.
const frame = document.querySelector('iframe')!;
const checks: [string, boolean][] = [];
const doc = () => frame.contentDocument!;
const pause = () => new Promise(resolve => setTimeout(resolve, 50));

async function load(width: number, params: string, ready: () => unknown, conn = 'off') {
  frame.width = String(width);
  frame.height = '800';
  await new Promise<void>(resolve => {
    frame.onload = () => resolve();
    frame.src = '/?view=main&lang=zh-CN&freeze=1&demo=0&conn=' + conn + '&' + params;
  });
  for (let i = 0; i < 120 && !ready(); i++) await pause();
  if (!ready()) throw new Error('Missing ' + params);
  await doc().fonts.ready;
  await pause();
}

async function checkMap() {
  const map = () => doc().querySelector<SVGSVGElement>('[data-testid="world-map"]');
  for (const width of [1280, 816]) {
    let land: string | null = null;
    for (const conn of ['off', 'on']) {
      await load(width, 'page=home', map, conn);
      const svg = map()!;
      const viewport = svg.getBoundingClientRect();
      const dots = svg.querySelector('path')!;
      const fits = (element: SVGElement) => {
        const b = element.getBoundingClientRect();
        return b.left >= viewport.left - 0.1 && b.right <= viewport.right + 0.1
          && b.top >= viewport.top - 0.1 && b.bottom <= viewport.bottom + 0.1;
      };
      const status = svg.parentElement!.parentElement!.querySelector('button')!;
      const context = width + 'px ' + conn;
      checks.push([context + ' complete dot grid fits above the controls',
        fits(dots) && dots.getBoundingClientRect().height > 65 && viewport.bottom < status.getBoundingClientRect().top]);
      const circles = Array.from(svg.querySelectorAll('circle'));
      const arc = svg.querySelector<SVGPathElement>('.map-arc-draw');
      if (conn === 'off') {
        land = dots.getAttribute('d');
        checks.push([context + ' no isolated marker', !circles.length && !arc]);
      } else {
        checks.push([context + ' same projection with visible curve and both endpoints',
          dots.getAttribute('d') === land && !!arc && fits(arc) && circles.length === 3 && circles.every(fits)]);
      }
    }
  }
}

async function checkCages() {
  for (const [width, bound] of [[1280, 1], [816, 1], [816, 0]] as const) {
    const byId = (id: string) => doc().querySelector<HTMLElement>(`[data-testid="${id}"]`);
    await load(width, 'page=cages&cagebound=' + bound, () => byId('cage-manage'));
    byId('cage-manage')!.click();
    for (let i = 0; i < 80 && !byId('cage-cli'); i++) await pause();
    byId('cage-cli')!.click();
    for (let i = 0; i < 80 && !byId('cage-cli-dialog'); i++) await pause();
    await pause();
    const title = byId('cage-cli-dialog')!.querySelector<HTMLElement>('.row-label')!;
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
  const fits = (el: HTMLElement) => el.clientWidth >= el.scrollWidth;
  for (const width of [1280, 1040, 900, 816]) {
    await load(width, 'page=home', row);
    const pinned = row()!;
    const city = pinned.querySelector<HTMLElement>('[data-testid="node-location"]')!;
    const tail = pinned.querySelector<HTMLElement>('[data-testid="node-original-name"]')!;
    const chip = pinned.querySelector<HTMLElement>('.tag')!;
    const others = Array.from(pinned.parentElement!.querySelectorAll<HTMLElement>('button[title^="美国"]'));
    const style = frame.contentWindow!.getComputedStyle(tail);
    checks.push([width + 'px region fits', city.textContent === '加拿大' && fits(city)]);
    checks.push([width + 'px pinned name stays on one line and only ellipsizes as needed',
      tail.textContent === name && tail.clientWidth >= 85 && tail.clientHeight < 24
      && style.whiteSpace === 'nowrap' && style.textOverflow === 'ellipsis' && (width === 900 ? !fits(tail) : fits(tail))]);
    checks.push([width + 'px localized source fits with full original on hover', chip.textContent === '第三方'
      && chip.title === 'relay-west.example.invalid' && fits(chip.querySelector('span')!)]);
    checks.push([width + 'px same row height with other host labels intact', others.length === 5 && others.every(other => {
      const label = other.querySelector<HTMLElement>('.tag > span')!;
      return other.clientHeight === pinned.clientHeight && label.textContent === 'sub.example.com' && fits(label);
    })]);
    checks.push([width + 'px full name retained in status and pinned hint',
      doc().body.textContent!.includes('点击右侧开始保护流量 · 已固定 ' + name) && doc().body.textContent!.includes('已固定 ' + name + '，不会自动换线')]);
  }
  await load(1280, 'page=home&renamed=1', row);
  checks.push(['Configured subscription label wins over its generated host', row()!.querySelector('.tag')?.textContent === '加拿大专线']);
}

async function checkLatency() {
  const rows = () => doc().querySelectorAll<HTMLElement>('[data-testid="node-row"]');
  await load(1280, 'page=nodes', () => rows().length === 5);
  const [skipped, eligible, failed, limited, both] = rows();
  const pill = (row: HTMLElement) => row.querySelector<HTMLButtonElement>('.ms-pill')!;
  checks.push(['Skipped HY2 is untested and cannot be selected or tested',
    pill(skipped).textContent === '—' && pill(skipped).disabled
    && skipped.querySelector<HTMLButtonElement>('[data-testid="node-select"]')!.disabled]);
  checks.push(['Skip reason is available separately from the latency',
    !!skipped.querySelector('[data-testid="node-skipped"]') && pill(skipped).title.includes('服务器身份')]);
  checks.push(['Eligible HY2 is untested and selectable',
    pill(eligible).textContent === '—' && !eligible.querySelector('[data-testid="node-skipped"]')
    && !eligible.querySelector<HTMLButtonElement>('[data-testid="node-select"]')!.disabled]);
  checks.push(['Probe failures remain distinct', pill(failed).textContent === '线路不通' && pill(limited).textContent === '目标受限']);
  checks.push(['A policy skip does not mask a recorded failure',
    !!both.querySelector('[data-testid="node-skipped"]') && pill(both).textContent === '线路不通' && pill(both).disabled]);
}

async function run() {
  await checkCages();
  await checkMap();
  await checkQuickSwitch();
  await checkLatency();
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
