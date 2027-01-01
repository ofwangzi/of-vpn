const frame = document.querySelector('iframe')!;
const checks: [string, boolean][] = [];

async function waitFor(selector: string) {
  for (let i = 0; i < 120; i++) {
    const element = frame.contentDocument!.querySelector<HTMLElement>(selector);
    if (element) return element;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error('Missing ' + selector);
}

async function load(page: string) {
  frame.width = '1000';
  frame.height = '800';
  await new Promise<void>(resolve => {
    frame.onload = () => resolve();
    frame.src = '/?view=main&lang=en&freeze=1&demo=0&conn=on&test=running&page=' + page;
  });
}

async function run() {
  await load('home');
  const pinned = (await waitFor('[data-testid="node-location"]')).closest('button')!;
  checks.push(['skipped pin uses the English skipped label', pinned.disabled && pinned.textContent!.includes('Skipped')]);
  checks.push(['skip reason is translated', pinned.title.includes('server certificate cannot be verified')]);
  const chip = pinned.querySelector<HTMLElement>('.tag > span')!;
  checks.push(['long source text can shrink and truncate', frame.contentWindow!.getComputedStyle(chip).minWidth === '0px'
    && chip.scrollWidth > chip.clientWidth && chip.parentElement!.scrollWidth <= chip.parentElement!.clientWidth]);

  await load('nodes');
  (await waitFor('[data-testid="node-copies-toggle"]')).click();
  const skipped = await waitFor('[data-testid="node-copy"][data-node-id="skip"]');
  const testing = await waitFor('[data-testid="node-copy"][data-node-id="test"]');
  checks.push(['only eligible copies spin during bulk testing', !!testing.querySelector('.animate-spin')
    && !skipped.querySelector('.animate-spin') && !!skipped.querySelector('[data-testid="node-copy-test"]:disabled')]);
}

run().catch(error => checks.push([String(error), false]))
  .then(() => fetch('/checks', { method: 'POST', body: JSON.stringify(checks) }));
