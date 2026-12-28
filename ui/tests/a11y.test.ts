import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

const SRC_ROOT = join(import.meta.dirname, '..', 'src');

function walkTsx(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkTsx(full));
    else if (entry.name.endsWith('.tsx')) out.push(full);
  }
  return out;
}

test('all decorative JSX <canvas> elements declare aria-hidden="true" and tabIndex={-1}', () => {
  const files = walkTsx(SRC_ROOT);
  const found: string[] = [];
  const missing: string[] = [];
  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    const re = /<canvas\b[\s\S]*?\/>/g;
    for (const m of text.matchAll(re)) {
      const tag = m[0];
      const rel = relative(SRC_ROOT, file);
      found.push(rel);
      if (!/aria-hidden=["']true["']/.test(tag) || !/tabIndex=\{-1\}/.test(tag)) {
        missing.push(`${rel}: ${tag.replace(/\s+/g, ' ').slice(0, 120)}`);
      }
    }
  }
  assert.ok(found.length >= 6, `expected at least 6 JSX <canvas> elements, got ${found.length}`);
  assert.deepEqual(missing, [], `decorative canvases missing aria-hidden="true" or tabIndex={-1}: ${missing.join('; ')}`);
});

test('index.css disables backdrop-filter under both data-reduced-transparency and OS media queries', () => {
  const css = readFileSync(join(SRC_ROOT, 'index.css'), 'utf8');
  const rtIdx = css.indexOf('html[data-reduced-transparency="true"] :is(');
  const mqIdx = css.indexOf('@media (prefers-reduced-transparency: reduce), (prefers-contrast: more)');
  assert.ok(rtIdx >= 0, 'missing html[data-reduced-transparency="true"] backdrop-filter reset');
  assert.ok(mqIdx >= 0, 'missing OS reduced-transparency / prefers-contrast media query');

  const rtBlock = css.slice(rtIdx, mqIdx);
  const mqBlock = css.slice(mqIdx, css.indexOf('@media (forced-colors: active)'));

  for (const sel of ['.glass-surface', '.glass-surface-card', '.tray-glass-bg', '.apple-sidebar-glass', '.apple-caption-glass', '.opt-popover-glass', '.gl-popup-panel', '.gs-menu-apple', '.search-pill', '.dialog-panel', '.nav-indicator']) {
    assert.ok(rtBlock.includes(sel), `data-reduced-transparency block missing ${sel}`);
    assert.ok(mqBlock.includes(sel), `OS reduced-transparency/contrast media block missing ${sel}`);
  }
});

test('Dialog, prompts, context menu, and error toasts wire accessible semantics and Escape dismissal', () => {
  const kit = readFileSync(join(SRC_ROOT, 'ui', 'kit.tsx'), 'utf8');
  assert.match(kit, /aria-modal="true"/);
  assert.match(kit, /aria-labelledby=\{titleId\}/);
  assert.match(kit, /aria-describedby=\{description \? descId : undefined\}/);
  assert.match(kit, /a\[href\]/);

  const subs = readFileSync(join(SRC_ROOT, 'ui', 'Subs.tsx'), 'utf8');
  assert.match(subs, /role="alertdialog" aria-labelledby=\{titleId\} aria-describedby=\{descId\}/);
  assert.match(subs, /answerDnsFallback\(false, false\)/);

  const fluent = readFileSync(join(SRC_ROOT, 'ui', 'fluent.tsx'), 'utf8');
  assert.match(fluent, /role="menu" aria-label=\{tr\('common\.copy'\)\}/);
  assert.match(fluent, /restoreFocus\(target\)/);

  const shared = readFileSync(join(SRC_ROOT, 'ui', 'shared.tsx'), 'utf8');
  assert.match(shared, /role=\{x\.tone === 'bad' \? 'alert' : 'status'\}/);
  assert.match(shared, /ariaLive=\{x\.tone === 'bad' \? 'assertive' : 'polite'\}/);
});
