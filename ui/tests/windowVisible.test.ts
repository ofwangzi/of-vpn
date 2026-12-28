import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isWindowHidden, onWindowVisibilityChange, setShellWindowHidden } from '../src/windowVisible.ts';

type Listener = () => void;

function fakeDocument(hidden: boolean) {
  const listeners = new Set<Listener>();
  const doc = {
    hidden,
    addEventListener: (type: string, fn: Listener) => { if (type === 'visibilitychange') listeners.add(fn); },
    removeEventListener: (type: string, fn: Listener) => { if (type === 'visibilitychange') listeners.delete(fn); },
    fire: () => { for (const fn of [...listeners]) fn(); },
    count: () => listeners.size,
  };
  (globalThis as { document?: unknown }).document = doc;
  return doc;
}

test('shell hide (tray close) counts as hidden even when document.hidden stays false', () => {
  const doc = fakeDocument(false);
  setShellWindowHidden(false);
  assert.equal(isWindowHidden(), false);
  setShellWindowHidden(true);
  assert.equal(isWindowHidden(), true);
  setShellWindowHidden(false);
  doc.hidden = true;
  assert.equal(isWindowHidden(), true);
  doc.hidden = false;
  assert.equal(isWindowHidden(), false);
});

test('visibility subscribers hear shell changes and document changes, and unsubscribe both', () => {
  const doc = fakeDocument(false);
  setShellWindowHidden(false);
  const seen: boolean[] = [];
  const off = onWindowVisibilityChange(() => { seen.push(isWindowHidden()); });
  setShellWindowHidden(true);
  setShellWindowHidden(true); // no duplicate notification
  doc.hidden = false;
  doc.fire();
  setShellWindowHidden(false);
  assert.deepEqual(seen, [true, true, false]);
  assert.equal(doc.count(), 1);
  off();
  assert.equal(doc.count(), 0);
  setShellWindowHidden(true);
  assert.deepEqual(seen, [true, true, false]);
  setShellWindowHidden(false);
});

test('unsubscribing one listener from inside a notification does not skip the others', () => {
  fakeDocument(false);
  setShellWindowHidden(false);
  let calls = 0;
  const offA = onWindowVisibilityChange(() => { calls++; offA(); });
  const offB = onWindowVisibilityChange(() => { calls++; });
  setShellWindowHidden(true);
  assert.equal(calls, 2);
  offB();
  setShellWindowHidden(false);
});
