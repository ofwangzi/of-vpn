import assert from 'node:assert/strict';
import test from 'node:test';
import {
  findHotkeyConflict, hotkeyErrorText, hotkeyParts, HOTKEY_ACTIONS, mergeHotkeys, normalizeHotkey, recordHotkey,
  type KeyInput,
} from '../src/screens/hotkeysModel.ts';
import { zhCN } from '../src/i18n/zh-CN.ts';
import { en } from '../src/i18n/en.ts';
import { settingsShortcut } from '../src/screens/settingsModel.ts';

const key = (code: string, mods: Partial<KeyInput> = {}, k = code): KeyInput => ({
  code, key: k, ctrlKey: false, altKey: false, shiftKey: false, metaKey: false, ...mods,
});

test('records canonical combinations using physical key codes', () => {
  assert.deepEqual(recordHotkey(key('KeyC', { ctrlKey: true, altKey: true }, 'c')), { kind: 'combo', value: 'Ctrl+Alt+C' });
  assert.deepEqual(recordHotkey(key('Digit1', { ctrlKey: true, shiftKey: true }, '!')), { kind: 'combo', value: 'Ctrl+Shift+1' });
  assert.deepEqual(recordHotkey(key('ArrowUp', { metaKey: true })), { kind: 'combo', value: 'Super+ArrowUp' });
  assert.deepEqual(recordHotkey(key('ControlLeft', { ctrlKey: true }, 'Control')), { kind: 'ignore' });
  assert.deepEqual(hotkeyParts('Ctrl+Super+Slash'), ['Ctrl', 'Win', '/']);
});

test('supports cancel, clear and rejects unsafe shortcuts', () => {
  assert.deepEqual(recordHotkey(key('Escape')), { kind: 'cancel' });
  assert.deepEqual(recordHotkey(key('Tab')), { kind: 'cancel' });
  assert.deepEqual(recordHotkey(key('Backspace')), { kind: 'clear' });
  assert.deepEqual(recordHotkey(key('Delete')), { kind: 'clear' });
  assert.deepEqual(recordHotkey(key('KeyA', { shiftKey: true }, 'A')), { kind: 'error', error: 'invalid' });
  assert.deepEqual(recordHotkey(key('F12', { ctrlKey: true })), { kind: 'error', error: 'invalid' });
  assert.deepEqual(recordHotkey(key('F4', { altKey: true })), { kind: 'error', error: 'reserved' });
  for (const bad of [null, 1, '', 'Ctrl', 'Ctrl+Ctrl+A', 'Ctrl+A+B', 'A', 'Ctrl+中']) {
    assert.ok('error' in normalizeHotkey(bad), String(bad));
  }
});

test('the platform Settings shortcut cannot be recorded or assigned to a global action', () => {
  const mac = /Mac/.test(navigator.platform);
  const mods = mac ? { metaKey: true } : { ctrlKey: true };
  const alias = mac ? 'meta + comma' : 'control + comma';
  assert.equal(settingsShortcut(key('Comma', { ctrlKey: true }), false), true);
  assert.equal(settingsShortcut(key('Comma', { metaKey: true }), true), true);
  assert.deepEqual(normalizeHotkey(alias), { error: 'reserved' });
  for (const code of ['Comma', 'KeyM', 'Unidentified']) {
    assert.deepEqual(recordHotkey(key(code, mods, ',')), { kind: 'error', error: 'reserved' });
  }
  for (const action of HOTKEY_ACTIONS) {
    assert.throws(() => mergeHotkeys({}, { [action]: alias }));
  }
  assert.equal(recordHotkey(key('Comma', { ...mods, shiftKey: true })).kind, 'combo');
});

test('merges, clears and detects duplicate bindings', () => {
  const a = mergeHotkeys({}, { toggleConnection: 'Alt+Control+C' });
  assert.deepEqual(a, { toggleConnection: 'Ctrl+Alt+C', toggleWindow: null, toggleRouting: null });
  const b = mergeHotkeys(a, { toggleWindow: 'Ctrl+Alt+W' });
  assert.equal(b.toggleConnection, 'Ctrl+Alt+C');
  assert.equal(findHotkeyConflict(b, 'toggleRouting', 'Ctrl+Alt+C'), 'toggleConnection');
  assert.equal(findHotkeyConflict(b, 'toggleConnection', 'Ctrl+Alt+C'), null);
  assert.equal(mergeHotkeys(b, { toggleConnection: null }).toggleConnection, null);
  assert.throws(() => mergeHotkeys(b, { toggleRouting: 'alt+ctrl+c' }));
  assert.throws(() => mergeHotkeys(b, { proxyOnly: 'Ctrl+Alt+P' }));
  assert.throws(() => mergeHotkeys(b, null));
  assert.throws(() => mergeHotkeys(b, { toggleRouting: 3 }));
});

test('hotkey actions have Chinese and English labels', () => {
  for (const a of HOTKEY_ACTIONS) {
    assert.ok(zhCN[('hotkeys.' + a) as keyof typeof zhCN]);
    assert.ok(en[('hotkeys.' + a) as keyof typeof zhCN]);
  }
});

test('pending hotkey errors and duplicate action labels follow a locale switch', () => {
  for (const key of ['hotkeys.invalid', 'hotkeys.reserved', 'hotkeys.saveFailed', 'hotkeys.statusFailed'] as const) {
    assert.equal(hotkeyErrorText(key, k => zhCN[k]), zhCN[key]);
    assert.equal(hotkeyErrorText(key, k => en[k]), en[key]);
    assert.notEqual(zhCN[key], en[key]);
  }
  const error = { duplicate: 'toggleWindow' } as const;
  for (const dict of [zhCN, en]) {
    const text = hotkeyErrorText(error, (key, params) => {
      if (key === 'hotkeys.duplicate') assert.equal(params?.action, dict['hotkeys.toggleWindow']);
      return dict[key];
    });
    assert.equal(text, dict['hotkeys.duplicate']);
  }
});
