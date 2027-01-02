import { macSettingsShortcut, settingsShortcut } from './settingsModel.ts';

export const HOTKEY_ACTIONS = ['toggleConnection', 'toggleWindow', 'toggleRouting'] as const;
export type HotkeyAction = typeof HOTKEY_ACTIONS[number];
export type Hotkeys = Partial<Record<HotkeyAction, string | null>>;
export interface HotkeyStatus {
  action: HotkeyAction;
  shortcut: string | null;
  registered: boolean;
  error: 'conflict' | 'failed' | 'unavailable' | null;
}

const NAMED_KEYS = [
  'Space', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown',
  'Insert', 'Delete', 'Backquote', 'Minus', 'Equal', 'BracketLeft', 'BracketRight', 'Backslash',
  'Semicolon', 'Quote', 'Comma', 'Period', 'Slash',
];

export type HotkeyError = 'invalid' | 'reserved';

export type HotkeyPanelError =
  | 'hotkeys.invalid' | 'hotkeys.reserved' | 'hotkeys.saveFailed' | 'hotkeys.statusFailed'
  | { duplicate: HotkeyAction };

type ErrorTextKey = Exclude<HotkeyPanelError, object> | 'hotkeys.duplicate' | `hotkeys.${HotkeyAction}`;

/** Translate both the message and its action label at render time. */
export function hotkeyErrorText(
  error: HotkeyPanelError,
  tr: (key: ErrorTextKey, params?: { action: string }) => string,
): string {
  return typeof error === 'string'
    ? tr(error)
    : tr('hotkeys.duplicate', { action: tr(`hotkeys.${error.duplicate}`) });
}

function canonicalKey(key: string): string | null {
  const k = key.toUpperCase();
  if (/^[A-Z0-9]$/.test(k)) return k;
  const f = /^F([1-9][0-9]?)$/.exec(k);
  if (f && Number(f[1]) <= 24 && Number(f[1]) !== 12) return k;
  const letter = /^KEY([A-Z])$/.exec(k);
  if (letter) return letter[1];
  const digit = /^DIGIT([0-9])$/.exec(k);
  if (digit) return digit[1];
  const pad = /^NUMPAD([0-9])$/.exec(k);
  if (pad) return 'Numpad' + pad[1];
  return NAMED_KEYS.find(n => n.toUpperCase() === k) ?? null;
}

/** Mirrors crates/ofvpn-client/src/hotkeys.rs; Rust remains the authority. */
export function normalizeHotkey(combo: unknown): { value: string } | { error: HotkeyError } {
  if (typeof combo !== 'string' || !combo || combo.length > 64 || /[^\x20-\x7e]/.test(combo)) return { error: 'invalid' };
  const parts = combo.split('+').map(p => p.trim());
  const keyPart = parts.pop() ?? '';
  const found = new Set<string>();
  for (const m of parts) {
    const upper = m.toUpperCase();
    const name = upper === 'CTRL' || upper === 'CONTROL' ? 'Ctrl'
      : upper === 'ALT' ? 'Alt'
      : upper === 'SHIFT' ? 'Shift'
      : ['SUPER', 'WIN', 'META'].includes(upper) ? 'Super' : null;
    if (!name || found.has(name)) return { error: 'invalid' };
    found.add(name);
  }
  if (!found.has('Ctrl') && !found.has('Alt') && !found.has('Super')) return { error: 'invalid' };
  const key = canonicalKey(keyPart);
  if (!key) return { error: 'invalid' };
  const value = [...['Ctrl', 'Alt', 'Shift', 'Super'].filter(m => found.has(m)), key].join('+');
  if (['Alt+F4', 'Ctrl+Alt+Delete', 'Super+L', macSettingsShortcut ? 'Super+Comma' : 'Ctrl+Comma'].includes(value)) return { error: 'reserved' };
  return { value };
}

export interface KeyInput {
  key: string;
  code: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
}

export type RecordedKey =
  | { kind: 'ignore' }
  | { kind: 'cancel' }
  | { kind: 'clear' }
  | { kind: 'error'; error: HotkeyError }
  | { kind: 'combo'; value: string };

export function modifiersOf(e: KeyInput): string[] {
  return [e.ctrlKey && 'Ctrl', e.altKey && 'Alt', e.shiftKey && 'Shift', e.metaKey && 'Super'].filter((m): m is string => !!m);
}

export function recordHotkey(e: KeyInput): RecordedKey {
  // A translated comma can come from a different physical key on some layouts.
  if (settingsShortcut(e)) return { kind: 'error', error: 'reserved' };
  if (/^(Control|Alt|Shift|Meta|OS)(Left|Right)?$/.test(e.code) || ['Control', 'Alt', 'Shift', 'Meta', 'AltGraph', 'OS'].includes(e.key)) {
    return { kind: 'ignore' };
  }
  const mods = modifiersOf(e);
  if (mods.length === 0) {
    if (e.key === 'Escape' || e.key === 'Tab') return { kind: 'cancel' };
    if (e.key === 'Backspace' || e.key === 'Delete') return { kind: 'clear' };
  }
  if (e.key === 'Tab' && mods.length === 1 && mods[0] === 'Shift') return { kind: 'cancel' };
  let key = e.code;
  if (!key || key === 'Unidentified') {
    key = /^[a-z0-9]$/i.test(e.key) ? e.key.toUpperCase() : e.key;
  }
  const result = normalizeHotkey([...mods, key].join('+'));
  return 'value' in result ? { kind: 'combo', value: result.value } : { kind: 'error', error: result.error };
}

export function findHotkeyConflict(hotkeys: Hotkeys | undefined, action: HotkeyAction, combo: string): HotkeyAction | null {
  for (const other of HOTKEY_ACTIONS) {
    if (other === action) continue;
    const v = hotkeys?.[other];
    if (!v) continue;
    const n = normalizeHotkey(v);
    if ('value' in n && n.value === combo) return other;
  }
  return null;
}

export function mergeHotkeys(current: Hotkeys | undefined, patch: unknown): Hotkeys {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('bad hotkeys');
  const merged: Hotkeys = { toggleConnection: null, toggleWindow: null, toggleRouting: null, ...current };
  for (const [k, v] of Object.entries(patch)) {
    if (!(HOTKEY_ACTIONS as readonly string[]).includes(k)) throw new Error('bad hotkeys action');
    if (v === null) merged[k as HotkeyAction] = null;
    else {
      const n = normalizeHotkey(v);
      if ('error' in n) throw new Error('bad hotkeys');
      merged[k as HotkeyAction] = n.value;
    }
  }
  const values = HOTKEY_ACTIONS.map(a => merged[a]).filter((v): v is string => !!v);
  if (new Set(values).size !== values.length) throw new Error('duplicate hotkeys');
  return merged;
}

const DISPLAY: Record<string, string> = {
  Super: 'Win', ArrowUp: '↑', ArrowDown: '↓', ArrowLeft: '←', ArrowRight: '→',
  Backquote: String.fromCharCode(96), Minus: '-', Equal: '=', BracketLeft: '[', BracketRight: ']',
  Backslash: String.fromCharCode(92), Quote: String.fromCharCode(39),
  Semicolon: ';', Comma: ',', Period: '.', Slash: '/', PageUp: 'PgUp', PageDown: 'PgDn',
};

export function hotkeyParts(combo: string): string[] {
  return combo.split('+').map(p => DISPLAY[p] ?? (p.startsWith('Numpad') ? 'Num ' + p.slice(6) : p));
}
