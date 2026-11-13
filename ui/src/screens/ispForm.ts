import type { IspSettings } from '../backend/types';

/** What the ISP page form currently holds (not yet saved). */
export interface IspForm { proto: 'SOCKS5' | 'HTTP' | string; server: string; port: string; user: string }

export function ispFormValid(f: IspForm): boolean {
  const n = Number(f.port);
  return f.server.trim() !== '' && Number.isInteger(n) && n > 0 && n < 65536;
}

export function ispFromForm(f: IspForm, enabled: boolean): IspSettings {
  return { enabled, protocol: f.proto === 'HTTP' ? 'http' : 'socks', server: f.server.trim(), port: Number(f.port), username: f.user.trim() };
}

export type IspToggle =
  | { kind: 'warn'; title: string; description?: string }
  | { kind: 'save'; isp: IspSettings }
  | { kind: 'none' };

/**
 * Decide what flipping the 「启用固定出口」 switch does. Turning it on saves the values that are
 * in the form right now (the form stays editable while the switch is off, so a fresh install can
 * fill it in first). Turning it off sends the saved settings with enabled=false and ignores the form.
 */
export function decideIspToggle(on: boolean, f: IspForm, hasOwn: boolean, saved: IspSettings | null): IspToggle {
  // Off: only `enabled` changes; the SAVED address is kept. Half-edited or invalid form values
  // (e.g. port "abc" -> NaN -> null) must neither overwrite it nor block turning the switch off.
  if (!on) return saved ? { kind: 'save', isp: { ...saved, enabled: false } } : { kind: 'none' };
  if (on && !hasOwn) return { kind: 'warn', title: '需要自己的订阅', description: '固定出口只接在你自己的线路后面' };
  if (on && !ispFormValid(f)) return { kind: 'warn', title: '先在下方填写地址和端口' };
  return { kind: 'save', isp: ispFromForm(f, true) };
}
