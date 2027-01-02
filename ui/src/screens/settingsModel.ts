import type { DictKey } from '../i18n';

export const SETTINGS_SECTIONS = {
  general: 'settings.catGeneral',
  appearance: 'settings.catAppearance',
  network: 'settings.catNetwork',
  cages: 'nav.cages',
  data: 'settings.catData',
  advanced: 'settings.catAdvanced',
  about: 'settings.about',
} as const satisfies Record<string, DictKey>;

export type SettingsSection = keyof typeof SETTINGS_SECTIONS;

const PANELS = {
  hotkeys: 'general',
  schedule: 'appearance',
  aiGuard: 'network',
  split: 'network',
  isp: 'network',
  dns: 'network',
  ports: 'network',
  bandwidth: 'network',
  scope: 'cages',
  profiles: 'data',
  backup: 'data',
  logs: 'advanced',
  reset: 'advanced',
  privacy: 'about',
  faq: 'about',
} as const satisfies Record<string, SettingsSection>;

export type SettingsPanel = keyof typeof PANELS;
export type LegacySettingsPage = 'settings' | 'cages' | 'isp' | 'logs';
export type SettingsTarget = SettingsSection | SettingsPanel | 'diagnostics';
export interface SettingsLocation {
  section: SettingsSection;
  panel?: SettingsPanel;
}

export function settingsLocation(target?: string | null): SettingsLocation {
  if (target === 'diagnostics') return { section: 'advanced' };
  if (target && Object.hasOwn(PANELS, target)) {
    const panel = target as SettingsPanel;
    return { section: PANELS[panel], panel };
  }
  return { section: target && Object.hasOwn(SETTINGS_SECTIONS, target) ? target as SettingsSection : 'general' };
}

/** 兼容旧页面地址和 setPage 调用。打开弹窗时不改变底页。 */
export function settingsForPage(page: string, section?: string | null): SettingsLocation | null {
  if (page === 'settings') return settingsLocation(section);
  if (page === 'cages' || page === 'isp' || page === 'logs') return settingsLocation(page);
  return null;
}

/** 只在首次打开窗口时消费旧链接，不改变后续普通设置入口。 */
export function initialSettingsLocation(query: URLSearchParams): SettingsLocation | null {
  const page = query.get('page');
  const section = query.get('section');
  if ((!page && section === 'cages') ||
      (page === 'settings' && section === 'advanced' && query.get('expand') === 'cages')) {
    return settingsLocation('cages');
  }
  if (page === 'settings' && section === 'network' && query.get('advcorp') === '1') {
    return settingsLocation('split');
  }
  return settingsForPage(page ?? '', section);
}

/** The platform, not the chosen visual style, determines the window shortcut. */
export const macSettingsShortcut = typeof navigator !== 'undefined' && /Mac/.test(navigator.platform);

type ShortcutEvent = Pick<KeyboardEvent, 'key' | 'code' | 'metaKey' | 'ctrlKey' | 'altKey' | 'shiftKey'>
  & Partial<Pick<KeyboardEvent, 'isComposing' | 'defaultPrevented'>>;

export function settingsShortcut(event: ShortcutEvent, mac = macSettingsShortcut): boolean {
  return !event.defaultPrevented && !event.isComposing && !event.shiftKey && !event.altKey
    && (event.key === ',' || event.code === 'Comma')
    && (mac ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey);
}
