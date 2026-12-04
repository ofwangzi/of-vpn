import type { UiStyle } from './backend';

export type Mode = 'light' | 'dark';

export interface Tok {
  bg: string;
  sidebar: string;
  surface: string;
  elevated: string;
  text: string;
  muted: string;
  faint: string;
  accent: string;
  accentInk: string;
  ok: string;
  bad: string;
  warn: string;
  info: string;
  track: string;
  trackOn: string;
  line: string;
}

const PALETTE: Record<'apple' | 'win11', Record<Mode, Tok>> = {
  apple: {
    light: {
      bg: '#F3F2EC', sidebar: '#EBE9E2', surface: '#FFFFFF', elevated: '#FFFFFF',
      text: '#161618', muted: '#58585E', faint: '#86868B',
      accent: '#0D7E73', accentInk: '#FFFFFF',
      ok: '#157A4B', bad: '#C42B27', warn: '#945B08', info: '#0066CC',
      track: '#D8D6CE', trackOn: '#0D7E73', line: 'rgba(22,22,24,0.085)',
    },
    dark: {
      bg: '#141518', sidebar: '#1B1D22', surface: '#22252B', elevated: '#2A2E36',
      text: '#F5F5F7', muted: '#A9ABB3', faint: '#7E8088',
      accent: '#38CDBB', accentInk: '#062522',
      ok: '#4ADE9B', bad: '#F5817D', warn: '#F2B94B', info: '#64B5F6',
      track: '#353942', trackOn: '#38CDBB', line: 'rgba(255,255,255,0.085)',
    },
  },
  win11: {
    light: {
      bg: '#F3F3F3', sidebar: '#EEEEEE', surface: '#FFFFFF', elevated: '#FFFFFF',
      text: '#1A1A1A', muted: '#5C5C5C', faint: '#767676',
      accent: '#0067C0', accentInk: '#FFFFFF',
      ok: '#0F7B0F', bad: '#C42B1C', warn: '#9D5D00', info: '#0067C0',
      track: '#D1D1D1', trackOn: '#0067C0', line: 'rgba(0,0,0,0.075)',
    },
    dark: {
      bg: '#202020', sidebar: '#1C1C1C', surface: '#2B2B2B', elevated: '#323232',
      text: '#FFFFFF', muted: '#C5C5C5', faint: '#9A9A9A',
      accent: '#4CC2FF', accentInk: '#002847',
      ok: '#6CCB5F', bad: '#FF99A4', warn: '#FCE100', info: '#4CC2FF',
      track: '#424242', trackOn: '#4CC2FF', line: 'rgba(255,255,255,0.08)',
    },
  },
};

export const TOK = PALETTE.apple;

export function tokensFor(style: UiStyle, mode: Mode): Tok {
  return PALETTE[style === 'win11' ? 'win11' : 'apple'][mode];
}
