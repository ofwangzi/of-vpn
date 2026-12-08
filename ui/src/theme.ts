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
      bg: '#F5F5F7', sidebar: '#ECEEF2', surface: '#FFFFFF', elevated: '#FFFFFF',
      text: '#1D1D1F', muted: '#5C5C62', faint: '#6E6E74',
      accent: '#3B82C4', accentInk: '#FFFFFF',
      ok: '#2B7550', bad: '#AE3C38', warn: '#9E601D', info: '#26649E',
      track: '#D6D8DF', trackOn: '#3B82C4', line: 'rgba(29,29,31,0.08)',
    },
    dark: {
      bg: '#161618', sidebar: '#1C1C1E', surface: '#202023', elevated: '#2C2C30',
      text: '#F2F2F5', muted: '#B6B6BE', faint: '#A2A2AB',
      accent: '#73B8F8', accentInk: '#050D17',
      ok: '#68D39A', bad: '#F08A84', warn: '#E2A556', info: '#73B8F8',
      track: '#34343A', trackOn: '#73B8F8', line: 'rgba(255,255,255,0.068)',
    },
  },
  win11: {
    light: {
      bg: '#F3F3F3', sidebar: '#EEEEEE', surface: '#FFFFFF', elevated: '#FFFFFF',
      text: '#1A1A1A', muted: '#5C5C5C', faint: '#666666',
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
