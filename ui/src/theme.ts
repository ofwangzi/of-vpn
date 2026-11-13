export type Mode = 'light' | 'dark';
export const TOK = {
  dark: { bg: '#16171C', sidebar: '#121318', surface: '#1E2028', elevated: '#252830', text: '#F3F0E8', muted: '#8E8C86',
    ok: '#5ECF8A', bad: '#E85D6A', warn: '#E2D48A', track: '#2A2C34', trackOn: '#F3F0E8', line: 'rgba(243,240,232,0.08)' },
  light: { bg: '#F5F2E8', sidebar: '#EFEBE0', surface: '#FFFCF6', elevated: '#FFFFFF', text: '#1A1916', muted: '#6F6D66',
    ok: '#1F8A4C', bad: '#C4474A', warn: '#B0892E', track: '#D9D4C8', trackOn: '#1A1916', line: 'rgba(26,25,22,0.08)' },
};
export type Tok = typeof TOK.dark;
