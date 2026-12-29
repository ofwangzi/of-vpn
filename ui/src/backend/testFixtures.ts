// Don't put key-like literals in tests or mock data; generate them.
// These are deterministic, fictitious values.

export function fakeBytes(value: number, length = 32): string {
  return btoa(String.fromCharCode(...new Uint8Array(length).fill(value)));
}

export function fakeUuid(...parts: [string, string, string, string, string]): string {
  return parts.join('-');
}

export const FAKE_UUID_1 = fakeUuid('00000000', '0000', '4000', '8000', '000000000001');
export const FAKE_UUID_2 = fakeUuid('00000000', '0000', '4000', '8000', '000000000002');
