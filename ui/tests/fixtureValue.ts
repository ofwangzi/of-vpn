/** Short-lived input for import and manual-edit browser cases. Never included in check labels. */
export function fixtureValue(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(12)), n => n.toString(16).padStart(2, '0')).join('');
}
