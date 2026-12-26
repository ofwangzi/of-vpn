/** Keep ids aligned with ofvpn_core::cage::valid_id. */
export const isValidCageId = (id: string): boolean =>
  id.length >= 1 && id.length <= 16 && id !== 'probe' && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(id);

/** One PowerShell invocation. No saved port, locale, script or user supplied arguments. */
export function cageRunnerCommand(runner: string | null | undefined, id: string, value: string): string | null {
  const program = value.trim();
  if (!runner || /[\r\n\u2018\u2019]/.test(runner) || !isValidCageId(id)) return null;
  if (!/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/.test(program)) return null;
  return "& '" + runner.replaceAll("'", "''") + "' '" + id + "' -- '" + program + "'";
}
