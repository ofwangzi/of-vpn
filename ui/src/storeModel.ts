/** Clear an optimistic setting only when it still represents the failed write. */
export function rollbackFailedOverride<T>(current: T | null, attempted: T, succeeded: boolean): T | null {
  return succeeded || !Object.is(current, attempted) ? current : null;
}
