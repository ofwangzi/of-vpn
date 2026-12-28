/** Guards delayed mock operations from publishing after a newer operation supersedes them. */
export function isCurrentAsyncOperation(operation: number, current: number): boolean {
  return operation === current;
}
