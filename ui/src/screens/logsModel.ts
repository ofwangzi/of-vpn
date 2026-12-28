/** Return whether a log viewport is close enough to its end to follow new lines. */
export function isAtLogTail(scrollHeight: number, scrollTop: number, clientHeight: number, threshold = 40): boolean {
  return scrollHeight - scrollTop - clientHeight < threshold;
}
