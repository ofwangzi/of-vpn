/**
 * Window visibility as the desktop shell reports it.
 *
 * Closing the main window or the tray hides the webview instead of destroying it, and the shell
 * emits a `visibility` event for that. A hidden WebView2 is not guaranteed to flip
 * `document.hidden`, so animation loops that only check `document.hidden` can keep running while
 * the app sits in the tray. The store publishes its `visible` flag here so those loops can pause.
 */
let shellHidden = false;
const listeners = new Set<() => void>();

export function setShellWindowHidden(hidden: boolean): void {
  if (shellHidden === hidden) return;
  shellHidden = hidden;
  for (const fn of [...listeners]) fn();
}

export function isWindowHidden(): boolean {
  return shellHidden || (typeof document !== 'undefined' && document.hidden);
}

/** Calls `fn` whenever document visibility or the shell visibility flag changes. Returns an unsubscribe. */
export function onWindowVisibilityChange(fn: () => void): () => void {
  listeners.add(fn);
  const doc = typeof document !== 'undefined' ? document : null;
  doc?.addEventListener('visibilitychange', fn);
  return () => {
    listeners.delete(fn);
    doc?.removeEventListener('visibilitychange', fn);
  };
}
