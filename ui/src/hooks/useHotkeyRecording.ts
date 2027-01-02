import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { api } from '../backend';
import { HOTKEY_ACTIONS, type HotkeyAction, type Hotkeys, type HotkeyStatus } from '../screens/hotkeysModel';

const EMPTY: Hotkeys = {};

// Recording suspends the entire registry. Keep its recovery separate from
// validation and save errors, even if the edited shortcut has been removed.
type Recovery = { action: HotkeyAction; after: number; state: 'pending' | 'failed' | 'stopped' };

function recovered(items: HotkeyStatus[], bindings: Hotkeys, { action, state }: Recovery) {
  // A cleared row is identical while suspended and while running. Look at
  // the remaining shortcuts instead. An empty registry needs an explicit stop.
  const targets = bindings[action] ? [action] : HOTKEY_ACTIONS.filter(a => bindings[a]);
  if (!targets.length) return state === 'stopped';
  return targets.every(a =>
    items.some(s => s.action === a && s.shortcut === bindings[a] && (s.registered || !!s.error)));
}

// One registry per app store. Leaving General cancels a live recording, but
// cannot detach a pending save, stop or retry from the next panel.
export function useHotkeyRecording(bindings: Hotkeys = EMPTY) {
  const [recording, setRecording] = useState<HotkeyAction | null>(null);
  const recordingRef = useRef<HotkeyAction | null>(null);
  const isRecording = useCallback((a: HotkeyAction) => recordingRef.current === a, []);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [status, setStatus] = useState<{ items: HotkeyStatus[]; version: number }>({ items: [], version: 0 });
  const statusVersion = useRef(0);
  const [recovery, setRecovery] = useState<Recovery | null>(null);
  const recordingRequest = useRef(0);
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const bindingsRef = useRef(bindings);
  useLayoutEffect(() => { bindingsRef.current = bindings; }, [bindings]);

  const enqueue = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const next = queue.current.then(fn, fn);
    queue.current = next.catch(() => {});
    return next;
  }, []);

  const showStatus = useCallback((items: HotkeyStatus[]) => {
    setStatus({ items, version: ++statusVersion.current });
  }, []);

  useEffect(() => api.on('hotkeys-status', showStatus), [showStatus]);

  // Settings and registration can arrive in either order. Reconcile them
  // together before committing an alert, including a cancellation still in flight.
  if (!busy && !recording && recovery && status.version > recovery.after &&
      recovered(status.items, bindings, recovery)) {
    setRecovery(null);
  }

  const cancel = useCallback((a: HotkeyAction) => {
    const request = ++recordingRequest.current;
    recordingRef.current = null;
    setRecording(null);
    void enqueue(async () => {
      if (recordingRequest.current !== request) return;
      // Ignore evidence from earlier operations still ahead of us in the queue.
      const after = ++statusVersion.current;
      setRecovery(prev => ({ action: a, after, state: prev ? 'failed' : 'pending' }));
      try {
        const next = await api.setHotkeyRecording(false);
        if (recordingRequest.current !== request) return;
        if (after === statusVersion.current) showStatus(next);
        setRecovery(prev => prev?.after === after ? { ...prev, state: 'stopped' } : prev);
      } catch {
        // A definitive event may already have resolved this cancellation.
        if (recordingRequest.current === request) {
          setRecovery(prev => prev?.after === after ? { ...prev, state: 'failed' } : prev);
        }
      }
    });
  }, [enqueue, showStatus]);

  const mountPanel = useCallback(() => {
    let open = true;
    void enqueue(async () => {
      if (!open || recordingRef.current) return;
      // A remount must not invalidate a stop or read still ahead of us.
      const version = ++statusVersion.current;
      try {
        const items = await api.getHotkeyStatus(false);
        if (open && version === statusVersion.current) showStatus(items);
      } catch {
        if (!open || version !== statusVersion.current) return;
        const action = HOTKEY_ACTIONS.find(a => bindingsRef.current[a]) ?? HOTKEY_ACTIONS[0];
        setRecovery(prev => prev ?? { action, after: version, state: 'failed' });
      }
    });
    return () => {
      open = false;
      if (recordingRef.current) cancel(recordingRef.current);
    };
  }, [cancel, enqueue, showStatus]);

  const begin = (a: HotkeyAction, onFailure: () => void) => {
    if (busyRef.current) return;
    const request = ++recordingRequest.current;
    // Neither an earlier snapshot nor an outstanding read can confirm this stop.
    const version = ++statusVersion.current;
    setRecovery(prev => prev && prev.state !== 'pending' ? { ...prev, after: version } : null);
    recordingRef.current = a;
    setRecording(a);
    void enqueue(() => api.setHotkeyRecording(true)).catch(() => {
      // An earlier IPC request may reject after blur or after a new recording began.
      if (recordingRequest.current !== request) return;
      // This start may have superseded a queued stop while shortcuts were
      // already suspended. Resume them or keep Retry available if that fails.
      cancel(a);
      onFailure();
    });
  };

  const isCurrent = (request: number) => recordingRequest.current === request;

  // Saves and retries share the same queue as recording. A retry must resume
  // the registry before asking it to register shortcuts again.
  const stopAndRead = async (a: HotkeyAction, request: number, retry: boolean) => {
    if (!isCurrent(request)) return;
    let version = ++statusVersion.current;
    try {
      const stopped = await api.setHotkeyRecording(false);
      if (!isCurrent(request)) return;
      if (!retry && version === statusVersion.current) showStatus(stopped);
      version = ++statusVersion.current;
      const next = await api.getHotkeyStatus(retry);
      if (!isCurrent(request)) return;
      if (version === statusVersion.current) showStatus(next);
      setRecovery({ action: a, after: version, state: 'stopped' });
    } catch {
      if (!isCurrent(request)) return;
      // A newer event can supersede a stale save response. A failed Retry
      // must keep its warning even if resuming emitted an intermediate status.
      setRecovery({ action: a, after: retry ? statusVersion.current : version, state: 'failed' });
    }
  };

  const runBusy = (task: () => Promise<void>) => {
    busyRef.current = true;
    setBusy(true);
    void enqueue(task).finally(() => {
      busyRef.current = false;
      setBusy(false);
    });
  };

  const retry = (a: HotkeyAction) => {
    if (busyRef.current || recordingRef.current) return;
    const request = ++recordingRequest.current;
    runBusy(() => stopAndRead(recovery?.action ?? a, request, true));
  };

  const finish = (a: HotkeyAction, change: { value: string | null } | undefined, onFailure: () => void) => {
    if (busyRef.current) return;
    if (!change) {
      if (recordingRef.current === a) cancel(a);
      return;
    }
    const request = ++recordingRequest.current;
    recordingRef.current = null;
    setRecording(null);
    runBusy(async () => {
      try {
        await api.setSettings({ hotkeys: { [a]: change.value } });
      } catch {
        onFailure();
      }
      await stopAndRead(a, request, false);
    });
  };

  const failedAction = recovery && recovery.state !== 'pending' ? recovery.action : null;
  return { bindings, recording, isRecording, busy, status: status.items, failedAction, mountPanel, begin, finish, retry };
}
