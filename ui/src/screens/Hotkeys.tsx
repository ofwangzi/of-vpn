import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { api } from '../backend';
import type { DictKey } from '../i18n';
import { useApp } from '../store';
import { Section } from '../ui/kit';
import {
  findHotkeyConflict, HOTKEY_ACTIONS, hotkeyErrorText, hotkeyParts, modifiersOf, recordHotkey,
  type HotkeyAction, type HotkeyPanelError, type Hotkeys, type HotkeyStatus,
} from './hotkeysModel';

const LABELS: Record<HotkeyAction, DictKey> = {
  toggleConnection: 'hotkeys.toggleConnection',
  toggleWindow: 'hotkeys.toggleWindow',
  toggleRouting: 'hotkeys.toggleRouting',
};
const HINTS: Record<HotkeyAction, DictKey> = {
  toggleConnection: 'hotkeys.toggleConnectionHint',
  toggleWindow: 'hotkeys.toggleWindowHint',
  toggleRouting: 'hotkeys.toggleRoutingHint',
};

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

function Keys({ combo }: { combo: string }) {
  return (
    <span className="flex flex-wrap items-center justify-center gap-1">
      {hotkeyParts(combo).map((p, i) => <kbd key={i} className="hotkey-key">{p}</kbd>)}
    </span>
  );
}

export function HotkeysPanel() {
  const { raw, tr } = useApp();
  const bindings: Hotkeys = raw?.settings.hotkeys ?? EMPTY;
  const [recording, setRecording] = useState<HotkeyAction | null>(null);
  const recordingRef = useRef<HotkeyAction | null>(null);
  const [held, setHeld] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [status, setStatus] = useState<{ items: HotkeyStatus[]; version: number }>({ items: [], version: 0 });
  const statusVersion = useRef(0);
  const [recovery, setRecovery] = useState<Recovery | null>(null);
  const [errors, setErrors] = useState<Partial<Record<HotkeyAction, HotkeyPanelError>>>({});
  const recordingRequest = useRef(0);
  const nextRequest = useCallback(() => ++recordingRequest.current, []);
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const mounted = useRef(true);
  const bindingsRef = useRef(bindings);

  const enqueue = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const next = queue.current.then(fn, fn);
    queue.current = next.catch(() => {});
    return next;
  }, []);

  const showStatus = useCallback((items: HotkeyStatus[]) => {
    if (mounted.current) setStatus({ items, version: ++statusVersion.current });
  }, []);

  // Settings and registration can arrive in either order. Reconcile them
  // together before committing an alert, including a cancellation still in flight.
  if (!busy && !recording && recovery && status.version > recovery.after &&
      recovered(status.items, bindings, recovery)) {
    setRecovery(null);
  }

  const setError = (a: HotkeyAction, message?: HotkeyPanelError) => {
    if (mounted.current) setErrors(prev => ({ ...prev, [a]: message }));
  };

  useEffect(() => {
    mounted.current = true;
    const off = api.on('hotkeys-status', showStatus);
    const version = ++statusVersion.current;
    void enqueue(() => api.getHotkeyStatus(false)).then(items => {
      if (mounted.current && version === statusVersion.current) showStatus(items);
    }, () => {
      if (!mounted.current || version !== statusVersion.current) return;
      const action = HOTKEY_ACTIONS.find(a => bindingsRef.current[a]) ?? HOTKEY_ACTIONS[0];
      setRecovery({ action, after: version, state: 'failed' });
    });
    return () => {
      mounted.current = false;
      nextRequest();
      off();
      if (recordingRef.current) {
        recordingRef.current = null;
        void enqueue(() => api.setHotkeyRecording(false)).catch(() => {});
      }
    };
  }, [enqueue, nextRequest, showStatus]);

  const begin = (a: HotkeyAction) => {
    if (busyRef.current) return;
    const request = nextRequest();
    // Neither an earlier snapshot nor an outstanding read can confirm this stop.
    const version = ++statusVersion.current;
    setRecovery(prev => prev && prev.state !== 'pending' ? { ...prev, after: version } : null);
    recordingRef.current = a;
    setRecording(a);
    setHeld([]);
    setError(a);
    void enqueue(() => api.setHotkeyRecording(true)).catch(() => {
      // An earlier IPC request may reject after blur or after a new recording began.
      if (recordingRequest.current !== request) return;
      recordingRef.current = null;
      if (mounted.current) {
        setRecording(null);
        setError(a, 'hotkeys.saveFailed');
      }
    });
  };

  const isCurrent = (request: number) => mounted.current && recordingRequest.current === request;

  const cancel = (a: HotkeyAction, request: number) => {
    void enqueue(async () => {
      // Ignore evidence from earlier operations still ahead of us in the queue.
      const stop: Recovery = {
        action: a, after: ++statusVersion.current, state: recovery ? 'failed' : 'pending',
      };
      if (isCurrent(request)) setRecovery(stop);
      try {
        const next = await api.setHotkeyRecording(false);
        if (!isCurrent(request)) return;
        if (stop.after === statusVersion.current) showStatus(next);
        setRecovery(prev => prev === stop ? { ...stop, state: 'stopped' } : prev);
      } catch {
        // A definitive event may already have resolved this cancellation.
        if (isCurrent(request)) setRecovery(prev => prev === stop ? { ...stop, state: 'failed' } : prev);
      }
    });
  };

  // Saves and retries share the same queue as recording. A retry must resume
  // the registry before asking it to register shortcuts again.
  const stopAndRead = async (a: HotkeyAction, request: number, retry: boolean) => {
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
      if (mounted.current) setBusy(false);
    });
  };

  const retry = (a: HotkeyAction) => {
    if (busyRef.current || recordingRef.current) return;
    const request = nextRequest();
    runBusy(async () => {
      if (isCurrent(request)) await stopAndRead(recovery?.action ?? a, request, true);
    });
  };

  const finish = (a: HotkeyAction, change?: { value: string | null }) => {
    if (busyRef.current || (!change && recordingRef.current !== a)) return;
    const request = nextRequest();
    recordingRef.current = null;
    setRecording(null);
    setHeld([]);
    setError(a);
    if (!change) {
      cancel(a, request);
      return;
    }
    runBusy(async () => {
      try {
        await api.setSettings({ hotkeys: { [a]: change.value } });
      } catch {
        setError(a, 'hotkeys.saveFailed');
      }
      await stopAndRead(a, request, false);
    });
  };
  const finishRef = useRef(finish);
  useLayoutEffect(() => {
    finishRef.current = finish;
    bindingsRef.current = bindings;
  });

  useEffect(() => {
    if (!recording) return;
    const a = recording;
    const onDown = (e: KeyboardEvent) => {
      if (recordingRef.current !== a) return;
      const result = recordHotkey(e);
      if (e.key === 'Tab' && !e.ctrlKey && !e.altKey && !e.metaKey) {
        finishRef.current(a);
        return;
      }
      e.preventDefault();
      e.stopImmediatePropagation();
      if (e.repeat) return;
      switch (result.kind) {
        case 'ignore':
          setHeld(modifiersOf(e));
          break;
        case 'cancel':
          finishRef.current(a);
          break;
        case 'clear':
          finishRef.current(a, { value: null });
          break;
        case 'error':
          setError(a, result.error === 'reserved' ? 'hotkeys.reserved' : 'hotkeys.invalid');
          break;
        case 'combo': {
          const other = findHotkeyConflict(bindingsRef.current, a, result.value);
          if (other) {
            setError(a, { duplicate: other });
            break;
          }
          finishRef.current(a, { value: result.value });
          break;
        }
      }
    };
    const onUp = (e: KeyboardEvent) => setHeld(modifiersOf(e));
    const cancel = () => { if (recordingRef.current === a) finishRef.current(a); };
    window.addEventListener('keydown', onDown, true);
    window.addEventListener('keyup', onUp, true);
    window.addEventListener('blur', cancel);
    return () => {
      window.removeEventListener('keydown', onDown, true);
      window.removeEventListener('keyup', onUp, true);
      window.removeEventListener('blur', cancel);
    };
  }, [recording]);

  return (
    <Section hint={tr('hotkeys.hint')}>
      <div data-testid="hotkeys-panel">
        {HOTKEY_ACTIONS.map(a => {
          const value = bindings[a] ?? null;
          const active = recording === a;
          const label = tr(LABELS[a]);
          const st = status.items.find(s => s.action === a && s.shortcut === value);
          const failed = recovery?.action === a && recovery.state !== 'pending';
          const registrationError = failed ? tr('hotkeys.statusFailed')
            : active || !value ? undefined : st?.error
            ? tr(st.error === 'conflict' ? 'hotkeys.conflict' : st.error === 'unavailable' ? 'hotkeys.unavailable' : 'hotkeys.failed',
              { combo: hotkeyParts(value).join(' + ') })
            : undefined;
          const error = errors[a];
          const editError = error && hotkeyErrorText(error, tr);
          const message = failed && editError ? `${editError} ${registrationError}` : editError || registrationError;
          const descId = 'hotkey-desc-' + a;
          return (
            <div className="hotkey-row" key={a}>
              <div className="min-w-0">
                <div className="row-label">{label}</div>
                <div className="row-hint">{tr(HINTS[a])}</div>
              </div>
              <div className="hotkey-controls">
                <button type="button" className={'btn hotkey-recorder' + (active ? ' is-recording' : '') + (!value && !active ? ' is-empty' : '')}
                  data-testid={'hotkey-' + a}
                  aria-label={tr('hotkeys.recordAria', { action: label })}
                  aria-pressed={active}
                  aria-describedby={active || message ? descId : undefined}
                  disabled={busy && !active}
                  onClick={() => { if (active) finish(a); else begin(a); }}
                  onBlur={() => { if (recordingRef.current === a) finish(a); }}>
                  {active
                    ? (held.length ? <span className="flex flex-wrap items-center gap-1">{held.map(m => <kbd key={m} className="hotkey-key">{m === 'Super' ? 'Win' : m}</kbd>)}<span aria-hidden="true">…</span></span> : <span>{tr('hotkeys.recording')}</span>)
                    : value ? <Keys combo={value} /> : <span>{tr('hotkeys.off')}</span>}
                </button>
                <button type="button" className="btn hotkey-clear" data-testid={'hotkey-clear-' + a}
                  aria-label={tr('hotkeys.clearAria', { action: label })}
                  disabled={busy || !value}
                  onClick={() => finish(a, { value: null })}>
                  {tr('hotkeys.clear')}
                </button>
              </div>
              {active && <p id={descId} className="hotkey-note" aria-live="polite">{tr('hotkeys.recordHint')}</p>}
              {message && (
                <div id={active ? undefined : descId} className="hotkey-error" role="alert">
                  <span className="min-w-0">{message}</span>
                  {registrationError && (
                    <button type="button" className="hotkey-retry" disabled={busy || !!recording}
                      onClick={() => retry(a)}>{tr('common.retry')}</button>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </Section>
  );
}
