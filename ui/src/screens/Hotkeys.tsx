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
  const [status, setStatus] = useState<HotkeyStatus[]>([]);
  const statusVersion = useRef(0);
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

  // A binding and its status can arrive in either order. Only a definitive result
  // for the configured shortcut clears the warning. Suspended shortcuts have neither.
  const resolved = HOTKEY_ACTIONS.filter(action => {
    if (errors[action] !== 'hotkeys.statusFailed') return false;
    const value = bindings[action];
    return !value || status.some(s => s.action === action && s.shortcut === value && (s.registered || s.error));
  });
  if (resolved.length) {
    const remaining = { ...errors };
    for (const action of resolved) delete remaining[action];
    setErrors(remaining);
  }

  const readStatus = useCallback((request: Promise<HotkeyStatus[]>, onError?: () => void) => {
    // A registration update can arrive while a status read is pending.
    const version = ++statusVersion.current;
    return request.then(next => {
      if (!mounted.current || version !== statusVersion.current) return;
      setStatus(next);
    }, () => {
      if (mounted.current && version === statusVersion.current) onError?.();
    });
  }, []);
  const setError = (a: HotkeyAction, message?: HotkeyPanelError) => {
    if (!mounted.current) return;
    // Results from before a failed read cannot resolve that failure.
    if (message === 'hotkeys.statusFailed') setStatus(prev => prev.filter(s => s.action !== a));
    setErrors(prev => ({ ...prev, [a]: message }));
  };

  useEffect(() => {
    mounted.current = true;
    const off = api.on('hotkeys-status', s => {
      statusVersion.current++;
      if (mounted.current) setStatus(s);
    });
    void readStatus(enqueue(() => api.getHotkeyStatus(false)));
    return () => {
      mounted.current = false;
      off();
      if (recordingRef.current) {
        nextRequest();
        recordingRef.current = null;
        void enqueue(() => api.setHotkeyRecording(false)).catch(() => {});
      }
    };
  }, [enqueue, nextRequest, readStatus]);

  const begin = (a: HotkeyAction) => {
    if (busyRef.current) return;
    const request = nextRequest();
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

  const finish = (a: HotkeyAction, change?: { value: string | null }) => {
    const wasRecording = recordingRef.current !== null;
    const request = nextRequest();
    recordingRef.current = null;
    setRecording(null);
    setHeld([]);
    if (!change) {
      if (wasRecording) {
        setError(a);
        // Keep cancellation failure tracking independent from status-read
        // invalidation. A status push may arrive either side of this promise.
        const statusReadVersion = statusVersion.current;
        void enqueue(() => api.setHotkeyRecording(false)).then(next => {
          if (mounted.current && recordingRequest.current === request && statusVersion.current === statusReadVersion) setStatus(next);
        }, () => {
          if (mounted.current && recordingRequest.current === request) setError(a, 'hotkeys.statusFailed');
        });
      }
      return;
    }
    busyRef.current = true;
    setBusy(true);
    setError(a);
    void enqueue(async () => {
      let failed = false;
      try {
        await api.setSettings({ hotkeys: { [a]: change.value } });
      } catch {
        failed = true;
      }
      try {
        // Saving occurs while the recorder has released global shortcuts. If the same
        // combination is entered again, retry its registration.
        setStatus(await api.setHotkeyRecording(false));
        await readStatus(api.getHotkeyStatus(false), () => {
          if (change.value !== null) setError(a, 'hotkeys.statusFailed');
        });
      } catch {
        if (change.value !== null) setError(a, 'hotkeys.statusFailed');
      }
      if (failed) setError(a, 'hotkeys.saveFailed');
    }).finally(() => {
      busyRef.current = false;
      if (mounted.current) setBusy(false);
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
          const st = status.find(s => s.action === a && s.shortcut === value);
          const registrationError = active || !value ? undefined : st?.error
            ? tr(st.error === 'conflict' ? 'hotkeys.conflict' : st.error === 'unavailable' ? 'hotkeys.unavailable' : 'hotkeys.failed',
              { combo: hotkeyParts(value).join(' + ') })
            : undefined;
          const error = errors[a];
          const message = error ? hotkeyErrorText(error, tr) : registrationError;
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
                  {(registrationError || error === 'hotkeys.statusFailed') && (
                    <button type="button" className="hotkey-retry" disabled={busy}
                      onClick={() => void readStatus(enqueue(() => api.getHotkeyStatus(true)), () => {
                        if (bindingsRef.current[a]) setError(a, 'hotkeys.statusFailed');
                      })}>{tr('common.retry')}</button>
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
