import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { DictKey } from '../i18n';
import { useApp } from '../store';
import { Section } from '../ui/kit';
import {
  findHotkeyConflict, HOTKEY_ACTIONS, hotkeyErrorText, hotkeyParts, modifiersOf, recordHotkey,
  type HotkeyAction, type HotkeyPanelError,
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

function Keys({ combo }: { combo: string }) {
  return (
    <span className="flex flex-wrap items-center justify-center gap-1">
      {hotkeyParts(combo).map((p, i) => <kbd key={i} className="hotkey-key">{p}</kbd>)}
    </span>
  );
}

export function HotkeysPanel() {
  const { tr, hotkeyRecording } = useApp();
  const { bindings, recording, isRecording, busy, status, failedAction, mountPanel, retry } = hotkeyRecording;
  const bindingsRef = useRef(bindings);
  const [held, setHeld] = useState<string[]>([]);
  const [errors, setErrors] = useState<Partial<Record<HotkeyAction, HotkeyPanelError>>>({});
  const setError = (a: HotkeyAction, message?: HotkeyPanelError) => {
    setErrors(prev => ({ ...prev, [a]: message }));
  };

  useEffect(mountPanel, [mountPanel]);

  const begin = (a: HotkeyAction) => {
    setHeld([]);
    setError(a);
    hotkeyRecording.begin(a, () => setError(a, 'hotkeys.saveFailed'));
  };

  const finish = (a: HotkeyAction, change?: { value: string | null }) => {
    setHeld([]);
    setError(a);
    hotkeyRecording.finish(a, change, () => setError(a, 'hotkeys.saveFailed'));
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
      if (!isRecording(a)) return;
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
    const cancel = () => { if (isRecording(a)) finishRef.current(a); };
    window.addEventListener('keydown', onDown, true);
    window.addEventListener('keyup', onUp, true);
    window.addEventListener('blur', cancel);
    return () => {
      window.removeEventListener('keydown', onDown, true);
      window.removeEventListener('keyup', onUp, true);
      window.removeEventListener('blur', cancel);
    };
  }, [recording, isRecording]);

  return (
    <Section title={tr('hotkeys.title')} hint={tr('hotkeys.hint')}>
      <div data-testid="hotkeys-panel">
        {HOTKEY_ACTIONS.map(a => {
          const value = bindings[a] ?? null;
          const active = recording === a;
          const label = tr(LABELS[a]);
          const st = status.find(s => s.action === a && s.shortcut === value);
          const failed = failedAction === a;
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
                  onBlur={() => { if (isRecording(a)) finish(a); }}>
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
