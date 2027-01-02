import { useEffect, useEffectEvent, useRef } from 'react';
import { api, IS_MOCK } from '../backend';
import { settingsShortcut } from '../screens/settingsModel';
import { useApp } from '../store';
import { useDialogOpen } from '../ui/dialogPresentation';

const mac = /Mac/.test(navigator.platform);
export const settingsKeys = mac ? 'Meta+,' : 'Control+,';
export const settingsShortcutLabel = mac ? '⌘,' : 'Ctrl+,';

/** Keep the window listeners alive across onboarding and main content changes. */
export function useSettingsRequests() {
  const { view, setView, settings, openSettings } = useApp();
  const tray = view === 'tray';
  const dialogOpen = useDialogOpen();
  const pendingTrayRequest = useRef(false);

  const onKey = useEffectEvent((event: KeyboardEvent) => {
    if (!settingsShortcut(event, mac)) return;
    event.preventDefault();
    if (event.repeat || dialogOpen) return;
    if (tray) {
      if (!IS_MOCK) {
        void api.openMain(true).catch(() => {});
        return;
      }
      setView('main');
    }
    openSettings();
  });
  useEffect(() => {
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  // Coalesce tray requests while a question is open. Never replace a settings draft.
  const onTrayRequest = useEffectEvent(() => {
    if (settings) return;
    if (dialogOpen) pendingTrayRequest.current = true;
    else openSettings();
  });
  useEffect(() => {
    if (!tray) return api.on('tray-open-settings', onTrayRequest);
  }, [tray]);
  useEffect(() => {
    if (dialogOpen || !pendingTrayRequest.current) return;
    pendingTrayRequest.current = false;
    openSettings();
  }, [dialogOpen, openSettings]);
}
