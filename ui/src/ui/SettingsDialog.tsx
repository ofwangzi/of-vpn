import { lazy, Suspense } from 'react';
import { useApp } from '../store';
import ErrorBoundary from './ErrorBoundary';
import { Dialog } from './kit';

const Settings = lazy(() => import('../screens/Settings'));

/** One host for the main window, including first run. The tray never renders Settings locally. */
export function SettingsDialog() {
  const { settings, closeSettings, tr } = useApp();

  if (!settings) return null;
  return (
    <Dialog title={tr('settings.title')} testid="settings-dialog" onClose={closeSettings}
      fallbackFocus={() => document.querySelector<HTMLElement>('[data-settings-button], [data-detail-scroll] button:not(:disabled)')}
      width={864} layout="split">
      <ErrorBoundary className="h-full min-h-0">
        <Suspense fallback={<p role="status" className="p-5 text-sm text-[var(--muted)]">{tr('common.loading')}</p>}>
          <Settings location={settings} />
        </Suspense>
      </ErrorBoundary>
    </Dialog>
  );
}
