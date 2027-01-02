import { settingsKeys, settingsShortcutLabel } from '../hooks/useSettingsRequests';
import { SETTINGS_SECTIONS, type SettingsSection } from '../screens/settingsModel';
import { useApp } from '../store';
import { IExpand, IGear } from './icons';

const miniButton = 'btn-ghost size-[30px] shrink-0 border border-[var(--line)] p-0';

export function SettingsLink({ section }: { section: SettingsSection }) {
  const { openSettings, tr } = useApp();
  return (
    <button type="button" aria-haspopup="dialog" data-settings-section={section}
      className="tbtn text-[var(--accent)] hover:underline" onClick={() => openSettings(section)}>
      {tr('nav.settings')} · {tr(SETTINGS_SECTIONS[section])}
    </button>
  );
}

export function SettingsButton({ mini = false }: { mini?: boolean }) {
  const { openSettings, tr, update } = useApp();
  const label = tr('nav.settings');
  return (
    <button
      type="button"
      data-settings-button=""
      data-testid={mini ? 'mini-nav-settings' : 'nav-settings'}
      aria-label={label}
      aria-haspopup="dialog"
      aria-keyshortcuts={settingsKeys}
      title={`${label} (${settingsShortcutLabel})`}
      onClick={() => openSettings()}
      className={`relative ${mini ? miniButton : 'btn-ghost size-9 shrink-0 p-0'}`}
    >
      <IGear />
      {update?.hasBadge && (
        <span data-testid="nav-update-badge" aria-label={tr('nav.updateAvailable')}
          className="absolute top-0.5 right-0.5 size-1.5 rounded-full bg-[var(--bad)]" />
      )}
    </button>
  );
}

export function MiniWindowControls({ onExpand }: { onExpand: () => void }) {
  const { tr } = useApp();
  return (
    <div role="group" className="flex shrink-0 items-center gap-[var(--caption-gap)]">
      <SettingsButton mini />
      <button type="button" data-testid="mini-expand" aria-label={tr('tray.expandWindow')}
        title={tr('tray.expandWindow')} onClick={onExpand} className={miniButton}>
        <IExpand />
      </button>
    </div>
  );
}
