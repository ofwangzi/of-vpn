import { useRef, type ReactNode } from 'react';
import { useApp } from '../store';
import { DetailPage } from '../ui/DetailPage';
import { Dialog, NavigationRow } from '../ui/kit';
import type { SettingsPanel } from './settingsModel';

/** 地址与行入口共用同一种呈现方式。只有录制快捷键与长按清理需要小对话框。 */
export function Entry({ panel, title, hint, value, children, testid }: {
  panel: SettingsPanel; title: string; hint?: string; value?: string; children: ReactNode; testid?: string;
}) {
  const { settings, openSettings } = useApp();
  const entry = useRef<HTMLButtonElement>(null);
  const modal = panel === 'hotkeys' || panel === 'reset';
  const back = () => { if (settings) openSettings(settings.section); };
  const pageId = `settings-panel-${panel}`;
  return (
    <>
      <NavigationRow ref={entry} title={title} hint={hint} value={value} dialog={modal}
        testid={testid ?? `settings-open-${panel}`} onOpen={() => openSettings(panel)} />
      {settings?.panel === panel && (modal
        ? <Dialog title={title} testid={pageId} onClose={back} width={panel === 'reset' ? 480 : 540}>{children}</Dialog>
        : <DetailPage title={title} testid={pageId} onBack={back} returnFocus={entry}>{children}</DetailPage>)}
    </>
  );
}
