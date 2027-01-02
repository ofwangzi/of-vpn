import { useEffect } from 'react';
import { useApp } from './store';
import { StoreProvider } from './StoreProvider';
import MainWindow from './screens/MainWindow';
import Tray from './screens/Tray';
import Onboarding from './screens/Onboarding';
import { DemoPanel } from './ui/DemoPanel';
import { APP_MODE } from './ui/appMode';
import { ChromeHost } from './ui/fluent';
import { ConfirmHost, Toasts } from './ui/shared';
import { IS_MOCK } from './backend';
import { useSettingsRequests } from './hooks/useSettingsRequests';

function Desk() {
  const { view, mode, ready, loadErr, tr } = useApp();
  useSettingsRequests();
  const dark = mode === 'dark';
  useEffect(() => { if (APP_MODE && view === 'tray') document.body.style.background = 'transparent'; }, [view]);
  if (APP_MODE) {
    if (!ready) return loadErr ? <div className="grid h-screen place-items-center p-8 text-[length:var(--fs-body)] text-[var(--bad)]">{tr('common.backendDisconnected', { err: loadErr })}</div> : null;
    // tray window is transparent: only the card; main window: the frame fills the webview.
    // Toasts 挂在每个视图外层：托盘/引导也要看得见失败反馈（窄版、不带浮层 prompts）
    // ConfirmHost 放进各自的 relative 根节点里：Dialog 用 absolute inset-0，遮罩只盖窗口，不盖整块桌面
    if (view === 'tray') return <div data-dialog-host="" className="relative flex h-screen w-screen items-end justify-center overflow-hidden p-2"><Tray /><Toasts width={328} prompts={false} /><ConfirmHost /></div>;
    return <div className="relative h-screen w-screen overflow-hidden">{view === 'onboard' ? <Onboarding /> : <MainWindow />}<Toasts /><ConfirmHost /></div>;
  }
  return (
    <div className={`relative flex items-center justify-center overflow-hidden ${view === 'tray' ? 'h-screen w-screen p-2 sm:min-h-full sm:h-auto sm:w-auto sm:p-10' : 'min-h-full p-10'}`}
      style={{
        background: view === 'tray'
          // 示意桌面壁纸（Windows 11 风格的柔光色块），让托盘玻璃有东西可折射
          ? (dark ? 'radial-gradient(700px 520px at 18% 18%, #2c4fa8 0%, transparent 62%), radial-gradient(620px 520px at 88% 22%, #6b3a86 0%, transparent 60%), radial-gradient(700px 500px at 70% 98%, #17707a 0%, transparent 62%), #0e1120'
                  : 'radial-gradient(700px 520px at 18% 18%, #a9c2f4 0%, transparent 62%), radial-gradient(620px 520px at 88% 22%, #efc3dc 0%, transparent 60%), radial-gradient(700px 500px at 70% 98%, #b4e6da 0%, transparent 62%), #e6e3ee')
          : 'var(--desk)',
      }}>
      {view === 'main' && <MainWindow />}
      {view === 'tray' && <div data-dialog-host="" className="relative flex h-full max-h-[544px] w-full max-w-[344px] flex-col items-center gap-3 sm:h-auto sm:max-h-none"><Tray /><span className="hidden text-[length:var(--fs-caption)] text-[var(--muted)] sm:inline">{tr('common.trayCardLabel', { theme: dark ? tr('common.themeDark') : tr('common.themeLight') })}</span></div>}
      {view === 'onboard' && <Onboarding />}
      <Toasts width={view === 'tray' ? 328 : 356} prompts={view !== 'tray'} />
      {IS_MOCK && <DemoPanel />}
      <ConfirmHost />
    </div>
  );
}

export default function App() {
  return <StoreProvider><ChromeHost /><Desk /></StoreProvider>;
}
