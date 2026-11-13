import { StoreProvider, useApp } from './store';
import MainWindow from './screens/MainWindow';
import Tray from './screens/Tray';
import Onboarding from './screens/Onboarding';
import { DemoPanel } from './ui/DemoPanel';

function Desk() {
  const { view, mode } = useApp();
  const dark = mode === 'dark';
  return (
    <div className="relative flex min-h-full items-center justify-center overflow-hidden p-10"
      style={{
        background: view === 'tray'
          // 示意桌面壁纸（Windows 11 风格的柔光色块），让托盘玻璃有东西可折射
          ? (dark ? 'radial-gradient(700px 520px at 18% 18%, #2c4fa8 0%, transparent 62%), radial-gradient(620px 520px at 88% 22%, #6b3a86 0%, transparent 60%), radial-gradient(700px 500px at 70% 98%, #17707a 0%, transparent 62%), #0e1120'
                  : 'radial-gradient(700px 520px at 18% 18%, #a9c2f4 0%, transparent 62%), radial-gradient(620px 520px at 88% 22%, #efc3dc 0%, transparent 60%), radial-gradient(700px 500px at 70% 98%, #b4e6da 0%, transparent 62%), #e6e3ee')
          : 'var(--desk)',
      }}>
      {view === 'main' && <MainWindow />}
      {view === 'tray' && <div className="flex flex-col items-center gap-3"><Tray /><span className="text-[12px] text-[var(--muted)]">托盘卡片 · {dark ? '深色' : '浅色'}</span></div>}
      {view === 'onboard' && <Onboarding />}
      <DemoPanel />
    </div>
  );
}

export default function App() {
  return <StoreProvider><Desk /></StoreProvider>;
}
