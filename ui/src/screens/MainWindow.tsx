import { lazy, Suspense, useLayoutEffect, useRef, useState } from 'react';
import PageFade from '../ui/PageFade';
import ErrorBoundary from '../ui/ErrorBoundary';
import { useApp, type Page } from '../store';
import { orbStateOf } from '../ui/orbState';
import { Wordmark } from '../ui/Wordmark';
import { MAP_GLOW } from '../ui/worldMapColors';
import { IGear, IHome, ICf, IGlobe, INodes, IStats } from '../ui/icons';
import { AddSubDialog } from '../ui/Subs';
import { VersionStatus, WinFrame } from '../ui/Win';
import { IS_MOCK } from '../backend';
import Home from './Home';

const Nodes = lazy(() => import('./Nodes'));
const Connections = lazy(() => import('./Connections'));
const Optimize = lazy(() => import('./Optimize'));
const Logs = lazy(() => import('./Logs'));
const Analysis = lazy(() => import('./Analysis'));
const Isp = lazy(() => import('./Isp'));
const Settings = lazy(() => import('./Settings'));
const Rules = lazy(() => import('./Rules'));
const NetworkPage = lazy(() => import('./TrafficPanels').then(m => ({ default: m.NetworkPage })));

const NAV_TOP: { id: Page; label: string; icon: () => React.ReactElement }[] = [
  { id: 'home', label: '首页', icon: IHome },
  { id: 'nodes', label: '线路', icon: INodes },
  { id: 'network', label: '分流', icon: IGlobe },
  { id: 'cf', label: '优选', icon: ICf },
  { id: 'analysis', label: '分析', icon: IStats },
];
const NAV_BOTTOM: { id: Page; label: string; icon: () => React.ReactElement }[] = [
  { id: 'settings', label: '设置', icon: IGear },
];

export default function MainWindow() {
  const { page, setPage, settingsSection, openSettings, mode, conn, test, appVersion, coreVersion, service, uiStyle, update } = useApp();
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const settingsScroll = useRef<Record<string, number>>({});
  useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTop = page === 'settings' ? settingsScroll.current[settingsSection] ?? 0 : 0;
    const remember = () => { if (page === 'settings') settingsScroll.current[settingsSection] = el.scrollTop; };
    el.addEventListener('scroll', remember);
    return () => el.removeEventListener('scroll', remember);
  }, [page, settingsSection]);

  const navPage: Page = page === 'isp' || page === 'rules' || page === 'connections' ? 'network' : page === 'logs' ? 'settings' : page;
  const asideRef = useRef<HTMLElement | null>(null);
  const navItemRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const lastY = useRef<number | null>(null);
  const [hl, setHl] = useState({ y: 0, far: true, seq: 0 });

  useLayoutEffect(() => {
    const aside = asideRef.current;
    if (!aside) return;
    const measure = (animate: boolean) => {
      const item = navItemRefs.current[navPage];
      if (!item) return;
      const y = Math.round(item.getBoundingClientRect().top - aside.getBoundingClientRect().top);
      const prev = lastY.current;
      lastY.current = y;
      if (!animate) { setHl(h => (h.y === y ? h : { ...h, y })); return; }
      const far = prev === null || Math.abs(y - prev) > 200;
      setHl(h => (h.y === y && h.far === far ? h : { y, far, seq: far ? h.seq + 1 : h.seq }));
    };
    measure(true);
    const ro = new ResizeObserver(() => measure(false));
    ro.observe(aside);
    return () => ro.disconnect();
  }, [navPage, uiStyle]);

  const renderItem = (n: { id: Page; label: string; icon: () => React.ReactElement }) => {
    const on = navPage === n.id;
    const showBadge = n.id === 'settings' && Boolean(update?.hasBadge);
    return (
      <button key={n.id} ref={el => { navItemRefs.current[n.id] = el; }}
        onClick={() => n.id === 'settings' ? openSettings() : setPage(n.id)} aria-current={on ? 'page' : undefined}
        className={`relative flex h-[36px] w-full cursor-pointer items-center gap-[var(--sp-2)] rounded-[var(--r-ctrl)] px-[var(--sp-3)] text-left text-[length:var(--fs-body)] transition-colors duration-150 ${
          on ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]'}`}>
        <span className={on ? 'text-[var(--accent)]' : ''}><n.icon /></span>
        <span>{n.label}</span>
        {showBadge && <span aria-label="有可用更新" data-testid="nav-update-badge" className="ml-auto h-2 w-2 shrink-0 rounded-full bg-[var(--bad)]" />}
      </button>
    );
  };

  return (
    <WinFrame>
      <div className="flex h-full">
        <aside ref={asideRef} className="scroll-thin relative flex w-[200px] shrink-0 flex-col overflow-y-auto border-r border-[var(--line)] bg-[var(--sidebar)] px-[var(--sp-3)] pb-[var(--sp-6)]">
          <div aria-hidden="true" className="pg-anim pointer-events-none absolute inset-0 transition-[background] duration-300"
            style={{ background: `radial-gradient(ellipse 120% 42% at 0% 0%, rgba(${MAP_GLOW[orbStateOf(conn, test)]},${mode === 'dark' ? (uiStyle === 'win11' ? 0.08 : 0.14) : (uiStyle === 'win11' ? 0.08 : 0.16)}), transparent 68%)` }} />
          <div data-tauri-drag-region className="relative h-[32px] shrink-0" />
          <div className="relative mb-[var(--sp-4)] flex h-[24px] shrink-0 items-center px-[var(--sp-1)]">
            <Wordmark height={22} mode={mode} state={orbStateOf(conn, test)} />
          </div>
          <span key={hl.seq} aria-hidden="true" data-testid="nav-highlight"
            className={`nav-indicator pointer-events-none absolute top-0 right-[var(--sp-3)] left-[var(--sp-3)] h-[36px] ${hl.far ? 'nav-hl' : ''}`}
            style={{ transform: `translateY(${hl.y}px)`, transition: hl.far ? 'none' : 'transform var(--dur-move) var(--ease-move)' }} />
          <nav className="relative flex flex-col gap-[2px]">
            {NAV_TOP.map(renderItem)}
          </nav>
          <div className="relative mt-auto shrink-0 pt-[var(--sp-4)]">
            <nav className="flex flex-col gap-[2px] border-t border-[var(--line)] pt-[var(--sp-3)]">
              {NAV_BOTTOM.map(renderItem)}
            </nav>
            <div className="mt-[var(--sp-3)] px-[var(--sp-2)] text-[length:var(--fs-caption)] text-[var(--muted)]">
              <VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} stacked />
              {IS_MOCK && <div className="mt-0.5 opacity-65">示例数据（mock）</div>}
            </div>
          </div>
        </aside>
        <main className="relative min-w-0 flex-1 overflow-hidden">
          <div ref={scrollRef} className="scroll-thin h-full overflow-y-auto px-[var(--sp-4)] pt-[40px] pb-[var(--sp-6)] min-[640px]:px-[var(--sp-6)]">
            <ErrorBoundary className="min-h-full">
              <Suspense fallback={<div className="py-12 text-center text-[length:var(--fs-footnote)] text-[var(--muted)]">加载中…</div>}>
                <PageFade key={page === 'settings' ? `settings-${settingsSection}` : page}>
                  {page === 'home' && <Home />}
                  {page === 'nodes' && <Nodes />}
                  {page === 'network' && <NetworkPage />}
                  {page === 'connections' && <Connections />}
                  {page === 'cf' && <Optimize />}
                  {page === 'logs' && <Logs />}
                  {page === 'analysis' && <Analysis />}
                  {page === 'isp' && <Isp />}
                  {page === 'settings' && <Settings />}
                  {page === 'rules' && <Rules />}
                </PageFade>
              </Suspense>
            </ErrorBoundary>
          </div>
        </main>
      </div>
      <AddSubDialog />
    </WinFrame>
  );
}
