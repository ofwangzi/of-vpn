import { useLayoutEffect, useRef, useState } from 'react';
import { WarmTooltipGroup } from '../components/rb/WarmTooltip/WarmTooltip';
import FadeContent from '../components/rb/FadeContent/FadeContent';
import { useApp, type Page } from '../store';
import { orbStateOf } from '../ui/OfOrb';
import { Glass } from '../ui/Glass';
import { Wordmark } from '../ui/Wordmark';
import { MAP_GLOW } from '../ui/WorldMap';
import { IGear, IHome, ICf, IConns, IGlobe, INodes, IStats } from '../ui/icons';
import { Tip } from '../ui/shared';
import { AddSubDialog } from '../ui/Subs';
import { VersionStatus, WinFrame } from '../ui/Win';
import { IS_MOCK } from '../backend';
import Home from './Home';
import Nodes from './Nodes';
import Connections from './Connections';
import Optimize from './Optimize';
import Logs from './Logs';
import Analysis from './Analysis';
import Isp from './Isp';
import Settings from './Settings';
import Rules from './Rules';
import { NetworkPage } from './TrafficPanels';

const NAV: { id: Page; label: string; tip: string; icon: () => React.ReactElement }[] = [
  { id: 'home', label: '首页', tip: '看连接状态和线路', icon: IHome },
  { id: 'nodes', label: '线路', tip: '换一条线路，或改回自动', icon: INodes },
  { id: 'network', label: '连接与分流', tip: '接管方式、分流规则与固定出口', icon: IGlobe },
  { id: 'connections', label: '应用连接', tip: '查看应用正在发起的网络连接', icon: IConns },
  { id: 'cf', label: '优选', tip: '哪些线路换了 IP，快了多少', icon: ICf },
  { id: 'analysis', label: '分析', tip: '看这台电脑上的用量', icon: IStats },
  { id: 'settings', label: '设置', tip: '订阅、网络、安全与应用偏好', icon: IGear },
];

export default function MainWindow() {
  const { page, setPage, settingsSection, openSettings, mode, conn, test, appVersion, coreVersion, service, uiStyle } = useApp();
  // 玻璃选中项按实际按钮位置对齐（之前按固定 38px 步长，在非首页会错位）
  const navRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const navRef = useRef<HTMLElement | null>(null);
  // 换页时回到顶部（之前沿用上一页的滚动位置，进子页面时标题被卷到窗口按钮底下）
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
  const [pill, setPill] = useState({ y: 0, h: 36 });
  const navPage: Page = page === 'isp' || page === 'rules' ? 'network' : page === 'logs' ? 'settings' : page;
  // 每个按钮外面包着 Tip（自带定位的容器），offsetTop 总是 0，选中块会一直停在「首页」；
  // 改成相对 nav 的实际位置来量
  useLayoutEffect(() => {
    const measure = () => {
      const el = navRefs.current[navPage], nav = navRef.current;
      if (!el || !nav) return;
      const a = el.getBoundingClientRect(), b = nav.getBoundingClientRect();
      setPill({ y: a.top - b.top, h: a.height });
    };
    measure();
    const ro = new ResizeObserver(measure);
    if (navRef.current) ro.observe(navRef.current);
    return () => ro.disconnect();
  }, [navPage, uiStyle]);
  return (
    <WinFrame>
      <div className="flex h-full">
        <aside className="scroll-thin relative flex w-[200px] shrink-0 flex-col overflow-y-auto border-r border-[var(--line)] bg-[var(--sidebar)] px-[16px] pb-[24px]">
          {/* 侧栏顶部一层很淡的光球色，玻璃选中项从它折射 */}
          <div aria-hidden="true" className="pg-anim pointer-events-none absolute inset-0 transition-[background] duration-300"
            style={{ background: `radial-gradient(ellipse 120% 46% at 0% 0%, rgba(${MAP_GLOW[orbStateOf(conn, test)]},${mode === 'dark' ? (uiStyle === 'classic' ? 0.2 : 0.1) : (uiStyle === 'classic' ? 0.22 : 0.12)}), transparent 70%)` }} />
          {/* 标题栏带（32px）：非交互空白必须可拖拽（Fluent 标题栏规范），品牌标志放在带下。
              边界间距用显式 px：root 字号 14px 使 rem 档距落在 3.5px 步长上，不在 4epx 阶上 */}
          <div data-tauri-drag-region className="relative h-[32px] shrink-0" />
          <div className="relative mb-[12px] flex h-[24px] shrink-0 items-center">
            <Wordmark height={23} mode={mode} state={orbStateOf(conn, test)} />
          </div>
          <WarmTooltipGroup delay={280} warmWindow={400} travel={280} lean={0}>
            <nav ref={navRef} className="relative flex flex-col gap-0.5">
              {uiStyle === 'classic' ? (
                <div className="pg-anim pointer-events-none absolute top-[-2px] left-[-2px] transition-transform duration-300 ease-[cubic-bezier(.2,.8,.2,1)]"
                  style={{ transform: `translateY(${pill.y + (pill.h - 36) / 2}px)` }}>
                  <Glass w={180} h={40} r={10} tint="clear"><span /></Glass>
                </div>
              ) : (
                <div className="pg-anim pointer-events-none absolute left-0 right-0 rounded-[4px] bg-[var(--sel)] transition-transform duration-200 ease-[cubic-bezier(.2,.8,.2,1)]"
                  style={{ transform: `translateY(${pill.y}px)`, height: pill.h }} />
              )}
              {NAV.map(n => {
                const on = navPage === n.id;
                return (
                  <Tip key={n.id} content={n.tip}>
                    <button ref={el => { navRefs.current[n.id] = el; }} onClick={() => n.id === 'settings' ? openSettings() : setPage(n.id)} aria-current={on ? 'page' : undefined}
                      className={`flex h-9 w-full items-center gap-2.5 px-2.5 text-left transition-colors duration-150 relative ${uiStyle === 'classic' ? 'rounded-lg text-[13.5px]' : 'rounded-[4px] text-[14px]'} ${on ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]'}`}>
                      <n.icon />
                      <span>{n.label}</span>
                    </button>
                  </Tip>
                );
              })}
            </nav>
          </WarmTooltipGroup>
          <div className="relative mt-auto shrink-0 pt-[16px] text-[11.5px] text-[var(--muted)]">
            <div><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} stacked /></div>
            {IS_MOCK && <div className="mt-0.5 opacity-70">示例数据（mock）</div>}
          </div>
        </aside>
        <main className="relative min-w-0 flex-1 overflow-hidden">
          {/* 顶距让开窗口控制按钮条（32+8）；gutter 按微软规范：<640px 窗 12epx，否则 24epx */}
          <div ref={scrollRef} className="scroll-thin h-full overflow-y-auto px-[12px] pt-[40px] pb-[24px] min-[640px]:px-[24px]">
            <FadeContent key={page === 'settings' ? `settings-${settingsSection}` : page} trigger="mount" effect="fade" blur={4} duration={0.22} ease="power2.out" delay={0} once>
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
            </FadeContent>
          </div>
        </main>
      </div>
      <AddSubDialog />
    </WinFrame>
  );
}
