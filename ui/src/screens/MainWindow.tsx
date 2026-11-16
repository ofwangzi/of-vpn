import { useLayoutEffect, useRef, useState } from 'react';
import { WarmTooltipGroup } from '../components/rb/WarmTooltip/WarmTooltip';
import FadeContent from '../components/rb/FadeContent/FadeContent';
import { useApp, type Page } from '../store';
import { orbStateOf } from '../ui/OfOrb';
import { Glass } from '../ui/Glass';
import { Wordmark } from '../ui/Wordmark';
import { MAP_GLOW } from '../ui/WorldMap';
import { IGear, IHome, ICf, IConns, ILogs, INodes, IStats } from '../ui/icons';
import { Tip, Toasts } from '../ui/shared';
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

const NAV: { id: Page; label: string; tip: string; icon: () => React.ReactElement }[] = [
  { id: 'home', label: '首页', tip: '看连接状态和线路', icon: IHome },
  { id: 'nodes', label: '线路', tip: '换一条线路，或改回自动', icon: INodes },
  { id: 'connections', label: '连接', tip: '看这台电脑正在走的每一条连接', icon: IConns },
  { id: 'cf', label: '优选', tip: '哪些线路换了 IP，快了多少', icon: ICf },
  { id: 'logs', label: '日志', tip: '后台服务和内核的运行记录', icon: ILogs },
  { id: 'analysis', label: '分析', tip: '看这台电脑上的用量', icon: IStats },
  { id: 'settings', label: '设置', tip: '订阅、外观，以及高级功能', icon: IGear },
];

export default function MainWindow() {
  const { page, setPage, mode, conn, test, appVersion, coreVersion, service, uiStyle } = useApp();
  // 玻璃选中项按实际按钮位置对齐（之前按固定 38px 步长，在非首页会错位）
  const navRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const navRef = useRef<HTMLElement | null>(null);
  // 换页时回到顶部（之前沿用上一页的滚动位置，进子页面时标题被卷到窗口按钮底下）
  const scrollRef = useRef<HTMLDivElement | null>(null);
  useLayoutEffect(() => { scrollRef.current?.scrollTo({ top: 0 }); }, [page]);
  const [pill, setPill] = useState({ y: 0, h: 36 });
  // 设置的子页面（固定出口、分流规则），侧栏仍选中「设置」
  const navPage: Page = page === 'isp' || page === 'rules' ? 'settings' : page;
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
        <aside className="relative flex w-[200px] shrink-0 flex-col border-r border-[var(--line)] bg-[var(--sidebar)] px-3 pt-5 pb-4">
          {/* 侧栏顶部一层很淡的光球色，玻璃选中项从它折射 */}
          <div aria-hidden="true" className="pg-anim pointer-events-none absolute inset-0 transition-[background] duration-300"
            style={{ background: `radial-gradient(ellipse 120% 46% at 0% 0%, rgba(${MAP_GLOW[orbStateOf(conn, test)]},${mode === 'dark' ? (uiStyle === 'classic' ? 0.2 : 0.1) : (uiStyle === 'classic' ? 0.22 : 0.12)}), transparent 70%)` }} />
          <div className="relative mb-5 flex h-[22px] items-center px-2.5">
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
                    <button ref={el => { navRefs.current[n.id] = el; }} onClick={() => setPage(n.id)} aria-current={on ? 'page' : undefined}
                      className={`flex h-9 w-full items-center gap-2.5 px-2.5 text-left transition-colors duration-150 relative ${uiStyle === 'classic' ? 'rounded-lg text-[13.5px]' : 'rounded-[4px] text-[14px]'} ${on ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]'}`}>
                      <n.icon />
                      <span>{n.label}</span>
                    </button>
                  </Tip>
                );
              })}
            </nav>
          </WarmTooltipGroup>
          <div className="relative mt-auto px-2 text-[11.5px] text-[var(--muted)]">
            <div><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} stacked /></div>
            {IS_MOCK && <div className="mt-0.5 opacity-70">示例数据（mock）</div>}
          </div>
        </aside>
        <main className="relative min-w-0 flex-1 overflow-hidden">
          <div ref={scrollRef} className="scroll-thin h-full overflow-y-auto px-7 pt-6 pb-6">
            <FadeContent key={page} trigger="mount" effect="fade" blur={4} duration={0.22} ease="power2.out" delay={0} once>
              {page === 'home' && <Home />}
              {page === 'nodes' && <Nodes />}
              {page === 'connections' && <Connections />}
              {page === 'cf' && <Optimize />}
              {page === 'logs' && <Logs />}
              {page === 'analysis' && <Analysis />}
              {page === 'isp' && <Isp />}
              {page === 'settings' && <Settings />}
              {page === 'rules' && <Rules />}
            </FadeContent>
          </div>
          <Toasts />
        </main>
      </div>
      <AddSubDialog />
    </WinFrame>
  );
}
