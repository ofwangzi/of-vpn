import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from 'react';
import PageFade from '../ui/PageFade';
import ErrorBoundary from '../ui/ErrorBoundary';
import OverlayScrollArea from '../ui/OverlayScrollArea';
import { type DictKey } from '../i18n';
import { useApp, type Page } from '../store';
import { orbStateOf } from '../ui/orbState';
import { Wordmark } from '../ui/Wordmark';
import { MAP_GLOW } from '../ui/worldMapColors';
import { useLiquidButtonPhysics } from '../ui/gl/LiquidButtonBridge';
import { GlassCard } from '../components/liquid-glass/glass-card';
import { LiquidNavIndicator } from '../ui/gl/LiquidNavIndicator';
import { IGear, IHome, ICf, IGlobe, INodes, IStats, IExpand } from '../ui/icons';
import { AddSubDialog } from '../ui/Subs';
import { PendingReloadBanner } from '../ui/shared';
import { DetailHost } from '../ui/DetailPage';
import { Dialog } from '../ui/kit';
import { VersionStatus, WinFrame } from '../ui/Win';
import { api, IS_MOCK } from '../backend';
import { DEFAULT_EXPANDED_SIZE, sidebarWidthForTier, useViewportTier, ViewportProvider } from '../hooks/useViewportTier';
import Home from './Home';

const Nodes = lazy(() => import('./Nodes'));
const Connections = lazy(() => import('./Connections'));
const Optimize = lazy(() => import('./Optimize'));
const Analysis = lazy(() => import('./Analysis'));
const Settings = lazy(() => import('./Settings'));
const Rules = lazy(() => import('./Rules'));
const NetworkPage = lazy(() => import('./TrafficPanels').then(m => ({ default: m.NetworkPage })));

type NavGroupId = 'connect' | 'network' | 'system';

interface NavItemDef {
  id: Page;
  key: DictKey;
  group: NavGroupId;
  icon: () => React.ReactElement;
}

const NAV_GROUPS: { id: Exclude<NavGroupId, 'system'>; labelKey: DictKey; items: NavItemDef[] }[] = [
  {
    id: 'connect',
    labelKey: 'nav.groupConnect',
    items: [
      { id: 'home', key: 'nav.home', group: 'connect', icon: IHome },
      { id: 'nodes', key: 'nav.nodes', group: 'connect', icon: INodes },
    ],
  },
  {
    id: 'network',
    labelKey: 'nav.groupNetwork',
    items: [
      { id: 'network', key: 'nav.network', group: 'network', icon: IGlobe },
      { id: 'cf', key: 'nav.cf', group: 'network', icon: ICf },
      { id: 'analysis', key: 'nav.analysis', group: 'network', icon: IStats },
    ],
  },
];

const NAV_BOTTOM: NavItemDef[] = [
  { id: 'settings', key: 'nav.settings', group: 'system', icon: IGear },
];

const PAGE_LABELS = new Map(NAV_GROUPS.flatMap(group => group.items.map(item => [item.id, item.key] as const)));

const MINI_NAV: NavItemDef[] = [
  { id: 'home', key: 'nav.home', group: 'connect', icon: IHome },
  { id: 'nodes', key: 'nav.nodes', group: 'connect', icon: INodes },
  { id: 'network', key: 'nav.network', group: 'network', icon: IGlobe },
  { id: 'settings', key: 'nav.settings', group: 'system', icon: IGear },
];

function groupOfPage(p: Page): NavGroupId {
  if (p === 'home' || p === 'nodes') return 'connect';
  if (p === 'settings' || p === 'logs') return 'system';
  return 'network';
}

/** Apple 物理橡皮筋阻尼：拖至当前分组边界外时柔和递减，禁止越界跨组。 */
function rubberband(overshoot: number, dim = 42, c = 0.42): number {
  return (overshoot * dim * c) / (dim + c * Math.abs(overshoot));
}

export default function MainWindow() {
  const { page, setPage, settings, closeSettings, mode, conn, test, appVersion, coreVersion, service, uiStyle, win11, visible, reducedTransparency, update, tr } = useApp();
  const frameRef = useRef<HTMLDivElement | null>(null);
  const tier = useViewportTier(frameRef);
  const expandWindow = () => {
    api.resizeWindow(DEFAULT_EXPANDED_SIZE.width, DEFAULT_EXPANDED_SIZE.height)
      .catch(() => api.toggleMaximize().catch(() => {}));
  };
  const scrollRef = useRef<HTMLDivElement | null>(null);
  useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTop = 0;
  }, [page]);

  const apple = !win11;
  const itemH = 38;
  const navPage: Page = page === 'rules' || page === 'connections' ? 'network' : page;

  const asideRef = useRef<HTMLElement | null>(null);
  const navItemRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const prevGroupRef = useRef<NavGroupId | null>(null);
  const prevPageRef = useRef<Page | null>(null);
  const prevYRef = useRef<number | null>(null);
  const lensTimer = useRef<number | null>(null);
  const ghostTimer = useRef<number | null>(null);
  const suppressClickRef = useRef(false);

  const [hl, setHl] = useState({ y: 0, crossGroup: false, seq: 0, ready: false });
  const [ghost, setGhost] = useState<{ y: number; seq: number } | null>(null);
  const [lensActive, setLensActive] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [dragY, setDragY] = useState<number | null>(null);
  const [dragHoverId, setDragHoverId] = useState<Page | null>(null);

  const dragSessionRef = useRef<{
    pointerId: number;
    startClientY: number;
    baseY: number;
    minY: number;
    maxY: number;
    items: { id: Page; y: number }[];
    moved: boolean;
    hoverId: Page;
    originId: Page;
  } | null>(null);

  const os = orbStateOf(conn, test);
  // Apple 风格下正常连接环境光使用柔雾海蓝，深色下大幅收敛维持中性石墨沉静感
  const glowRgb = apple && os === 'on' ? '59,130,196' : MAP_GLOW[os];

  // 全站按钮双轴异相位果冻弹簧与指针追光（仅在 Apple 风格且非降透明时按需激活，静止 0 fps）
  useLiquidButtonPhysics(apple && visible && !reducedTransparency);

  useEffect(() => () => {
    if (lensTimer.current) window.clearTimeout(lensTimer.current);
    if (ghostTimer.current) window.clearTimeout(ghostTimer.current);
  }, []);

  const flashLens = (ms = 280) => {
    if (!apple || reducedTransparency) return;
    setLensActive(true);
    if (lensTimer.current) window.clearTimeout(lensTimer.current);
    lensTimer.current = window.setTimeout(() => setLensActive(false), ms);
  };

  // 测量当前选中导航项位置：同组非线性滑动，跨组渐隐渐显（绝不跨越分组标题飞跃）
  useLayoutEffect(() => {
    const aside = asideRef.current;
    if (!aside) {
      prevGroupRef.current = null;
      prevPageRef.current = null;
      prevYRef.current = null;
      setGhost(null);
      setHl(h => (h.ready ? { ...h, ready: false } : h));
      return;
    }
    const measure = (animate: boolean) => {
      const item = navItemRefs.current[navPage];
      if (!item) return;
      const y = Math.round(item.getBoundingClientRect().top - aside.getBoundingClientRect().top);
      const nextGroup = groupOfPage(navPage);
      const prevGroup = prevGroupRef.current;
      const prevPage = prevPageRef.current;
      const oldY = prevYRef.current;

      if (!animate) {
        prevYRef.current = y;
        setHl(h => (h.y === y && h.ready ? h : { ...h, y, ready: true }));
        return;
      }

      prevGroupRef.current = nextGroup;
      prevPageRef.current = navPage;
      prevYRef.current = y;

      if (prevGroup === null) {
        setHl({ y, crossGroup: false, seq: 0, ready: true });
        return;
      }

      const isCross = prevGroup !== nextGroup;
      if (prevPage !== navPage) {
        if (!isCross) {
          // 同组切换：闪现清透液态玻璃透镜并做非线性弹簧滑行
          setGhost(null);
          flashLens(260);
        } else {
          // 跨组切换：旧位置渲染退场残影渐隐，新位置同步非线性渐显，绝不硬切闪跳
          if (lensTimer.current) window.clearTimeout(lensTimer.current);
          setLensActive(false);
          if (oldY !== null && oldY !== y) {
            setGhost({ y: oldY, seq: Date.now() });
            if (ghostTimer.current) window.clearTimeout(ghostTimer.current);
            ghostTimer.current = window.setTimeout(() => setGhost(null), 250);
          }
        }
      }
      setHl(h => ({ y, crossGroup: isCross, seq: isCross ? h.seq + 1 : h.seq, ready: true }));
    };
    measure(true);
    const ro = new ResizeObserver(() => measure(false));
    ro.observe(aside);
    return () => ro.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [navPage, uiStyle, tier]);

  // 组内液态玻璃指针拖动全局监听（严格限组内拖动，边界非线性橡皮筋阻尼）
  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      const s = dragSessionRef.current;
      if (!s || e.pointerId !== s.pointerId) return;
      const dy = e.clientY - s.startClientY;
      if (!s.moved && Math.abs(dy) >= 4) {
        s.moved = true;
        setDragging(true);
      }
      if (!s.moved) return;

      const rawY = s.baseY + dy;
      let clampedY = rawY;
      if (rawY < s.minY) clampedY = s.minY - rubberband(s.minY - rawY);
      else if (rawY > s.maxY) clampedY = s.maxY + rubberband(rawY - s.maxY);

      setDragY(clampedY);

      // 计算同组内距当前滑块中心最近的导航项
      let nearest = s.items[0];
      let bestDist = Infinity;
      for (const it of s.items) {
        const d = Math.abs(it.y - clampedY);
        if (d < bestDist) {
          bestDist = d;
          nearest = it;
        }
      }
      if (nearest && nearest.id !== s.hoverId) {
        s.hoverId = nearest.id;
        setDragHoverId(nearest.id);
      }
    };

    const finishDrag = (commit: boolean) => {
      const s = dragSessionRef.current;
      if (!s) return;
      dragSessionRef.current = null;
      const { moved, hoverId, originId } = s;
      setDragging(false);
      setDragY(null);
      setDragHoverId(null);

      if (moved) {
        suppressClickRef.current = true;
        window.setTimeout(() => { suppressClickRef.current = false; }, 80);
        if (commit && hoverId !== originId) {
          setPage(hoverId);
        }
        flashLens(180);
      } else {
        // 未产生拖动（原地轻按松手）立即收起液态透镜，绝不滞留
        if (lensTimer.current) window.clearTimeout(lensTimer.current);
        setLensActive(false);
      }
    };

    const onUp = (e: PointerEvent) => {
      if (dragSessionRef.current?.pointerId === e.pointerId) finishDrag(true);
    };
    const onCancel = (e: PointerEvent) => {
      if (dragSessionRef.current?.pointerId === e.pointerId) finishDrag(false);
    };
    const onBlur = () => finishDrag(false);

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onCancel);
    window.addEventListener('blur', onBlur);
    return () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onCancel);
      window.removeEventListener('blur', onBlur);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apple, reducedTransparency]);

  const handleNavPointerDown = (n: NavItemDef, e: React.PointerEvent<HTMLButtonElement>) => {
    if (!apple || e.button !== 0) return;
    const isActive = navPage === n.id;
    if (!isActive) return;

    const aside = asideRef.current;
    if (!aside) return;
    const asideTop = aside.getBoundingClientRect().top;
    const groupDef = NAV_GROUPS.find(g => g.id === n.group);
    const groupItems = groupDef ? groupDef.items : NAV_BOTTOM;

    const items: { id: Page; y: number }[] = [];
    for (const it of groupItems) {
      const el = navItemRefs.current[it.id];
      if (el) items.push({ id: it.id, y: Math.round(el.getBoundingClientRect().top - asideTop) });
    }
    if (!items.length) return;

    const ys = items.map(it => it.y);
    if (lensTimer.current) window.clearTimeout(lensTimer.current);
    if (!reducedTransparency) setLensActive(true);
    dragSessionRef.current = {
      pointerId: e.pointerId,
      startClientY: e.clientY,
      baseY: hl.y,
      minY: Math.min(...ys),
      maxY: Math.max(...ys),
      items,
      moved: false,
      hoverId: n.id,
      originId: n.id,
    };
  };

  const renderItem = (n: NavItemDef) => {
    const activeTarget = dragging && dragHoverId ? dragHoverId : navPage;
    const on = activeTarget === n.id;
    const showBadge = n.id === 'settings' && Boolean(update?.hasBadge);
    return (
      <button
        key={n.id}
        ref={el => { navItemRefs.current[n.id] = el; }}
        data-testid={`nav-${n.id}`}
        data-nav-group={n.group}
        aria-haspopup={n.id === 'settings' ? 'dialog' : undefined}
        onPointerDown={e => handleNavPointerDown(n, e)}
        onClick={() => {
          if (suppressClickRef.current) return;
          setPage(n.id);
        }}
        aria-current={navPage === n.id ? 'page' : undefined}
        style={{ height: itemH }}
        className={`relative z-[2] flex w-full cursor-pointer items-center gap-[var(--sp-2)] rounded-[var(--r-ctrl)] px-[var(--sp-3)] text-left text-[length:var(--fs-body)] transition-colors duration-150 select-none ${
          on ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]'
        }`}
      >
        <span className={on ? 'text-[var(--accent)]' : ''}><n.icon /></span>
        <span>{tr(n.key)}</span>
        {showBadge && <span aria-label={tr('nav.updateAvailable')} data-testid="nav-update-badge" className="ml-auto h-2 w-2 shrink-0 rounded-full bg-[var(--bad)]" />}
      </button>
    );
  };

  const activeY = dragY !== null ? dragY : hl.y;
  const railItems = NAV_GROUPS.flatMap(g => g.items);
  const miniNavActive: Page = navPage === 'home' || navPage === 'nodes' || navPage === 'settings' ? navPage : 'network';


  return (
    <ViewportProvider tier={tier} expandWindow={expandWindow}>
      <WinFrame dragLeft={sidebarWidthForTier(tier)}>
        <div ref={frameRef} data-viewport-tier={tier} className="relative flex h-full min-w-0">
          {/* Apple 风格底层柔和状态环境光：深色下大幅收敛，保持中性石墨沉静不泛脏 */}
          {apple && !reducedTransparency && (
            <div aria-hidden="true" className="pointer-events-none absolute inset-0 z-0 overflow-hidden">
              <div className="absolute -top-[110px] -left-[70px] h-[380px] w-[440px] rounded-full blur-[72px] transition-[background] duration-[600ms]"
                style={{ background: `rgba(${glowRgb}, ${mode === 'dark' ? 0.085 : 0.14})` }} />
              <div className="absolute -top-[80px] right-[60px] h-[320px] w-[380px] rounded-full blur-[76px] transition-[background] duration-[600ms]"
                style={{ background: `rgba(${glowRgb}, ${mode === 'dark' ? 0.045 : 0.08})` }} />
            </div>
          )}

          {/* 宽屏左侧栏（≥1040px）：212px 磨砂侧栏 */}
          {tier === 'wide' && (
            <div className={apple ? 'relative z-[12] flex w-[212px] shrink-0 py-[8px] pl-[8px]' : 'relative z-[10] flex w-[212px] shrink-0'}>
              <aside
                ref={asideRef}
                className={apple
                  ? 'relative flex w-full flex-1 flex-col overflow-visible rounded-[var(--r-sidebar)]'
                  : 'relative flex w-full flex-1 flex-col overflow-hidden border-r border-[var(--line)] bg-[var(--sidebar)]'}
              >
                {apple && !reducedTransparency && (
                  <GlassCard
                    aria-hidden="true"
                    tint={0.78}
                    blur={5}
                    className="apple-sidebar-depth pointer-events-none absolute inset-0 z-0 rounded-[16px]"
                  />
                )}
                {apple && reducedTransparency && (
                  <div aria-hidden="true" className="apple-sidebar-glass pointer-events-none absolute inset-0 z-0 rounded-[var(--r-sidebar)]" />
                )}
                {!apple && (
                  <div aria-hidden="true" className="pg-anim pointer-events-none absolute inset-0 transition-[background] duration-300"
                    style={{ background: `radial-gradient(ellipse 120% 38% at 0% 0%, rgba(${glowRgb},${mode === 'dark' ? 0.05 : 0.06}), transparent 65%)` }} />
                )}

                <div className={apple
                  ? 'scroll-thin relative z-[2] flex h-full flex-col overflow-x-hidden overflow-y-auto rounded-[var(--r-sidebar)] px-[12px] pb-[16px]'
                  : 'scroll-thin relative z-[2] flex h-full flex-col overflow-x-hidden overflow-y-auto pt-[8px] pr-[11px] pb-[24px] pl-[20px]'}>
                  <div data-tauri-drag-region className="relative h-[20px] shrink-0" />
                  <div className="relative mb-0 flex h-[24px] shrink-0 items-center px-[var(--sp-1)]">
                    <Wordmark height={22} mode={mode} state={os} />
                  </div>

                  {/* 跨组切换旧位置渐隐残影（与新位置并行溶隐，消除闪跳） */}
                  {apple && ghost && (
                    <span
                      key={`ghost-${ghost.seq}`}
                      aria-hidden="true"
                      className="nav-indicator-ghost pointer-events-none absolute top-0 right-[12px] left-[12px]"
                      style={{ height: itemH, transform: `translate3d(0, ${ghost.y}px, 0)` }}
                    />
                  )}

                  {/* 导航活动指示器：Apple 风格采用共享 WebGL2 透镜 + 闭式弹簧，Win11 保留左侧 3px Fluent 指示条 */}
                  {hl.ready && (
                    <LiquidNavIndicator
                      enabled={apple && !reducedTransparency}
                      targetY={activeY}
                      height={itemH}
                      dragging={dragging}
                      lensActive={lensActive}
                      crossGroup={hl.crossGroup}
                      seq={hl.seq}
                    />
                  )}

                  <nav aria-label={tr('nav.mainNavLabel')} className="relative mt-[38px] flex flex-col">
                    {NAV_GROUPS.map((grp, gi) => (
                      <div key={grp.id} className={gi > 0 ? 'mt-[14px]' : ''}>
                        <div className="px-[10px] pb-[4px] text-[length:var(--fs-micro)] font-semibold tracking-[0.03em] text-[var(--faint)] select-none">
                          {tr(grp.labelKey)}
                        </div>
                        <div className="flex flex-col gap-[4px]">
                          {grp.items.map(renderItem)}
                        </div>
                      </div>
                    ))}
                  </nav>

                  <div className="relative mt-auto shrink-0 pt-[var(--sp-4)]">
                    <nav className="flex flex-col gap-[2px] border-t border-[var(--line)] pt-[var(--sp-3)]">
                      {NAV_BOTTOM.map(renderItem)}
                    </nav>
                    <div className="mt-[var(--sp-3)] px-[var(--sp-2)] text-[length:var(--fs-caption)] text-[var(--muted)]">
                      <VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} stacked />
                      {IS_MOCK && <div className="mt-0.5 text-[var(--muted)]">{tr('common.previewMode')}</div>}
                    </div>
                  </div>
                </div>
              </aside>
            </div>
          )}

          {/* 标准窗口窄图标导航栏（680–1039px）：72px 图标 + 标签 */}
          {tier === 'standard' && (
            <aside
              data-testid="standard-nav-rail"
              className="relative z-[10] flex w-[72px] shrink-0 flex-col items-center border-r border-[var(--line)] bg-[var(--sidebar)] px-1.5 pt-[42px] pb-3"
            >
              <nav aria-label={tr('nav.mainNavLabel')} className="flex w-full flex-col items-center gap-1">
                {railItems.map(item => {
                  const Icon = item.icon;
                  const active = navPage === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      data-testid={`nav-${item.id}`}
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setPage(item.id)}
                      className={`flex w-[58px] cursor-pointer flex-col items-center gap-0.5 rounded-[12px] py-1.5 text-[11px] transition-colors ${active ? 'bg-[var(--sel)] font-semibold text-[var(--accent)]' : 'text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]'}`}
                    >
                      <Icon />
                      <span className="truncate">{tr(item.key)}</span>
                    </button>
                  );
                })}
              </nav>
              <div className="mt-auto flex w-full flex-col items-center border-t border-[var(--line)] pt-2">
                {NAV_BOTTOM.map(item => {
                  const Icon = item.icon;
                  const active = navPage === item.id;
                  const hasUpdate = item.id === 'settings' && Boolean(update?.hasBadge);
                  return (
                    <button
                      key={item.id}
                      type="button"
                      data-testid={`nav-${item.id}`}
                      ref={el => { navItemRefs.current[item.id] = el; }}
                      aria-haspopup={item.id === 'settings' ? 'dialog' : undefined}
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setPage(item.id)}
                      className={`relative flex w-[58px] cursor-pointer flex-col items-center gap-0.5 rounded-[12px] py-1.5 text-[11px] transition-colors ${active ? 'bg-[var(--sel)] font-semibold text-[var(--accent)]' : 'text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]'}`}
                    >
                      <Icon />
                      <span className="truncate">{tr(item.key)}</span>
                      {hasUpdate && <span aria-label={tr('nav.updateAvailable')} className="absolute top-1.5 right-2 size-[6px] rounded-full bg-[var(--accent)]" />}
                    </button>
                  );
                })}
              </div>
            </aside>
          )}

          {/* 右侧内容区：宽屏与标准沿用悬浮滚动条；Mini 模式内置底部悬浮胶囊导航 */}
          <main className={`relative z-[5] flex min-w-0 flex-1 flex-col overflow-hidden pt-[var(--content-top)] ${tier === 'mini' ? 'px-0' : 'px-[var(--safe-x)]'}`}>
            {tier === 'mini' && page !== 'home' && (
              <div data-testid="mini-top-bar" className="flex shrink-0 items-center justify-between gap-2 border-b border-[var(--line)] px-3 pb-2">
                <Wordmark height={17} mode={mode} state={os} />
                <button
                  type="button"
                  data-testid="mini-expand"
                  aria-label={tr('tray.expandWindow')}
                  title={tr('tray.expandWindow')}
                  onClick={expandWindow}
                  className="btn-ghost grid size-[28px] shrink-0 place-items-center rounded-[var(--r-ctrl)] border border-[var(--line)] p-0 text-[var(--muted)] hover:text-[var(--text)]"
                >
                  <IExpand />
                </button>
              </div>
            )}

            <div className="min-h-0 flex-1 overflow-hidden">
              <OverlayScrollArea
                enabled
                scrollRef={scrollRef}
                resetKey={page}
                className={tier === 'mini'
                  ? (page === 'home' ? 'h-full px-3 pb-2' : 'px-3 pt-3 pb-3')
                  : 'px-[var(--sp-4)] pb-[28px] min-[640px]:px-[var(--sp-6)]'}
              >
                <ErrorBoundary className="h-full">
                  <PendingReloadBanner />
                  <Suspense fallback={<div className="py-12 text-center text-[length:var(--fs-footnote)] text-[var(--muted)]">{tr('common.loading')}</div>}>
                    <PageFade key={page}>
                      <DetailHost title={tr(PAGE_LABELS.get(navPage) ?? 'nav.home')}>
                        {page === 'home' && <Home />}
                        {page === 'nodes' && <Nodes />}
                        {page === 'network' && <NetworkPage />}
                        {page === 'connections' && <Connections />}
                        {page === 'cf' && <Optimize />}
                        {page === 'analysis' && <Analysis />}
                        {page === 'rules' && <Rules />}
                      </DetailHost>
                    </PageFade>
                  </Suspense>
                </ErrorBoundary>
              </OverlayScrollArea>
            </div>

            {tier === 'mini' && (
              <div className="shrink-0 px-3 pt-1 pb-2.5">
                <nav
                  aria-label={tr('nav.miniNavLabel')}
                  data-testid="mini-bottom-nav"
                  className="glass-surface flex items-center gap-1 rounded-[18px] p-1"
                >
                  {MINI_NAV.map(item => {
                    const Icon = item.icon;
                    const active = miniNavActive === item.id;
                    const hasUpdate = item.id === 'settings' && Boolean(update?.hasBadge);
                    return (
                      <button
                        key={item.id}
                        type="button"
                        data-testid={`mini-nav-${item.id}`}
                        ref={el => { navItemRefs.current[item.id] = el; }}
                        aria-haspopup={item.id === 'settings' ? 'dialog' : undefined}
                        aria-current={active ? 'page' : undefined}
                        onClick={() => setPage(item.id)}
                        className={`relative flex min-w-0 flex-1 cursor-pointer flex-col items-center gap-0.5 rounded-[14px] py-1.5 text-[11px] transition-colors ${active ? 'bg-[var(--sel)] font-semibold text-[var(--accent)]' : 'text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]'}`}
                      >
                        <Icon />
                        <span className="truncate">{tr(item.key)}</span>
                        {hasUpdate && <span aria-label={tr('nav.updateAvailable')} className="absolute top-1.5 right-3 size-[6px] rounded-full bg-[var(--accent)]" />}
                      </button>
                    );
                  })}
                </nav>
              </div>
            )}
          </main>
        </div>
        {settings && (
          <Dialog title={tr('settings.title')} testid="settings-dialog" onClose={closeSettings}
            fallbackFocus={() => navItemRefs.current.settings} width={864} layout="split">
            <ErrorBoundary className="h-full min-h-0">
              <Suspense fallback={<p role="status" className="p-5 text-sm text-[var(--muted)]">{tr('common.loading')}</p>}>
                <Settings route={settings} />
              </Suspense>
            </ErrorBoundary>
          </Dialog>
        )}
        <AddSubDialog />
      </WinFrame>
    </ViewportProvider>
  );
}
