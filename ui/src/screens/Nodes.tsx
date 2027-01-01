import SpringCheck from '../components/rb/SpringCheck/SpringCheck';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { AUTO_ID } from '../copy';
import { trBackendText } from '../i18n';
import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useApp, type NodesTab } from '../store';
import { isMasterDetailTier, useViewport } from '../hooks/useViewportTier';
import { ConnStatus, DownBanner } from '../ui/shared';
import { lineTail } from '../ui/lineTail';
import { PageHeader, Tabs, Empty, SegmentedControl } from '../ui/kit';
import { SourceCard } from '../ui/Subs';
import { ManualNodeDialog } from '../ui/ManualNodeDialog';
import { LiquidActionButton } from '../ui/gl/LiquidActionButton';
import { LiquidGlassSurface } from '../ui/gl/LiquidGlassSurface';
import { GlassBtn, GlassSearchPill } from '../ui/gl/NativeGlass';
import { favoriteKey, normNodeSort, sortNodeRows, toggleFavorite, type NodeSort } from './nodesSort';

export function Check({ label, checked, onChange, ariaLabel, disabled = false }: { label: string; checked: boolean; onChange: (v: boolean) => void; ariaLabel?: string; disabled?: boolean }) {
  const { t, rCtrl } = useApp();
  return (
    <SpringCheck label={label} ariaLabel={ariaLabel ?? (label || undefined)} checked={checked} onChange={onChange} disabled={disabled} strike="none" doneOpacity={1}
      boxSize={18} boxRadius={Math.min(5, Math.max(4, rCtrl - 2))} fontSize={14} bounce={0.12} color={t.text} fillColor="var(--accent)" checkColor={t.accentInk} />
  );
}

/** 收藏星标：aria-pressed 切换按钮，收藏后以品牌强调色实心显示。 */
export function FavoriteStar({ name, favorite, onToggle, size = 28 }: { name: string; favorite: boolean; onToggle: () => void; size?: number }) {
  const { tr } = useApp();
  const label = tr(favorite ? 'nodes.unfavoriteAria' : 'nodes.favoriteAria', { name });
  return (
    <button
      type="button"
      aria-pressed={favorite}
      aria-label={label}
      title={tr(favorite ? 'nodes.unfavorite' : 'nodes.favorite')}
      onClick={e => { e.stopPropagation(); onToggle(); }}
      data-testid="node-favorite"
      className="flex shrink-0 cursor-pointer items-center justify-center rounded-full transition-colors duration-100 hover:bg-[var(--hover)] focus-visible:outline-2 focus-visible:outline-[var(--accent)]"
      style={{ width: size, height: size, color: favorite ? 'var(--accent)' : 'var(--muted)' }}
    >
      <svg width="15" height="15" viewBox="0 0 24 24" fill={favorite ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" aria-hidden="true">
        <path d="M12 3.2l2.7 5.6 6.1.8-4.5 4.3 1.1 6.1L12 17.1 6.6 20l1.1-6.1L3.2 9.6l6.1-.8z" />
      </svg>
    </button>
  );
}

/** 行内「测速中」定宽小转圈：锁定 76px 与延迟/不可用胶囊严格同宽，测速时整列零抖动。 */
export function RowSpinner() {
  const { tr } = useApp();
  return (
    <span className="ms-pill pill-mute" data-cap="icon-start" aria-label={tr('nodes.spinnerAria')}>
      <svg data-cap-icon className="pg-anim animate-spin" viewBox="0 0 16 16" width="11" height="11" fill="none" aria-hidden="true">
        <circle cx="8" cy="8" r="6" stroke="currentColor" strokeOpacity="0.25" strokeWidth="2" />
        <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
      <span data-cap-label>{tr('nodes.spinner')}</span>
    </span>
  );
}

interface PopAnchor {
  baseName: string;
  top: number;
  left: number;
  openUp: boolean;
}

export default function Nodes() {
  const {
    nodes, extNodes, nodeId, selectedId, autoMode, setNodeId, conn, test, tested,
    nodeTest, testNodes, cancelTest, raw, sources, setAddOpen, nodesTab, setNodesTab, t, rCtrl, tr, win11, reducedTransparency, setSettings,
    deleteManualNode, duplicateManualNode, askConfirm, toast, locale,
  } = useApp();
  const { tier } = useViewport();
  const masterDetail = isMasterDetailTier(tier);
  const useGlPopup = !win11 && !reducedTransparency;
  const connected = conn === 'on' || conn === 'down';
  const busy = test === 'running' || nodeTest !== null;
  const tab = nodesTab;
  const setTab = setNodesTab;
  const [q, setQ] = useState('');
  const [src, setSrc] = useState<string>('all');
  const [proto, setProto] = useState('all');
  const [manualModal, setManualModal] = useState<null | { mode: 'add' } | { mode: 'edit'; name: string }>(null);
  // 方案 1：优选 IP 锚定玻璃浮层 Popover（取代原地手风琴展开，保持主列表整齐紧凑）
  const [popAnchor, setPopAnchor] = useState<PopAnchor | null>(null);
  const popRef = useRef<HTMLDivElement | null>(null);
  const triggerRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const bandwidthKeys = useMemo(() => new Map(raw?.nodes.map(n => [n.id, n.hy2BandwidthKey])), [raw?.nodes]);
  // Per-row `pending.includes` / `tested.includes` made rendering the list O(rows × nodes) during a latency test.
  const pendingIds = useMemo(() => new Set(nodeTest?.pending ?? []), [nodeTest]);
  const testedIds = useMemo(() => new Set(tested), [tested]);
  const lines = useMemo(() => [
    ...nodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.group, src: 'own', sourceId: n.sourceId ?? 'own', ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, optimizedIndex: n.optimizedIndex ?? null, optimizedBase: n.optimizedBase ?? null, optimizedIp: n.optimizedIp ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.proto, src: n.src, sourceId: n.sourceId ?? n.src, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, optimizedIndex: n.optimizedIndex ?? null, optimizedBase: n.optimizedBase ?? null, optimizedIp: n.optimizedIp ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
  ], [nodes, extNodes]);
  const protos = useMemo(() => [...new Set(lines.map(l => l.proto))].sort(), [lines]);
  // 删除订阅或线路列表变化导致原筛选值失效时自动回退 'all'，防止空列表卡死
  const effectiveSrc = src === 'all' || sources.some(s => s.id === src) ? src : 'all';
  const effectiveProto = proto === 'all' || protos.includes(proto) ? proto : 'all';
  const filtered = lines.filter(l => (effectiveSrc === 'all' || l.sourceId === effectiveSrc) && (effectiveProto === 'all' || l.proto === effectiveProto));
  const key = q.trim().toLowerCase();
  const shown = key
    ? filtered.filter(l => l.city.toLowerCase().includes(key) || l.name.toLowerCase().includes(key) || l.detail.toLowerCase().includes(key) || l.proto.toLowerCase().includes(key))
    : filtered;
  const copiesByBase = useMemo(() => {
    const m = new Map<string, typeof lines>();
    for (const l of lines) {
      if (!l.optimizedBase) continue;
      const arr = m.get(l.optimizedBase) ?? [];
      arr.push(l);
      m.set(l.optimizedBase, arr);
    }
    return m;
  }, [lines]);
  // 若搜索仅命中优选副本，自动保留对应基础行以便用户展开选择；无任何可展示行时触发空态
  const matchedBases = useMemo(() => new Set(shown.filter(l => l.optimizedBase).map(l => l.optimizedBase!)), [shown]);
  // Membership by identity via a Set: `shown.includes(l)` scanned the whole match list per row (O(N²) while searching).
  const shownSet = useMemo(() => new Set(shown), [shown]);
  const unorderedBaseRows = useMemo(
    () => filtered.filter(l => !l.optimizedBase && (!key || shownSet.has(l) || matchedBases.has(l.name))),
    [filtered, key, shownSet, matchedBases],
  );
  // 排序与收藏：排序方式与收藏列表都存在设置里（备份随之携带）；已不存在的收藏在这里静默忽略
  const sortMode = normNodeSort(raw?.settings.nodeSort);
  const favorites = useMemo(() => raw?.settings.favoriteNodes ?? [], [raw?.settings.favoriteNodes]);
  const favoriteSet = useMemo(() => new Set(favorites), [favorites]);
  // Sort by the latency shown on the folded row. The comparison menu still needs the original.
  const baseRows = useMemo(() =>
    sortNodeRows(unorderedBaseRows, sortMode, favoriteSet, n => {
      const copies = copiesByBase.get(n.name) ?? [];
      return copies.find(c => c.id === selectedId) ?? copies.find(c => c.id === nodeId) ?? n;
    }), [unorderedBaseRows, copiesByBase, selectedId, nodeId, sortMode, favoriteSet]);
  const setSortMode = (v: NodeSort) => { if (v !== sortMode) void setSettings({ nodeSort: v }); };
  const toggleFav = (line: { id: string; optimizedBase?: string | null }) => {
    void setSettings({ favoriteNodes: toggleFavorite(favorites, favoriteKey(line)) });
  };
  const srcOptions = [{ id: 'all', name: tr('nodes.allSources') }, ...sources.map(s => ({ id: s.id, name: s.name }))];

  // 点击外部、按 Esc/方向键或滚动窗口时管理优选玻璃浮层的完整键盘焦点流
  useEffect(() => {
    if (!popAnchor) return;
    const baseName = popAnchor.baseName;
    const raf = requestAnimationFrame(() => {
      const pop = popRef.current;
      if (!pop) return;
      const items = [...pop.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')];
      const current = items.find(el => el.dataset.picked === 'true') ?? items[0];
      current?.focus();
    });
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as HTMLElement | null;
      if (popRef.current?.contains(target)) return;
      const trig = triggerRefs.current[baseName];
      if (trig?.contains(target)) return;
      setPopAnchor(null);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' || e.key === 'Tab') {
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
        }
        setPopAnchor(null);
        triggerRefs.current[baseName]?.focus();
        return;
      }
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
        const pop = popRef.current;
        if (!pop) return;
        const items = [...pop.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')];
        if (!items.length) return;
        e.preventDefault();
        const curIdx = items.indexOf(document.activeElement as HTMLButtonElement);
        let nextIdx = 0;
        if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = items.length - 1;
        else if (e.key === 'ArrowDown') nextIdx = curIdx < 0 ? 0 : (curIdx + 1) % items.length;
        else nextIdx = curIdx < 0 ? items.length - 1 : (curIdx - 1 + items.length) % items.length;
        items[nextIdx]?.focus();
      }
    };
    const onResize = () => setPopAnchor(null);
    const onScroll = () => {
      // A scroll that revealed the trigger can be delivered after the click.
      // Dismiss only if the anchor actually moved, never for scrolling inside the menu.
      const r = triggerRefs.current[baseName]?.getBoundingClientRect();
      if (!r || (popAnchor.openUp ? r.top - 8 : r.bottom + 8) !== popAnchor.top) setPopAnchor(null);
    };
    window.addEventListener('pointerdown', onPointerDown, true);
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('resize', onResize);
    window.addEventListener('scroll', onScroll, true);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('pointerdown', onPointerDown, true);
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onScroll, true);
    };
  }, [popAnchor]);

  const togglePopover = (baseName: string, btn: HTMLButtonElement) => {
    if (popAnchor?.baseName === baseName) {
      setPopAnchor(null);
      return;
    }
    const r = btn.getBoundingClientRect();
    const popW = 296;
    const estH = 236;
    const openUp = r.bottom + estH > window.innerHeight - 16 && r.top > estH;
    const left = Math.max(12, Math.min(window.innerWidth - popW - 12, r.right - popW));
    const top = openUp ? r.top - 8 : r.bottom + 8;
    setPopAnchor({ baseName, top, left, openUp });
  };

  const popBase = popAnchor ? lines.find(l => !l.optimizedBase && l.name === popAnchor.baseName) ?? null : null;
  const popCopies = popAnchor ? (copiesByBase.get(popAnchor.baseName) ?? []) : [];

  return (
    <div className="page-grid">
      <ConnStatus />
      <DownBanner />
      <PageHeader
        title={tr('nodes.title')}
        subtitle={tab === 'lines' ? tr('nodes.linesSubtitle', { count: baseRows.length }) : tr('nodes.sourcesSubtitle', { count: sources.length })}
        actions={tab === 'lines' ? (
          <>
            <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" role="status" data-testid="node-test-progress">
              {nodeTest ? tr('nodes.testedProgress', { done: nodeTest.done, total: nodeTest.total }) : test === 'running' ? tr('nodes.cfTesting') : ''}
            </span>
            <GlassBtn variant="clear" size="sm" elevation="inset" onClick={() => setManualModal({ mode: 'add' })} data-testid="nodes-add-manual">
              {tr('nodes.addManual')}
            </GlassBtn>
            <LiquidActionButton
              state={nodeTest ? 'pending' : 'idle'}
              onAction={() => (nodeTest ? cancelTest() : testNodes(`set:${JSON.stringify(baseRows.map(l => l.name))}`))}
              disabled={!nodeTest && (!connected || busy || !baseRows.some(l => !l.skipped))}
              pendingLabel={tr('nodes.cancelTest')}
              data-testid="nodes-test-all"
            >
              {tr('nodes.testAll')}
            </LiquidActionButton>
          </>
        ) : (
          <GlassBtn variant="accent" size="md" onClick={() => setAddOpen('')}>{tr('nodes.addSub')}</GlassBtn>
        )}
      />
      <Tabs<NodesTab> label={tr('nodes.tabsLabel')} value={tab} onChange={v => { setPopAnchor(null); setTab(v); }}
        items={[{ value: 'lines', label: tr('nodes.tabLines'), badge: lines.length }, { value: 'sources', label: tr('nodes.tabSources'), badge: sources.length }]} />

      {tab === 'sources' ? (
        <div className="flex flex-col gap-[var(--sp-3)]">
          {sources.length === 0 ? (
            <Empty title={tr('nodes.emptySubTitle')} text={tr('nodes.emptySubText')} action={<GlassBtn variant="accent" size="md" onClick={() => setAddOpen('')}>{tr('nodes.addSub')}</GlassBtn>} />
          ) : sources.map(s => <SourceCard key={s.id} s={s} />)}
          <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('nodes.sourcesFooter')}</p>
        </div>
      ) : (
        <>
          {/* 单行紧凑工具栏：高频来源分段 + 协议下拉 + Apple 胶囊搜索框 */}
          <div className="flex flex-wrap items-center gap-[var(--sp-2)]">
            {tier !== 'mini' && srcOptions.length <= 5 ? (
              <SegmentedControl<string>
                label={tr('nodes.allSources')}
                value={effectiveSrc}
                onChange={setSrc}
                items={srcOptions.map(o => ({ value: o.id, label: o.name }))}
              />
            ) : (
              <GlideSelect
                value={effectiveSrc}
                onChange={setSrc}
                options={srcOptions.map(o => ({ value: o.id, label: o.name }))}
                size="md"
                radius={rCtrl}
                glideDuration={180}
                popDuration={160}
                rememberPosition
                menuWidth={180}
                accentColor={t.accent}
                surfaceColor={t.elevated}
                highlightColor={t.track}
                textColor={t.text}
                ariaLabel={tr('nodes.allSources')}
              />
            )}
            <GlideSelect
              value={effectiveProto}
              onChange={setProto}
              options={[
                { value: 'all', label: tr('nodes.allProtos') },
                ...protos.map(p => ({ value: p, label: p })),
              ]}
              size="md"
              radius={rCtrl}
              glideDuration={180}
              popDuration={160}
              rememberPosition
              menuWidth={156}
              accentColor={t.accent}
              surfaceColor={t.elevated}
              highlightColor={t.track}
              textColor={t.text}
              ariaLabel={tr('nodes.allProtos')}
            />
            <SegmentedControl<NodeSort>
              label={tr('nodes.sortLabel')}
              value={sortMode}
              onChange={setSortMode}
              size="md"
              items={[{ value: 'default', label: tr('nodes.sortDefault') }, { value: 'latency', label: tr('nodes.sortLatency') }]}
            />
            <GlassSearchPill
              value={q}
              onChange={setQ}
              placeholder={tr('nodes.searchPlaceholder')}
              ariaLabel={tr('nodes.searchAria')}
              clearLabel={tr('common.clear')}
              inputTestId="node-search"
              className="min-w-[180px] flex-1"
            />
          </div>

          <div className={masterDetail ? 'grid items-start gap-[var(--sp-4)] grid-cols-[minmax(0,1.35fr)_minmax(270px,0.85fr)]' : ''}>
          <div className="card flex flex-col gap-[2px] p-[var(--sp-2)]">
            {!key && effectiveSrc === 'all' && effectiveProto === 'all' && (
              <button type="button" onClick={() => setNodeId(AUTO_ID)} data-testid="nodes-auto"
                className={`list-row w-full text-left ${autoMode ? 'bg-[var(--sel)]' : ''}`}>
                <span className="text-[length:var(--fs-callout)] font-semibold">{tr('home.autoTitle')}</span>
                <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('home.autoDesc')}</span>
                {autoMode && <span className="ml-auto pr-1 text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">{tr('common.current')}</span>}
              </button>
            )}
            {baseRows.length === 0 && <Empty title={tr('nodes.emptyMatchTitle')} text={tr('nodes.emptyMatchText')} />}
            {baseRows.map(n => {
              const bandwidthKey = bandwidthKeys.get(n.id);
              const copies = copiesByBase.get(n.name) ?? [];
              const activeCopy = copies.find(c => c.id === selectedId) ?? null;
              const inUseCopy = copies.find(c => c.id === nodeId) ?? null;
              const on = n.id === selectedId || activeCopy !== null;
              const inUse = conn === 'on' && (n.id === nodeId || inUseCopy !== null);
              const open = popAnchor?.baseName === n.name;
              const tail = lineTail(n.city, n.name, n.proto);
              // 方案 B：将协议自然融入左侧线路副标题（如 CF WS · VLESS 或 Hysteria2），右侧仅保留单列定宽延迟玻璃胶囊
              const subMeta = tail ? `${tail} · ${n.proto}` : n.proto;
              const displayRow = activeCopy ?? inUseCopy ?? n;
              const skippedReason = displayRow.skipped && displayRow.skipReason ? trBackendText(displayRow.skipReason, locale) : undefined;
              const isTesting = !displayRow.skipped && (pendingIds.has(displayRow.id) || (test === 'running' && !testedIds.has(displayRow.id)));
              const canTest = !displayRow.skipped && connected && !busy;
              const runRowTest = () => testNodes(copies.length > 0 ? `group:${n.name}` : n.id);
              const testAria = copies.length > 0
                ? tr('nodes.testGroupAria', { name: n.name })
                : tr('nodes.testOneAria', { name: n.name || n.city });
              const testTitle = copies.length > 0 ? tr('nodes.testGroup') : tr('nodes.testOne');
              const msTone = displayRow.ms === null ? 'pill-mute' : displayRow.ms >= 120 ? 'pill-warn' : 'pill-ok';

              return (
                <div
                  key={n.id}
                  className={`cv-row group flex min-h-[42px] items-center gap-[var(--sp-2)] rounded-[var(--r-ctrl)] pr-2 transition-colors duration-100 hover:bg-[var(--hover)] ${on ? 'bg-[var(--sel)]' : ''}`}
                  data-testid="node-row"
                  data-node-id={n.id}
                >
                  <button
                    type="button"
                    onClick={() => !n.skipped && setNodeId(n.id)}
                    disabled={n.skipped}
                    title={skippedReason}
                    className={`flex h-[42px] min-w-0 flex-1 cursor-pointer items-center gap-[var(--sp-2)] overflow-hidden rounded-[var(--r-ctrl)] px-[var(--sp-2)] text-left ${n.skipped ? 'cursor-not-allowed opacity-60' : ''}`}
                    data-testid="node-select"
                  >
                    <span className="min-w-0 max-w-[80%] shrink-0 truncate text-[length:var(--fs-callout)] font-semibold" data-testid="node-location">{n.city}</span>
                    <span className="min-w-0 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="node-original-name">{subMeta}</span>
                    {displayRow.skipped && (
                      <span className="tag shrink-0" data-testid="node-skipped">
                        {tr('nodes.skipped')}
                        {skippedReason && <span className="sr-only">{skippedReason}</span>}
                      </span>
                    )}
                    {bandwidthKey && raw?.settings.hy2Bandwidth?.[bandwidthKey] && (
                      <span title={tr('nodes.brutalTooltip')} data-testid="hy2-brutal-tag" className="tag shrink-0">Brutal</span>
                    )}
                    {n.sourceId === 'manual' && (
                      <span data-testid="node-manual-tag" className="tag shrink-0">{tr('nodes.manualTag')}</span>
                    )}
                    {inUse && (
                      <span className="shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">
                        {inUseCopy ? `${tr('nodes.optTag', { index: inUseCopy.optimizedIndex ?? '' })} · ${tr('common.inUse')}` : tr('common.inUse')}
                      </span>
                    )}
                  </button>

                  <div className="flex shrink-0 items-center gap-[var(--sp-1)]">
                    {n.sourceId === 'manual' ? (
                      <button
                        type="button"
                        aria-label={tr('nodes.editManualAria', { name: n.name })}
                        title={tr('nodes.editManual')}
                        onClick={e => { e.stopPropagation(); setManualModal({ mode: 'edit', name: n.id }); }}
                        data-testid="node-edit-manual"
                        className="flex h-[22px] w-[22px] shrink-0 cursor-pointer items-center justify-center rounded-full text-[var(--muted)] transition-colors duration-100 hover:bg-[var(--hover)] hover:text-[var(--text)] focus-visible:outline-2 focus-visible:outline-[var(--accent)]"
                      >
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          <path d="M12 20h9" />
                          <path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z" />
                        </svg>
                      </button>
                    ) : !masterDetail ? (
                      <button
                        type="button"
                        aria-label={tr('nodes.duplicateToManualAria', { name: n.name })}
                        title={tr('nodes.duplicateToManual')}
                        onClick={async e => {
                          e.stopPropagation();
                          const created = await duplicateManualNode(n.id);
                          if (created) toast({ title: tr('nodes.duplicatedManualToast', { name: created }), tone: 'ok' });
                        }}
                        data-testid="node-duplicate-row"
                        className="flex h-[22px] w-[22px] shrink-0 cursor-pointer items-center justify-center rounded-full text-[var(--muted)] opacity-75 transition-colors duration-100 hover:bg-[var(--hover)] hover:text-[var(--text)] hover:opacity-100 focus-visible:outline-2 focus-visible:outline-[var(--accent)]"
                      >
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          <rect x="9" y="9" width="13" height="13" rx="2" />
                          <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                        </svg>
                      </button>
                    ) : null}
                    <FavoriteStar name={n.city || n.name} favorite={favoriteSet.has(n.id)} onToggle={() => toggleFav(n)} size={22} />
                    {/* 方案 1：优选锚定玻璃浮层触发器（宽度恒定不跳变，绝不撑散列表） */}
                    {copies.length > 0 && (
                      <button
                        ref={el => { triggerRefs.current[n.name] = el; }}
                        type="button"
                        onClick={e => {
                          e.stopPropagation();
                          togglePopover(n.name, e.currentTarget);
                        }}
                        aria-expanded={open}
                        aria-haspopup="menu"
                        aria-label={`${n.name} · ${tr('nodes.optCount', { count: copies.length })}`}
                        data-testid="node-copies-toggle"
                        data-cap="icon-end"
                        className="pill pill-info ms-pill-btn !min-w-0 shrink-0"
                        style={{ ['--cap-h' as string]: '24px', ['--cap-icon' as string]: '10px' }}
                      >
                        <span data-cap-label>{tr('nodes.optCount', { count: copies.length })}</span>
                        <svg
                          data-cap-icon
                          width="10"
                          height="10"
                          viewBox="0 0 12 12"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="1.8"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          className={`transition-transform duration-180 ${open ? 'rotate-180' : ''}`}
                          aria-hidden="true"
                        >
                          <path d="M2.5 4.5 6 8l3.5-3.5" />
                        </svg>
                      </button>
                    )}

                    {/* 跳过是线路策略，延迟列只显示测速状态或读数。 */}
                    {isTesting ? (
                      <RowSpinner />
                    ) : displayRow.delayTestFailed ? (() => {
                      const failLabel = displayRow.delayTestReason === 'google' ? tr('nodes.targetLimited') : tr('nodes.lineDown');
                      return (
                        <button
                          type="button"
                          onClick={runRowTest}
                          disabled={!canTest}
                          aria-label={`${failLabel} · ${testAria}`}
                          title={displayRow.delayTestReason === 'google' ? tr('nodes.googleFailTooltip', { ms: displayRow.delayFallbackMs ?? '—' }) : tr('nodes.lineDownTooltip')}
                          data-testid={displayRow.delayTestReason === 'google' ? 'node-test-google' : 'node-test-line'}
                          className={`ms-pill ms-pill-btn ${displayRow.delayTestReason === 'google' ? 'pill-warn' : 'pill-bad'}`}
                        >
                          <span data-cap-label>{failLabel}</span>
                        </button>
                      );
                    })() : (() => {
                      const msLabel = displayRow.ms === null ? '—' : `${displayRow.ms} ms`;
                      return (
                        <button
                          type="button"
                          onClick={runRowTest}
                          disabled={!canTest}
                          aria-label={`${msLabel} · ${testAria}`}
                          title={skippedReason ?? testTitle}
                          data-testid={copies.length > 0 ? 'node-test-group' : 'node-test'}
                          className={`ms-pill ms-pill-btn tnum ${msTone}`}
                        >
                          <span data-cap-label>{msLabel}</span>
                        </button>
                      );
                    })()}
                  </div>
                </div>
              );
            })}
          </div>
          {masterDetail && (
            <div className="card sticky top-0 flex min-w-0 flex-col gap-3 p-[var(--sp-4)]" data-testid="node-inspector">
              <div className="section-title">{tr('nodes.inspectorTitle')}</div>
              {(() => {
                const target = lines.find(l => l.id === (selectedId ?? nodeId)) ?? filtered[0] ?? null;
                if (!target) {
                  return <p className="text-[length:var(--fs-footnote)] text-[var(--muted)]">{tr('nodes.inspectorEmpty')}</p>;
                }
                const tail = lineTail(target.city, target.name);
                const srcObj = sources.find(s => s.id === target.sourceId);
                const isActive = target.id === nodeId && connected;
                return (
                  <div className="flex flex-col gap-2">
                    <div className="min-w-0">
                      <div className="truncate text-[length:var(--fs-title)] font-semibold">{target.city}</div>
                      {tail && <div className="truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{tail}</div>}
                    </div>
                    <div className="flex flex-col border-t border-[var(--line)] pt-1">
                      <div className="row"><span className="text-[var(--muted)]">{tr('nodes.inspectorProto')}</span><span className="font-medium">{target.proto}</span></div>
                      <div className="row"><span className="text-[var(--muted)]">{tr('nodes.inspectorSource')}</span><span className="truncate font-medium">{srcObj?.name ?? target.src}</span></div>
                      <div className="row"><span className="text-[var(--muted)]">{tr('nodes.inspectorLatency')}</span><span className="tnum font-semibold" style={{ color: target.ms != null ? 'var(--ok)' : 'var(--muted)' }}>{target.ms != null ? `${target.ms} ms` : '—'}</span></div>
                      <div className="row"><span className="text-[var(--muted)]">{tr('nodes.inspectorStatus')}</span><span className="font-medium" title={target.skipped && target.skipReason ? trBackendText(target.skipReason, locale) : undefined}>{target.skipped ? tr('nodes.skipped') : isActive ? tr('common.inUse') : tr('common.enabled')}</span></div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <GlassBtn variant="accent" size="sm" disabled={target.skipped || target.id === selectedId} onClick={() => setNodeId(target.id)}>
                        {tr('nodes.inspectorUseLine')}
                      </GlassBtn>
                      <FavoriteStar name={target.city || target.name} favorite={favoriteSet.has(favoriteKey(target))} onToggle={() => toggleFav(target)} size={30} />
                      <GlassBtn variant="clear" size="sm" elevation="inset" disabled={!connected || busy || target.skipped} onClick={() => testNodes(target.id)}>
                        {tr('nodes.testOne')}
                      </GlassBtn>
                      {target.sourceId === 'manual' ? (
                        <>
                          <GlassBtn variant="clear" size="sm" elevation="inset" onClick={() => setManualModal({ mode: 'edit', name: target.optimizedBase ?? target.id })} data-testid="inspector-edit-manual">
                            {tr('common.edit')}
                          </GlassBtn>
                          <button
                            type="button"
                            data-testid="inspector-delete-manual"
                            onClick={async () => {
                              const ok = await askConfirm(tr('nodes.deleteManualConfirm', { name: target.optimizedBase ?? target.name }), tr('common.delete'), { danger: true });
                              if (ok && await deleteManualNode(target.optimizedBase ?? target.id)) {
                                toast({ title: tr('nodes.deletedManualToast', { name: target.optimizedBase ?? target.name }), tone: 'warn' });
                              }
                            }}
                            className="btn btn-sm text-[var(--bad)]"
                          >
                            {tr('common.delete')}
                          </button>
                        </>
                      ) : (
                        <GlassBtn
                          variant="clear"
                          size="sm"
                          elevation="inset"
                          data-testid="node-duplicate-manual"
                          onClick={async () => {
                            const created = await duplicateManualNode(target.optimizedBase ?? target.id);
                            if (created) toast({ title: tr('nodes.duplicatedManualToast', { name: created }), tone: 'ok' });
                          }}
                        >
                          {tr('nodes.duplicateToManual')}
                        </GlassBtn>
                      )}
                    </div>
                    {target.sourceId !== 'manual' && (
                      <p className="text-[length:var(--fs-micro)] leading-relaxed text-[var(--muted)]">{tr('nodes.inspectorReadOnlyNote')}</p>
                    )}
                  </div>
                );
              })()}
            </div>
          )}
          </div>
        </>
      )}

      {/* 方案 1：优选 IP 锚定 WebGL2 玻璃浮层 Popover（与下拉菜单完全同源，零裁切、自动上下避让） */}
      {popAnchor && popBase && popCopies.length > 0 && createPortal(
        <div
          ref={popRef}
          role="menu"
          aria-label={`${popBase.name} · ${tr('nodes.optPopoverTitle')}`}
          data-testid="node-copies-popover"
          data-liquid-popup={useGlPopup ? 'webgl2' : undefined}
          className={`${useGlPopup ? 'gl-popup-panel opt-popover-anim' : 'opt-popover-glass'} fixed z-50 w-[296px] rounded-[var(--r-menu)] p-2`}
          style={{
            left: popAnchor.left,
            top: popAnchor.openUp ? undefined : popAnchor.top,
            bottom: popAnchor.openUp ? window.innerHeight - popAnchor.top : undefined,
            maxHeight: (popAnchor.openUp ? popAnchor.top : window.innerHeight - popAnchor.top) - 8,
            overflowY: 'auto',
            transformOrigin: popAnchor.openUp ? 'bottom right' : 'top right',
          }}
        >
          {useGlPopup && <LiquidGlassSurface enabled={useGlPopup} variant="popup" radius={14} engaged />}
          <div className="relative z-[1]">
            <div className="mb-1 flex items-center justify-between border-b border-[var(--line)] px-2 pt-0.5 pb-1.5 text-[length:var(--fs-micro)] text-[var(--muted)]">
              <span className="truncate font-medium">{popBase.city} · {tr('nodes.optPopoverTitle')}</span>
              <span className="shrink-0">{tr('nodes.optPopoverHint')}</span>
            </div>

            <div className="flex flex-col gap-0.5">
              {/* 默认原线路 */}
              <button
                type="button"
                role="menuitem"
                disabled={popBase.skipped}
                data-picked={selectedId === popBase.id ? 'true' : undefined}
                onClick={() => { if (!popBase.skipped) setNodeId(popBase.id); setPopAnchor(null); triggerRefs.current[popAnchor.baseName]?.focus(); }}
                style={useGlPopup ? { ['--gl-i' as string]: 0 } : undefined}
                className={`${useGlPopup ? 'gl-menu-item' : ''} flex w-full cursor-pointer items-center justify-between gap-2 rounded-[var(--r-ctrl)] px-2.5 py-2 text-left transition-colors duration-120 hover:bg-[var(--hover)] ${
                  selectedId === popBase.id ? 'bg-[var(--accent-soft)]' : ''
                }`}
              >
                <div className="min-w-0">
                  <div className="text-[length:var(--fs-caption)] font-semibold text-[var(--text)]">{tr('nodes.optBaseRoute')}</div>
                  <div className="text-[length:var(--fs-micro)] text-[var(--muted)]">{tr('nodes.optBaseDesc')}</div>
                </div>
                <span className="tnum shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">
                  {popBase.ms === null ? '—' : `${popBase.ms} ms`}{selectedId === popBase.id ? ' ✓' : ''}
                </span>
              </button>

              {/* 优选 IP 列表 */}
              {popCopies.map((c, ci) => {
                const delta = c.ms !== null && popBase.ms !== null ? popBase.ms - c.ms : null;
                const picked = selectedId === c.id;
                const copyTesting = !c.skipped && (pendingIds.has(c.id) || (test === 'running' && !testedIds.has(c.id)));
                const canCopyTest = !c.skipped && connected && !busy;
                return (
                  <div
                    key={c.id}
                    data-testid="node-copy"
                    data-node-id={c.id}
                    style={useGlPopup ? { ['--gl-i' as string]: Math.min(ci + 1, 6) } : undefined}
                    className={`${useGlPopup ? 'gl-menu-item' : ''} flex items-center justify-between gap-2 rounded-[var(--r-ctrl)] pr-1.5 transition-colors duration-120 hover:bg-[var(--hover)] ${
                      picked ? 'bg-[var(--accent-soft)]' : ''
                    }`}
                  >
                  <button
                    type="button"
                    role="menuitem"
                    data-picked={picked ? 'true' : undefined}
                    disabled={c.skipped}
                    onClick={() => { if (!c.skipped) setNodeId(c.id); setPopAnchor(null); triggerRefs.current[popAnchor.baseName]?.focus(); }}
                    className="flex min-w-0 flex-1 cursor-pointer flex-col px-2.5 py-2 text-left disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <div className="flex items-center gap-1.5">
                      <span className="rounded-[5px] bg-[var(--ok-bg)] px-1.5 py-0.5 text-[length:var(--fs-micro)] leading-none font-semibold text-[var(--ok)]">
                        {tr('nodes.optTag', { index: c.optimizedIndex ?? '' })}
                      </span>
                      <span className="tnum truncate text-[length:var(--fs-caption)] font-medium text-[var(--text)]" title={c.optimizedIp ?? undefined}>
                        {c.optimizedIp}
                      </span>
                    </div>
                    {delta !== null && (
                      <span
                        data-testid="node-copy-delta"
                        className={`tnum mt-0.5 text-[length:var(--fs-micro)] ${delta > 0 ? 'text-[var(--ok)]' : delta < 0 ? 'text-[var(--warn)]' : 'text-[var(--muted)]'}`}
                      >
                        {delta === 0 ? tr('common.flat') : delta > 0 ? tr('common.faster', { ms: Math.abs(Math.round(delta)) }) : tr('common.slower', { ms: Math.abs(Math.round(delta)) })}
                      </span>
                    )}
                  </button>

                  {copyTesting ? (
                    <RowSpinner />
                  ) : c.delayTestFailed ? (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={e => { e.stopPropagation(); testNodes(c.id); }}
                      disabled={!canCopyTest}
                      aria-label={`${tr('nodes.lineDown')} · ${tr('nodes.testOneAria', { name: c.name })}`}
                      title={tr('nodes.testOne')}
                      data-testid="node-copy-test"
                      className="ms-pill pill-bad ms-pill-btn !w-auto !min-w-[60px]"
                    >
                      <span data-cap-label>{tr('nodes.lineDown')}</span>
                    </button>
                  ) : (() => {
                    const copyMsLabel = c.ms === null ? '—' : `${c.ms} ms`;
                    return (
                      <button
                        type="button"
                        role="menuitem"
                        onClick={e => { e.stopPropagation(); testNodes(c.id); }}
                        disabled={!canCopyTest}
                        aria-label={`${copyMsLabel} · ${tr('nodes.testOneAria', { name: c.name })}`}
                        title={tr('nodes.testOne')}
                        data-testid="node-copy-test"
                        className={`tnum shrink-0 cursor-pointer rounded-full px-2 py-1 text-[length:var(--fs-caption)] font-semibold transition-colors hover:bg-[var(--hover)] ${
                          c.ms === null ? 'text-[var(--muted)]' : 'text-[var(--ok)]'
                        }`}
                      >
                        {copyMsLabel}{picked ? ' ✓' : ''}
                      </button>
                    );
                  })()}
                  </div>
                );
              })}
            </div>
          </div>
        </div>,
        document.body,
      )}
      {manualModal && (
        <ManualNodeDialog
          key={manualModal.mode === 'edit' ? `edit:${manualModal.name}` : 'add'}
          editName={manualModal.mode === 'edit' ? manualModal.name : null}
          onClose={() => setManualModal(current => current === manualModal ? null : current)}
        />
      )}
    </div>
  );
}
