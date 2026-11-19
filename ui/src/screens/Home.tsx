import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import SpotlightCard from '../components/rb/SpotlightCard/SpotlightCard';
import Counter from '../components/rb/Counter/Counter';
import { WarmTooltipGroup } from '../components/rb/WarmTooltip/WarmTooltip';
import { AUTO_ID } from '../copy';
import { WorldMap, MAP_GLOW } from '../ui/WorldMap';
import { Glass } from '../ui/Glass';
import { useApp } from '../store';
import { ConnStatus, ConnSwitch, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner, Tip } from '../ui/shared';
import { OrbBubble, OrbLive, orbStateOf, useOrbSpeech } from '../ui/OfOrb';
import { MsPill } from '../ui/Win';
import { RowSpinner } from './Nodes';

function Tile({ label, children, sub, tall = false }: { label: ReactNode; children: ReactNode; sub?: ReactNode; tall?: boolean }) {
  const { mode, t, rCard } = useApp();
  return (
    <SpotlightCard theme={mode} intensity={0.08} spotlightSize={160} softness={0.8} shape="circle" borderGlow={0.35}
      proximity={48} smoothing={0.3} ambient={false} flare={false} grain={0}
      className={`p-0! ${tall ? 'h-auto min-h-[78px]' : 'h-[78px]'}`}
      style={{ borderRadius: rCard, ['--spotlight-card-surface' as string]: t.surface, ['--spotlight-card-border' as string]: t.line, ['--spotlight-card-shadow' as string]: 'none' }}>
      <div className="relative z-[2] flex h-full flex-col justify-center gap-1 px-4">
        <div className="text-[12px] text-[var(--muted)]">{label}</div>
        <div className="flex min-w-0 items-baseline gap-1.5 text-[length:var(--fs-tile)] leading-tight font-semibold tracking-[-0.01em]">{children}</div>
        {sub}
      </div>
    </SpotlightCard>
  );
}

function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [w, setW] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current; if (!el) return;
    const ro = new ResizeObserver(() => setW(el.clientWidth));
    ro.observe(el); setW(el.clientWidth);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

/** 首页顶部：点阵世界地图卡 + 浮在上面的液态玻璃状态胶囊。 */
function MapHeader() {
  const { conn, node, test, t, mode, uiStyle } = useApp();
  const speech = useOrbSpeech();
  const [ref, w] = useWidth<HTMLDivElement>();
  const os = orbStateOf(conn, test);
  const rgb = MAP_GLOW[os];
  const d = mode === 'dark';
  const caption = conn === 'on' ? `${node.city}` : conn === 'down' ? '' : conn === 'connecting' ? `正在连接 ${node.city}` : '打开右侧开关即可连接';
  return (
    <div ref={ref} className="relative overflow-hidden border border-[var(--line)] bg-[var(--surface)]" style={{ height: 204, borderRadius: "var(--r-map)" }}>
      {/* 光球的颜色铺在胶囊下面，让它从玻璃边缘折射出来 */}
      <div aria-hidden="true" className="pg-anim absolute transition-[background] duration-300" style={{ left: -40, bottom: -70, width: 360, height: 210, borderRadius: '50%', filter: 'blur(20px)',
        background: `radial-gradient(closest-side, rgba(${rgb},${d ? 0.28 : 0.22}), rgba(${rgb},0.08) 65%, transparent)` }} />
      {w > 0 && (
        <div className="absolute top-1 left-0">
          <WorldMap width={w} state={os} mode={mode} exitGeo={node.geo} exitLabel={`${node.city} · 出口`} nodeKey={node.id} />
        </div>
      )}
      <div className="absolute left-4 z-10 max-w-[360px]" style={{ bottom: 12 + 78 + 8 }}><OrbBubble msg={speech} glass /></div>
      {w > 0 && (
        <div className="absolute right-3 bottom-3 left-3 z-10">
          <Glass w={w - 24} h={78} r={uiStyle === 'classic' ? 16 : 8} tint="clear">
            <div className="flex w-full items-center gap-4 pr-3 pl-1">
              <OrbLive state={os} size={58} bg={t.surface} />
              <div className="flex min-w-0 flex-1 flex-col gap-1">
                <ConnStatus mark={false} size="lg" />
                <span className="truncate text-[12px] text-[var(--muted)]">{caption}</span>
              </div>
              <ConnSwitch />
            </div>
          </Glass>
        </div>
      )}
    </div>
  );
}

const Dash = () => <span className="text-[var(--muted)]">—</span>;

export default function Home() {
  const { conn, node, speed, nodes, extNodes, selectedId, autoMode, manualName, setNodeId, setPage, mode, t, test, tested, uiStyle } = useApp();
  const live = conn === 'on';
  // 首页只放快切：延迟前 5 + 手动固定的那条；全量管理/搜索在线路页
  const rows = useMemo(() => [
    ...nodes.map(n => ({ id: n.id, city: n.city, name: n.name, ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.map(n => ({ id: n.id, city: n.city, name: n.name, ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
  ], [nodes, extNodes]);
  const quick = useMemo(() => {
    const byMs = [...rows].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9));
    const top = byMs.slice(0, 5);
    const cur = rows.find(r => r.id === selectedId);
    return cur && !top.some(r => r.id === cur.id) ? [cur, ...top] : top;
  }, [rows, selectedId]);
  const counterProps = { locale: 'zh-CN', tabular: true, duration: 0.45, bounce: 0.12, stagger: 0.03, motionBlur: false, intro: false, fontSize: 19, fontWeight: 600 } as const;

  return (
    <div className="flex flex-col gap-4">
      <MapHeader />
      <ProtectionBanner />
      <ProxyDriftBanner />
      <ProxyOnlyBanner />
      <DownBanner />

      <WarmTooltipGroup delay={280} warmWindow={400} travel={280} lean={0}>
        <div className="grid grid-cols-3 gap-3">
          <Tip content="现在正在用的线路" className="flex! w-full">
            <div className="w-full">
              <Tile label="当前线路">
                {conn === 'down' || conn === 'off' ? <Dash /> : <span className="truncate">{node.city}</span>}
              </Tile>
            </div>
          </Tip>
          <Tip content="延迟越低，响应通常越快" className="flex! w-full">
            <div className="w-full">
              <Tile label="延迟">
                {live ? <span style={{ color: t.ok }}><Counter value={node.ms ?? 0} decimals={0} minDigits={2} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">ms</span>} {...counterProps} /></span> : <Dash />}
              </Tile>
            </div>
          </Tip>
          <Tip content="通过此线路访问时使用的 IP，直连访问除外" className="flex! w-full">
            <div className="w-full">
              <Tile label="线路出口 IP">
                {live ? <span className="tnum truncate">{node.exit}</span> : <Dash />}
              </Tile>
            </div>
          </Tip>
          <Tip content="现在传出去的速度" className="flex! w-full">
            <div className="w-full">
              <Tile label="上传">
                {live ? <Counter value={speed.up} decimals={1} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">MB/s</span>} {...counterProps} /> : <Dash />}
              </Tile>
            </div>
          </Tip>
          <Tip content="现在收下来的速度" className="flex! w-full">
            <div className="w-full">
              <Tile label="下载">
                {live ? <Counter value={speed.down} decimals={1} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">MB/s</span>} {...counterProps} /> : <Dash />}
              </Tile>
            </div>
          </Tip>
          <Tile tall label="自动选择">
            {autoMode ? (
              <span className="block text-[13px] leading-snug font-semibold">自动选择可用线路{live && node.city !== '—' ? ` · ${node.city}` : ''}</span>
            ) : (
              <span className="block text-[13px] leading-snug font-semibold">
                已固定 {manualName}，不会自动换线
                <button type="button" onClick={e => { e.stopPropagation(); setNodeId(AUTO_ID); }} className="ml-2 text-[12px] font-medium text-[var(--ok)]">改回自动</button>
              </span>
            )}
          </Tile>
        </div>
      </WarmTooltipGroup>

      <div className="home-nodes">
        <div className="mb-1.5 flex items-center justify-between gap-3">
          <span className="text-[14px] font-semibold">快速切换</span>
          <button type="button" onClick={() => setPage('nodes')} data-testid="home-manage-nodes"
            className="text-[12px] font-medium text-[var(--ok)]">管理全部线路</button>
        </div>
        <div className="flex flex-col gap-0.5">
          <button type="button" onClick={() => setNodeId(AUTO_ID)}
            className={`flex h-9 w-full items-center gap-2 rounded-[4px] px-2.5 text-left ${autoMode ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'}`}>
            <span className="text-[14px] font-semibold">自动选择（推荐）</span>
            {autoMode && <span className="text-[11px] text-[var(--ok)]">· 当前</span>}
          </button>
          {quick.map(n => (
              <button key={n.id} type="button" disabled={n.skipped} onClick={() => setNodeId(n.id)} data-testid="home-quick-row"
                className={`flex h-9 w-full items-center gap-2 rounded-[4px] px-2.5 text-left transition-colors duration-150 ${n.id === selectedId ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'} ${n.skipped ? 'cursor-not-allowed' : ''}`}>
                <span className="shrink-0 text-[14px] font-semibold text-[var(--text)]" data-testid="node-location">{n.city}</span>
                {n.name && <span className="min-w-0 truncate text-[11.5px] font-normal text-[var(--muted)]" data-testid="node-original-name">{n.name}</span>}
                {n.id === node.id && live && <span className="shrink-0 text-[11px] text-[var(--ok)]">· 使用中</span>}
                <span className="ml-auto shrink-0">
                  {n.skipped ? <span className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--sel)] px-2 text-[11.5px] text-[var(--muted)]">暂不可用</span>
                    : test === 'running' && !tested.includes(n.id) ? <RowSpinner />
                    : <MsPill ms={conn === 'down' ? null : n.ms} />}
                </span>
              </button>
          ))}
        </div>
      </div>
    </div>
  );
}
