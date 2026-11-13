import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import SpotlightCard from '../components/rb/SpotlightCard/SpotlightCard';
import Counter from '../components/rb/Counter/Counter';
import AnimatedList from '../components/rb/AnimatedList/AnimatedList';
import GradualBlur from '../components/rb/GradualBlur/GradualBlur';
import { WarmTooltipGroup } from '../components/rb/WarmTooltip/WarmTooltip';
import { grp, groupsOf, type Group } from '../data';
import { WorldMap, MAP_GLOW } from '../ui/WorldMap';
import { Glass } from '../ui/Glass';
import { SourceGroupedList } from '../ui/Subs';
import { useApp } from '../store';
import { ConnStatus, ConnSwitch, DownBanner, ProtectionBanner, Tip } from '../ui/shared';
import { OrbBubble, OrbLive, orbStateOf, useOrbSpeech } from '../ui/OfOrb';
import { MsPill } from '../ui/Win';
import { RowSpinner } from './Nodes';

function Tile({ label, children, sub }: { label: ReactNode; children: ReactNode; sub?: ReactNode }) {
  const { mode, t, rCard } = useApp();
  return (
    <SpotlightCard theme={mode} intensity={0.08} spotlightSize={160} softness={0.8} shape="circle" borderGlow={0.35}
      proximity={48} smoothing={0.3} ambient={false} flare={false} grain={0}
      className="p-0! h-[78px]"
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
  const caption = conn === 'on' ? `${node.city} · ${node.group} · 出口 ${node.exit}` : conn === 'down' ? '等待可用节点，期间流量保持阻断' : conn === 'connecting' ? `正在连接 ${node.city} · ${node.group}` : '打开右侧开关即可连接';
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

/** 分段切换：轨道实底，滑块是液态玻璃，切换时滑过去（300ms）。 */
function GlassSegment<V extends string>({ items, value, onChange }: { items: { v: V; label: string }[]; value: V; onChange: (v: V) => void }) {
  const { uiStyle } = useApp();
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [box, setBox] = useState({ x: 0, w: 0 });
  useLayoutEffect(() => {
    const el = refs.current[value];
    if (el) setBox({ x: el.offsetLeft, w: el.offsetWidth });
  }, [value, items.length]);
  return (
    <div role="radiogroup" aria-label="按协议筛选" className="relative flex h-[30px] items-center bg-[var(--sel)] p-[2px] text-[12px]" style={{ borderRadius: uiStyle === "classic" ? 9 : 4 }}>
      {box.w > 0 && (
        <div className="pg-anim absolute top-[-2px] left-0 transition-transform duration-300 ease-[cubic-bezier(.2,.8,.2,1)]" style={{ transform: `translateX(${box.x}px)` }}>
          <Glass w={box.w} h={34} r={uiStyle === 'classic' ? 10 : 8} tint="clear"><span /></Glass>
        </div>
      )}
      {items.map(it => (
        <button key={it.v} ref={el => { refs.current[it.v] = el; }} role="radio" aria-checked={value === it.v} onClick={() => onChange(it.v)}
          style={{ borderRadius: uiStyle === "classic" ? 8 : 4 }}
          className={`relative z-10 h-full px-3 transition-colors duration-200 ${value === it.v ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
          {it.label}
        </button>
      ))}
    </div>
  );
}

const Dash = () => <span className="text-[var(--muted)]">—</span>;

export default function Home() {
  const { conn, node, speed, nodes, nodeId, setNodeId, mode, t, test, tested, uiStyle } = useApp();
  const live = conn === 'on';
  const [filter, setFilter] = useState<'all' | 'src' | Group>(new URLSearchParams(location.search).get('filter') === 'src' ? 'src' : 'all');
  const { sources } = useApp();
  const sorted = useMemo(() => [...nodes].filter(n => filter === 'all' || n.group === filter).sort((a, b) => grp(a.group) - grp(b.group) || (a.ms ?? 1e9) - (b.ms ?? 1e9)), [nodes, filter]);
  const selIndex = sorted.findIndex(n => n.id === nodeId);
  const counterProps = { locale: 'zh-CN', tabular: true, duration: 0.45, bounce: 0.12, stagger: 0.03, motionBlur: false, intro: false, fontSize: 19, fontWeight: 600 } as const;

  return (
    <div className="flex flex-col gap-4">
      <MapHeader />
      <ProtectionBanner />
      <DownBanner />

      <WarmTooltipGroup delay={280} warmWindow={400} travel={280} lean={0}>
        <div className="grid grid-cols-3 gap-3">
          <Tile label="当前节点">
            {conn === 'down' ? <Dash /> : <span className="truncate">{node.city} · {node.group}</span>}
          </Tile>
          <Tip content="往返时延，自动选节点的依据" className="flex! w-full">
            <div className="w-full">
              <Tile label="延迟">
                {live ? <span style={{ color: t.ok }}><Counter value={node.ms ?? 0} decimals={0} minDigits={2} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">ms</span>} {...counterProps} /></span> : <Dash />}
              </Tile>
            </div>
          </Tip>
          <Tile label="出口 IP">
            {live ? <span className="tnum truncate">{node.exit}</span> : <Dash />}
          </Tile>
          <Tile label="上传">
            {live ? <Counter value={speed.up} decimals={1} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">MB/s</span>} {...counterProps} /> : <Dash />}
          </Tile>
          <Tile label="下载">
            {live ? <Counter value={speed.down} decimals={1} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">MB/s</span>} {...counterProps} /> : <Dash />}
          </Tile>
          <Tile label="自动选择">
            <span className="truncate">{conn === 'down' ? '无可用节点' : '故障切换已开启'}</span>
          </Tile>
        </div>
      </WarmTooltipGroup>

      <div className="home-nodes">
        <div className="mb-1.5 flex items-center justify-between gap-3">
          <span className="flex items-baseline gap-2"><span className="text-[14px] font-semibold">节点</span>
            <span className="text-[12px] text-[var(--muted)]">按延迟自动选择</span></span>
          <GlassSegment value={filter} onChange={setFilter}
            items={[{ v: 'all', label: '全部' }, { v: 'src', label: `来源 ${sources.filter(s => s.enabled).length}` }, ...groupsOf(nodes).map(g => ({ v: g, label: `${g} ${nodes.filter(n => n.group === g).length}` }))]} />
        </div>
        {filter === 'src' ? <SourceGroupedList compact /> : <div className="relative">
          <AnimatedList
            key={mode + filter}
            items={sorted.map(n => ({ id: n.id, title: n.city }))}
            initialSelectedIndex={selIndex}
            onItemSelect={(_, i) => { if (!sorted[i].skipped) setNodeId(sorted[i].id); }}
            renderItem={(_, i) => {
              const n = sorted[i];
              const first = i === 0 || sorted[i - 1].group !== n.group;
              return (
                <div className="flex w-full min-w-0 items-center gap-2">
                  <span className="text-[14px] font-medium">{n.city}</span>
                  <span className={`text-[11px] tracking-wide ${first ? 'text-[var(--text)] opacity-70' : 'text-[var(--muted)]'}`}>{n.group}</span>
                  {n.id === nodeId && live && <span className="text-[11px] text-[var(--ok)]">· 使用中</span>}
                  <span className="ml-auto">{n.skipped ? <span title={n.skipReason ?? ''} className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--sel)] px-2 text-[11.5px] text-[var(--muted)]">已跳过</span>
                    : test === 'running' && !tested.includes(n.id) ? <RowSpinner /> : <MsPill ms={conn === 'down' ? null : n.ms} />}</span>
                </div>
              );
            }}
            frame={false} showGradients={false} enableArrowNavigation selectOnHover={false} animation="slide" animateOnce
            stagger={0.04} loop={false} gap={2} radius={uiStyle === 'classic' ? 9 : 4} width="100%" maxHeight={330} theme={mode} accentColor={t.line}
            itemClassName="py-[7px]! pr-[10px]! pl-[10px]!"
            style={{
              ['--al-tile' as string]: 'transparent', ['--al-tile-shadow' as string]: 'none', ['--al-tile-edge' as string]: 'transparent',
              ['--al-tile-highlight' as string]: 'transparent', ['--al-ink' as string]: t.text, ['--al-muted' as string]: t.muted,
              ['--al-hover' as string]: 'none', ['--al-active' as string]: 'none', ['--al-press' as string]: 'brightness(0.97)',
              ['--al-ring-fill' as string]: mode === 'dark' ? 'rgba(243,240,232,0.07)' : 'rgba(26,25,22,0.055)', ['--al-ring' as string]: 'transparent',
              margin: '0 -6px',
            }}
          />
          <GradualBlur position="bottom" height={28} strength={0.8} layers={6} curve="ease-out" exponential autoHide
            container=".home-nodes [role=listbox]" duration={0.25} zIndex={5} />
        </div>}
      </div>
    </div>
  );
}
