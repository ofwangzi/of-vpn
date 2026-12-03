import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import SpotlightCard from '../components/rb/SpotlightCard/SpotlightCard';
import Counter from '../components/rb/Counter/Counter';
import { AUTO_ID, userMsg } from '../copy';
import { api, type IpInfo } from '../backend';
import { WorldMap } from '../ui/WorldMap';
import { MAP_GLOW } from '../ui/worldMapColors';
import { Glass } from '../ui/Glass';
import { useApp, useSpeed } from '../store';
import { ConnStatus, ConnSwitch, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner } from '../ui/shared';
import { OrbBubble, OrbLive } from '../ui/OfOrb';
import { orbStateOf, useOrbSpeech } from '../ui/orbState';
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

/** 连接体检：three fixed targets through the active line + an explicit, one-shot IP lookup. */
function HealthCard() {
  const { conn, node, nodes, extNodes, setPage, toast, askConfirm } = useApp();
  const [probes, setProbes] = useState<{ name: string; ms: number | null }[] | null>(null);
  const [probeErr, setProbeErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState<IpInfo | null>(null);
  const [locating, setLocating] = useState(false);
  const run = async () => {
    setBusy(true);
    setProbeErr(null);
    try {
      const r = await api.probeHealth();
      setProbes(r.targets);
    } catch (e) {
      setProbes(null);
      setProbeErr(userMsg(e, '体检没有完成，请稍后重试'));
    } finally { setBusy(false); }
  };
  useEffect(() => {
    setProbes(null);
    setInfo(null);
    setProbeErr(null);
    if (conn === 'on') void run();
    // 每次连接或切线后自动重检一次；手动点击刷新按钮可重跑
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conn, node.id]);
  const locate = async () => {
    if (!node.exit || node.exit === '—') return;
    if (!(await askConfirm('会把当前出口 IP 发送到 api.ip.sb 以查询归属信息，只查这一次，不会自动刷新。', '查询归属'))) return;
    setLocating(true);
    try { setInfo(await api.lookupIpInfo(node.exit)); }
    catch (e) { toast({ title: userMsg(e, '查询归属失败'), tone: 'bad' }); }
    finally { setLocating(false); }
  };
  const gain = useMemo(() => {
    const base = new Map([...nodes, ...extNodes].map(n => [n.name, n.ms]));
    let best: number | null = null;
    for (const c of [...nodes, ...extNodes]) {
      if (!c.optimizedBase || c.ms == null) continue;
      const b = base.get(c.optimizedBase);
      if (b == null) continue;
      const d = b - c.ms;
      if (d > 0 && (best === null || d > best)) best = d;
    }
    return best;
  }, [nodes, extNodes]);
  if (conn !== 'on') return null;
  const rows = probes ?? [{ name: 'Google', ms: null }, { name: 'Cloudflare', ms: null }, { name: 'GitHub', ms: null }];
  return (
    <div className="rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--surface)] px-4 py-3" data-testid="health-card">
      <div className="flex items-center justify-between gap-3">
        <span className="text-[12px] text-[var(--muted)]">连接体检 · 经当前线路</span>
        <div className="flex items-center gap-2">
          {gain !== null && <button type="button" onClick={() => setPage('cf')} className="text-[12px] font-medium text-[var(--ok)]">最优副本快 {gain} ms</button>}
          <button type="button" onClick={() => void run()} disabled={busy} data-testid="health-refresh"
            className="btn h-7 text-[12px] disabled:opacity-60">{busy ? '检测中…' : '刷新'}</button>
        </div>
      </div>
      <div className="mt-2 grid grid-cols-3 gap-2">
        {rows.map(p => (
          <div key={p.name} className="flex items-baseline justify-between gap-2 rounded-[var(--r-ctrl)] bg-[var(--bg)] px-2.5 py-1.5">
            <span className="text-[12px] text-[var(--muted)]">{p.name}</span>
            <span className="tnum text-[13px] font-semibold" data-testid={`health-${p.name}`}>
              {busy && !probes ? '检测中' : p.ms === null ? '—' : `${p.ms} ms`}
            </span>
          </div>
        ))}
      </div>
      {probeErr && <div className="mt-1.5 text-[11.5px] text-[var(--bad)]" data-testid="health-error">{probeErr}</div>}
      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-[var(--muted)]">
        <span>测的是经当前线路的真实请求，不代表下载速度。</span>
        {info ? (
          <span data-testid="ip-info">
            {[info.country, info.city, info.asn ? `AS${info.asn}` : null, info.organization].filter(Boolean).join(' · ')}
          </span>
        ) : (
          <button type="button" onClick={() => void locate()} disabled={locating} data-testid="ip-locate"
            className="hover:text-[var(--text)] hover:underline underline-offset-2">{locating ? '查询中…' : '查询归属（会发送出口 IP）'}</button>
        )}
      </div>
    </div>
  );
}

export default function Home() {
  const { conn, node, nodes, extNodes, selectedId, autoMode, manualName, setNodeId, setPage, t, test, tested } = useApp();
  const speed = useSpeed();
  const live = conn === 'on';
  // 首页只放快切：延迟前 5 + 手动固定的那条；全量管理/搜索在线路页
  const rows = useMemo(() => [
    ...nodes.filter(n => !n.optimizedIndex).map(n => ({ id: n.id, city: n.city, name: n.name, ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.filter(n => !n.optimizedIndex).map(n => ({ id: n.id, city: n.city, name: n.name, ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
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

      <div className="grid grid-cols-3 gap-3">
          <Tile label="当前线路">
            {conn === 'down' || conn === 'off' ? <Dash /> : <span className="truncate">{node.city}</span>}
          </Tile>
          <Tile label="延迟">
            {live && node.ms != null && node.ms > 0 ? <span style={{ color: t.ok }}><Counter value={node.ms} decimals={0} minDigits={2} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">ms</span>} {...counterProps} /></span> : <Dash />}
          </Tile>
          <Tile label="线路出口 IP">
            {live ? <span className="tnum truncate">{node.exit}</span> : <Dash />}
          </Tile>
          <Tile label="上传">
            {live ? <Counter value={speed.up} decimals={1} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">MB/s</span>} {...counterProps} /> : <Dash />}
          </Tile>
          <Tile label="下载">
            {live ? <Counter value={speed.down} decimals={1} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">MB/s</span>} {...counterProps} /> : <Dash />}
          </Tile>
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

      <HealthCard />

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
