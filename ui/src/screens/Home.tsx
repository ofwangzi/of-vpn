import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import Counter from '../components/rb/Counter/Counter';
import { AUTO_ID, userMsg } from '../copy';
import { api, type IpInfo } from '../backend';
import { WorldMap } from '../ui/WorldMap';
import { MAP_GLOW } from '../ui/worldMapColors';
import { Glass } from '../ui/Glass';
import { useApp, useSpeed } from '../store';
import { ConnButton, ConnStatus, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner } from '../ui/shared';
import { lineTail } from '../ui/lineTail';
import { OrbBubble, OrbLive } from '../ui/OfOrb';
import { orbStateOf, useOrbSpeech } from '../ui/orbState';
import { MsPill } from '../ui/Win';
import { LinkButton, Metric, Section } from '../ui/kit';
import { RowSpinner } from './Nodes';

const HERO_H = 188;
const MAP_TOP = 6;
const CAPSULE_H = 74;
const CAPSULE_BOTTOM = 12;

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

/** 首页顶部：点阵世界地图 + 底部柔和遮罩 + 清晰浮层状态胶囊。 */
function Hero({ subtitle }: { subtitle: string }) {
  const { conn, node, test, t, mode, uiStyle } = useApp();
  const speech = useOrbSpeech();
  const [ref, w] = useWidth<HTMLDivElement>();
  const os = orbStateOf(conn, test);
  const rgb = MAP_GLOW[os];
  const d = mode === 'dark';
  return (
    <div ref={ref} className="relative overflow-hidden border border-[var(--line)] bg-[var(--surface)] shadow-[var(--card-shadow)]" style={{ height: HERO_H, borderRadius: 'var(--r-map)' }}>
      <div aria-hidden="true" className="pg-anim absolute transition-[background] duration-300" style={{
        left: -36, bottom: -64, width: 340, height: 196, borderRadius: '50%', filter: 'blur(26px)',
        background: `radial-gradient(closest-side, rgba(${rgb},${d ? 0.24 : 0.16}), rgba(${rgb},0.05) 65%, transparent)`,
      }} />
      {w > 0 && (
        <div className="absolute left-0" style={{ top: MAP_TOP }}>
          <WorldMap width={w} state={os} mode={mode} exitGeo={node.geo} exitLabel={`${node.city} · 出口`} nodeKey={node.id} labels={false}
            band={{ top: 0, bottom: HERO_H - CAPSULE_BOTTOM - CAPSULE_H - 10 - MAP_TOP }} cover={HERO_H - MAP_TOP} />
        </div>
      )}
      <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 bottom-0 h-[106px]" style={{ background: 'var(--hero-scrim)' }} />
      <div className="absolute left-4 z-10 max-w-[360px]" style={{ bottom: CAPSULE_BOTTOM + CAPSULE_H + 8 }}><OrbBubble msg={speech} glass /></div>
      {w > 0 && (
        <div className="absolute right-3 bottom-3 left-3 z-10">
          <Glass w={w - 24} h={CAPSULE_H} r={uiStyle === 'win11' ? 8 : 16} tint="clear">
            <div className="flex w-full items-center gap-[var(--sp-3)] pr-[var(--sp-2)] pl-[var(--sp-1)]">
              <OrbLive state={os} size={50} bg={t.surface} />
              <div className="flex min-w-0 flex-1 flex-col gap-[2px]">
                <ConnStatus mark={false} size="lg" />
                <span className="truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{subtitle}</span>
              </div>
              <ConnButton />
            </div>
          </Glass>
        </div>
      )}
    </div>
  );
}

/** 连接体检：三个固定目标 + 一次性出口 IP 归属查询。默认折叠，需要时展开。 */
function Health() {
  const { conn, node, nodes, extNodes, toast, askConfirm } = useApp();
  const [probes, setProbes] = useState<{ name: string; ms: number | null }[] | null>(null);
  const [probeErr, setProbeErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState<IpInfo | null>(null);
  const [locating, setLocating] = useState(false);
  const run = async () => {
    setBusy(true); setProbeErr(null);
    try { const r = await api.probeHealth(); setProbes(r.targets); }
    catch (e) { setProbes(null); setProbeErr(userMsg(e, '体检没有完成，请稍后重试')); }
    finally { setBusy(false); }
  };
  useEffect(() => {
    setProbes(null); setInfo(null); setProbeErr(null);
    if (conn === 'on') void run();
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
    <details className="card group" data-testid="health-card">
      <summary className="flex cursor-pointer items-center justify-between gap-[var(--sp-3)] px-[var(--sp-4)] py-[var(--sp-3)]">
        <span className="flex items-center gap-[var(--sp-2)] text-[length:var(--fs-body)] font-medium">
          <svg aria-hidden="true" className="shrink-0 text-[var(--muted)] transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
            <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          连接体检
        </span>
        <span className="flex items-center gap-[var(--sp-3)] text-[length:var(--fs-footnote)] text-[var(--muted)]">
          {gain !== null && <span className="text-[var(--ok)]">最优副本快 {gain} ms</span>}
          <span className="tnum">{rows.map(r => (r.ms === null ? '—' : `${r.ms}`)).join(' / ')} ms</span>
        </span>
      </summary>
      <div className="border-t border-[var(--line)] px-[var(--sp-4)] py-[var(--sp-3)]">
        <div className="grid grid-cols-3 gap-[var(--sp-2)]">
          {rows.map(p => (
            <div key={p.name} className="flex min-w-0 flex-col gap-[2px] rounded-[var(--r-ctrl)] bg-[var(--bg)] px-[var(--sp-2)] py-[var(--sp-2)]">
              <span className="truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{p.name}</span>
              <span className="tnum whitespace-nowrap text-[length:var(--fs-body)] font-semibold" data-testid={`health-${p.name}`}>
                {busy && !probes ? '检测中' : p.ms === null ? '—' : `${p.ms} ms`}
              </span>
            </div>
          ))}
        </div>
        {probeErr && <div className="mt-[var(--sp-2)] text-[length:var(--fs-footnote)] text-[var(--bad)]" data-testid="health-error">{probeErr}</div>}
        <div className="mt-[var(--sp-3)] flex flex-wrap items-center gap-x-[var(--sp-3)] gap-y-[var(--sp-1)] text-[length:var(--fs-footnote)] text-[var(--muted)]">
          <span>测的是经当前线路的真实请求，不代表下载速度。</span>
          {info ? (
            <span data-testid="ip-info">{[info.country, info.city, info.asn ? `AS${info.asn}` : null, info.organization].filter(Boolean).join(' · ')}</span>
          ) : (
            <LinkButton onClick={() => void locate()} tone="muted">{locating ? '查询中…' : '查询出口 IP 归属'}</LinkButton>
          )}
          <span className="ml-auto"><LinkButton onClick={() => void run()}>{busy ? '检测中…' : '重新检测'}</LinkButton></span>
        </div>
      </div>
    </details>
  );
}

export default function Home() {
  const {
    conn, node, nodes, extNodes, selectedId, autoMode, setNodeId, setPage, openNodes, openSettings,
    t, test, tested, sources, traffic, routing, cfIps, cfLines, cfTestedAt, stats, loadStats, service,
  } = useApp();
  const speed = useSpeed();
  const live = conn === 'on';
  const sourceNameOf = useMemo(() => {
    const m = new Map(sources.map(s => [s.id, s.name]));
    const own = sources.find(s => s.own);
    if (own) m.set('own', own.name);
    return (src: string) => m.get(src) ?? '';
  }, [sources]);

  const rows = useMemo(() => [
    ...nodes.filter(n => !n.optimizedIndex).map(n => ({ id: n.id, city: n.city, name: n.name, src: 'own', srcName: sourceNameOf('own'), ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.filter(n => !n.optimizedIndex).map(n => ({ id: n.id, city: n.city, name: n.name, src: n.src, srcName: sourceNameOf(n.src), ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
  ], [nodes, extNodes, sourceNameOf]);

  const quick = useMemo(() => {
    const byMs = [...rows].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9));
    const top = byMs.slice(0, 5);
    const cur = rows.find(r => r.id === selectedId);
    return cur && !top.some(r => r.id === cur.id) ? [cur, ...top] : top;
  }, [rows, selectedId]);

  const dupCities = useMemo(() => {
    const c = new Map<string, number>();
    for (const r of quick) c.set(r.city, (c.get(r.city) ?? 0) + 1);
    return new Set([...c.entries()].filter(([, n]) => n > 1).map(([k]) => k));
  }, [quick]);

  const selectedRow = rows.find(r => r.id === selectedId);
  const activeRow = rows.find(r => r.id === node.id);
  const manualFullName = selectedRow ? selectedRow.name : '所选线路';
  const activeTail = lineTail(node.city, node.name);
  const heroSubtitle = conn === 'on'
    ? [node.city + (activeTail ? ` ${activeTail}` : ''), activeRow?.srcName, autoMode ? '自动选线' : '已固定'].filter(Boolean).join(' · ')
    : conn === 'connecting'
      ? '正在建立加密连接，请稍候…'
      : conn === 'down'
        ? '断线保护已阻断流量，不会回落直连'
        : `点击右侧开始保护流量 · ${autoMode ? '默认自动选线' : `已固定 ${manualFullName}`}`;

  useEffect(() => { if (conn === 'on') loadStats(); }, [conn, loadStats]);
  const counterProps = { locale: 'zh-CN', tabular: true, duration: 0.4, bounce: 0.1, stagger: 0.025, motionBlur: false, intro: false, fontSize: 24, fontWeight: 600 } as const;
  const weekUp = stats ? stats.hours.reduce((s, h) => s + h.up, 0) / 1024 ** 3 : null;
  const weekDown = stats ? stats.hours.reduce((s, h) => s + h.down, 0) / 1024 ** 3 : null;
  const bestGain = useMemo(() => {
    let best: number | null = null;
    for (const l of cfLines) {
      if (!l.active || l.baseMs === null || l.bestMs === null) continue;
      const g = l.baseMs - l.bestMs;
      if (g > 0 && (best === null || g > best)) best = g;
    }
    return best;
  }, [cfLines]);
  const badSources = sources.filter(s => s.lastError).length;
  const modeLabel = traffic.mode === 'tun' ? '虚拟网卡' : traffic.mode === 'proxy' ? '仅系统代理' : '两者都开';
  const ruleCount = routing.rules.filter(r => r.enabled).length;

  return (
    <div className="flex flex-col gap-[var(--sp-4)]">
      <Hero subtitle={heroSubtitle} />
      <ProtectionBanner />
      <ProxyDriftBanner />
      <ProxyOnlyBanner />
      <DownBanner />
      {badSources > 0 && (
        <div role="alert" className="flex items-center justify-between gap-[var(--sp-3)] rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[var(--warn-bg)] px-[var(--sp-4)] py-[var(--sp-3)]">
          <span className="text-[length:var(--fs-body)] font-medium text-[var(--warn)]">{badSources} 个订阅更新失败</span>
          <LinkButton onClick={() => openNodes('sources')}>查看来源</LinkButton>
        </div>
      )}
      {service !== 'ok' && (
        <div role="alert" className="flex items-center justify-between gap-[var(--sp-3)] rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[var(--warn-bg)] px-[var(--sp-4)] py-[var(--sp-3)]">
          <span className="text-[length:var(--fs-body)] font-medium text-[var(--warn)]">核心服务未运行，连接前需要先修复</span>
          <LinkButton onClick={() => openSettings('diagnostics')}>前往诊断</LinkButton>
        </div>
      )}

      {/* 四格实时指标：连接前后结构稳定不跳动，数字与单位保持 4px 呼吸间距 */}
      <div className={`card grid grid-cols-2 divide-x divide-[var(--line)] transition-opacity duration-200 sm:grid-cols-4 ${live ? 'opacity-100' : 'opacity-65'}`}>
        <Metric label="延迟">{live && node.ms != null && node.ms > 0
          ? <span className="inline-flex items-baseline gap-[4px]" style={{ color: t.ok }}>
              <Counter value={node.ms} decimals={0} minDigits={2} {...counterProps} />
              <span className="text-[length:var(--fs-footnote)] font-normal text-[var(--muted)]">ms</span>
            </span>
          : <span className="text-[var(--muted)]">—</span>}</Metric>
        <Metric label="出口 IP"><span className="min-w-0 truncate">{live ? node.exit : '—'}</span></Metric>
        <Metric label="上传">{live
          ? <span className="inline-flex items-baseline gap-[4px]">
              <Counter value={speed.up} decimals={1} {...counterProps} />
              <span className="text-[length:var(--fs-footnote)] font-normal text-[var(--muted)]">MB/s</span>
            </span>
          : <span className="text-[var(--muted)]">—</span>}</Metric>
        <Metric label="下载">{live
          ? <span className="inline-flex items-baseline gap-[4px]">
              <Counter value={speed.down} decimals={1} {...counterProps} />
              <span className="text-[length:var(--fs-footnote)] font-normal text-[var(--muted)]">MB/s</span>
            </span>
          : <span className="text-[var(--muted)]">—</span>}</Metric>
      </div>

      <div className="grid gap-[var(--sp-4)] min-[900px]:grid-cols-[1.15fr_1fr]">
        <Section title="快速切线" actions={<LinkButton onClick={() => openNodes('lines')}>管理全部线路</LinkButton>}>
          <div className="flex flex-col gap-[2px]">
            <button type="button" onClick={() => setNodeId(AUTO_ID)} data-testid="home-auto"
              className={`list-row w-full text-left ${autoMode ? 'bg-[var(--sel)]' : ''}`}>
              <span className="text-[length:var(--fs-callout)] font-semibold">自动选择</span>
              <span className="text-[length:var(--fs-footnote)] text-[var(--muted)]">异常时自动切换可用线路</span>
              {autoMode && <span className="ml-auto text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">当前</span>}
            </button>
            {quick.map(n => {
              const tail = lineTail(n.city, n.name);
              const showSrc = dupCities.has(n.city) && n.srcName;
              return (
                <button key={n.id} type="button" disabled={n.skipped} onClick={() => setNodeId(n.id)} data-testid="home-quick-row"
                  className={`list-row w-full text-left ${n.id === selectedId ? 'bg-[var(--sel)]' : ''} ${n.skipped ? 'cursor-not-allowed' : ''}`}>
                  <span className="shrink-0 text-[length:var(--fs-callout)] font-semibold" data-testid="node-location">{n.city}</span>
                  {tail && <span className="min-w-0 truncate text-[length:var(--fs-footnote)] text-[var(--muted)]" data-testid="node-original-name">{tail}</span>}
                  {showSrc && <span className="tag shrink-0">{n.srcName}</span>}
                  {n.id === node.id && live && <span className="shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">使用中</span>}
                  <span className="ml-auto shrink-0">
                    {n.skipped ? <span className="pill pill-mute">暂不可用</span>
                      : test === 'running' && !tested.includes(n.id) ? <RowSpinner />
                      : <MsPill ms={conn === 'down' ? null : n.ms} />}
                  </span>
                </button>
              );
            })}
          </div>
          {!autoMode && (
            <p className="mt-[var(--sp-2)] flex items-center justify-between gap-2 border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-footnote)] text-[var(--muted)]">
              <span className="truncate">已固定 {manualFullName}，不会自动换线</span>
              <LinkButton onClick={() => setNodeId(AUTO_ID)}>改回自动</LinkButton>
            </p>
          )}
        </Section>

        <div className="flex flex-col gap-[var(--sp-4)]">
          <Section title="网络概览">
            <div className="row">
              <div className="min-w-0">
                <div className="row-label">接管方式</div>
                <div className="row-hint">{modeLabel} · {ruleCount} 条自定义规则生效</div>
              </div>
              <LinkButton onClick={() => setPage('network')}>更改</LinkButton>
            </div>
            <div className="row">
              <div className="min-w-0">
                <div className="row-label">优选 IP</div>
                <div className="row-hint">
                  {cfTestedAt ? `${new Date(cfTestedAt * 1000).toLocaleDateString('zh-CN')} 测速` : '还没测速'}
                  {bestGain !== null ? ` · 快 ${bestGain} ms` : ''}
                  {cfIps.length ? ` · ${cfIps.length} 个地址` : ''}
                </div>
              </div>
              <LinkButton onClick={() => setPage('cf')}>去测速</LinkButton>
            </div>
            <div className="row">
              <div className="min-w-0">
                <div className="row-label">本周用量</div>
                <div className="row-hint tnum">
                  {weekDown !== null && weekUp !== null ? `下载 ${weekDown.toFixed(1)} GB · 上传 ${weekUp.toFixed(2)} GB` : '连接后开始统计'}
                </div>
              </div>
              <LinkButton onClick={() => setPage('analysis')}>查看分析</LinkButton>
            </div>
          </Section>

          <Health />
        </div>
      </div>
    </div>
  );
}
