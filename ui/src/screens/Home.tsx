import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import Counter from '../components/rb/Counter/Counter';
import { AUTO_ID, userMsg } from '../copy';
import { api, type IpInfo } from '../backend';
import { WorldMap } from '../ui/WorldMap';
import { Glass } from '../ui/Glass';
import { computeCapsuleMetrics } from '../ui/capsuleOptics';
import { useApp, useSpeed } from '../store';
import { ConnButton, ConnStatus, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner } from '../ui/shared';
import { lineTail } from '../ui/lineTail';
import { OrbBubble, OrbLive } from '../ui/OfOrb';
import { orbStateOf, useOrbSpeech } from '../ui/orbState';
import { MsPill } from '../ui/Win';
import { LinkButton, Metric, Section } from '../ui/kit';
import { interruptionNotice } from './connectionEvidence';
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
function Hero({ subtitle, compact }: { subtitle: string; compact: boolean }) {
  const { conn, node, test, t, mode, uiStyle, tr } = useApp();
  const speech = useOrbSpeech();
  const [ref, w] = useWidth<HTMLDivElement>();
  const os = orbStateOf(conn, test);
  const apple = uiStyle !== 'win11';
  // 双风格统一 Hero 内部光球/标题/按钮光学间距；Apple 保持独立全圆胶囊 37px，Win11 按 R=8、d=13 线性过渡至 6px
  const heroRadius = apple ? Math.round(CAPSULE_H / 2) : 6;
  const heroOptics = computeCapsuleMetrics({
    height: CAPSULE_H,
    outerRadius: Math.round(CAPSULE_H / 2),
    layout: 'icon-both',
    iconSize: 50,
    iconKind: 'circle',
    trailingIconSize: 36,
    trailingIconKind: 'circle',
  });
  return (
    <div ref={ref} className="relative shrink-0 overflow-hidden border border-[var(--line)] bg-[var(--surface)] shadow-[var(--card-shadow)]" style={{ height: compact ? CAPSULE_H + 2 * CAPSULE_BOTTOM + 2 : HERO_H, borderRadius: 'var(--r-map)' }}>
      {!compact && w > 0 && (
        <div className="absolute left-0" style={{ top: MAP_TOP }}>
          <WorldMap width={w} state={os} mode={mode} exitGeo={node.geo} exitLabel={tr('home.exitLabel', { city: node.city })} nodeKey={node.id} labels={false}
            band={{ top: 0, bottom: HERO_H - CAPSULE_BOTTOM - CAPSULE_H - 10 - MAP_TOP }} cover={HERO_H - MAP_TOP} />
        </div>
      )}
      <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 bottom-0 h-[106px]" style={{ background: 'var(--hero-scrim)' }} />
      {!compact && <div className="absolute left-4 z-10 max-w-[360px]" style={{ bottom: CAPSULE_BOTTOM + CAPSULE_H + 8 }}><OrbBubble msg={speech} glass /></div>}
      {w > 0 && (
        <div className="absolute right-3 bottom-3 left-3 z-10">
          <Glass w={w - 24} h={CAPSULE_H} r={heroRadius} tint="clear" style={{ padding: 0 }}>
            <div
              className="flex w-full items-center gap-[var(--sp-3)]"
              style={{ paddingInlineStart: heroOptics.padStart, paddingInlineEnd: heroOptics.padEnd }}
            >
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

/** 连接体检：三个固定目标 + 一次性出口 IP 归属查询。默认直接展开不折叠。 */
function Health() {
  const { conn, node, raw, toast, askConfirm, tr } = useApp();
  const [probes, setProbes] = useState<{ name: string; ms: number | null }[] | null>(null);
  const [probeErr, setProbeErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState<IpInfo | null>(null);
  const [locating, setLocating] = useState(false);
  const probeSeqRef = useRef(0);
  const ipSeqRef = useRef(0);
  const aliveRef = useRef(true);

  useEffect(() => {
    aliveRef.current = true;
    return () => { aliveRef.current = false; };
  }, []);

  const run = async () => {
    if (busy) return;
    const seq = ++probeSeqRef.current;
    setBusy(true); setProbeErr(null);
    try {
      const r = await api.probeHealth();
      if (aliveRef.current && probeSeqRef.current === seq) setProbes(r.targets);
    } catch (e) {
      if (aliveRef.current && probeSeqRef.current === seq) {
        setProbes(null);
        setProbeErr(userMsg(e, tr('home.healthErr')));
      }
    } finally {
      if (aliveRef.current && probeSeqRef.current === seq) setBusy(false);
    }
  };
  useEffect(() => {
    probeSeqRef.current++;
    ipSeqRef.current++;
    setProbes(null); setInfo(null); setProbeErr(null); setBusy(false); setLocating(false);
    if (conn === 'on') {
      const seq = ++probeSeqRef.current;
      setBusy(true);
      api.probeHealth().then(
        r => { if (aliveRef.current && probeSeqRef.current === seq) setProbes(r.targets); },
        e => { if (aliveRef.current && probeSeqRef.current === seq) { setProbes(null); setProbeErr(userMsg(e, tr('home.healthErr'))); } },
      ).finally(() => { if (aliveRef.current && probeSeqRef.current === seq) setBusy(false); });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conn, node.id, raw?.connectionEpoch, raw?.active]);
  useEffect(() => {
    ipSeqRef.current++;
    setInfo(null);
    setLocating(false);
  }, [node.exit]);

  const locate = async () => {
    if (locating || !node.exit || node.exit === '—') return;
    const targetIp = node.exit;
    const seq = ++ipSeqRef.current;
    if (!(await askConfirm(tr('home.ipLookupConfirm'), tr('home.ipLookupOk')))) return;
    if (!aliveRef.current || ipSeqRef.current !== seq) return;
    setLocating(true);
    try {
      const res = await api.lookupIpInfo(targetIp);
      if (aliveRef.current && ipSeqRef.current === seq) setInfo(res);
    } catch (e) {
      if (aliveRef.current && ipSeqRef.current === seq) toast({ title: userMsg(e, tr('home.ipLookupFail')), tone: 'bad' });
    } finally {
      if (aliveRef.current && ipSeqRef.current === seq) setLocating(false);
    }
  };
  if (conn !== 'on') return null;
  const rows = probes ?? [{ name: 'Google', ms: null }, { name: 'Cloudflare', ms: null }, { name: 'GitHub', ms: null }];
  return (
    <div className="card shrink-0" data-testid="health-card">
      <div className="flex min-h-[44px] items-center justify-between gap-[var(--sp-3)] px-[var(--card-pad-x)] pt-[var(--sp-3)] pb-[var(--sp-2)]">
        <span className="section-title shrink-0 whitespace-nowrap">{tr('home.healthTitle')}</span>
        <span className="tnum shrink-0 whitespace-nowrap text-[length:var(--fs-footnote)] text-[var(--muted)]">
          {rows.map(r => (r.ms === null ? '—' : `${r.ms}`)).join(' / ')} ms
        </span>
      </div>
      <div className="border-t border-[var(--line)] px-[var(--card-pad-x)] pt-[var(--sp-3)] pb-[var(--sp-3)]">
        <div className="grid grid-cols-3 divide-x divide-[var(--line)]">
          {rows.map((p, i) => (
            <div key={p.name} className={`flex min-w-0 flex-col gap-[4px] ${i === 0 ? 'pr-2.5' : i === 2 ? 'pl-2.5' : 'px-2.5'}`}>
              <span className="truncate text-[length:var(--fs-caption)] leading-none text-[var(--muted)]">{p.name}</span>
              <span className="tnum whitespace-nowrap text-[length:var(--fs-body)] font-semibold" data-testid={`health-${p.name}`}>
                {busy && !probes ? tr('home.healthChecking') : p.ms === null ? '—' : `${p.ms} ms`}
              </span>
            </div>
          ))}
        </div>
        {probeErr && <div className="mt-[var(--sp-2)] text-[length:var(--fs-footnote)] text-[var(--bad)]" data-testid="health-error">{probeErr}</div>}
        <div className="mt-[var(--sp-2)] flex flex-wrap items-center gap-x-[var(--sp-3)] gap-y-[var(--sp-1)] text-[length:var(--fs-footnote)] text-[var(--muted)]">
          {info ? (
            <span className="min-w-0 truncate" data-testid="ip-info">{[info.country, info.city, info.asn ? `AS${info.asn}` : null, info.organization].filter(Boolean).join(' · ')}</span>
          ) : (
            <LinkButton onClick={() => void locate()} tone="muted">{locating ? tr('home.ipLookupLoading') : tr('home.ipLookupAction')}</LinkButton>
          )}
          <span className="ml-auto"><LinkButton onClick={() => void run()}>{busy ? tr('home.healthCheckingEllipsis') : tr('home.healthRetest')}</LinkButton></span>
        </div>
      </div>
    </div>
  );
}

export default function Home() {
  const {
    conn, node, nodes, extNodes, selectedId, autoMode, setNodeId, setPage, openNodes, openSettings,
    t, test, tested, sources, traffic, routing, cfIps, cfLines, cfTestedAt, stats, loadStats, service, locale, tr,
    appliedMode, protectionLost, proxyDrift, pendingReload,
  } = useApp();
  const speed = useSpeed();
  const live = conn === 'on';
  const sourceNameOf = useMemo(() => {
    const m = new Map(sources.map(s => [s.id, s.name]));
    const own = sources.find(s => s.own);
    if (own && !m.has('own')) m.set('own', own.name);
    return (src: string) => m.get(src) ?? '';
  }, [sources]);

  const rows = useMemo(() => [
    ...nodes.filter(n => !n.optimizedIndex).map(n => ({ id: n.id, city: n.city, name: n.name, src: n.sourceId ?? 'own', srcName: sourceNameOf(n.sourceId ?? 'own'), ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.filter(n => !n.optimizedIndex).map(n => ({ id: n.id, city: n.city, name: n.name, src: n.sourceId ?? n.src, srcName: sourceNameOf(n.sourceId ?? n.src), ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
  ], [nodes, extNodes, sourceNameOf]);

  const quick = useMemo(() => {
    const byMs = [...rows].sort((a, b) => Number(a.skipped) - Number(b.skipped) || (a.ms ?? 1e9) - (b.ms ?? 1e9));
    const top = byMs.slice(0, 5);
    const cur = rows.find(r => r.id === selectedId);
    return cur && !top.some(r => r.id === cur.id) ? [cur, ...top] : top;
  }, [rows, selectedId]);

  const dupCities = useMemo(() => {
    const c = new Map<string, number>();
    for (const r of quick) c.set(r.city, (c.get(r.city) ?? 0) + 1);
    return new Set([...c.entries()].filter(([, n]) => n > 1).map(([k]) => k));
  }, [quick]);

  /** 延迟三档以当前列表最快值为基准：+15ms 内为优，+60ms 内为一般，更慢为差。 */
  const fastest = useMemo(() => {
    let m = Infinity;
    for (const r of quick) if (!r.skipped && r.ms != null && r.ms < m) m = r.ms;
    return Number.isFinite(m) ? m : null;
  }, [quick]);
  const tierOf = (ms: number | null): 'ok' | 'warn' | 'bad' => {
    if (ms == null || fastest == null) return 'ok';
    if (ms <= fastest + 15) return 'ok';
    if (ms <= fastest + 60) return 'warn';
    return 'bad';
  };

  const selectedRow = rows.find(r => r.id === selectedId);
  const activeRow = rows.find(r => r.id === node.id);
  const manualFullName = selectedRow ? selectedRow.name : tr('home.selectedLine');
  const activeTail = lineTail(node.city, node.name);
  const heroSubtitle = conn === 'on'
    ? [node.city + (activeTail ? ` ${activeTail}` : ''), activeRow?.srcName, autoMode ? tr('home.autoSelect') : tr('home.pinned')].filter(Boolean).join(' · ')
    : conn === 'connecting'
      ? tr('home.heroConnecting')
      : conn === 'down'
        ? tr(interruptionNotice(appliedMode, protectionLost).title)
        : autoMode ? tr('home.heroIdleAuto') : tr('home.heroIdleManual', { name: manualFullName });

  useEffect(() => { if (conn === 'on') loadStats(); }, [conn, loadStats]);
  const counterProps = { locale, tabular: true, duration: 0.4, bounce: 0.1, stagger: 0.025, motionBlur: false, intro: false, fontSize: 24, fontWeight: 600 } as const;
  const weekUp = stats ? stats.hours.reduce((s, h) => s + h.up, 0) / 1024 ** 3 : null;
  const weekDown = stats ? stats.hours.reduce((s, h) => s + h.down, 0) / 1024 ** 3 : null;
  const bestGain = useMemo(() => {
    let best: number | null = null;
    for (const l of cfLines) {
      if (!l.active || l.baseMs === null || l.bestMs === null) continue;
      const g = Math.round(l.baseMs - l.bestMs);
      if (g > 0 && (best === null || g > best)) best = g;
    }
    if (best !== null) return best;
    const base = new Map([...nodes, ...extNodes].map(n => [n.name, n.ms]));
    for (const c of [...nodes, ...extNodes]) {
      if (!c.optimizedBase || c.ms == null) continue;
      const b = base.get(c.optimizedBase);
      if (b == null) continue;
      const d = Math.round(b - c.ms);
      if (d > 0 && (best === null || d > best)) best = d;
    }
    return best;
  }, [cfLines, nodes, extNodes]);
  const badSources = sources.filter(s => s.lastError).length;
  const compact = conn === 'down' || protectionLost || proxyDrift || pendingReload || service !== 'ok' || badSources > 0 || appliedMode === 'proxy';
  const modeLabel = traffic.mode === 'tun' ? tr('traffic.modeTun') : traffic.mode === 'proxy' ? tr('traffic.modeProxy') : tr('traffic.modeBoth');
  const ruleCount = routing.rules.filter(r => r.enabled).length;

  return (
    <div className="page-grid h-full min-h-0">
      <h1 className="sr-only">{tr('nav.home')}</h1>
      <Hero subtitle={heroSubtitle} compact={compact} />
      <ProtectionBanner />
      <ProxyDriftBanner />
      <ProxyOnlyBanner />
      <DownBanner />
      {badSources > 0 && (
        <div role="alert" className="flex shrink-0 items-center justify-between gap-[var(--sp-3)] rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[var(--warn-bg)] px-[var(--sp-4)] py-[var(--sp-3)]">
          <span className="text-[length:var(--fs-body)] font-medium text-[var(--warn)]">{tr('home.badSources', { count: badSources })}</span>
          <LinkButton onClick={() => openNodes('sources')}>{tr('home.viewSources')}</LinkButton>
        </div>
      )}
      {service !== 'ok' && (
        <div role="alert" className="flex shrink-0 items-center justify-between gap-[var(--sp-3)] rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[var(--warn-bg)] px-[var(--sp-4)] py-[var(--sp-3)]">
          <span className="text-[length:var(--fs-body)] font-medium text-[var(--warn)]">{tr('home.serviceDown')}</span>
          <LinkButton onClick={() => openSettings('advanced')}>{tr('home.goDiag')}</LinkButton>
        </div>
      )}

      {/* 四格实时指标：连接前后结构稳定不跳动，数字与单位保持 4px 呼吸间距 */}
      <div className={`card grid shrink-0 grid-cols-2 divide-x divide-[var(--line)] transition-opacity duration-200 sm:grid-cols-4 ${live ? 'opacity-100' : 'opacity-65'}`}>
        <Metric label={tr('home.metricLatency')}>{live && node.ms != null && node.ms > 0
          ? <span className="inline-flex items-baseline gap-[4px]" style={{ color: t.ok }}>
              <Counter value={node.ms} decimals={0} minDigits={2} {...counterProps} />
              <span className="text-[length:var(--fs-footnote)] font-normal text-[var(--muted)]">ms</span>
            </span>
          : <span className="text-[var(--muted)]">—</span>}</Metric>
        <Metric label={tr('home.metricExitIp')}>{live
          ? <span
              className={`min-w-0 select-text break-all ${node.exit.length > 15 ? 'text-[14px] leading-[1.35]' : 'text-[clamp(16px,1.8vw,22px)] leading-[1.3]'}`}
              title={node.exit}
            >
              {node.exit}
            </span>
          : <span className="text-[var(--muted)]">—</span>}</Metric>
        <Metric label={tr('home.metricUpload')}>{live
          ? <span className="inline-flex items-baseline gap-[4px]">
              <Counter value={speed.up} decimals={1} {...counterProps} />
              <span className="text-[length:var(--fs-footnote)] font-normal text-[var(--muted)]">MB/s</span>
            </span>
          : <span className="text-[var(--muted)]">—</span>}</Metric>
        <Metric label={tr('home.metricDownload')}>{live
          ? <span className="inline-flex items-baseline gap-[4px]">
              <Counter value={speed.down} decimals={1} {...counterProps} />
              <span className="text-[length:var(--fs-footnote)] font-normal text-[var(--muted)]">MB/s</span>
            </span>
          : <span className="text-[var(--muted)]">—</span>}</Metric>
      </div>

      <div className="grid-2-sym flex-1">
        <Section title={tr('home.quickSwitch')} actions={<LinkButton onClick={() => openNodes('lines')}>{tr('home.manageAllLines')}</LinkButton>}
          className="flex min-h-0 flex-col" bodyClassName="flex min-h-0 flex-1 flex-col">
          <div data-testid="home-quick" className="scroll-thin flex min-h-[132px] flex-1 flex-col gap-[2px] overflow-x-hidden overflow-y-auto pb-1">
            <button type="button" onClick={() => setNodeId(AUTO_ID)} data-testid="home-auto"
              className={`list-row w-full min-w-0 shrink-0 overflow-hidden text-left ${autoMode ? 'bg-[var(--sel)]' : ''}`}>
              <span className="shrink-0 text-[length:var(--fs-callout)] font-semibold">{tr('home.autoTitle')}</span>
              <span className="min-w-0 truncate text-[length:var(--fs-footnote)] text-[var(--muted)]">{tr('home.autoDesc')}</span>
              {autoMode && <span className="ml-auto shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">{tr('common.current')}</span>}
            </button>
            {quick.map(n => {
              const tail = lineTail(n.city, n.name);
              const showSrc = dupCities.has(n.city) && n.srcName;
              return (
                <button key={n.id} type="button" disabled={n.skipped} title={n.skipReason ?? undefined} onClick={() => setNodeId(n.id)} data-testid="home-quick-row"
                  className={`list-row w-full min-w-0 shrink-0 overflow-hidden text-left ${n.id === selectedId ? 'bg-[var(--sel)]' : ''} ${n.skipped ? 'cursor-not-allowed' : ''}`}>
                  <span className="min-w-0 max-w-[55%] truncate text-[length:var(--fs-callout)] font-semibold" data-testid="node-location">{n.city}</span>
                  {tail && <span className="min-w-0 truncate text-[length:var(--fs-footnote)] text-[var(--muted)]" data-testid="node-original-name">{tail}</span>}
                  {showSrc && <span className="tag shrink-0">{n.srcName}</span>}
                  {n.id === node.id && live && <span className="shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">{tr('common.inUse')}</span>}
                  <span className="ml-auto shrink-0">
                    {n.skipped ? <span className="ms-pill pill-mute"><span data-cap-label>{tr('home.unavailable')}</span></span>
                      : test === 'running' && !tested.includes(n.id) ? <RowSpinner />
                      : <MsPill ms={conn === 'down' ? null : n.ms} tier={tierOf(n.ms)} />}
                  </span>
                </button>
              );
            })}
          </div>
          {!autoMode && (
            <p className="mt-[var(--sp-1)] flex shrink-0 items-center justify-between gap-2 border-t border-[var(--line)] pt-[var(--sp-1)] text-[length:var(--fs-footnote)] text-[var(--muted)]">
              <span className="truncate">{tr('home.pinnedHint', { name: manualFullName })}</span>
              <LinkButton onClick={() => setNodeId(AUTO_ID)}>{tr('home.restoreAuto')}</LinkButton>
            </p>
          )}
        </Section>

        <div className="flex flex-col gap-[var(--sp-4)]">
          <Health />

          <Section title={tr('home.overviewTitle')} className="flex flex-1 flex-col">
            <div className="row">
              <div className="min-w-0">
                <div className="row-label">{tr('home.takeoverMode')}</div>
                <div className="row-hint">{tr(live && !pendingReload && appliedMode === traffic.mode ? 'home.takeoverHint' : 'home.takeoverConfigured', { mode: modeLabel, count: ruleCount })}</div>
              </div>
              <LinkButton onClick={() => openSettings('network')}>{tr('home.change')}</LinkButton>
            </div>
            <div className="row">
              <div className="min-w-0">
                <div className="row-label">{tr('home.optimizeIp')}</div>
                <div className="row-hint">
                  {cfTestedAt ? tr('home.testedDate', { date: new Date(cfTestedAt * 1000).toLocaleDateString(locale) }) : tr('home.notTested')}
                  {bestGain !== null ? tr('home.fasterThanBase', { ms: bestGain }) : ''}
                  {cfIps.length ? tr('home.addrCount', { count: cfIps.length }) : ''}
                </div>
              </div>
              <LinkButton onClick={() => setPage('cf')}>{tr('home.goTest')}</LinkButton>
            </div>
            <div className="row">
              <div className="min-w-0">
                <div className="row-label">{tr('home.weekUsage')}</div>
                <div className="row-hint tnum">
                  {weekDown !== null && weekUp !== null ? tr('home.weekUsageVal', { down: weekDown.toFixed(1), up: weekUp.toFixed(2) }) : tr('home.weekUsageEmpty')}
                </div>
              </div>
              <LinkButton onClick={() => setPage('analysis')}>{tr('home.viewAnalysis')}</LinkButton>
            </div>
          </Section>
        </div>
      </div>
    </div>
  );
}
