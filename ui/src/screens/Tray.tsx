import GlassSurface from '../components/rb/GlassSurface/GlassSurface';
import Counter from '../components/rb/Counter/Counter';
import { useApp } from '../store';
import { api, IS_MOCK } from '../backend';
import { OrbBubble, orbStateOf, useOrbSpeech } from '../ui/OfOrb';
import { Wordmark } from '../ui/Wordmark';
import { NodeGlideList } from '../ui/NodeGlideList';
import { ConnStatus, ConnSwitch, DownBanner, ProtectionBanner } from '../ui/shared';
import { WorldMap } from '../ui/WorldMap';

function InfoRow({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="flex h-7 items-center justify-between gap-3 text-[12.5px]">
      <span className="text-[var(--muted)]">{k}</span>
      <span className="min-w-0 truncate text-right font-medium">{children}</span>
    </div>
  );
}

export default function Tray() {
  const { t, mode, conn, test, node, nodes, extNodes, sources, nodeId, setNodeId, setView, view, uiStyle } = useApp();
  const live = conn === 'on';
  const speech = useOrbSpeech();
  // quick switch: fastest usable node per own group + per enabled third-party source (+ the current one).
  // Each row is prefixed with its source name; third-party sources not in auto get a gray latency tag (仅手动).
  type Row = { id: string; label: string; ms: number | null; src: string };
  const fastest = (xs: Row[]) => [...xs].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9))[0];
  const own = sources.find(s => s.own);
  const ownRows: Row[] = nodes.filter(n => !n.skipped).map(n => ({ id: n.id, label: `${n.city} · ${n.group}`, ms: n.ms, src: 'own' }));
  const extRows: Row[] = extNodes.filter(n => !n.skipped).map(n => ({ id: n.id, label: `${n.city} · ${n.proto}`, ms: n.ms, src: n.src }));
  const groupsOwn = [...new Set(nodes.filter(n => !n.skipped).map(n => n.group))];
  const best: Row[] = [
    ...groupsOwn.map(g => fastest(ownRows.filter(r => nodes.find(n => n.id === r.id)?.group === g))),
    ...sources.filter(s => !s.own && s.enabled).map(s => fastest(extRows.filter(r => r.src === s.id))).filter(Boolean),
  ];
  const cur = [...ownRows, ...extRows].find(r => r.id === nodeId);
  const pickN = (cur && !best.some(b => b.id === cur.id) ? [cur, ...best] : best).slice(0, 6);
  const srcOf = (id: string) => (id === 'own' ? own : sources.find(s => s.id === id));
  const opts = pickN.map(r => {
    const s = srcOf(r.src);
    return { value: r.id, label: r.label, prefix: s?.name ?? '', dimTag: !!s && !s.own && !s.auto,
      tag: conn === 'down' || r.ms == null ? undefined : `${r.ms} ms` };
  });
  const dark = mode === 'dark';
  const os = orbStateOf(conn, test);
  const plate = dark ? 'rgba(22,23,28,0.62)' : 'rgba(255,253,248,0.68)';
  const plateLine = dark ? 'rgba(243,240,232,0.07)' : 'rgba(26,25,22,0.06)';
  const P = { background: plate, boxShadow: `inset 0 0 0 1px ${plateLine}` };
  return (
    // 托盘卡片整体是液态玻璃；里面的文字都放在实底内板上（内板不是玻璃，不叠玻璃）
    <GlassSurface width={340} height="auto" borderRadius={uiStyle === 'classic' ? 16 : 8} renderer="svg" brightness={dark ? 48 : 62} opacity={0.93}
      blur={uiStyle === 'classic' ? 16 : 12} displace={uiStyle === 'classic' ? 0.3 : 0.12} backgroundOpacity={dark ? 0.3 : 0.32} saturation={uiStyle === 'classic' ? 1.6 : 1.2} distortionScale={uiStyle === 'classic' ? -80 : -40}
      redOffset={0} greenOffset={0} blueOffset={0} className="tray-card"
      style={{ boxShadow: 'var(--shadow)' }}>
      <div className="flex h-full w-full flex-col gap-2.5 p-1.5 text-[var(--text)]">
        <div className="flex items-center gap-2 px-1">
          <div className="flex min-w-0 flex-col gap-1 py-1">
            <Wordmark height={19} mode={dark ? 'dark' : 'light'} state={os} />
            <ConnStatus size="sm" mark={false} />
          </div>
          <div className="ml-auto"><ConnSwitch /></div>
        </div>
        <div className="overflow-hidden rounded-[var(--r-card)]" style={P}>
          <div className="relative h-[66px] overflow-hidden">
            <div className="absolute left-0" style={{ top: -6 }}>
              <WorldMap width={328} state={os} mode={mode} exitGeo={node.geo} exitLabel={node.city} nodeKey={node.id} dotR={0.85} />
            </div>
          </div>
        </div>
        {speech && <OrbBubble msg={speech} compact />}
        <ProtectionBanner compact />
        {conn === 'down' && <DownBanner compact />}
        <div className="rounded-[var(--r-card)] px-3 py-1" style={P}>
          <InfoRow k="当前节点">{conn === 'down' ? '—' : `${node.city} · ${node.group}`}</InfoRow>
          <InfoRow k="延迟">{live ? <span style={{ color: t.ok }}><Counter value={node.ms ?? 0} decimals={0} minDigits={2} suffix=" ms" tabular duration={0.45} bounce={0.12} motionBlur={false} intro={false} fontSize={12.5} fontWeight={600} /></span> : '—'}</InfoRow>
          <InfoRow k="出口 IP"><span className="tnum">{live ? node.exit : '—'}</span></InfoRow>
        </div>
        <div className="rounded-[var(--r-card)] px-1.5 pt-1.5 pb-1" style={P}>
          <div className="mb-0.5 px-1.5 text-[11.5px] text-[var(--muted)]">快速切换</div>
          <NodeGlideList options={opts} value={nodeId} onChange={setNodeId} accentColor={t.ok}
            highlightColor={dark ? 'rgba(243,240,232,0.08)' : 'rgba(26,25,22,0.06)'} textColor={t.text} />
        </div>
        <button onClick={() => (IS_MOCK || view !== 'tray' ? setView('main') : api.openMain())}
          className="btn h-9 shrink-0 font-semibold" style={P}>打开主窗口</button>
      </div>
    </GlassSurface>
  );
}
