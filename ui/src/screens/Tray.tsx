import GlassSurface from '../components/rb/GlassSurface/GlassSurface';
import Counter from '../components/rb/Counter/Counter';
import { useApp } from '../store';
import { api, IS_MOCK } from '../backend';
import { orbStateOf } from '../ui/orbState';
import { Wordmark } from '../ui/Wordmark';
import { NodeGlideList } from '../ui/NodeGlideList';
import ErrorBoundary from '../ui/ErrorBoundary';
import { AUTO_ID } from '../copy';
import { ConnStatus, ConnSwitch, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner, Tip } from '../ui/shared';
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
  const { t, mode, conn, test, node, nodes, extNodes, sources, selectedId, setNodeId, setView, view, uiStyle, dnsFallbackOffer } = useApp();
  const live = conn === 'on';
  // quick switch: fastest lines by name, plus the manually chosen one. Protocol stays off the row.
  type Row = { id: string; label: string; originalName: string; ms: number | null; src: string };
  const own = sources.find(s => s.own);
  const ownRows: Row[] = nodes.filter(n => !n.skipped && !n.optimizedIndex).map(n => ({ id: n.id, label: n.city, originalName: n.name, ms: n.ms, src: 'own' }));
  const extRows: Row[] = extNodes.filter(n => !n.skipped && !n.optimizedIndex).map(n => ({ id: n.id, label: n.city, originalName: n.name, ms: n.ms, src: n.src }));
  const ranked = [...ownRows, ...extRows].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9));
  const cur = ranked.find(r => r.id === selectedId);
  const best = ranked.slice(0, 5);
  const pickN = (cur && !best.some(b => b.id === cur.id) ? [cur, ...best] : best).slice(0, 6);
  const srcOf = (id: string) => (id === 'own' ? own : sources.find(s => s.id === id));
  const opts = [
    { value: AUTO_ID, label: '自动选择（推荐）', dimTag: false, tag: selectedId == null ? '当前' : undefined },
    ...pickN.map(r => {
      const s = srcOf(r.src);
      return { value: r.id, label: r.label, originalName: r.originalName, dimTag: !!s && !s.own && !s.auto,
        tag: conn === 'down' || r.ms == null ? undefined : `${r.ms} ms` };
    }),
  ];
  const dark = mode === 'dark';
  const os = orbStateOf(conn, test);
  const plate = dark ? 'rgba(22,23,28,0.62)' : 'rgba(255,253,248,0.68)';
  const plateLine = dark ? 'rgba(243,240,232,0.07)' : 'rgba(26,25,22,0.06)';
  const P = { background: plate, boxShadow: `inset 0 0 0 1px ${plateLine}` };
  return (
    // 页面抛错时显示可恢复的兜底卡片（尺寸对齐托盘卡片），不再整个白屏；顶栏在包裹层外仍可操作
    // 托盘卡片整体是液态玻璃；里面的文字都放在实底内板上（内板不是玻璃，不叠玻璃）
    // 托盘窗口固定 560px：卡片限高 540，超出部分由快速切换列表内滚，避免告警出现时裁掉底部按钮
    <ErrorBoundary className="grid h-[540px] w-[340px] place-items-center">
    <GlassSurface width={340} height={540} borderRadius={uiStyle === 'classic' ? 16 : 8} renderer="svg" brightness={dark ? 48 : 62} opacity={0.93}
      blur={uiStyle === 'classic' ? 16 : 12} displace={uiStyle === 'classic' ? 0.3 : 0.12} backgroundOpacity={dark ? 0.3 : 0.32} saturation={uiStyle === 'classic' ? 1.6 : 1.2} distortionScale={uiStyle === 'classic' ? -80 : -40}
      redOffset={0} greenOffset={0} blueOffset={0} className="tray-card"
      style={{ boxShadow: 'var(--shadow)' }}>
      <div className="flex h-full w-full flex-col gap-2.5 p-1.5 text-[var(--text)]">
        <div className="flex shrink-0 items-center gap-2 px-1">
          <div className="flex min-w-0 flex-col gap-1 py-1">
            <Wordmark height={19} mode={dark ? 'dark' : 'light'} state={os} />
            <ConnStatus size="sm" mark={false} />
          </div>
          <div className="ml-auto"><ConnSwitch /></div>
        </div>
        <div className="scroll-thin flex min-h-0 flex-1 flex-col gap-2.5 overflow-y-auto">
        <div className="shrink-0 overflow-hidden rounded-[var(--r-card)]" style={P}>
          <div className="relative h-[66px] overflow-hidden">
            <div className="absolute left-0" style={{ top: -6 }}>
              <WorldMap width={328} state={os} mode={mode} exitGeo={node.geo} exitLabel={node.city} nodeKey={node.id} dotR={0.85} />
            </div>
          </div>
        </div>
        <ProtectionBanner compact />
        <ProxyDriftBanner compact />
        <ProxyOnlyBanner compact />
        {conn === 'down' && <DownBanner compact />}
        {dnsFallbackOffer && (
          // 托盘没有 Toasts 面：同意弹窗只在主窗口渲染，这里给一条可见的去处，避免连接静默挂起
          <button onClick={() => (IS_MOCK || view !== 'tray' ? setView('main') : api.openMain())}
            className="btn h-8 w-full shrink-0 text-[12px]" style={P}>
            节点解析待确认 · 去主窗口
          </button>
        )}
        <div className="shrink-0 rounded-[var(--r-card)] px-3 py-1" style={P}>
          <InfoRow k="当前线路">{conn === 'down' || conn === 'off' ? '—' : node.city}</InfoRow>
          <InfoRow k="延迟">{live && node.ms != null && node.ms > 0 ? <span style={{ color: t.ok }}><Counter value={node.ms} decimals={0} minDigits={2} suffix=" ms" tabular duration={0.45} bounce={0.12} motionBlur={false} intro={false} fontSize={12.5} fontWeight={600} /></span> : '—'}</InfoRow>
          <InfoRow k="线路出口 IP"><span className="tnum">{live ? node.exit : '—'}</span></InfoRow>
        </div>
        <div className="shrink-0 rounded-[var(--r-card)] px-1.5 pt-1.5 pb-1" style={P} data-testid="tray-quick">
          <div className="mb-0.5 px-1.5 text-[11.5px] text-[var(--muted)]">快速切换</div>
          <NodeGlideList options={opts} value={selectedId ?? AUTO_ID} onChange={setNodeId} accentColor={t.ok}
            highlightColor={dark ? 'rgba(243,240,232,0.08)' : 'rgba(26,25,22,0.06)'} textColor={t.text} />
        </div>
        </div>
        <Tip content="打开完整窗口">
          <button onClick={() => (IS_MOCK || view !== 'tray' ? setView('main') : api.openMain())}
            className="btn h-9 w-full shrink-0 font-semibold" style={P}>打开主窗口</button>
        </Tip>
      </div>
    </GlassSurface>
    </ErrorBoundary>
  );
}
