import Counter from '../components/rb/Counter/Counter';
import { useApp } from '../store';
import { api, IS_MOCK } from '../backend';
import { orbStateOf } from '../ui/orbState';
import { Wordmark } from '../ui/Wordmark';
import { NodeGlideList } from '../ui/NodeGlideList';
import ErrorBoundary from '../ui/ErrorBoundary';
import { AUTO_ID } from '../copy';
import { ConnStatus, ConnSwitch, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner } from '../ui/shared';
import { lineTail } from '../ui/lineTail';
import { WorldMap } from '../ui/WorldMap';

function InfoRow({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="flex h-[28px] items-center justify-between gap-3 text-[length:var(--fs-caption)]">
      <span className="text-[var(--muted)]">{k}</span>
      <span className="min-w-0 truncate text-right font-medium">{children}</span>
    </div>
  );
}

export default function Tray() {
  const { t, mode, conn, test, node, nodes, extNodes, sources, selectedId, setNodeId, setView, view, uiStyle, dnsFallbackOffer, rCtrl } = useApp();
  const live = conn === 'on';
  type Row = { id: string; label: string; originalName: string; ms: number | null; src: string };
  const own = sources.find(s => s.own);
  const ownRows: Row[] = nodes.filter(n => !n.skipped && !n.optimizedIndex).map(n => ({ id: n.id, label: n.city, originalName: lineTail(n.city, n.name), ms: n.ms, src: 'own' }));
  const extRows: Row[] = extNodes.filter(n => !n.skipped && !n.optimizedIndex).map(n => ({ id: n.id, label: n.city, originalName: lineTail(n.city, n.name), ms: n.ms, src: n.src }));
  const ranked = [...ownRows, ...extRows].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9));
  const cur = ranked.find(r => r.id === selectedId);
  const best = ranked.slice(0, 5);
  const pickN = (cur && !best.some(b => b.id === cur.id) ? [cur, ...best] : best).slice(0, 6);
  const srcOf = (id: string) => (id === 'own' ? own : sources.find(s => s.id === id));
  const opts = [
    { value: AUTO_ID, label: '自动选择（推荐）', dimTag: false, tag: selectedId == null ? '当前' : undefined },
    ...pickN.map(r => {
      const s = srcOf(r.src);
      return {
        value: r.id, label: r.label, originalName: r.originalName, dimTag: !!s && !s.own && !s.auto,
        tag: conn === 'down' || r.ms == null ? undefined : `${r.ms} ms`,
      };
    }),
  ];
  const dark = mode === 'dark';
  const os = orbStateOf(conn, test);
  const plate = dark ? 'rgba(26, 29, 35, 0.78)' : 'rgba(255, 255, 255, 0.88)';
  const plateLine = dark ? 'rgba(255, 255, 255, 0.08)' : 'rgba(22, 22, 24, 0.07)';
  const P = { background: plate, boxShadow: `inset 0 0 0 1px ${plateLine}` };
  const shellRadius = uiStyle === 'win11' ? 8 : 16;

  return (
    <ErrorBoundary className="grid h-[544px] w-[344px] place-items-center">
      <div className="glass-surface-card tray-card flex h-[544px] w-[344px] flex-col gap-2.5 overflow-hidden p-3 text-[var(--text)]"
        style={{ borderRadius: `${shellRadius}px` }}>
        <div className="flex shrink-0 items-center gap-2 px-0.5">
          <div className="flex min-w-0 flex-col gap-1">
            <Wordmark height={19} mode={dark ? 'dark' : 'light'} state={os} />
            <ConnStatus size="sm" mark={false} />
          </div>
          <div className="ml-auto"><ConnSwitch /></div>
        </div>

        <div className="scroll-thin flex min-h-0 flex-1 flex-col gap-2.5 overflow-y-auto">
          <div className="shrink-0 overflow-hidden rounded-[var(--r-card)]" style={P}>
            <div className="relative h-[68px] overflow-hidden">
              <div className="absolute left-0" style={{ top: -6 }}>
                {/* 关闭城市标签避免与连线重叠，当前城市已在下方信息卡中清晰展示 */}
                <WorldMap width={320} state={os} mode={mode} exitGeo={node.geo} exitLabel={node.city} nodeKey={node.id} dotR={0.85} labels={false} />
              </div>
            </div>
          </div>
          <ProtectionBanner compact />
          <ProxyDriftBanner compact />
          <ProxyOnlyBanner compact />
          {conn === 'down' && <DownBanner compact />}
          {dnsFallbackOffer && (
            <button type="button" onClick={() => (IS_MOCK || view !== 'tray' ? setView('main') : api.openMain())}
              className="btn w-full shrink-0 text-[length:var(--fs-caption)]" style={P}>
              节点解析待确认 · 去主窗口
            </button>
          )}
          <div className="shrink-0 rounded-[var(--r-card)] px-3 py-1.5" style={P}>
            <InfoRow k="当前线路">{conn === 'down' || conn === 'off' ? '—' : `${node.city}${lineTail(node.city, node.name) ? ` · ${lineTail(node.city, node.name)}` : ''}`}</InfoRow>
            <InfoRow k="延迟">
              {live && node.ms != null && node.ms > 0
                ? <span className="inline-flex items-baseline gap-[3px]" style={{ color: t.ok }}>
                    <Counter value={node.ms} decimals={0} minDigits={2} tabular duration={0.4} bounce={0.1} motionBlur={false} intro={false} fontSize={12} fontWeight={600} />
                    <span className="font-normal text-[var(--muted)]">ms</span>
                  </span>
                : '—'}
            </InfoRow>
            <InfoRow k="出口 IP"><span className="mono tnum">{live ? node.exit : '—'}</span></InfoRow>
          </div>
          <div className="shrink-0 rounded-[var(--r-card)] px-1.5 pt-2 pb-1.5" style={P} data-testid="tray-quick">
            <div className="mb-1 px-2 text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">快速切换</div>
            <NodeGlideList options={opts} value={selectedId ?? AUTO_ID} onChange={setNodeId} accentColor={t.ok}
              highlightColor={dark ? 'rgba(255,255,255,0.09)' : 'rgba(22,22,24,0.06)'} textColor={t.text} radius={rCtrl} />
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2 pt-0.5">
          <button type="button" onClick={() => (IS_MOCK || view !== 'tray' ? setView('main') : api.openMain())}
            className="btn flex-1 font-semibold" style={P}>打开主窗口</button>
          <button type="button" onClick={() => void api.quitApp()}
            className="btn-ghost h-[32px] shrink-0 px-3 hover:bg-[var(--bad-bg)] hover:text-[var(--bad)]">退出</button>
        </div>
      </div>
    </ErrorBoundary>
  );
}
