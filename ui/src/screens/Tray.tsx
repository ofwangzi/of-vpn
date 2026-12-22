import Counter from '../components/rb/Counter/Counter';
import { useApp } from '../store';
import { api, IS_MOCK } from '../backend';
import { orbStateOf } from '../ui/orbState';
import { Wordmark } from '../ui/Wordmark';
import { NodeGlideList } from '../ui/NodeGlideList';
import { GlassCard } from '../components/liquid-glass/glass-card';
import type { GlassOptics } from '../components/liquid-glass/glass-layer';
import { GlassBtn } from '../ui/gl/NativeGlass';
import ErrorBoundary from '../ui/ErrorBoundary';
import { AUTO_ID } from '../copy';
import { ConnStatus, ConnSwitch, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner } from '../ui/shared';
import { lineTail } from '../ui/lineTail';
import { WorldMap } from '../ui/WorldMap';

/** 托盘小窗专属液态玻璃光学参数：浅色清透折射壁纸并带细白折光边，深色中性烟熏通透不发灰。 */
const TRAY_CARD_OPTICS: GlassOptics = {
  borderColor: '#ffffff',
  borderAlpha: 0.78,
  borderWidth: 1,
  outlineColor: '#0f172a',
  outlineAlpha: 0.08,
  outlineWidth: 0.75,
  refraction: 1.05,
  saturation: 1.65,
  dark: {
    tintColor: '#1e1e24',
    tint: 0.68,
    borderColor: '#ffffff',
    borderAlpha: 0.24,
    outlineColor: '#000000',
    outlineAlpha: 0.42,
  },
};

/** 托盘底部主按钮克制投影，避免有色蓝影溢出托盘卡片圆角外缘。 */
const TRAY_BTN_OPTICS: GlassOptics = {
  shadow: 0.35,
  shadowSoftness: 1.8,
  shadowOffset: 0.55,
};

function InfoRow({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="flex h-[26px] items-center justify-between gap-3 text-[length:var(--fs-caption)]">
      <span className="text-[var(--muted)]">{k}</span>
      <span className="min-w-0 truncate text-right font-medium">{children}</span>
    </div>
  );
}

export default function Tray() {
  const { t, mode, conn, test, node, nodes, extNodes, sources, selectedId, setNodeId, setView, view, win11, reducedTransparency, dnsFallbackOffer, rCtrl, locale, tr, protectionLost, proxyDrift, appliedMode } = useApp();
  const apple = !win11;
  const shellRadius = win11 ? 8 : 24;

  const live = conn === 'on';
  const compact = conn === 'down' || protectionLost || proxyDrift || appliedMode === 'proxy' || Boolean(dnsFallbackOffer);
  type Row = { id: string; label: string; originalName: string; ms: number | null; src: string };
  const own = sources.find(s => s.own);
  const ownRows: Row[] = nodes.filter(n => !n.skipped && !n.optimizedIndex).map(n => ({ id: n.id, label: n.city, originalName: lineTail(n.city, n.name), ms: n.ms, src: 'own' }));
  const extRows: Row[] = extNodes.filter(n => !n.skipped && !n.optimizedIndex).map(n => ({ id: n.id, label: n.city, originalName: lineTail(n.city, n.name), ms: n.ms, src: n.src }));
  const ranked = [...ownRows, ...extRows].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9));
  const cur = ranked.find(r => r.id === selectedId);
  const best = ranked.slice(0, 4);
  // 托盘固定呈现「自动选择 + 最多 4 条快捷线路」共 5 行，确保常规态一屏完整无多余滚动条
  const pickN = cur && !best.some(b => b.id === cur.id) ? [cur, ...best.slice(0, 3)] : best;
  const srcOf = (id: string) => (id === 'own' ? own : sources.find(s => s.id === id));
  const opts = [
    { value: AUTO_ID, label: tr('tray.autoRecommended'), dimTag: false, tag: selectedId == null ? tr('common.current') : undefined },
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

  const inner = (
    <div className="relative z-[1] flex min-h-0 flex-1 flex-col">
      <div className="flex shrink-0 items-center gap-2 px-0.5 pb-2.5">
        <div className="flex min-w-0 flex-col gap-1">
          <Wordmark height={19} mode={dark ? 'dark' : 'light'} state={os} />
          <ConnStatus size="sm" mark={false} />
        </div>
        <div className="ml-auto"><ConnSwitch /></div>
      </div>

      {/* 托盘主体：常规态一屏完整展示无滚动条；仅在多条告警横幅同时出现时允许内部滚动保可达性 */}
      <div className="scroll-thin flex min-h-0 flex-1 flex-col gap-2 overflow-x-hidden overflow-y-auto border-t border-[var(--line)] pt-2">
        {!compact && <div className="relative h-[64px] shrink-0 overflow-hidden">
          <div className="absolute left-0" style={{ top: -8 }}>
            {/* 关闭城市标签避免与连线重叠，当前城市已在下方信息区中清晰展示 */}
            <WorldMap width={320} state={os} mode={mode} exitGeo={node.geo} exitLabel={node.city} nodeKey={node.id} dotR={0.85} labels={false} />
          </div>
        </div>}
        <ProtectionBanner compact />
        <ProxyDriftBanner compact />
        <ProxyOnlyBanner compact />
        {conn === 'down' && <DownBanner compact />}
        {dnsFallbackOffer && (
          <button type="button" onClick={() => { if (IS_MOCK || view !== 'tray') setView('main'); else api.openMain().catch(() => {}); }}
            className="btn w-full shrink-0 text-[length:var(--fs-caption)]">
            {tr('tray.dnsPending')}
          </button>
        )}
        <div className="shrink-0 border-t border-[var(--line)] px-1 pt-2 pb-1">
          <InfoRow k={tr('tray.currentLine')}>{conn === 'down' || conn === 'off' ? '—' : `${node.city}${lineTail(node.city, node.name) ? ` · ${lineTail(node.city, node.name)}` : ''}`}</InfoRow>
          <InfoRow k={tr('home.metricLatency')}>
            {live && node.ms != null && node.ms > 0
              ? <span className="inline-flex items-baseline gap-[3px]" style={{ color: t.ok }}>
                  <Counter value={node.ms} locale={locale} decimals={0} minDigits={2} tabular duration={0.4} bounce={0.1} motionBlur={false} intro={false} fontSize={12} fontWeight={600} />
                  <span className="font-normal text-[var(--muted)]">ms</span>
                </span>
              : '—'}
          </InfoRow>
          <InfoRow k={tr('home.metricExitIp')}><span className="tnum">{live ? node.exit : '—'}</span></InfoRow>
        </div>
        <div className="flex min-h-[138px] flex-1 flex-col border-t border-[var(--line)] pt-2 pb-1" data-testid="tray-quick">
          <div className="mb-1 shrink-0 px-1 text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('tray.quickSwitch')}</div>
          <div className="scroll-thin min-h-0 flex-1 overflow-x-hidden overflow-y-auto">
            <NodeGlideList options={opts} value={selectedId ?? AUTO_ID} onChange={setNodeId} accentColor={t.ok} row={30}
              highlightColor={dark ? 'rgba(255,255,255,0.09)' : 'rgba(22,22,24,0.06)'} textColor={t.text} radius={rCtrl} />
          </div>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-2 border-t border-[var(--line)] pt-2.5">
        <GlassBtn
          variant="accent"
          size="sm"
          optics={apple ? TRAY_BTN_OPTICS : undefined}
          onClick={() => { if (IS_MOCK || view !== 'tray') setView('main'); else api.openMain().catch(() => {}); }}
          className="flex-1 font-semibold"
        >
          {tr('tray.openMain')}
        </GlassBtn>
        <button type="button" onClick={() => { api.quitApp().catch(() => {}); }}
          className={`btn-ghost h-[32px] shrink-0 px-3 hover:bg-[var(--bad-bg)] hover:text-[var(--bad)] ${apple ? '!rounded-[12px]' : ''}`}>{tr('tray.quit')}</button>
      </div>
    </div>
  );

  return (
    <ErrorBoundary className="grid h-full max-h-[544px] w-full max-w-[344px] place-items-center">
      {apple && !reducedTransparency ? (
        <GlassCard
          tint={0.66}
          blur={6}
          optics={TRAY_CARD_OPTICS}
          className="tray-card relative flex h-full max-h-[544px] w-full max-w-[344px] flex-col rounded-[24px] p-3 text-[var(--text)]"
        >
          {inner}
        </GlassCard>
      ) : (
        <div
          className={`tray-card relative flex h-full max-h-[544px] w-full max-w-[344px] flex-col overflow-hidden p-3 text-[var(--text)] ${win11 ? 'glass-surface-card' : 'tray-glass-bg'}`}
          style={{ borderRadius: `${shellRadius}px`, boxShadow: apple && reducedTransparency ? 'var(--glass-shadow)' : undefined }}
        >
          {inner}
        </div>
      )}
    </ErrorBoundary>
  );
}
