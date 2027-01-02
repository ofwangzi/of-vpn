import { useEffect, useRef, useState } from 'react';
import Counter from '../components/rb/Counter/Counter';
import { useApp } from '../store';
import { api, IS_MOCK } from '../backend';
import { orbStateOf } from './orbState';
import { Wordmark } from './Wordmark';
import { AiGuardHome } from '../screens/AiGuard';
import { NodeGlideList } from './NodeGlideList';
import type { GlassOptics } from '../components/liquid-glass/glass-layer';
import { GlassBtn } from './gl/NativeGlass';
import { AUTO_ID } from '../copy';
import { ConflictBanner, ConnStatus, ConnSwitch, CorpVpnStatusLine, DownBanner, ProtectionBanner, ProxyDriftBanner, ProxyOnlyBanner, SubscriptionErrorBanner } from './shared';
import { lineTail } from './lineTail';
import { WorldMap } from './WorldMap';
import { MiniWindowControls } from './SettingsButton';

/** 托盘底部主按钮克制投影，避免有色蓝影溢出托盘卡片圆角外缘。 */
const TRAY_BTN_OPTICS: GlassOptics = {
  shadow: 0.35,
  shadowSoftness: 1.8,
  shadowOffset: 0.55,
};

function InfoRow({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="flex h-[26px] items-center justify-between gap-3 text-[length:var(--fs-caption)]">
      <span className="shrink-0 text-[var(--muted)]">{k}</span>
      <span className="min-w-0 truncate text-right font-medium">{children}</span>
    </div>
  );
}

/** Keep Mini's window controls mounted above the scrolling page and its detail views. */
export function CompactHeader({ onExpand, showConnection = true }: { onExpand?: () => void; showConnection?: boolean }) {
  const { mode, conn, test } = useApp();
  const spacing = !onExpand ? 'px-0.5 pb-2.5' : showConnection ? 'px-3.5 pb-2.5' : 'border-b border-[var(--line)] px-3 pb-2';
  return (
    <div data-testid={onExpand ? 'mini-top-bar' : undefined} className={`flex shrink-0 items-center gap-2 ${spacing}`}>
      <div className="flex min-w-0 flex-col gap-1">
        <Wordmark height={showConnection ? 19 : 17} mode={mode} state={orbStateOf(conn, test)} />
        {showConnection && <ConnStatus size="sm" mark={false} />}
      </div>
      <div className={`ml-auto flex shrink-0 items-center ${onExpand ? 'gap-[var(--caption-gap)]' : ''}`}>
        {onExpand && <MiniWindowControls onExpand={onExpand} />}
        {showConnection && <ConnSwitch />}
      </div>
    </div>
  );
}

export interface TrayCardContentProps {
  /** 'tray' = standalone tray popover (360×560) with Open Main / Quit footer;
   *  'mini' = main window shrunk to Mini tier (360–679px) with Expand button & bottom nav in shell. */
  variant: 'tray' | 'mini';
  onExpand?: () => void;
}

export function TrayCardContent({ variant, onExpand }: TrayCardContentProps) {
  const {
    t, mode, conn, test, node, nodes, extNodes, sources, selectedId, setNodeId,
    setView, view, win11, dnsFallbackOffer, rCtrl, locale, tr,
  } = useApp();
  const apple = !win11;
  const mapWrapRef = useRef<HTMLDivElement | null>(null);
  const [mapW, setMapW] = useState(320);

  useEffect(() => {
    const el = mapWrapRef.current;
    if (!el) return;
    const measure = () => {
      const w = Math.floor(el.clientWidth);
      if (w >= 200) setMapW(w);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const live = conn === 'on';
  type Row = { id: string; label: string; originalName: string; ms: number | null; src: string };
  const own = sources.find(s => s.own);
  const ownRows: Row[] = nodes.filter(n => !n.skipped && (!n.optimizedIndex || n.id === selectedId)).map(n => ({ id: n.id, label: n.city, originalName: lineTail(n.city, n.name), ms: n.ms, src: 'own' }));
  const extRows: Row[] = extNodes.filter(n => !n.skipped && (!n.optimizedIndex || n.id === selectedId)).map(n => ({ id: n.id, label: n.city, originalName: lineTail(n.city, n.name), ms: n.ms, src: n.src }));
  const ranked = [...ownRows, ...extRows].sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9));
  const cur = ranked.find(r => r.id === selectedId);
  const best = ranked.slice(0, 4);
  // 托盘与 Mini 模式统一呈现「自动选择 + 最多 4 条快捷线路」共 5 行，确保常规态一屏完整无多余滚动条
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

  const openFull = () => {
    if (variant === 'mini' && onExpand) {
      onExpand();
      return;
    }
    if (IS_MOCK || view !== 'tray') setView('main');
    else api.openMain().catch(() => {});
  };

  return (
    <div className="relative z-[1] flex min-h-0 flex-1 flex-col" data-testid={variant === 'tray' ? 'tray-card-content' : undefined}>
      {variant === 'tray' && <CompactHeader />}

      {/* 主体：常规态一屏完整展示无滚动条；仅在多条告警横幅同时出现时允许内部滚动保可达性 */}
      <div className="scroll-thin flex min-h-0 flex-1 flex-col gap-2 overflow-x-hidden overflow-y-auto border-t border-[var(--line)] pt-2">
        <div ref={mapWrapRef} className="relative h-[64px] w-full shrink-0 overflow-hidden">
          <div className="absolute left-0" style={{ top: -8 }}>
            <WorldMap width={mapW} state={os} mode={mode} exitGeo={node.geo} exitLabel={node.city} nodeKey={node.id} dotR={0.85} labels={false} />
          </div>
        </div>
        <ConflictBanner compact />
        <ProtectionBanner compact />
        <ProxyDriftBanner compact />
        <ProxyOnlyBanner compact />
        {conn === 'down' && <DownBanner compact />}
        {variant === 'mini' && <SubscriptionErrorBanner compact />}
        {variant === 'mini' && <AiGuardHome compact />}
        <CorpVpnStatusLine compact />
        {dnsFallbackOffer && (
          <button type="button" onClick={openFull} className="btn w-full shrink-0 text-[length:var(--fs-caption)]">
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
        <div className="flex shrink-0 flex-col border-t border-[var(--line)] pt-2 pb-1" data-testid="tray-quick">
          <div className="mb-1 shrink-0 px-1 text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('tray.quickSwitch')}</div>
          <div className={variant === 'mini' ? 'bounded-list scroll-thin max-h-[min(29vh,160px)]' : undefined}>
            <NodeGlideList options={opts} value={selectedId ?? AUTO_ID} onChange={setNodeId} accentColor={t.ok} row={30}
              highlightColor={dark ? 'rgba(255,255,255,0.09)' : 'rgba(22,22,24,0.06)'} textColor={t.text} radius={rCtrl} />
          </div>
        </div>
      </div>

      {variant === 'tray' && (
        <div className="flex shrink-0 items-center gap-2 border-t border-[var(--line)] pt-2.5">
          <GlassBtn
            variant="accent"
            size="sm"
            optics={apple ? TRAY_BTN_OPTICS : undefined}
            onClick={openFull}
            className="flex-1 font-semibold"
          >
            {tr('tray.openMain')}
          </GlassBtn>
          <button type="button" onClick={() => { api.quitApp().catch(() => {}); }}
            className="btn-ghost h-[32px] shrink-0 px-3 hover:bg-[var(--bad-bg)] hover:text-[var(--bad)]">{tr('tray.quit')}</button>
        </div>
      )}
    </div>
  );
}
