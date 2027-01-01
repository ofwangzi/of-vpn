import { StyleSwitch } from './fluent';
import StatusMark from '../components/rb/StatusMark/StatusMark';
import { useEffect, useState } from 'react';
import ShinyText from '../components/rb/ShinyText/ShinyText';
import SwipeToast from '../components/rb/SwipeToast/SwipeToast';
import WarmTooltip from '../components/rb/WarmTooltip/WarmTooltip';
import { proxyOnlyShort } from '../screens/trafficModel';
import type { DetectedCorpVpn } from '../backend';
import { trBackendText, trConnStage, type DictKey, type Locale } from '../i18n';
import { fmtElapsed, useApp } from '../store';
import { useRef, type ReactElement, type ReactNode } from 'react';
import { IWarn } from './icons';
import { Dialog } from './kit';
import { GlassBtn } from './gl/NativeGlass';
import { ClipPrompt, DnsFallbackPrompt, LinkPrompt } from './Subs';

export function ConnSwitch() {
  const { conn, connect, requestDisconnect, tr } = useApp();
  // `down` stays on: another click is disconnect, not a reconnect.
  const on = conn === 'on' || conn === 'connecting' || conn === 'down';
  return (
    <StyleSwitch
      checked={on}
      onChange={v => (v ? connect() : void requestDisconnect())}
      disabled={conn === 'connecting'}
      size="lg"
      label={on ? tr('conn.disconnectApp') : tr('conn.connectApp')}
    />
  );
}

/** 主窗口首页用的显式连接按钮：Apple 风格采用原厂 WebGL2 GlassButton（有色/透明液态折射与拖拽回弹），Fluent 2 保持原生主按钮。 */
export function ConnButton() {
  const { conn, connect, requestDisconnect, tr } = useApp();
  if (conn === 'connecting') {
    return (
      <GlassBtn variant="clear" size="lg" disabled className="min-w-[100px] opacity-60">
        {tr('conn.connecting')}
      </GlassBtn>
    );
  }
  if (conn === 'on' || conn === 'down') {
    return (
      <GlassBtn variant="clear" size="lg" onClick={() => void requestDisconnect()} className="min-w-[100px]">
        {tr('conn.disconnect')}
      </GlassBtn>
    );
  }
  return (
    <GlassBtn variant="accent" size="lg" onClick={connect} className="min-w-[100px]">
      {tr('conn.connect')}
    </GlassBtn>
  );
}

export function Shiny({ text }: { text: string }) {  const { t } = useApp();
  return (
    <ShinyText text={text} trigger="loop" speed={3.2} shineWidth={36} softness={0.9} bands={1} glow={0}
      easing="smooth" angle={120} pauseOnHover={false} color={t.muted} shineColor={t.text} />
  );
}

/** 独立叶子计时器：固定等宽数字最小宽度与 style 隔离，既避免跳秒引发整窗 Layout，又不触发 contain: layout 导致基线偏移。 */
function ElapsedClock({ since, active, visible }: { since: number | null; active: boolean; visible: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active || !since || !visible) return;
    if (typeof location !== 'undefined' && new URLSearchParams(location.search).get('freeze') === '1') return;
    const h = window.setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(h);
  }, [active, since, visible]);
  const elapsed = active && since ? Math.max(0, Math.floor((now - since) / 1000)) : 0;
  return (
    <span
      className="tnum inline-flex min-w-[54px] items-center leading-none text-[var(--muted)]"
      style={{ contain: 'style' }}
    >
      {fmtElapsed(elapsed)}
    </span>
  );
}

export function ConnStatus({ size = 'md', mark = true }: { size?: 'lg' | 'md' | 'sm'; mark?: boolean }) {
  const { conn, since, visible, t, test, connStage, locale, tr } = useApp();
  const status = conn === 'on' ? 'done' : conn === 'connecting' ? 'running' : conn === 'down' ? 'failed' : 'pending';
  const fs = size === 'lg' ? 'text-[length:var(--fs-status-lg)] tracking-[-0.01em]' : size === 'md' ? 'text-[length:var(--fs-body)]' : 'text-[length:var(--fs-caption)]';
  return (
    <div className={`flex min-w-0 items-center gap-2 leading-none ${fs}`} role="status" aria-live="polite">
      {mark && (
        <span className="inline-flex shrink-0 items-center justify-center">
          <StatusMark status={status} size={size === 'md' ? 18 : 16} strokeWidth={2} spinDuration={1100} arcLength={0.68}
            drawDuration={240} fillOpacity={0.12} strike={false} color={t.muted} doneColor={t.ok} errorColor={t.bad} />
        </span>
      )}
      {conn === 'on' && test === 'running' ? (
        <span className="inline-flex items-center font-semibold leading-none"><Shiny text={tr('conn.testing')} /></span>
      ) : conn === 'on' ? (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap leading-none">
          <span className="inline-flex items-center font-semibold leading-none">{tr('conn.connected')}</span>
          <span aria-hidden="true" className="inline-flex items-center leading-none text-[var(--muted)] opacity-70">·</span>
          <ElapsedClock since={since} active={conn === 'on'} visible={visible} />
        </span>
      ) : conn === 'connecting' ? (
        <span className="inline-flex items-center font-semibold leading-none"><Shiny text={connStage ? `${trConnStage(connStage, locale)}…` : tr('conn.connecting')} /></span>
      ) : conn === 'down' ? (
        <span className="font-semibold leading-snug text-[var(--bad)]">{tr('conn.down')}</span>
      ) : (
        <span className="inline-flex items-center font-semibold leading-none text-[var(--muted)]">{tr('conn.disconnected')}</span>
      )}
    </div>
  );
}

export function DownBanner({ compact = false }: { compact?: boolean }) {
  const { conn, connect, requestDisconnect, protectionLost, appliedMode, tr } = useApp();
  if (conn !== 'down' || protectionLost) return null;
  const protectedMode = appliedMode === 'tun' || appliedMode === 'both';
  return (
    <div data-testid="down-banner" className={`flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'flex-wrap px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-body)]'}`} role="alert">
      <span className="mt-[1px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1 leading-snug" data-selectable>
        <div className="font-semibold">{protectedMode ? tr('banner.downProtectedTitle') : tr('banner.downProxyTitle')}</div>
        <p className="mt-[4px] text-[length:var(--fs-caption)] text-[var(--text)]">{protectedMode ? tr('banner.downProtectedDesc') : tr('banner.downProxyDesc')}</p>
      </div>
      <div className={`flex shrink-0 gap-[8px] ${compact ? 'w-full justify-end' : ''}`}>
        <button type="button" onClick={connect} className="btn btn-sm">{compact ? tr('common.retry') : tr('banner.retryConnect')}</button>
        <button type="button" onClick={() => void requestDisconnect()} className="btn btn-sm">{compact ? tr('conn.disconnect') : tr('conn.disconnectApp')}</button>
      </div>
    </div>
  );
}

export function ConfirmHost() {
  const { ask, answerAsk, tr } = useApp();
  const cancel = useRef<HTMLButtonElement>(null);
  if (!ask) return null;
  return (
    <Dialog title={ask.title ?? tr('common.confirmTitle')} onClose={() => answerAsk(false)} initialFocus={cancel} testid="confirm-dialog" width={400}
      footer={<>
        <button type="button" ref={cancel} onClick={() => answerAsk(false)} className="btn" data-testid="confirm-cancel">{tr('common.cancel')}</button>
        <button type="button" onClick={() => answerAsk(true)} className={ask.danger ? 'btn-danger' : 'btn-accent'} data-testid="confirm-ok">{ask.confirmLabel}</button>
      </>}>
      <p className={`text-[length:var(--fs-body)] leading-relaxed text-[var(--text)] ${ask.danger ? 'rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] px-[var(--sp-3)] py-[var(--sp-2)]' : ''}`}>{ask.message}</p>
    </Dialog>
  );
}

/** 格式化单个已检测分流企业 VPN 的状态摘要文案。 */
export function formatCorpVpnSummary(
  vpn: DetectedCorpVpn,
  tr: (key: DictKey, vars?: Record<string, string | number>) => string,
  locale: Locale,
): string {
  const suffixes = vpn.dnsSuffixes.filter(Boolean);
  if (suffixes.length > 0) {
    return tr('corpVpn.detected', {
      name: vpn.name,
      count: vpn.subnets.length,
      suffixes: suffixes.join(locale === 'zh-CN' ? '、' : ', '),
    });
  }
  return tr('corpVpn.detectedNoSuffix', {
    name: vpn.name,
    count: vpn.subnets.length,
  });
}

/** 网络接管冲突告警横幅：当检测到其他代理或全隧道企业 VPN 抢占网络时显示。 */
export function ConflictBanner({ compact = false }: { compact?: boolean }) {
  const { conflict, locale, tr } = useApp();
  if (!conflict) return null;
  return (
    <div
      data-testid="conflict-banner"
      role="alert"
      className={`flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-body)]'}`}
    >
      <span className="mt-[2px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1 break-words leading-snug" data-selectable>
        <div className="font-semibold">{tr('conflict.title')}</div>
        <div className="mt-0.5 text-[length:var(--fs-caption)] text-[var(--text)] opacity-90">{trBackendText(conflict.message, locale)}</div>
      </div>
    </div>
  );
}

/** 自动检测到的分流企业 VPN 状态摘要条。 */
export function CorpVpnStatusLine({ compact = false }: { compact?: boolean }) {
  const { corpVpns, locale, tr } = useApp();
  if (!corpVpns.length) return null;
  return (
    <div
      data-testid="corp-vpn-status"
      className={`flex shrink-0 items-start gap-2 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--info)_28%,transparent)] bg-[var(--info-bg)] text-[var(--text)] ${compact ? 'px-2.5 py-1.5 text-[length:var(--fs-caption)]' : 'px-3 py-2 text-[length:var(--fs-caption)]'}`}
    >
      <span
        aria-hidden="true"
        className="mt-[5px] size-[6px] shrink-0 rounded-full"
        style={{ background: 'var(--info)' }}
      />
      <div className="min-w-0 flex-1 space-y-0.5 break-words leading-snug" data-selectable>
        {corpVpns.map(vpn => (
          <div key={`${vpn.name}:${vpn.interface}`}>{formatCorpVpnSummary(vpn, tr, locale)}</div>
        ))}
      </div>
    </div>
  );
}

/** The service reports the kill switch is not armed while connected (crash, failed re-arm). */
export function ProtectionBanner({ compact = false }: { compact?: boolean }) {
  const { protectionLost, conn, requestDisconnect, tr } = useApp();
  if (!protectionLost || (conn !== 'on' && conn !== 'down')) return null;
  return (
    <div className={`flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-body)]'}`} role="alert">
      <span className="mt-[1px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1" data-selectable>
        <div className="font-semibold">{tr('banner.protLostTitle')}</div>
        <div className="mt-0.5 text-[var(--text)] opacity-80">{tr('banner.protLostDesc')}</div>
      </div>
      {!compact && (
        <button type="button" onClick={requestDisconnect} className="btn shrink-0 h-7 text-[length:var(--fs-caption)]">{tr('conn.disconnect')}</button>
      )}
    </div>
  );
}

/** P0-2 drift guard: another program changed the system proxy while connected. */
export function ProxyDriftBanner({ compact = false }: { compact?: boolean }) {
  const { proxyDrift, conn, restoreSystemProxy, tr } = useApp();
  if (!proxyDrift || (conn !== 'on' && conn !== 'down')) return null;
  return (
    <div data-testid="proxy-drift" className={`flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[color-mix(in_srgb,var(--warn)_12%,transparent)] ${compact ? 'px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-body)]'}`} role="alert">
      <span className="mt-[1px] shrink-0 text-[var(--warn)]"><IWarn /></span>
      <div className="min-w-0 flex-1" data-selectable>
        <div className="font-semibold text-[var(--warn)]">{tr('banner.driftTitle')}</div>
        {!compact && <div className="mt-0.5 text-[var(--text)] opacity-80">{tr('banner.driftDesc')}</div>}
      </div>
      <button type="button" data-testid="proxy-restore" onClick={() => void restoreSystemProxy()} className="btn shrink-0 h-7 text-[length:var(--fs-caption)]">{tr('banner.restoreProxy')}</button>
    </div>
  );
}

export function PendingReloadBanner() {
  const { pendingReload, connStage, applyPendingReload, tr } = useApp();
  const [busy, setBusy] = useState(false);
  if (!pendingReload) return null;
  const apply = async () => {
    setBusy(true);
    try { await applyPendingReload(); } finally { setBusy(false); }
  };
  return (
    <div data-testid="pending-reload" className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3 py-2">
      <div role="status" className="min-w-0 flex-1 text-pretty">
        <div className="text-sm font-semibold">{tr('banner.pendingReloadTitle')}</div>
        <div className="text-xs text-[var(--muted)]">{tr('banner.pendingReloadDesc')}</div>
      </div>
      <button type="button" disabled={busy || Boolean(connStage)} onClick={() => void apply()} className="btn shrink-0 disabled:opacity-50">
        {tr(busy ? 'banner.applyingReload' : 'banner.applyPendingReload')}
      </button>
    </div>
  );
}

/** P0-2: connected in 仅系统代理 mode — say plainly what is not protected. */
export function ProxyOnlyBanner({ compact = false }: { compact?: boolean }) {
  const { appliedMode, setPage, locale, tr } = useApp();
  if (appliedMode !== 'proxy') return null;
  return (
    <div data-testid="proxy-only-banner" className={`flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[color-mix(in_srgb,var(--warn)_12%,transparent)] ${compact ? 'px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-caption)]'}`}>
      <span className="mt-[1px] shrink-0 text-[var(--warn)]"><IWarn /></span>
      <div className="min-w-0 flex-1 leading-snug">
        <p>{tr('banner.proxyOnlyTitle')}</p>
        <details className="mt-[8px] text-[length:var(--fs-caption)]">
          <summary className="cursor-pointer text-[var(--muted)]">{tr('banner.proxyOnlySummary')}</summary>
          <p className="mt-[4px]">{proxyOnlyShort(locale)}</p>
        </details>
      </div>
      {!compact && <button type="button" onClick={() => setPage('network')} className="btn shrink-0 h-7 text-[length:var(--fs-caption)]">{tr('banner.goSettings')}</button>}
    </div>
  );
}

export function Toasts({ width = 356, prompts = true }: { width?: number; prompts?: boolean }) {
  const { toasts, dropToast, t, mode, win11, tr } = useApp();
  return (
    <div className="pointer-events-none absolute right-4 bottom-4 z-40 flex max-w-[calc(100vw-32px)] flex-col justify-end" style={{ width }}>
      {toasts.map(x => (
        <div key={x.id} className="glass-toast pointer-events-auto">
          <SwipeToast inline open title={x.title} description={x.description} role={x.tone === 'bad' ? 'alert' : 'status'} ariaLive={x.tone === 'bad' ? 'assertive' : 'polite'}
            icon={x.tone === 'bad' ? <span style={{ color: t.bad }}><IWarn /></span> : x.tone === 'warn' ? <span style={{ color: t.warn }}><IWarn /></span> : undefined}
            /* 成功提示自动消失；警告与错误需要用户知道，留在原地直到手动关闭（HIG：避免自动消失的定时元素） */
            duration={x.tone === 'ok' ? 4000 : 0} fuse="bottom" slideMs={320} settleBounce={0.16} swipeDistance={40} pauseOnHover width={width} radius={win11 ? 8 : 16}
            /* Toast 外层含位移动画与合成层，WebView2 下 backdrop-filter 可能失效，需使用高不透明度浮层底色确保文字绝不与底层卡片叠字 */
            background={mode === 'dark' ? (win11 ? 'rgba(43,43,48,0.97)' : 'rgba(36,36,42,0.96)') : (win11 ? 'rgba(255,255,255,0.97)' : 'rgba(255,255,255,0.96)')} color={t.text} fuseColor={x.tone === 'bad' ? t.bad : x.tone === 'ok' ? t.ok : t.warn}
            closeButton closeLabel={tr('common.close')} onClose={() => dropToast(x.id)} />
        </div>
      ))}
      {prompts && <><ClipPrompt /><LinkPrompt /><DnsFallbackPrompt /></>}
    </div>
  );
}

export function Tip({ content, children, side = 'top', className }: { content: ReactNode; children: ReactElement<Record<string, unknown>>; side?: 'top' | 'right' | 'bottom' | 'left'; className?: string }) {
  const { t, win11 } = useApp();
  return (
    <WarmTooltip content={content} side={side} size="sm" radius={win11 ? 4 : 8} gap={8} arrow popDuration={120} popScale={0.98} popBlur={0}
      showFuse={false} surfaceColor={t.text} inkColor={t.bg} className={`fluent-tip ${className ?? ''}`}>
      {children}
    </WarmTooltip>
  );
}

/** 返回按钮放在左边，避免滚动时被右上角窗口控件遮住。 */
export function SubPageHeader({ title, onBack, backLabel, root, className = '' }: { title: ReactNode; onBack: () => void; backLabel?: string; root?: { label: string; onClick: () => void }; className?: string }) {
  const { tr } = useApp();
  const back = backLabel ?? tr('nav.settings');
  return (
    <div className={`flex h-9 min-w-0 items-center gap-2 ${className}`}>
      {root && <>
        <button type="button" onClick={root.onClick} className="tbtn shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">{root.label}</button>
        <span className="text-[var(--line2)]" aria-hidden="true">/</span>
      </>}
      <button type="button" onClick={onBack} data-testid="back-settings" aria-label={tr('common.backTo', { label: back })}
        className="flex h-7 items-center gap-1 rounded-[var(--r-ctrl)] px-1.5 text-[length:var(--fs-caption)] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]">
        <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M7.5 2.5 4 6l3.5 3.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" /></svg>
        {back}
      </button>
      <span className="text-[var(--line2)]" aria-hidden="true">/</span>
      <h1 className="page-title">{title}</h1>
    </div>
  );
}
