import { StyleSwitch } from './fluent';
import StatusMark from '../components/rb/StatusMark/StatusMark';
import ShinyText from '../components/rb/ShinyText/ShinyText';
import SwipeToast from '../components/rb/SwipeToast/SwipeToast';
import WarmTooltip from '../components/rb/WarmTooltip/WarmTooltip';
import { PROXY_ONLY_SHORT } from '../screens/trafficModel';
import { fmtElapsed, useApp } from '../store';
import type { ReactElement, ReactNode } from 'react';
import { IWarn } from './icons';
import { ClipPrompt, DnsFallbackPrompt, LinkPrompt } from './Subs';

export function ConnSwitch() {
  const { conn, connect, requestDisconnect } = useApp();
  // `down` stays on: another click is disconnect, not a reconnect.
  const on = conn === 'on' || conn === 'connecting' || conn === 'down';
  return (
    <Tip content={on ? '关掉前会先问你。断开后改用本地网络上网' : '打开后上网走线路'}>
      <span className="inline-flex">
        <StyleSwitch
          checked={on}
          onChange={v => (v ? connect() : void requestDisconnect())}
          disabled={conn === 'connecting'}
          size="lg"
          label="连接"
        />
      </span>
    </Tip>
  );
}

export function Shiny({ text }: { text: string }) {
  const { t } = useApp();
  return (
    <ShinyText text={text} trigger="loop" speed={3.2} shineWidth={36} softness={0.9} bands={1} glow={0}
      easing="smooth" angle={120} pauseOnHover={false} color={t.muted} shineColor={t.text} />
  );
}

export function ConnStatus({ size = 'md', mark = true }: { size?: 'lg' | 'md' | 'sm'; mark?: boolean }) {
  const { conn, elapsed, t, test, connStage } = useApp();
  const status = conn === 'on' ? 'done' : conn === 'connecting' ? 'running' : conn === 'down' ? 'failed' : 'pending';
  const fs = size === 'lg' ? 'text-[length:var(--fs-status-lg)] tracking-[-0.01em]' : size === 'md' ? 'text-[length:var(--fs-body)]' : 'text-[12px]';
  return (
    <div className={`flex min-w-0 items-center gap-2 ${fs}`} role="status" aria-live="polite">
      {mark && <StatusMark status={status} size={size === 'md' ? 18 : 16} strokeWidth={2} spinDuration={1100} arcLength={0.68}
        drawDuration={240} fillOpacity={0.12} strike={false} color={t.muted} doneColor={t.ok} errorColor={t.bad} />}
      {conn === 'on' && test === 'running' ? (
        <span className="font-semibold"><Shiny text="测速中…" /></span>
      ) : conn === 'on' ? (
        <span className="flex items-baseline gap-1.5 whitespace-nowrap">
          <span className="font-semibold">已连接</span>
          <span className="text-[var(--muted)]">·</span>
          <span className="tnum text-[var(--muted)]">{fmtElapsed(elapsed)}</span>
        </span>
      ) : conn === 'connecting' ? (
        <span className="font-semibold"><Shiny text={connStage ? `${connStage}…` : '连接中…'} /></span>
      ) : conn === 'down' ? (
        <span className="font-semibold leading-snug text-[var(--bad)]">连接中断</span>
      ) : (
        <span className="font-semibold text-[var(--muted)]">未连接</span>
      )}
    </div>
  );
}

export function DownBanner({ compact = false }: { compact?: boolean }) {
  const { conn, connect, requestDisconnect, protectionLost, appliedMode } = useApp();
  if (conn !== 'down' || protectionLost) return null;
  const protectedMode = appliedMode === 'tun' || appliedMode === 'both';
  return (
    <div data-testid="down-banner" className={`flex shrink-0 items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'flex-wrap px-3 py-2 text-[12px]' : 'px-4 py-3 text-[14px]'}`} role="alert">
      <span className="mt-[1px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1 leading-snug">
        <div className="font-semibold">{protectedMode ? '断线保护中' : '代理连接暂不可用'}</div>
        <p className="mt-[4px] text-[12px] text-[var(--text)]">{protectedMode ? '可重试连接，或断开 ofVPN 后改用本地网络。' : '当前未启用断线保护，部分应用可能直接使用本地网络。'}</p>
      </div>
      <div className={`flex shrink-0 gap-[8px] ${compact ? 'w-full justify-end' : ''}`}>
        <button type="button" onClick={connect} className="btn h-7 text-[12px]">{compact ? '重试' : '重试连接'}</button>
        <button type="button" onClick={() => void requestDisconnect()} className="btn h-7 text-[12px]">{compact ? '断开' : '断开 ofVPN'}</button>
      </div>
    </div>
  );
}

export function ConfirmHost() {
  const { ask, answerAsk } = useApp();
  if (!ask) return null;
  return (
    <div className="fixed inset-0 z-[80] flex items-center justify-center bg-[rgba(8,9,12,0.42)] p-6">
      <div role="dialog" aria-modal="true" aria-label={ask.title ?? '请确认'} data-testid="confirm-dialog" className="w-[400px] max-w-full rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--elevated)] p-5" style={{ boxShadow: 'var(--shadow)' }}>
        {ask.title && (
          <div className={`mb-2 flex items-center gap-2 text-[15px] font-semibold ${ask.danger ? 'text-[var(--bad)]' : 'text-[var(--text)]'}`}>
            {ask.danger && <IWarn />}<span>{ask.title}</span>
          </div>
        )}
        <p className={`text-[14px] leading-relaxed text-[var(--text)] ${ask.danger ? 'rounded-[6px] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] px-3 py-2' : ''}`}>{ask.message}</p>
        <div className="mt-4 flex justify-end gap-2">
          <button type="button" onClick={() => answerAsk(false)} className="btn h-8 text-[12px]" data-testid="confirm-cancel">取消</button>
          <button type="button" onClick={() => answerAsk(true)} className="btn-accent h-8 text-[12px]" data-testid="confirm-ok">{ask.confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}

/** The service reports the kill switch is not armed while connected (crash, failed re-arm). */
export function ProtectionBanner({ compact = false }: { compact?: boolean }) {
  const { protectionLost, conn, requestDisconnect } = useApp();
  if (!protectionLost || (conn !== 'on' && conn !== 'down')) return null;
  return (
    <div className={`flex shrink-0 items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[14px]'}`} role="alert">
      <span className="mt-[1px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1">
        <div className="font-semibold">断线保护未生效</div>
        <div className="mt-0.5 text-[var(--text)] opacity-80">部分流量可能直接使用本地网络。请断开后重新连接；若仍异常，前往设置修复连接服务。</div>
      </div>
      {!compact && (
        <button onClick={requestDisconnect} className="btn shrink-0 h-7 text-[12px]">断开</button>
      )}
    </div>
  );
}

/** P0-2 drift guard: another program changed the system proxy while connected. */
export function ProxyDriftBanner({ compact = false }: { compact?: boolean }) {
  const { proxyDrift, conn, restoreSystemProxy } = useApp();
  if (!proxyDrift || (conn !== 'on' && conn !== 'down')) return null;
  return (
    <div data-testid="proxy-drift" className={`flex shrink-0 items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[color-mix(in_srgb,var(--warn)_12%,transparent)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[14px]'}`} role="alert">
      <span className="mt-[1px] shrink-0 text-[var(--warn)]"><IWarn /></span>
      <div className="min-w-0 flex-1">
        <div className="font-semibold text-[var(--warn)]">部分应用可能未经过 ofVPN</div>
        {!compact && <div className="mt-0.5 text-[var(--text)] opacity-80">系统代理设置已变化，可恢复 ofVPN 的代理设置。</div>}
      </div>
      <button type="button" data-testid="proxy-restore" onClick={() => void restoreSystemProxy()} className="btn shrink-0 h-7 text-[12px]">恢复代理</button>
    </div>
  );
}

/** P0-2: connected in 仅系统代理 mode — say plainly what is not protected. */
export function ProxyOnlyBanner({ compact = false }: { compact?: boolean }) {
  const { appliedMode, setPage } = useApp();
  if (appliedMode !== 'proxy') return null;
  return (
    <div data-testid="proxy-only-banner" className={`flex shrink-0 items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[color-mix(in_srgb,var(--warn)_12%,transparent)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[13px]'}`}>
      <span className="mt-[1px] shrink-0 text-[var(--warn)]"><IWarn /></span>
      <div className="min-w-0 flex-1 leading-snug">
        <p>部分应用可能直接联网，当前模式不提供断线保护。</p>
        <details className="mt-[8px] text-[12px]">
          <summary className="cursor-pointer text-[var(--muted)]">哪些应用可能绕过代理？</summary>
          <p className="mt-[4px]">{PROXY_ONLY_SHORT}</p>
        </details>
      </div>
      {!compact && <button type="button" onClick={() => setPage('network')} className="btn shrink-0 h-7 text-[12px]">改设置</button>}
    </div>
  );
}

export function Toasts({ width = 356, prompts = true }: { width?: number; prompts?: boolean }) {
  const { toasts, dropToast, t, mode } = useApp();
  return (
    <div className="pointer-events-none absolute right-4 bottom-4 z-40 flex max-w-[calc(100vw-32px)] flex-col justify-end" style={{ width }}>
      {toasts.map(x => (
        <div key={x.id} className="glass-toast pointer-events-auto">
          <SwipeToast inline open title={x.title} description={x.description}
            icon={x.tone === 'bad' ? <span style={{ color: t.bad }}><IWarn /></span> : x.tone === 'warn' ? <span style={{ color: t.warn }}><IWarn /></span> : undefined}
            duration={5000} fuse="bottom" slideMs={320} settleBounce={0.16} swipeDistance={40} pauseOnHover width={width} radius={8}
            background={mode === 'dark' ? 'rgba(37,40,48,0.62)' : 'rgba(255,255,255,0.6)'} color={t.text} fuseColor={x.tone === 'bad' ? t.bad : x.tone === 'ok' ? t.ok : t.warn}
            closeButton onClose={() => dropToast(x.id)} />
        </div>
      ))}
      {prompts && <><ClipPrompt /><LinkPrompt /><DnsFallbackPrompt /></>}
    </div>
  );
}

export function Tip({ content, children, side = 'top', className }: { content: ReactNode; children: ReactElement<Record<string, unknown>>; side?: 'top' | 'right' | 'bottom' | 'left'; className?: string }) {
  const { t } = useApp();
  return (
    <WarmTooltip content={content} side={side} size="sm" radius={4} gap={8} arrow popDuration={120} popScale={0.98} popBlur={0}
      showFuse={false} surfaceColor={t.text} inkColor={t.bg} className={`fluent-tip ${className ?? ''}`}>
      {children}
    </WarmTooltip>
  );
}

/** 返回按钮放在左边，避免滚动时被右上角窗口控件遮住。 */
export function SubPageHeader({ title, onBack, backLabel = '设置', root, className = '' }: { title: ReactNode; onBack: () => void; backLabel?: string; root?: { label: string; onClick: () => void }; className?: string }) {
  return (
    <div className={`flex h-9 min-w-0 items-center gap-2 ${className}`}>
      {root && <>
        <button type="button" onClick={root.onClick} className="shrink-0 text-[12.5px] text-[var(--muted)] hover:text-[var(--text)]">{root.label}</button>
        <span className="text-[var(--line2)]" aria-hidden="true">/</span>
      </>}
      <button type="button" onClick={onBack} data-testid="back-settings" aria-label={`返回${backLabel}`}
        className="flex h-7 items-center gap-1 rounded-[6px] px-1.5 text-[12.5px] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]">
        <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M7.5 2.5 4 6l3.5 3.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" /></svg>
        {backLabel}
      </button>
      <span className="text-[var(--line2)]" aria-hidden="true">/</span>
      <h1 className="page-title">{title}</h1>
    </div>
  );
}
