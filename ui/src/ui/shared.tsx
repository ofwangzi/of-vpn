import { StyleSwitch } from './fluent';
import StatusMark from '../components/rb/StatusMark/StatusMark';
import ShinyText from '../components/rb/ShinyText/ShinyText';
import SwipeToast from '../components/rb/SwipeToast/SwipeToast';
import WarmTooltip from '../components/rb/WarmTooltip/WarmTooltip';
import { fmtElapsed, useApp } from '../store';
import type { ReactElement, ReactNode } from 'react';
import { IWarn } from './icons';
import { ClipPrompt } from './Subs';

export function ConnSwitch() {
  const { conn, connect, disconnect } = useApp();
  const on = conn === 'on' || conn === 'connecting';
  return (
    <StyleSwitch
      checked={on}
      onChange={v => (v ? connect() : disconnect())}
      disabled={conn === 'connecting'}
      size="lg"
      label="连接"
    />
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
  const { conn, elapsed, t, test } = useApp();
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
        <span className="font-semibold"><Shiny text="连接中…" /></span>
      ) : conn === 'down' ? (
        <span className="font-semibold whitespace-nowrap text-[var(--bad)]">已断开，不会回落直连</span>
      ) : (
        <span className="font-semibold text-[var(--muted)]">未连接</span>
      )}
    </div>
  );
}

export function DownBanner({ compact = false }: { compact?: boolean }) {
  const { conn, connect } = useApp();
  if (conn !== 'down') return null;
  return (
    <div className={`flex items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[14px]'}`} role="alert">
      <span className="mt-[1px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1">
        <div className="font-semibold">所有节点不可用，已断开</div>
        <div className="mt-0.5 text-[var(--text)] opacity-80">不会回落直连，流量已阻断，直到有可用节点。</div>
      </div>
      {!compact && (
        <button onClick={connect} className="btn shrink-0 h-7 text-[12px]">重试</button>
      )}
    </div>
  );
}

/** The service reports the kill switch is not armed while connected (crash, failed re-arm). */
export function ProtectionBanner({ compact = false }: { compact?: boolean }) {
  const { protectionLost, conn, disconnect } = useApp();
  if (!protectionLost || (conn !== 'on' && conn !== 'down')) return null;
  return (
    <div className={`flex items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[14px]'}`} role="alert">
      <span className="mt-[1px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1">
        <div className="font-semibold">断网保护已失效</div>
        <div className="mt-0.5 text-[var(--text)] opacity-80">后台服务异常，节点断开时流量可能直接出去。请断开后重新连接；仍不行请修复服务。</div>
      </div>
      {!compact && (
        <button onClick={disconnect} className="btn shrink-0 h-7 text-[12px]">断开</button>
      )}
    </div>
  );
}

export function Toasts() {
  const { toasts, dropToast, t, mode } = useApp();
  return (
    <div className="pointer-events-none absolute right-4 bottom-4 z-40 flex w-[356px] flex-col justify-end">
      {toasts.map(x => (
        <div key={x.id} className="glass-toast pointer-events-auto">
          <SwipeToast inline open title={x.title} description={x.description}
            icon={x.tone === 'bad' ? <span style={{ color: t.bad }}><IWarn /></span> : x.tone === 'warn' ? <span style={{ color: t.warn }}><IWarn /></span> : undefined}
            duration={5000} fuse="bottom" slideMs={320} settleBounce={0.16} swipeDistance={40} pauseOnHover width={356} radius={8}
            background={mode === 'dark' ? 'rgba(37,40,48,0.62)' : 'rgba(255,255,255,0.6)'} color={t.text} fuseColor={x.tone === 'bad' ? t.bad : x.tone === 'ok' ? t.ok : t.warn}
            closeButton onClose={() => dropToast(x.id)} />
        </div>
      ))}
      <ClipPrompt />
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
