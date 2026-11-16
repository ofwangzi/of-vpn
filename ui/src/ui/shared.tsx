import { StyleSwitch } from './fluent';
import StatusMark from '../components/rb/StatusMark/StatusMark';
import ShinyText from '../components/rb/ShinyText/ShinyText';
import SwipeToast from '../components/rb/SwipeToast/SwipeToast';
import WarmTooltip from '../components/rb/WarmTooltip/WarmTooltip';
import { DOWN_COPY } from '../copy';
import { PROXY_ONLY_SHORT } from '../screens/trafficModel';
import { fmtElapsed, useApp } from '../store';
import type { ReactElement, ReactNode } from 'react';
import { IWarn } from './icons';
import { ClipPrompt, LinkPrompt } from './Subs';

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
        <span className="font-semibold leading-snug text-[var(--bad)]">{DOWN_COPY}</span>
      ) : (
        <span className="font-semibold text-[var(--muted)]">未连接</span>
      )}
    </div>
  );
}

export function DownBanner({ compact = false }: { compact?: boolean }) {
  const { conn, connect, requestDisconnect } = useApp();
  if (conn !== 'down') return null;
  return (
    <div className={`flex items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[14px]'}`} role="alert">
      <span className="mt-[1px] shrink-0"><IWarn /></span>
      <div className="min-w-0 flex-1 font-semibold leading-snug">{DOWN_COPY}</div>
      <Tip content="再试一次。这期间仍然暂停上网">
        <button onClick={connect} className="btn shrink-0 h-7 text-[12px]">重试</button>
      </Tip>
      <Tip content="断开后会用本地网络直接上网">
        <button onClick={() => void requestDisconnect()} className="btn shrink-0 h-7 text-[12px]">断开</button>
      </Tip>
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

/** P0-2 drift guard: another program changed the system proxy while connected. */
export function ProxyDriftBanner({ compact = false }: { compact?: boolean }) {
  const { proxyDrift, conn, restoreSystemProxy } = useApp();
  if (!proxyDrift || (conn !== 'on' && conn !== 'down')) return null;
  return (
    <div data-testid="proxy-drift" className={`flex items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[color-mix(in_srgb,var(--warn)_12%,transparent)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[14px]'}`} role="alert">
      <span className="mt-[1px] shrink-0 text-[var(--warn)]"><IWarn /></span>
      <div className="min-w-0 flex-1">
        <div className="font-semibold text-[var(--warn)]">系统代理被其他程序改掉了</div>
        {!compact && <div className="mt-0.5 text-[var(--text)] opacity-80">走系统代理的应用现在可能不经过 ofVPN。</div>}
      </div>
      <button type="button" data-testid="proxy-restore" onClick={() => void restoreSystemProxy()} className="btn shrink-0 h-7 text-[12px]">恢复</button>
    </div>
  );
}

/** P0-2: connected in 仅系统代理 mode — say plainly what is not protected. */
export function ProxyOnlyBanner({ compact = false }: { compact?: boolean }) {
  const { appliedMode, setPage } = useApp();
  if (appliedMode !== 'proxy') return null;
  return (
    <div data-testid="proxy-only-banner" className={`flex items-start gap-2.5 rounded-[8px] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[color-mix(in_srgb,var(--warn)_12%,transparent)] ${compact ? 'px-3 py-2 text-[12px]' : 'px-4 py-3 text-[13px]'}`}>
      <span className="mt-[1px] shrink-0 text-[var(--warn)]"><IWarn /></span>
      <div className="min-w-0 flex-1 leading-snug">{PROXY_ONLY_SHORT}</div>
      {!compact && <button type="button" onClick={() => setPage('settings')} className="btn shrink-0 h-7 text-[12px]">改设置</button>}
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
      <LinkPrompt />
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

/** 设置子页面的标题：返回按钮放在左边（右上角是窗口按钮，放右边滚动时会被压住）。 */
export function SubPageHeader({ title, onBack, className = '' }: { title: ReactNode; onBack: () => void; className?: string }) {
  return (
    <div className={`flex h-9 items-center gap-2 ${className}`}>
      <button type="button" onClick={onBack} data-testid="back-settings" aria-label="返回设置"
        className="flex h-7 items-center gap-1 rounded-[6px] px-1.5 text-[12.5px] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)]">
        <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M7.5 2.5 4 6l3.5 3.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" /></svg>
        设置
      </button>
      <span className="text-[var(--line2)]" aria-hidden="true">/</span>
      <h1 className="page-title">{title}</h1>
    </div>
  );
}
