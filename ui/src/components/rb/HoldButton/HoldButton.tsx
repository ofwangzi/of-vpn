'use client';

import React, { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';

export type HoldButtonSize = 'sm' | 'md' | 'lg';
export type HoldButtonDirection = 'right' | 'up';

export interface HoldButtonProps {
  children?: ReactNode;
  doneLabel?: ReactNode;
  backgroundColor?: string;
  fillColor?: string;
  textColor?: string;
  fillTextColor?: string;
  size?: HoldButtonSize;
  radius?: number;
  fillDirection?: HoldButtonDirection;
  holdTime?: number;
  releaseTime?: number;
  pressScale?: number;
  wave?: boolean;
  glow?: boolean;
  resetAfter?: number;
  disabled?: boolean;
  onHold?: () => void;
  className?: string;
  ariaLabel?: string;
  holdHint?: string;
}

type Phase = 'idle' | 'holding' | 'done';
type Input = 'pointer' | 'key' | null;

const nowMs = () => performance.now();
const HIT_PAD = 10;
const LINEAR = (t: number) => t;
const EASE_OUT = (t: number) => 1 - Math.pow(1 - t, 3);
const SIZES: Record<HoldButtonSize, string> = {
  sm: 'h-9 px-4 text-[length:var(--fs-body)]',
  md: 'h-11 px-[22px] text-[length:var(--fs-callout)]',
  lg: 'h-[52px] px-7 text-[length:var(--fs-title)]'
};
const LABEL_SPAN = '[grid-area:1/1] inline-flex items-center gap-2 whitespace-nowrap [transition:opacity_200ms_ease,filter_200ms_ease]';

const HoldButton: React.FC<HoldButtonProps> = ({
  children = 'Hold to delete',
  doneLabel = 'Deleted',
  backgroundColor = '#27272a',
  fillColor = '#5227FF',
  textColor = '#f5f5f5',
  fillTextColor = '#ffffff',
  size = 'md',
  radius = 14,
  holdTime = 2000,
  releaseTime = 200,
  pressScale = 0.97,
  resetAfter = 1200,
  disabled = false,
  onHold,
  className = '',
  ariaLabel,
  holdHint
}) => {
  const [phase, setPhase] = useState<Phase>('idle');
  const [input, setInput] = useState<Input>(null);
  const phaseRef = useRef<Phase>('idle');
  const inputRef = useRef<Input>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const fillRef = useRef<HTMLSpanElement>(null);
  const gesture = useRef<{ pointerId: number | null; start: number; rect: DOMRect | null }>({ pointerId: null, start: 0, rect: null });
  const timers = useRef({ complete: 0, reset: 0 });
  const motion = useRef({ raf: 0, p: 0, from: 0, to: 0, start: 0 });
  const hintId = useId();

  const go = (next: Phase, kind: Input = null) => {
    phaseRef.current = next;
    inputRef.current = kind;
    setPhase(next);
    setInput(kind);
  };

  const clearTimers = () => {
    clearTimeout(timers.current.complete);
    clearTimeout(timers.current.reset);
  };

  const drive = (to: number, duration: number, ease: (t: number) => number) => {
    const m = motion.current;
    cancelAnimationFrame(m.raf);
    m.from = m.p;
    m.to = to;
    m.start = nowMs();
    const step = (now: number) => {
      const t = duration > 0 ? Math.min(1, (now - m.start) / duration) : 1;
      m.p = m.from + (m.to - m.from) * ease(t);
      if (fillRef.current) fillRef.current.style.clipPath = `inset(0 ${((1 - m.p) * 100).toFixed(3)}% 0 0)`;
      if (t < 1) { m.raf = requestAnimationFrame(step); return; }
      m.raf = 0;
      if (m.to === 1) complete();
    };
    m.raf = requestAnimationFrame(step);
  };

  const complete = () => {
    if (phaseRef.current !== 'holding') return;
    const button = buttonRef.current;
    if (!button?.isConnected || button.disabled || document.hidden || !document.hasFocus() ||
        (inputRef.current === 'key' ? document.activeElement !== button : gesture.current.pointerId === null)) {
      release();
      return;
    }
    if (nowMs() - gesture.current.start < holdTime - 50) return;
    clearTimers();
    go('done', inputRef.current);
    onHold?.();
    if (resetAfter > 0) {
      timers.current.reset = window.setTimeout(() => {
        go('idle');
        drive(0, releaseTime, EASE_OUT);
      }, resetAfter);
    }
  };

  const begin = (kind: Input) => {
    if (disabled || phaseRef.current !== 'idle' || !buttonRef.current) return false;
    gesture.current.start = nowMs();
    gesture.current.rect = buttonRef.current.getBoundingClientRect();
    go('holding', kind);
    drive(1, holdTime, LINEAR);
    timers.current.complete = window.setTimeout(complete, holdTime + 100);
    return true;
  };

  const release = () => {
    if (phaseRef.current !== 'holding') return;
    clearTimers();
    go('idle');
    const id = gesture.current.pointerId;
    gesture.current.pointerId = null;
    if (id !== null && buttonRef.current?.hasPointerCapture(id)) buttonRef.current.releasePointerCapture(id);
    drive(0, releaseTime, EASE_OUT);
  };
  const releaseRef = useRef(release);
  useLayoutEffect(() => { releaseRef.current = release; });
  useLayoutEffect(() => { if (disabled) releaseRef.current(); }, [disabled]);

  const endPointer = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (e.pointerId !== gesture.current.pointerId) return;
    gesture.current.pointerId = null;
    try { if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId); } catch {}
    release();
  };

  useEffect(() => {
    if (phase !== 'holding') return undefined;
    const cancel = () => releaseRef.current();
    const onVis = () => { if (document.hidden) cancel(); };
    window.addEventListener('blur', cancel);
    document.addEventListener('visibilitychange', onVis);
    return () => {
      window.removeEventListener('blur', cancel);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [phase]);

  useEffect(() => {
    const t = timers.current;
    const m = motion.current;
    return () => { clearTimeout(t.complete); clearTimeout(t.reset); cancelAnimationFrame(m.raf); };
  }, []);

  const labels = (
    <>
      <span className={`${LABEL_SPAN} group-data-[phase=done]:opacity-0 group-data-[phase=done]:blur-[2px]`} aria-hidden={phase === 'done'}>{children}</span>
      <span className={`${LABEL_SPAN} opacity-0 blur-[2px] group-data-[phase=done]:opacity-100 group-data-[phase=done]:blur-0`} aria-hidden={phase !== 'done'}>{doneLabel}</span>
    </>
  );

  return (
    <button
      ref={buttonRef}
      type="button"
      disabled={disabled}
      className={`hb-root group relative isolate m-0 inline-grid cursor-pointer touch-manipulation select-none place-items-center border-0 font-medium leading-none tracking-[0.01em] outline-none [-webkit-tap-highlight-color:transparent] [-webkit-touch-callout:none] [background:var(--hb-bg)] [border-radius:var(--hb-radius)] [color:var(--hb-text)] shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] [transition:transform_160ms_cubic-bezier(0.23,1,0.32,1),background-color_160ms_ease] [@media(hover:hover)_and_(pointer:fine)]:enabled:hover:[background:color-mix(in_srgb,var(--hb-bg)_92%,#fff)] data-[phase=holding]:data-[input=pointer]:[transform:scale(var(--hb-press))] focus-visible:[outline:2px_solid_var(--hb-fill)] focus-visible:outline-offset-[3px] disabled:pointer-events-none disabled:cursor-default disabled:opacity-50 ${SIZES[size] || SIZES.md} ${className}`.trim()}
      data-phase={phase}
      data-input={input ?? undefined}
      aria-describedby={hintId}
      aria-label={ariaLabel}
      style={{ '--hb-radius': `${radius}px`, '--hb-bg': backgroundColor, '--hb-fill': fillColor, '--hb-text': textColor, '--hb-fill-text': fillTextColor, '--hb-press': pressScale } as CSSProperties}
      onPointerDown={e => {
        if (e.button !== 0 || !e.isPrimary || gesture.current.pointerId !== null || !begin('pointer')) return;
        gesture.current.pointerId = e.pointerId;
        try { e.currentTarget.setPointerCapture(e.pointerId); } catch {}
      }}
      onPointerMove={e => {
        if (e.pointerId !== gesture.current.pointerId || !gesture.current.rect) return;
        const r = gesture.current.rect;
        if (e.clientX < r.left - HIT_PAD || e.clientX > r.right + HIT_PAD || e.clientY < r.top - HIT_PAD || e.clientY > r.bottom + HIT_PAD) endPointer(e);
      }}
      onPointerUp={endPointer}
      onPointerCancel={endPointer}
      onLostPointerCapture={endPointer}
      onPointerLeave={e => { if (e.pointerType !== 'touch') endPointer(e); }}
      onBlur={release}
      onKeyDown={e => {
        if (e.key === 'Escape' || e.key === 'Tab') { release(); return; }
        if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); if (!e.repeat) begin('key'); }
      }}
      onKeyUp={e => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); if (inputRef.current === 'key') release(); } }}
      onContextMenu={e => e.preventDefault()}
    >
      <span className="relative z-[2] grid place-items-center">{labels}</span>
      <span className="pointer-events-none absolute inset-0 z-[3] [clip-path:inset(0_round_var(--hb-radius))]" aria-hidden="true">
        <span ref={fillRef} className="absolute inset-0 grid place-items-center [background:var(--hb-fill)] [color:var(--hb-fill-text)]" style={{ clipPath: 'inset(0 100% 0 0)' }}>
          <span className="grid place-items-center">{labels}</span>
        </span>
      </span>
      <span id={hintId} className="sr-only">
        {holdHint ?? `Press and hold for ${Math.round(holdTime / 100) / 10} seconds to confirm`}
      </span>
    </button>
  );
};

export default HoldButton;
