'use client';

import React, { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { animate, motion, useMotionValue, useReducedMotion, useTransform } from 'motion/react';
import { HugeiconsIcon } from '@hugeicons/react';
import { Cancel01Icon } from '@hugeicons/core-free-icons';
import { isWindowHidden, onWindowVisibilityChange } from '../../../windowVisible';

export type SwipeToastCloseReason = 'timeout' | 'swipe' | 'close' | 'escape' | 'programmatic';

export interface SwipeToastProps {
  title?: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  open?: boolean;
  onClose?: (reason: SwipeToastCloseReason) => void;
  background?: string;
  color?: string;
  fuseColor?: string;
  width?: number;
  radius?: number;
  slideMs?: number;
  settleBounce?: number;
  swipeDistance?: number;
  duration?: number;
  fuse?: 'bottom' | 'top' | 'none';
  pauseOnHover?: boolean;
  closeButton?: boolean;
  closeLabel: string;
  inline?: boolean;
  role?: 'status' | 'alert';
  ariaLive?: 'polite' | 'assertive';
  className?: string;
}

type Sample = [number, number];
const EASE_OUT: [number, number, number, number] = [0.23, 1, 0.32, 1];
const BURN = [{ transform: 'scaleX(1)' }, { transform: 'scaleX(0)' }];
const HAS_STARTING_STYLE = typeof window !== 'undefined' && 'CSSStartingStyleRule' in window;
const rubberband = (over: number, dim: number) => (over * dim * 0.55) / (dim + 0.55 * Math.abs(over));
const velocityOf = (hist: Sample[]) => {
  if (hist.length < 2) return 0;
  const [t0, y0] = hist[0];
  const [t1, y1] = hist[hist.length - 1];
  return performance.now() - t1 > 100 ? 0 : (y1 - y0) / Math.max(1, t1 - t0);
};

const SwipeToast: React.FC<SwipeToastProps> = ({
  title = '',
  description = '',
  icon,
  open = true,
  onClose,
  background = '#27272a',
  color = '#f5f5f5',
  fuseColor = '#f5a524',
  width = 356,
  radius = 12,
  slideMs = 320,
  settleBounce = 0.16,
  swipeDistance = 40,
  duration = 4000,
  fuse = 'bottom',
  pauseOnHover = true,
  closeButton = true,
  closeLabel,
  role = 'status',
  ariaLive = 'polite',
  className = ''
}) => {
  const reduce = useReducedMotion();
  const [phase, setPhase] = useState<'open' | 'closing' | 'gone'>('open');
  const [instant, setInstant] = useState(false);
  const [mounted, setMounted] = useState(HAS_STARTING_STYLE);
  const cardRef = useRef<HTMLDivElement>(null);
  const fuseRef = useRef<HTMLElement>(null);
  const anim = useRef<Animation | null>(null);
  const drag = useRef<{ id: number; startY: number; grab: number | null; moved: boolean; hist: Sample[] } | null>(null);
  const flags = useRef({ hover: false, interacting: false, focus: false });
  const lastInput = useRef<'pointer' | 'keyboard'>('pointer');
  const pendingClose = useRef<SwipeToastCloseReason | null>(null);
  const closeTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const leaving = useRef(false);
  const phaseRef = useRef(phase);
  const latest = useRef({ onClose, slideMs });
  useLayoutEffect(() => {
    phaseRef.current = phase;
    latest.current = { onClose, slideMs };
  }, [phase, onClose, slideMs]);

  const y = useMotionValue(0);
  const fade = useMotionValue(1);
  const transform = useTransform(y, v => `translateY(${v}px)`);

  const syncFuse = () => {
    const a = anim.current;
    if (!a) return;
    const f = flags.current;
    if (f.hover || f.interacting || f.focus || isWindowHidden()) a.pause();
    else if (a.playState === 'paused') a.play();
  };

  const finish = (why: SwipeToastCloseReason) => {
    setPhase('gone');
    leaving.current = false;
    closeTimer.current = setTimeout(() => latest.current.onClose?.(why), 200);
  };

  const close = (why: SwipeToastCloseReason) => {
    if (phaseRef.current !== 'open' || leaving.current) return;
    if (drag.current) { pendingClose.current = why; return; }
    anim.current?.pause();
    const now = why === 'escape' || (why === 'close' && lastInput.current === 'keyboard');
    setInstant(now);
    setPhase('closing');
    clearTimeout(closeTimer.current);
    closeTimer.current = setTimeout(() => finish(why), now ? 0 : latest.current.slideMs * 0.7 + 60);
  };

  const rescue = () => {
    clearTimeout(closeTimer.current);
    setInstant(false);
    y.set(0);
    fade.set(1);
    setPhase('open');
  };

  useEffect(() => {
    if (!open) close('programmatic');
    else if (phaseRef.current !== 'open') rescue();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  useEffect(() => {
    if (!HAS_STARTING_STYLE) requestAnimationFrame(() => setMounted(true));
  }, []);

  useEffect(() => {
    if (phase !== 'open' || duration <= 0 || !fuseRef.current) return;
    anim.current?.cancel();
    const a = fuseRef.current.animate(BURN, { duration, easing: 'linear', fill: 'forwards' });
    a.onfinish = () => close('timeout');
    anim.current = a;
    syncFuse();
    return () => { a.onfinish = null; a.pause(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase, duration]);

  useEffect(() => {
    const unsubscribe = onWindowVisibilityChange(syncFuse);
    return () => {
      unsubscribe();
      clearTimeout(closeTimer.current);
      anim.current?.cancel();
    };
  }, []);

  const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    const d = drag.current;
    if (!d || d.id !== e.pointerId) return;
    drag.current = null;
    if (cardRef.current) delete cardRef.current.dataset.swiping;
    try { cardRef.current?.releasePointerCapture(e.pointerId); } catch {}
    flags.current.interacting = false;
    const dy = y.get();
    const v = velocityOf(d.hist);
    if (dy > 0 && (v > 0.11 || (dy >= swipeDistance && v >= 0))) {
      anim.current?.pause();
      leaving.current = true;
      pendingClose.current = null;
      if (!reduce && cardRef.current) animate(y, dy + cardRef.current.offsetHeight, { type: 'spring', duration: 0.3, bounce: 0, velocity: v * 1000 });
      animate(fade, 0, { duration: 0.2, ease: EASE_OUT }).then(() => finish('swipe'));
      return;
    }
    if (d.moved) animate(y, 0, reduce ? { duration: 0.2, ease: EASE_OUT } : { type: 'spring', duration: 0.5, bounce: settleBounce, velocity: v * 1000 });
    const queued = pendingClose.current;
    pendingClose.current = null;
    if (queued) close(queued);
    else syncFuse();
  };

  return (
    <div
      className={`group grid w-[min(var(--st-w),100%)] text-[length:var(--fs-body)] leading-normal [grid-template-rows:1fr] [color:var(--st-ink)] [transition:grid-template-rows_var(--st-slide)_cubic-bezier(0.23,1,0.32,1)] starting:[grid-template-rows:0fr] data-[mounted=false]:[grid-template-rows:0fr] data-[phase=closing]:[grid-template-rows:0fr] data-[phase=gone]:[grid-template-rows:0fr] data-[phase=closing]:[transition-duration:calc(var(--st-slide)*0.7)] data-[phase=gone]:[transition-duration:200ms] ${className}`.trim()}
      data-phase={phase}
      data-fuse={duration > 0 ? fuse : 'none'}
      data-instant={instant ? '' : undefined}
      data-mounted={mounted ? 'true' : 'false'}
      style={{ '--st-bg': background, '--st-ink': color, '--st-fuse': fuseColor, '--st-w': `${width}px`, '--st-radius': `${radius}px`, '--st-slide': `${slideMs}ms` } as CSSProperties}
    >
      <div className="min-h-0 min-w-0">
        <div className="mt-[10px] opacity-100 [transform:translateY(0)] [transition:transform_var(--st-slide)_cubic-bezier(0.23,1,0.32,1),opacity_calc(var(--st-slide)*0.6)_ease] starting:opacity-0 starting:[transform:translateY(100%)] group-data-[mounted=false]:opacity-0 group-data-[mounted=false]:[transform:translateY(100%)] group-data-[phase=closing]:opacity-0 group-data-[phase=closing]:[transform:translateY(100%)] group-data-[phase=closing]:[transition:transform_calc(var(--st-slide)*0.7)_cubic-bezier(0.23,1,0.32,1),opacity_calc(var(--st-slide)*0.5)_ease] group-data-[phase=gone]:invisible group-data-[phase=gone]:opacity-0 group-data-[phase=gone]:[transform:translateY(100%)] group-data-[instant]:[transition-duration:0s] motion-reduce:[transform:none]! motion-reduce:[transition:opacity_200ms_ease]">
          <motion.div
            ref={cardRef}
            className="relative flex cursor-grab touch-none items-center gap-2 overflow-hidden p-4 outline-none select-none shadow-[0_1px_2px_rgba(0,0,0,0.05),0_4px_12px_rgba(0,0,0,0.1)] [-webkit-tap-highlight-color:transparent] [background:var(--st-bg)] [border-radius:var(--st-radius)] focus-visible:[outline:2px_solid_var(--accent)] focus-visible:outline-offset-2 data-[swiping]:cursor-grabbing"
            role={role}
            aria-live={ariaLive}
            aria-atomic="true"
            tabIndex={0}
            style={{ transform, opacity: fade }}
            onPointerDown={e => {
              lastInput.current = 'pointer';
              if (e.button !== 0 || drag.current || leaving.current || (e.target as HTMLElement).closest('button')) return;
              if (phaseRef.current === 'closing') rescue();
              try { cardRef.current?.setPointerCapture(e.pointerId); } catch {}
              y.stop();
              drag.current = { id: e.pointerId, startY: e.clientY, grab: null, moved: false, hist: [[performance.now(), y.get()]] };
              flags.current.interacting = true;
              syncFuse();
            }}
            onPointerMove={e => {
              const d = drag.current;
              if (!d || d.id !== e.pointerId) return;
              if (d.grab === null) {
                if (Math.abs(e.clientY - d.startY) < 3) return;
                d.grab = e.clientY - y.get();
                if (cardRef.current) cardRef.current.dataset.swiping = '';
              }
              const raw = e.clientY - d.grab;
              const next = raw >= 0 ? raw : rubberband(raw, 24);
              y.set(next);
              d.moved = true;
              d.hist.push([performance.now(), next]);
              if (d.hist.length > 4) d.hist.shift();
            }}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerUp}
            onPointerEnter={e => { if (pauseOnHover && e.pointerType === 'mouse') { flags.current.hover = true; syncFuse(); } }}
            onPointerLeave={e => { if (e.pointerType === 'mouse') { flags.current.hover = false; syncFuse(); } }}
            onFocus={() => { flags.current.focus = true; syncFuse(); }}
            onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) { flags.current.focus = false; syncFuse(); } }}
            onKeyDown={e => {
              if (e.key === 'Enter' || e.key === ' ') lastInput.current = 'keyboard';
              if (e.key === 'Escape') { e.stopPropagation(); close('escape'); }
            }}
          >
            {icon ? <span className="inline-flex h-[18px] w-[18px] flex-none [&_svg]:h-full [&_svg]:w-full" aria-hidden="true">{icon}</span> : null}
            <span className="flex min-w-0 flex-auto flex-col gap-px">
              <span className="leading-normal font-medium">{title}</span>
              {description ? <span className="leading-[1.4] font-normal break-words [overflow-wrap:anywhere] [color:color-mix(in_srgb,var(--st-ink)_66%,transparent)]">{description}</span> : null}
            </span>
            {closeButton ? (
              <button
                type="button"
                className="relative grid h-6 w-6 flex-none cursor-pointer touch-manipulation place-items-center rounded-[var(--r-toast-close)] border-0 bg-transparent text-inherit outline-none [-webkit-tap-highlight-color:transparent] [font-family:inherit] [transition:transform_160ms_cubic-bezier(0.23,1,0.32,1),background-color_160ms_ease] before:absolute before:-inset-2 before:content-[''] focus-visible:[outline:2px_solid_var(--accent)] focus-visible:outline-offset-2 active:[transform:scale(0.97)] [@media(hover:hover)_and_(pointer:fine)]:hover:[background:color-mix(in_srgb,var(--st-ink)_10%,transparent)]"
                aria-label={closeLabel}
                onClick={() => close('close')}
              >
                <HugeiconsIcon icon={Cancel01Icon} size={12} strokeWidth={2.5} />
              </button>
            ) : null}
            <i
              ref={fuseRef}
              className="pointer-events-none absolute right-0 bottom-0 left-0 h-0.5 origin-left [background:linear-gradient(90deg,transparent_0%,color-mix(in_srgb,var(--st-fuse)_18%,transparent)_9%,color-mix(in_srgb,var(--st-fuse)_50%,transparent)_18%,color-mix(in_srgb,var(--st-fuse)_84%,transparent)_28%,var(--st-fuse)_38%,var(--st-fuse)_62%,color-mix(in_srgb,var(--st-fuse)_84%,transparent)_72%,color-mix(in_srgb,var(--st-fuse)_50%,transparent)_82%,color-mix(in_srgb,var(--st-fuse)_18%,transparent)_91%,transparent_100%)] group-data-[fuse=none]:opacity-0"
              aria-hidden="true"
            />
          </motion.div>
        </div>
      </div>
    </div>
  );
};

export default SwipeToast;
