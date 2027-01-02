'use client';
// Adapted from React Bits (https://github.com/DavidHDev/react-bits)
// Copyright (c) 2026 David Haz — MIT + Commons Clause License Condition v1.0 (see licenses/REACT-BITS-LICENSE.md)

import {
  Children,
  isValidElement,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type CSSProperties,
  type HTMLAttributes,
  type ReactElement,
  type ReactNode
} from 'react';
import { HugeiconsIcon } from '@hugeicons/react';
import { Tick02Icon } from '@hugeicons/core-free-icons';

const useIsoLayoutEffect = typeof window === 'undefined' ? useEffect : useLayoutEffect;

export interface StepProps {
  children?: ReactNode;
  title?: ReactNode;
}

interface StepperProps extends Omit<HTMLAttributes<HTMLDivElement>, 'children' | 'className' | 'style'> {
  children?: ReactNode;
  initialStep?: number;
  /** Reset progress when the identity of the item being stepped through changes. */
  resetKey?: string | number;
  onStepChange?: (step: number) => void;
  onFinalStepCompleted?: () => void;
  indicator?: 'numbers' | 'dots' | 'bars';
  orientation?: 'horizontal' | 'vertical';
  transition?: 'slide' | 'fade' | 'none';
  linear?: boolean;
  showFooter?: boolean;
  backButtonText?: string;
  nextButtonText?: string;
  completeButtonText?: string;
  backButtonProps?: ButtonHTMLAttributes<HTMLButtonElement>;
  nextButtonProps?: ButtonHTMLAttributes<HTMLButtonElement>;
  pillButtons?: boolean;
  showButtonArrows?: boolean;
  theme?: 'dark' | 'light';
  accentColor?: string;
  frame?: boolean;
  radius?: number;
  width?: number | string;
  className?: string;
  style?: CSSProperties;
}

const THEMES: Record<'dark' | 'light', Record<string, string>> = {
  dark: {
    '--stepper-frame': 'rgba(34, 34, 38, 0.72)',
    '--stepper-frame-edge': 'rgba(255, 255, 255, 0.08)',
    '--stepper-frame-highlight': 'rgba(255, 255, 255, 0.14)',
    '--stepper-frame-shadow': '0 22px 48px -18px rgba(0, 0, 0, 0.72), 0 6px 16px -8px rgba(0, 0, 0, 0.46)',
    '--stepper-tile': 'rgba(20, 20, 23, 0.74)',
    '--stepper-tile-edge': 'rgba(255, 255, 255, 0.06)',
    '--stepper-tile-highlight': 'rgba(255, 255, 255, 0.08)',
    '--stepper-tile-shadow': 'inset 0 1px 2px rgba(0, 0, 0, 0.34), 0 1px 2px rgba(0, 0, 0, 0.24)',
    '--stepper-well': 'rgba(132, 132, 142, 0.22)',
    '--stepper-ink': '#F2F2F5',
    '--stepper-muted': 'rgba(242, 242, 245, 0.56)',
    '--stepper-faint': 'rgba(255, 255, 255, 0.20)',
    '--stepper-solid': '#5FA4E6',
    '--stepper-solid-ink': '#0A1929',
    '--stepper-hover': 'brightness(1.1)',
    '--stepper-hover-fill': 'rgba(255, 255, 255, 0.05)',
    '--stepper-solid-hover': 'brightness(1.08)',
    '--stepper-press': 'brightness(0.92)'
  },
  light: {
    '--stepper-frame': 'rgba(255, 255, 255, 0.68)',
    '--stepper-frame-edge': 'rgba(29, 29, 31, 0.08)',
    '--stepper-frame-highlight': 'rgba(255, 255, 255, 0.92)',
    '--stepper-frame-shadow': '0 22px 44px -22px rgba(24, 24, 27, 0.22), 0 6px 16px -10px rgba(24, 24, 27, 0.12)',
    '--stepper-tile': 'linear-gradient(180deg, rgba(255, 255, 255, 0.96) 0%, rgba(248, 249, 251, 0.92) 100%)',
    '--stepper-tile-edge': 'rgba(29, 29, 31, 0.07)',
    '--stepper-tile-highlight': 'rgba(255, 255, 255, 1)',
    '--stepper-tile-shadow': '0 3px 10px -4px rgba(29, 29, 31, 0.18)',
    '--stepper-well': 'rgba(29, 29, 31, 0.065)',
    '--stepper-ink': '#1D1D1F',
    '--stepper-muted': 'rgba(29, 29, 31, 0.56)',
    '--stepper-faint': 'rgba(24, 24, 27, 0.16)',
    '--stepper-solid': '#2E6FA9',
    '--stepper-solid-ink': '#FFFFFF',
    '--stepper-hover': 'brightness(0.97)',
    '--stepper-hover-fill': 'rgba(24, 24, 27, 0.04)',
    '--stepper-solid-hover': 'brightness(1.08)',
    '--stepper-press': 'brightness(0.94)'
  }
};

const SETTLE = 'cubic-bezier(0.22, 1, 0.36, 1)';
const EASE = 'cubic-bezier(0.23, 1, 0.32, 1)';
const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v));

const readableOn = (color: string) => {
  let hex = String(color || '').trim().replace('#', '');
  if (hex.length === 3) hex = hex.replace(/./g, c => c + c);
  if (!/^[0-9a-f]{6}$/i.test(hex)) return '#ffffff';
  const [r, g, b] = [0, 2, 4].map(i => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b > 0.4 ? '#18181b' : '#ffffff';
};

const FOCUS = 'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--stepper-ink)]';
const BUTTON_CLASS = `inline-flex h-[34px] flex-none cursor-pointer items-center justify-center gap-[6px] rounded-[max(8px,calc(var(--stepper-radius)*0.5))] border-none px-[16px] font-[inherit] text-[13.5px] leading-none font-semibold [transition:filter_0.2s_ease,transform_0.2s_ease,opacity_0.2s_ease] disabled:cursor-not-allowed disabled:opacity-40 active:enabled:[filter:var(--stepper-press)] active:enabled:[transform:scale(0.96)] active:enabled:duration-0 ${FOCUS}`;
const BACK_CLASS = `text-[color:var(--stepper-ink)] [background-color:var(--btn-glass-bg)] [background-image:var(--btn-glass-sheen)] [box-shadow:var(--btn-glass-shadow)] hover:enabled:[filter:var(--stepper-hover)] data-[hidden]:invisible data-[hidden]:opacity-0 data-[hidden]:[transition:opacity_0.2s_ease,visibility_0s_0.2s]`;
const NEXT_CLASS = 'ml-auto text-[color:var(--stepper-solid-ink)] [background-color:var(--stepper-solid)] [background-image:var(--btn-accent-sheen)] [box-shadow:var(--btn-accent-shadow)] hover:enabled:[filter:var(--stepper-solid-hover)]';
const PILL_BACK_CLASS = 'btn h-[34px]! rounded-full! px-[18px]! text-[13.5px]! font-semibold! data-[hidden]:invisible data-[hidden]:opacity-0 data-[hidden]:[transition:opacity_0.2s_ease,visibility_0s_0.2s]';
const PILL_NEXT_CLASS = 'btn-accent ml-auto h-[34px]! rounded-full! px-[20px]! text-[13.5px]! font-semibold!';

function Check() {
  const ref = useRef<HTMLSpanElement>(null);
  useIsoLayoutEffect(() => {
    const path = ref.current?.querySelector('path');
    if (!path || typeof path.animate !== 'function' || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    path.style.strokeDasharray = '24';
    path.animate([{ strokeDashoffset: 24 }, { strokeDashoffset: 0 }], { duration: 360, easing: SETTLE });
  }, []);
  return <span ref={ref} className="grid place-items-center"><HugeiconsIcon icon={Tick02Icon} size={16} strokeWidth={2.4} /></span>;
}

export function Step({ children }: StepProps) {
  return <div className="min-w-0">{children}</div>;
}

export default function Stepper({
  children,
  initialStep = 1,
  resetKey,
  onStepChange = () => {},
  onFinalStepCompleted = () => {},
  linear = false,
  showFooter = true,
  backButtonText = 'Back',
  nextButtonText = 'Continue',
  completeButtonText = 'Complete',
  backButtonProps = {},
  nextButtonProps = {},
  pillButtons = false,
  theme = 'dark',
  accentColor,
  frame = true,
  radius = 24,
  width = 440,
  className = '',
  style,
  ...rest
}: StepperProps) {
  const steps = Children.toArray(children).filter(isValidElement) as ReactElement<StepProps>[];
  const total = steps.length;
  const [internal, setInternal] = useState(initialStep);
  const current = clamp(Math.round(internal), 1, total + 1);
  const completed = current > total;

  const [reached, setReached] = useState(current);
  if (current > reached) setReached(current);
  const resetKeyRef = useRef(resetKey);
  useEffect(() => {
    if (resetKeyRef.current === resetKey) return;
    resetKeyRef.current = resetKey;
    setInternal(1);
    setReached(1);
    onStepChange(1);
  }, [onStepChange, resetKey]);

  const [view, setView] = useState<{ step: number; previous: number | null; id: number }>({ step: current, previous: null, id: 0 });
  if (view.step !== current) setView({ step: current, previous: view.step, id: view.id + 1 });

  const trackRef = useRef<HTMLDivElement>(null);
  const gliderRef = useRef<HTMLSpanElement>(null);
  const markerRefs = useRef<(HTMLElement | null)[]>([]);
  const viewportRef = useRef<HTMLDivElement>(null);
  const paneRef = useRef<HTMLDivElement>(null);
  const leavingRef = useRef<HTMLDivElement>(null);
  const heightRef = useRef(0);
  const placedRef = useRef(false);

  const go = (target: number) => {
    const next = clamp(target, 1, total + 1);
    if (next === current) return;
    setInternal(next);
    if (next > total) onFinalStepCompleted();
    else onStepChange(next);
  };

  useIsoLayoutEffect(() => {
    const vp = viewportRef.current;
    if (!vp) return;
    heightRef.current = vp.offsetHeight;
    const ro = new ResizeObserver(() => { heightRef.current = vp.offsetHeight; });
    ro.observe(vp);
    return () => ro.disconnect();
  }, []);

  useIsoLayoutEffect(() => {
    if (view.id === 0) return;
    const vp = viewportRef.current;
    const pane = paneRef.current;
    const leaving = leavingRef.current;
    const id = view.id;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const finish = () => setView(s => (s.id === id ? { ...s, previous: null } : s));
    if (leaving && pane && leaving.contains(document.activeElement)) pane.focus({ preventScroll: true });
    if (!vp || typeof vp.animate !== 'function') { finish(); return; }
    for (const el of [vp, pane, leaving]) el?.getAnimations().forEach(a => a.cancel());
    const from = heightRef.current;
    const to = vp.offsetHeight;
    if (Math.abs(from - to) > 0.5) {
      vp.animate([{ height: `${from}px` }, { height: `${to}px` }], { duration: reduced ? 200 : 560, easing: reduced ? SETTLE : EASE });
    }
    pane?.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 200, easing: EASE });
    if (leaving) {
      const exit = leaving.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 140, easing: EASE, fill: 'forwards' });
      exit.onfinish = finish;
    } else finish();
  }, [view.id]);

  useIsoLayoutEffect(() => {
    const track = trackRef.current;
    const glider = gliderRef.current;
    if (!track || !glider) return;
    const place = (anim: boolean) => {
      const seg = markerRefs.current[Math.min(current, total) - 1];
      if (!seg) return;
      glider.style.transition = anim ? `transform 240ms ${EASE}, opacity 180ms ease` : 'opacity 180ms ease';
      glider.style.transform = `translate3d(${seg.offsetLeft}px, ${seg.offsetTop}px, 0)`;
      glider.style.width = `${seg.offsetWidth}px`;
      glider.style.height = `${seg.offsetHeight}px`;
      glider.style.opacity = completed ? '0' : '1';
    };
    place(placedRef.current && !window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    placedRef.current = true;
    const ro = new ResizeObserver(() => place(false));
    ro.observe(track);
    return () => ro.disconnect();
  }, [current, total, completed]);

  const accentVars: Record<string, string> = accentColor ? { '--stepper-solid': accentColor, '--stepper-solid-ink': readableOn(accentColor) } : {};
  const isLast = current === total;
  const { className: backClass = '', onClick: onBackClick, ...backRest } = backButtonProps;
  const { className: nextClass = '', onClick: onNextClick, ...nextRest } = nextButtonProps;

  return (
    <div
      {...rest}
      className={`relative box-border flex w-[min(100%,var(--stepper-width))] max-w-full min-w-0 flex-col rounded-[var(--stepper-radius)] text-[color:var(--stepper-ink)] [-webkit-tap-highlight-color:transparent] [--stepper-tile-radius:max(4px,calc(var(--stepper-well-radius)-4px))] [--stepper-well-radius:max(6px,calc(var(--stepper-radius)-8px))] ${frame ? '[--stepper-bleed:20px] [--stepper-inset:12px] [--stepper-pad:8px] p-[var(--stepper-pad)] [background:var(--stepper-frame)] [box-shadow:var(--stepper-frame-shadow)] backdrop-blur-[20px] backdrop-saturate-[1.6]' : '[--stepper-bleed:8px] [--stepper-inset:0px] [--stepper-pad:0px]'} ${className}`.trim()}
      data-completed={completed ? '' : undefined}
      style={{
        ...(THEMES[theme] ?? THEMES.dark),
        '--stepper-radius': `${Math.max(0, radius)}px`,
        '--stepper-width': typeof width === 'number' ? `${width}px` : width,
        ...accentVars,
        ...style
      } as CSSProperties}
    >
      <div ref={trackRef} className="relative flex gap-1 rounded-[var(--stepper-well-radius)] p-1 [background:var(--stepper-well)] [box-shadow:inset_0_0.5px_0_rgba(255,255,255,0.16),inset_0_0_0_0.5px_rgba(255,255,255,0.08)] backdrop-blur-[12px]">
        <span ref={gliderRef} className="pointer-events-none absolute top-0 left-0 rounded-[var(--stepper-tile-radius)] opacity-0 [background:var(--stepper-tile)] [box-shadow:inset_0_0_0_0.5px_var(--stepper-tile-edge),inset_0_1px_0_var(--stepper-tile-highlight),var(--stepper-tile-shadow)]" aria-hidden="true" />
        {steps.map((entry, idx) => {
          const num = idx + 1;
          const status = completed || num < current ? 'complete' : num === current ? 'active' : 'upcoming';
          const blocked = num < current ? backButtonProps.disabled : nextButtonProps.disabled;
          const canClick = !blocked && num !== current && (!linear || num <= Math.min(reached, total));
          return (
            <button
              key={num}
              ref={el => { markerRefs.current[idx] = el; }}
              type="button"
              className={`relative box-border flex h-10 min-w-0 flex-[1_1_auto] cursor-pointer items-center justify-center gap-2 rounded-[var(--stepper-tile-radius)] border-none bg-transparent px-2.5 font-[inherit] text-[color:var(--stepper-muted)] [transition:background-color_0.2s_ease] disabled:cursor-default [@media(hover:hover)]:[&:not(:disabled):hover]:[background:var(--stepper-hover-fill)] ${FOCUS}`}
              data-status={status}
              aria-label={typeof entry.props.title === 'string' ? `Step ${num}: ${entry.props.title}` : `Step ${num}`}
              aria-current={num === current ? 'step' : undefined}
              disabled={!canClick}
              onClick={() => go(num)}
            >
              <span className="grid h-[22px] w-[22px] flex-none place-items-center rounded-full text-[11.5px] leading-none font-semibold tabular-nums text-[color:var(--stepper-muted)] [box-shadow:inset_0_0_0_1px_var(--stepper-faint)] [transition:background-color_0.15s_ease,box-shadow_0.15s_ease,color_0.15s_ease] data-[status=active]:text-[color:var(--stepper-ink)] data-[status=active]:[box-shadow:inset_0_0_0_1.5px_var(--stepper-ink)] data-[status=complete]:text-[color:var(--stepper-solid-ink)] data-[status=complete]:[background:var(--stepper-solid)] data-[status=complete]:[box-shadow:none]" data-status={status}>
                {status === 'complete' ? <Check /> : num}
              </span>
              {entry.props.title && (
                <span className={`overflow-hidden text-[length:var(--fs-body)] leading-[1.2] font-semibold text-ellipsis whitespace-nowrap transition-colors duration-200 ${status === 'upcoming' ? 'text-[color:var(--stepper-muted)]' : 'text-[color:var(--stepper-ink)]'}`}>
                  {entry.props.title}
                </span>
              )}
            </button>
          );
        })}
      </div>

      <div className="flex min-w-0 flex-col px-[var(--stepper-inset)] pt-5 pb-[var(--stepper-inset)]">
        <div ref={viewportRef} className="relative -my-1.5 mx-[calc(var(--stepper-bleed)*-1)] overflow-hidden" aria-live="polite">
          {view.previous !== null && (
            <div key={view.id - 1} ref={leavingRef} className="pointer-events-none absolute top-0 right-0 left-0 box-border px-[var(--stepper-bleed)] py-1.5 outline-none" aria-hidden="true">
              {view.previous <= total ? steps[view.previous - 1] : null}
            </div>
          )}
          <div key={view.id} ref={paneRef} className="box-border px-[var(--stepper-bleed)] py-1.5 outline-none" tabIndex={-1}>
            {view.step <= total ? steps[view.step - 1] : null}
          </div>
        </div>
        {showFooter && !completed && (
          <div className="flex items-center justify-between gap-3 pt-5">
            <button
              type="button"
              {...backRest}
              className={`${pillButtons ? PILL_BACK_CLASS : `${BUTTON_CLASS} ${BACK_CLASS}`} ${backClass}`.trim()}
              data-hidden={current <= 1 ? '' : undefined}
              onClick={e => { onBackClick?.(e); if (!e.defaultPrevented) go(current - 1); }}
            >
              <span className="leading-none">{backButtonText}</span>
            </button>
            <button
              type="button"
              {...nextRest}
              className={`${pillButtons ? PILL_NEXT_CLASS : `${BUTTON_CLASS} ${NEXT_CLASS}`} ${nextClass}`.trim()}
              onClick={e => { onNextClick?.(e); if (!e.defaultPrevented) go(current + 1); }}
            >
              <span className="leading-none">{isLast ? completeButtonText : nextButtonText}</span>
            </button>
          </div>
        )}
      </div>
      {frame && <span className="pointer-events-none absolute inset-0 z-[2] rounded-[inherit] [box-shadow:inset_0_0_0_1px_var(--stepper-frame-edge),inset_0_1px_0_var(--stepper-frame-highlight)]" aria-hidden="true" />}
    </div>
  );
}
