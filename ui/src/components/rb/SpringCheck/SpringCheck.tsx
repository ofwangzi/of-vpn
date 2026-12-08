'use client';

import React, { useEffect, useLayoutEffect, useRef, type CSSProperties, type ReactNode } from 'react';
import { animate, useMotionValue, useMotionValueEvent, useReducedMotion } from 'motion/react';
import { Tick02Icon } from '@hugeicons/core-free-icons';

export interface SpringCheckProps {
  label?: ReactNode;
  checked?: boolean;
  onChange?: (checked: boolean) => void;
  disabled?: boolean;
  color?: string;
  fillColor?: string;
  checkColor?: string;
  boxSize?: number;
  boxRadius?: number;
  fontSize?: number;
  bounce?: number;
  doneOpacity?: number;
  strike?: 'left' | 'center' | 'right' | 'none';
  ariaLabel?: string;
  className?: string;
}

const TICK_PATH = String(Tick02Icon[0][1].d);
const clamp01 = (v: number) => Math.min(1, Math.max(0, v));
const zetaOf = (b: number) => (b <= 0 ? 1 : -Math.log(b) / Math.sqrt(Math.PI ** 2 + Math.log(b) ** 2));

const SpringCheck: React.FC<SpringCheckProps> = ({
  label = '',
  checked = false,
  onChange,
  disabled = false,
  color = '#ffffff',
  fillColor = '#ffffff',
  checkColor = '#0b0b0f',
  boxSize = 18,
  boxRadius = 5,
  fontSize = 14,
  bounce = 0.12,
  ariaLabel,
  className = ''
}) => {
  const reduce = useReducedMotion();
  const t = useMotionValue(checked ? 1 : 0);
  const viaPointer = useRef(false);
  const instant = useRef(false);
  const rowRef = useRef<HTMLButtonElement>(null);
  const boxRef = useRef<HTMLSpanElement>(null);
  const fillRef = useRef<HTMLSpanElement>(null);
  const tickRef = useRef<SVGPathElement>(null);

  const write = (v: number) => {
    if (fillRef.current) fillRef.current.style.transform = `scale(${Math.max(v, 0)})`;
    if (boxRef.current) boxRef.current.style.transform = `scale(${1 + 0.35 * Math.max(0, v - 1)})`;
    if (tickRef.current) tickRef.current.style.strokeDashoffset = String(1 - clamp01(v));
  };
  useMotionValueEvent(t, 'change', write);
  useLayoutEffect(() => { write(t.get()); });

  useEffect(() => {
    const target = checked ? 1 : 0;
    if (reduce || instant.current) {
      instant.current = false;
      t.jump(target);
      return;
    }
    if (t.get() === target && t.getVelocity() === 0) return;
    const ctrl = animate(t, target, { type: 'spring', visualDuration: 0.2, bounce: 1 - zetaOf(bounce) });
    return () => ctrl.stop();
  }, [checked, reduce, bounce, t]);

  const v = t.get();
  const clearPress = () => { if (rowRef.current) delete rowRef.current.dataset.pressed; };
  const cancelPress = () => { viaPointer.current = false; clearPress(); };

  return (
    <button
      ref={rowRef}
      type="button"
      role="checkbox"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      className={`group relative inline-flex cursor-pointer touch-manipulation select-none items-center gap-[var(--sc-gap)] border-0 bg-transparent p-0 text-left font-medium leading-[1.2] tracking-[-0.01em] outline-none [-webkit-tap-highlight-color:transparent] [color:var(--sc-ink)] text-[length:var(--sc-font)] min-h-[var(--sc-row)] disabled:cursor-not-allowed disabled:opacity-50 ${className}`.trim()}
      style={{
        '--sc-ink': color,
        '--sc-fill': fillColor,
        '--sc-check': checkColor,
        '--sc-box': `${boxSize}px`,
        '--sc-radius': `${boxRadius}px`,
        '--sc-font': `${fontSize}px`,
        '--sc-ring': `${boxSize >= 24 ? 2 : 1.5}px`,
        '--sc-gap': `${Math.min(16, Math.max(8, Math.round(boxSize * 0.43)))}px`,
        '--sc-row': `${Math.max(44, boxSize + 16)}px`
      } as CSSProperties}
      onPointerDown={e => {
        if (e.button !== 0 || disabled) return;
        viaPointer.current = true;
        if (!reduce && rowRef.current) rowRef.current.dataset.pressed = '';
      }}
      onPointerUp={clearPress}
      onPointerCancel={cancelPress}
      onPointerLeave={cancelPress}
      onClick={() => {
        if (disabled) return;
        instant.current = !viaPointer.current;
        viaPointer.current = false;
        onChange?.(!checked);
      }}
    >
      <span className="flex-none h-[var(--sc-box)] w-[var(--sc-box)] rounded-[var(--sc-radius)] [transition:transform_160ms_cubic-bezier(0.23,1,0.32,1)] group-data-[pressed]:[transform:scale(0.95)] group-focus-visible:outline-offset-[3px] group-focus-visible:[outline:2px_solid_color-mix(in_srgb,var(--sc-ink)_45%,transparent)] motion-reduce:transition-none">
        <span ref={boxRef} className="relative grid h-full w-full origin-center place-items-center overflow-hidden rounded-[inherit]" style={{ transform: `scale(${1 + 0.35 * Math.max(0, v - 1)})` }}>
          <span className="absolute inset-0 rounded-[inherit] opacity-[0.28] [transition:opacity_120ms_ease] [box-shadow:inset_0_0_0_var(--sc-ring)_var(--sc-ink)] [@media(hover:hover)_and_(pointer:fine)]:group-enabled:group-hover:opacity-50" aria-hidden="true" />
          <span ref={fillRef} className="absolute inset-0 origin-center rounded-[inherit] [background:var(--sc-fill)]" style={{ transform: `scale(${Math.max(v, 0)})` }} />
          <svg className="relative h-[68%] w-[68%] overflow-visible fill-none [stroke:var(--sc-check)] [stroke-width:2.6] [stroke-linecap:round] [stroke-linejoin:round]" viewBox="0 0 24 24" aria-hidden="true">
            <path ref={tickRef} d={TICK_PATH} pathLength={1} strokeDasharray={1} style={{ strokeDashoffset: 1 - clamp01(v) }} />
          </svg>
        </span>
      </span>
      {label ? <span className="relative inline-block">{label}</span> : null}
    </button>
  );
};

export default SpringCheck;
