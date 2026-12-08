'use client';

import React, {
  cloneElement,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type ReactElement,
  type ReactNode
} from 'react';
import { createPortal } from 'react-dom';
import { useReducedMotion } from 'motion/react';

export type WarmTooltipSide = 'top' | 'bottom' | 'left' | 'right';
export type WarmTooltipSize = 'sm' | 'md' | 'lg';

export interface WarmTooltipProps {
  content: ReactNode;
  children: ReactElement<Record<string, unknown>>;
  side?: WarmTooltipSide;
  delay?: number;
  surfaceColor?: string;
  inkColor?: string;
  size?: WarmTooltipSize;
  radius?: number;
  gap?: number;
  arrow?: boolean;
  popDuration?: number;
  popScale?: number;
  popBlur?: number;
  showFuse?: boolean;
  disabled?: boolean;
  className?: string;
}

const SIZES: Record<WarmTooltipSize, { font: number; px: number; py: number }> = {
  sm: { font: 11.5, px: 8, py: 5 },
  md: { font: 12.5, px: 10, py: 6 },
  lg: { font: 13.5, px: 12, py: 7 }
};
const MARGIN = 8;
const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v));

const WarmTooltip: React.FC<WarmTooltipProps> = ({
  content,
  children,
  side = 'top',
  delay = 360,
  surfaceColor = '#f5f5f5',
  inkColor = '#18181b',
  size = 'md',
  radius = 8,
  gap = 8,
  arrow = true,
  popDuration = 120,
  popScale = 0.96,
  disabled = false,
  className = ''
}) => {
  const id = useId();
  const reduce = useReducedMotion();
  const triggerRef = useRef<HTMLSpanElement>(null);
  const tipRef = useRef<HTMLSpanElement>(null);
  const timerRef = useRef<number | undefined>(undefined);
  const [openState, setOpen] = useState(false);
  const open = !disabled && openState;
  const [pos, setPos] = useState<{ x: number; y: number; arrowOffset: number } | null>(null);
  const preset = SIZES[size] || SIZES.md;
  const horiz = side === 'top' || side === 'bottom';

  const hide = () => {
    window.clearTimeout(timerRef.current);
    setOpen(false);
  };

  const show = (immediate = false) => {
    if (disabled) return;
    window.clearTimeout(timerRef.current);
    if (immediate || delay <= 0) setOpen(true);
    else timerRef.current = window.setTimeout(() => setOpen(true), delay);
  };

  useLayoutEffect(() => {
    if (!open || !triggerRef.current || !tipRef.current) return;
    const place = () => {
      const tr = triggerRef.current?.getBoundingClientRect();
      const tip = tipRef.current;
      if (!tr || !tip) return;
      const w = tip.offsetWidth;
      const h = tip.offsetHeight;
      const ax = side === 'left' ? tr.left - gap : side === 'right' ? tr.right + gap : tr.left + tr.width / 2;
      const ay = side === 'top' ? tr.top - gap : side === 'bottom' ? tr.bottom + gap : tr.top + tr.height / 2;
      const x = horiz ? clamp(ax - w / 2, MARGIN, Math.max(MARGIN, window.innerWidth - MARGIN - w)) : side === 'left' ? ax - w : ax;
      const y = horiz ? (side === 'top' ? ay - h : ay) : clamp(ay - h / 2, MARGIN, Math.max(MARGIN, window.innerHeight - MARGIN - h));
      const arrowOffset = horiz ? clamp(ax - x, 10, Math.max(10, w - 10)) : clamp(ay - y, 10, Math.max(10, h - 10));
      setPos({ x, y, arrowOffset });
    };
    place();
    window.addEventListener('scroll', place, { capture: true, passive: true });
    window.addEventListener('resize', place);
    return () => {
      window.removeEventListener('scroll', place, { capture: true });
      window.removeEventListener('resize', place);
    };
  }, [open, side, gap, horiz, content]);

  useEffect(() => {
    if (disabled) window.clearTimeout(timerRef.current);
  }, [disabled]);

  useEffect(() => () => window.clearTimeout(timerRef.current), []);

  const described = children.props['aria-describedby'] as string | undefined;

  return (
    <span
      ref={triggerRef}
      className={`relative inline-flex align-middle ${className}`.trim()}
      onPointerEnter={e => { if (e.pointerType !== 'touch' && e.buttons === 0) show(false); }}
      onPointerLeave={e => { if (e.pointerType !== 'touch') hide(); }}
      onPointerDown={() => hide()}
      onFocus={e => { if ((e.target as HTMLElement).matches?.(':focus-visible')) show(true); }}
      onBlur={hide}
      onKeyDown={e => { if (e.key === 'Escape') hide(); }}
    >
      {cloneElement(children, { 'aria-describedby': open ? id : described })}
      {open && typeof document !== 'undefined' && createPortal(
        <span
          ref={tipRef}
          id={id}
          role="tooltip"
          data-side={side}
          className="pointer-events-none fixed top-0 left-0 z-[9999] inline-flex items-center whitespace-nowrap font-medium leading-[1.2] tracking-[-0.01em] [box-shadow:0_1px_2px_rgba(0,0,0,0.12),0_8px_24px_-8px_rgba(0,0,0,0.45)] [font-family:inherit]"
          style={{
            transform: pos ? `translate3d(${pos.x}px, ${pos.y}px, 0) scale(${pos ? 1 : popScale})` : 'translate3d(-9999px, -9999px, 0)',
            opacity: pos ? 1 : 0,
            transition: reduce ? 'none' : `opacity ${popDuration}ms cubic-bezier(0.23,1,0.32,1), transform ${popDuration}ms cubic-bezier(0.23,1,0.32,1)`,
            background: surfaceColor,
            color: inkColor,
            borderRadius: radius,
            fontSize: preset.font,
            padding: `${preset.py}px ${preset.px}px`
          } as CSSProperties}
        >
          {content}
          {arrow && pos && (
            <span
              aria-hidden="true"
              className="absolute -m-1 h-2 w-2 rotate-45 rounded-[2px]"
              style={{
                background: surfaceColor,
                ...(horiz ? { left: pos.arrowOffset, [side === 'top' ? 'bottom' : 'top']: 1 } : { top: pos.arrowOffset, [side === 'left' ? 'right' : 'left']: 1 })
              }}
            />
          )}
        </span>,
        document.body
      )}
    </span>
  );
};

export default WarmTooltip;
