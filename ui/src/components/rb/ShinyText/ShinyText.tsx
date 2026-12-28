'use client';
// Adapted from React Bits (https://github.com/DavidHDev/react-bits)
// Copyright (c) 2026 David Haz — MIT + Commons Clause License Condition v1.0 (see licenses/REACT-BITS-LICENSE.md)

import { useEffect, useRef, type CSSProperties, type ReactNode } from 'react';
import { isWindowHidden, onWindowVisibilityChange } from '../../../windowVisible';

export interface ShinyTextProps {
  text?: string;
  children?: ReactNode;
  color?: string;
  shineColor?: string;
  speed?: number;
  angle?: number;
  shineWidth?: number;
  softness?: number;
  bands?: number;
  glow?: number;
  easing?: 'smooth' | 'linear' | 'snappy';
  trigger?: 'loop' | 'hover' | 'view';
  pauseOnHover?: boolean;
  className?: string;
  style?: CSSProperties;
}

const FALLOFF = [0, 0.2, 0.4, 0.6, 0.8, 1];
const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v));

let paint: CanvasRenderingContext2D | null = null;
const parseColor = (value: string): number[] | null => {
  if (typeof document === 'undefined') return null;
  if (!paint) paint = document.createElement('canvas').getContext('2d');
  if (!paint) return null;
  paint.fillStyle = '#000000';
  paint.fillStyle = value;
  const resolved = String(paint.fillStyle);
  if (resolved.startsWith('#')) return [1, 3, 5].map(i => parseInt(resolved.slice(i, i + 2), 16)).concat(1);
  const parts = resolved.match(/[\d.]+/g);
  return parts && parts.length >= 3 ? [Number(parts[0]), Number(parts[1]), Number(parts[2]), parts.length > 3 ? Number(parts[3]) : 1] : null;
};

const blend = (from: number[], to: number[], amount: number) => {
  const ch = (a: number, b: number) => Math.round(Math.pow(Math.pow(a / 255, 2.2) * (1 - amount) + Math.pow(b / 255, 2.2) * amount, 1 / 2.2) * 255);
  const alpha = from[3] * (1 - amount) + to[3] * amount;
  if (alpha <= 0) return 'rgba(0, 0, 0, 0)';
  const weigh = (a: number, b: number) => (a * from[3] * (1 - amount) + b * to[3] * amount) / alpha;
  const r = from[3] === to[3] ? ch(from[0], to[0]) : Math.round(weigh(from[0], to[0]));
  const g = from[3] === to[3] ? ch(from[1], to[1]) : Math.round(weigh(from[1], to[1]));
  const b = from[3] === to[3] ? ch(from[2], to[2]) : Math.round(weigh(from[2], to[2]));
  return `rgba(${r}, ${g}, ${b}, ${Math.round(alpha * 1000) / 1000})`;
};

const ShinyText = ({
  text,
  children,
  color = '#b5b5b5',
  shineColor = '#ffffff',
  speed = 2,
  angle = 120,
  shineWidth = 40,
  softness = 0.8,
  className = '',
  style
}: ShinyTextProps) => {
  const rootRef = useRef<HTMLSpanElement>(null);
  const cfgRef = useRef({ color, shineColor, speed, angle, shineWidth, softness });
  useEffect(() => {
    cfgRef.current = { color, shineColor, speed: Math.max(0.1, speed), angle, shineWidth: clamp(shineWidth, 2, 200), softness: clamp(softness, 0, 1) };
  });

  useEffect(() => {
    const root = rootRef.current;
    if (!root) return;
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    if (reduce) {
      root.style.backgroundImage = `linear-gradient(${cfgRef.current.color}, ${cfgRef.current.color})`;
      return;
    }
    let raf = 0;
    let visible = true;
    let start = performance.now();
    let colorKey = '';
    let base: number[] | null = null;
    let shine: number[] | null = null;

    const tick = (now: number) => {
      raf = 0;
      if (!visible || isWindowHidden()) return;
      const s = cfgRef.current;
      const key = `${s.color}|${s.shineColor}`;
      if (key !== colorKey) {
        colorKey = key;
        base = parseColor(s.color);
        shine = parseColor(s.shineColor);
      }
      if (!base || !shine) {
        root.style.backgroundImage = `linear-gradient(${s.color}, ${s.color})`;
        return;
      }
      const ext = s.shineWidth / 2 + 2;
      const t = ((now - start) / (s.speed * 1000)) % 1;
      const eased = 0.5 - Math.cos(Math.PI * t) / 2;
      const pos = 100 + ext - (100 + 2 * ext) * eased;
      const half = s.shineWidth / 2;
      const core = half * (1 - s.softness);
      const fade = half - core;
      const stops: [number, number][] = [];
      for (const side of [-1, 1]) {
        for (const f of FALLOFF) stops.push([pos + side * (core + fade * (1 - f)), f * f * (3 - 2 * f)]);
      }
      stops.sort((a, b) => a[0] - b[0]);
      const edge = blend(base, shine, 0);
      root.style.backgroundImage = `linear-gradient(${s.angle}deg, ${edge} 0%, ${stops.map(([at, a]) => `${blend(base!, shine!, a)} ${at.toFixed(2)}%`).join(', ')}, ${edge} 100%)`;
      raf = requestAnimationFrame(tick);
    };

    const io = new IntersectionObserver(entries => {
      visible = entries.some(e => e.isIntersecting);
      if (visible && !raf && !isWindowHidden()) {
        start = performance.now();
        raf = requestAnimationFrame(tick);
      }
    });
    io.observe(root);
    raf = requestAnimationFrame(tick);
    // Resume after the window was hidden (tray) — the loop stops itself while hidden.
    const onWinVis = () => {
      if (!raf && visible && !isWindowHidden()) {
        start = performance.now();
        raf = requestAnimationFrame(tick);
      }
    };
    const offWinVis = onWindowVisibilityChange(onWinVis);
    return () => {
      cancelAnimationFrame(raf);
      io.disconnect();
      offWinVis();
    };
  }, [color, shineColor]);

  return (
    <span
      ref={rootRef}
      className={`relative inline-block bg-no-repeat [background-size:100%_100%] bg-clip-text [-webkit-background-clip:text] [-webkit-text-fill-color:transparent] ${className}`}
      style={{ backgroundImage: `linear-gradient(${color}, ${color})`, ...style }}
    >
      {children ?? text}
    </span>
  );
};

export default ShinyText;
