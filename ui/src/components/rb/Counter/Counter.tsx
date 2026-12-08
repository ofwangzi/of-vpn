'use client';
// Adapted from React Bits (https://github.com/DavidHDev/react-bits)
// Copyright (c) 2026 David Haz — MIT + Commons Clause License Condition v1.0 (see licenses/REACT-BITS-LICENSE.md)

import { useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from 'react';

export interface CounterProps {
  value?: number;
  locale?: string | string[];
  decimals?: number;
  minDigits?: number;
  direction?: 'auto' | 'up' | 'down' | 'shortest';
  duration?: number;
  bounce?: number;
  stagger?: number;
  motionBlur?: boolean;
  intro?: boolean;
  fade?: number;
  fontSize?: number | string;
  fontWeight?: CSSProperties['fontWeight'];
  textColor?: string;
  tabular?: boolean;
  className?: string;
  style?: CSSProperties;
}

interface Slot { key: string; kind: 'digit' | 'symbol'; digit: number; text: string; rank: number }
interface ListSlot extends Slot { start: number }
interface Item {
  kind: 'digit' | 'symbol';
  rank: number;
  pos: number;
  vel: number;
  target: number;
  shown: number;
  shownVel: number;
  shownTarget: number;
  wait: number;
  exiting: boolean;
  natural: number;
  el: HTMLElement | null;
  numerals: HTMLElement[] | null;
}

const WINDOW = 'pointer-events-none absolute top-[calc(var(--counter-fade,0em)*-1)] right-0 bottom-[calc(var(--counter-fade,0em)*-1)] left-0 overflow-hidden';
const MASK =
  'linear-gradient(to bottom, rgba(0,0,0,0) 0, rgba(0,0,0,0.0355) calc(var(--counter-fade,0em)*0.1667), rgba(0,0,0,0.2099) calc(var(--counter-fade,0em)*0.3333), rgba(0,0,0,0.5) calc(var(--counter-fade,0em)*0.5), rgba(0,0,0,0.7901) calc(var(--counter-fade,0em)*0.6667), rgba(0,0,0,0.9645) calc(var(--counter-fade,0em)*0.8333), #000 var(--counter-fade,0em), #000 calc(100% - var(--counter-fade,0em)), rgba(0,0,0,0.9645) calc(100% - var(--counter-fade,0em)*0.8333), rgba(0,0,0,0.7901) calc(100% - var(--counter-fade,0em)*0.6667), rgba(0,0,0,0.5) calc(100% - var(--counter-fade,0em)*0.5), rgba(0,0,0,0.2099) calc(100% - var(--counter-fade,0em)*0.3333), rgba(0,0,0,0.0355) calc(100% - var(--counter-fade,0em)*0.1667), rgba(0,0,0,0) 100%)';

const TAU = Math.PI * 2;
const NUMERIC = new Set(['integer', 'group', 'decimal', 'fraction']);
const useIsoLayoutEffect = typeof window === 'undefined' ? useEffect : useLayoutEffect;
const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v));
const mod = (v: number, b: number) => ((v % b) + b) % b;
const wrap = (offset: number) => mod(offset + 5, 10) - 5;
const prefersReduced = () => typeof window !== 'undefined' && (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false);

const stepBetween = (from: number, to: number, direction: string) => {
  const up = mod(to - from, 10);
  if (direction === 'up') return up;
  if (direction === 'down') return up === 0 ? 0 : up - 10;
  return up > 5 ? up - 10 : up;
};

const createFormatter = (locale: string | string[], options: Intl.NumberFormatOptions) => {
  try { return new Intl.NumberFormat(locale, options); } catch { return new Intl.NumberFormat('en-US'); }
};

const digitsFor = (formatter: Intl.NumberFormat) => {
  const { locale, numberingSystem } = formatter.resolvedOptions();
  const plain = createFormatter(locale, { numberingSystem, useGrouping: false });
  return Array.from({ length: 10 }, (_, d) => plain.format(d));
};

const slotsFor = (formatter: Intl.NumberFormat, digits: string[], value: number): Slot[] => {
  const parts = formatter.formatToParts(value);
  let first = -1, last = -1, place = 0;
  parts.forEach((p, i) => {
    if (!NUMERIC.has(p.type)) return;
    if (first < 0) first = i;
    last = i;
    if (p.type === 'integer') place += [...p.value].length;
  });
  let fraction = 0;
  const counts: Record<string, number> = {};
  const slots: Slot[] = [];
  parts.forEach((p, i) => {
    if (p.type === 'integer' || p.type === 'fraction') {
      [...p.value].forEach(ch => {
        const digit = Math.max(0, digits.indexOf(ch));
        if (p.type === 'integer') { place -= 1; slots.push({ key: `i${place}`, kind: 'digit', digit, text: '', rank: -2 * place }); }
        else { slots.push({ key: `f${fraction}`, kind: 'digit', digit, text: '', rank: 1 + fraction }); fraction += 1; }
      });
    } else if (p.type === 'group') {
      slots.push({ key: `g${place}`, kind: 'symbol', digit: 0, text: p.value, rank: 1 - 2 * place });
    } else if (p.type === 'decimal') {
      slots.push({ key: 'd', kind: 'symbol', digit: 0, text: p.value, rank: 0.5 });
    } else {
      const before = first < 0 || i < first;
      const name = `${before ? 'p' : 's'}-${p.type}`;
      counts[name] = (counts[name] || 0) + 1;
      slots.push({ key: `${name}-${counts[name]}`, kind: 'symbol', digit: 0, text: p.value, rank: before ? -10000 - (first - i) : 10000 + (i - last) });
    }
  });
  return slots;
};

const makeItem = (slot: Slot, pos: number, shown: number): Item => ({
  kind: slot.kind, rank: slot.rank, pos, vel: 0, target: pos,
  shown, shownVel: 0, shownTarget: shown, wait: 0, exiting: false, natural: 0, el: null, numerals: null
});

export default function Counter({
  value = 0,
  locale = 'en-US',
  decimals,
  minDigits = 1,
  direction = 'auto',
  duration = 0.7,
  bounce = 0.2,
  stagger = 0.04,
  fade = 0.1,
  fontSize = 100,
  fontWeight = 'inherit',
  textColor = 'inherit',
  tabular = true,
  className = '',
  style
}: CounterProps) {
  const rowRef = useRef<HTMLSpanElement>(null);
  const amount = typeof value === 'number' ? (Object.is(value, -0) ? 0 : value) : Number(value);

  const formatter = useMemo(() => {
    const options: Intl.NumberFormatOptions = {};
    if (decimals !== undefined) {
      const fixed = clamp(Math.round(decimals), 0, 20);
      options.minimumFractionDigits = fixed;
      options.maximumFractionDigits = fixed;
    }
    if (minDigits > 1) options.minimumIntegerDigits = clamp(Math.round(minDigits), 1, 21);
    return createFormatter(locale, options);
  }, [locale, decimals, minDigits]);

  const digits = useMemo(() => digitsFor(formatter), [formatter]);
  const slots = useMemo(() => slotsFor(formatter, digits, amount), [formatter, digits, amount]);
  const label = useMemo(() => formatter.format(amount), [formatter, amount]);
  const [list, setList] = useState<ListSlot[]>(() => slots.map(s => ({ ...s, start: s.kind === 'digit' ? s.digit : 0 })));

  const engine = useRef({ items: new Map<string, Item>(), raf: 0, last: 0, ready: false, value: amount });
  const settingsRef = useRef({ direction, duration: Math.max(0.05, duration), bounce: clamp(bounce, 0, 0.9), stagger: Math.max(0, stagger) });
  useIsoLayoutEffect(() => {
    settingsRef.current = { direction, duration: Math.max(0.05, duration), bounce: clamp(bounce, 0, 0.9), stagger: Math.max(0, stagger) };
  });

  const paint = (item: Item) => {
    const el = item.el;
    if (!el) return;
    const shown = clamp(item.shown, 0, 1);
    if (item.kind === 'digit') {
      item.numerals?.forEach((num, n) => { num.style.transform = `translateY(${(wrap(n - item.pos) * 100).toFixed(3)}%)`; });
      el.style.width = shown >= 1 ? '' : `${(el.scrollWidth * shown).toFixed(2)}px`;
    } else {
      el.style.width = shown >= 1 ? '' : `${(item.natural * shown).toFixed(2)}px`;
    }
    el.style.setProperty('--counter-shown', shown >= 1 ? '' : shown.toFixed(3));
  };

  const frame = (now: number) => {
    const e = engine.current;
    e.raf = 0;
    const s = settingsRef.current;
    const elapsed = clamp((now - e.last) / 1000, 0, 1 / 20);
    e.last = now;
    const reduced = prefersReduced();
    const omega = TAU / s.duration;
    const zeta = 1 - s.bounce;
    const presence = TAU / (s.duration * 0.85);
    const done: string[] = [];
    let busy = false;
    e.items.forEach((item, key) => {
      if (reduced) {
        item.wait = 0; item.pos = item.target; item.vel = 0; item.shown = item.shownTarget; item.shownVel = 0;
      } else {
        let left = elapsed;
        if (item.wait > 0) { const used = Math.min(item.wait, left); item.wait -= used; left -= used; }
        if (left > 0) {
          const steps = Math.ceil(left * 240);
          const dt = left / steps;
          for (let i = 0; i < steps; i++) {
            item.vel += (-omega * omega * (item.pos - item.target) - 2 * zeta * omega * item.vel) * dt;
            item.pos += item.vel * dt;
            item.shownVel += (-presence * presence * (item.shown - item.shownTarget) - 2 * presence * item.shownVel) * dt;
            item.shown += item.shownVel * dt;
          }
        }
      }
      const settled = item.wait <= 0 && Math.abs(item.pos - item.target) < 0.002 && Math.abs(item.vel) < 0.02 && Math.abs(item.shown - item.shownTarget) < 0.002 && Math.abs(item.shownVel) < 0.02;
      if (settled) {
        item.target = mod(Math.round(item.target), 10);
        item.pos = item.target; item.vel = 0; item.shown = item.shownTarget; item.shownVel = 0;
        if (item.exiting) done.push(key);
      } else busy = true;
      paint(item);
    });
    if (done.length) {
      done.forEach(k => e.items.delete(k));
      setList(prev => prev.filter(slot => !done.includes(slot.key)));
    }
    if (busy) e.raf = requestAnimationFrame(frame);
  };

  useIsoLayoutEffect(() => {
    const e = engine.current;
    const s = settingsRef.current;
    if (!e.ready) {
      slots.forEach(slot => e.items.set(slot.key, makeItem(slot, slot.kind === 'digit' ? slot.digit : 0, 1)));
      e.ready = true;
      e.value = amount;
      return;
    }
    const previous = e.value;
    e.value = amount;
    const trend = s.direction !== 'auto' ? s.direction : Math.abs(amount) > Math.abs(previous) ? 'up' : Math.abs(amount) < Math.abs(previous) ? 'down' : 'shortest';
    const next = new Set(slots.map(slot => slot.key));
    const moving: Item[] = [];
    slots.forEach(slot => {
      let item = e.items.get(slot.key);
      if (!item) { item = makeItem(slot, 0, 0); e.items.set(slot.key, item); }
      item.exiting = false;
      item.shownTarget = 1;
      item.rank = slot.rank;
      if (slot.kind !== 'digit') return;
      const step = stepBetween(mod(Math.round(item.target), 10), slot.digit, trend);
      if (step !== 0 || item.shown < 1) { item.target += step; moving.push(item); }
    });
    e.items.forEach((item, key) => {
      if (next.has(key) || item.exiting) return;
      item.exiting = true;
      item.shownTarget = 0;
      if (item.kind !== 'digit') return;
      item.target += stepBetween(mod(Math.round(item.target), 10), 0, trend);
      moving.push(item);
    });
    moving.sort((a, b) => b.rank - a.rank).forEach((item, order) => { item.wait = order * s.stagger; });
    setList(prev => {
      const known = new Map(prev.map(slot => [slot.key, slot]));
      const merged = slots.map(slot => ({ ...slot, start: known.get(slot.key)?.start ?? 0 }));
      prev.forEach(slot => { if (!next.has(slot.key)) merged.push(slot); });
      merged.sort((a, b) => a.rank - b.rank);
      const same = merged.length === prev.length && merged.every((slot, i) => slot.key === prev[i].key && slot.digit === prev[i].digit && slot.text === prev[i].text);
      return same ? prev : merged;
    });
    if (!e.raf && typeof window !== 'undefined') {
      e.last = performance.now();
      e.raf = requestAnimationFrame(frame);
    }
  }, [slots]);

  useIsoLayoutEffect(() => {
    const row = rowRef.current;
    if (!row) return;
    const e = engine.current;
    row.querySelectorAll<HTMLElement>('[data-slot]').forEach(el => {
      const item = e.items.get(el.dataset.slot ?? '');
      if (!item) return;
      item.el = el;
      if (item.kind === 'digit') item.numerals = [...el.querySelectorAll<HTMLElement>('[data-numeral]')];
      else if (item.shown < 1 || item.shownTarget < 1) item.natural = el.firstElementChild?.getBoundingClientRect().width ?? 0;
      paint(item);
    });
  }, [list]);

  useEffect(() => {
    const e = engine.current;
    return () => cancelAnimationFrame(e.raf);
  }, []);

  return (
    <span
      className={`relative inline-flex items-baseline leading-none whitespace-nowrap [direction:ltr] [unicode-bidi:isolate] ${className}`.trim()}
      style={{
        fontSize: typeof fontSize === 'number' ? `${fontSize}px` : fontSize,
        fontWeight,
        color: textColor,
        fontVariantNumeric: tabular ? 'tabular-nums' : undefined,
        '--counter-fade': `${clamp(fade, 0, 0.15)}em`,
        ...style
      } as CSSProperties}
    >
      <span className="absolute -m-px h-px w-px overflow-hidden border-0 p-0 whitespace-nowrap [clip-path:inset(50%)]">{label}</span>
      <span ref={rowRef} className="inline-flex items-baseline select-none" aria-hidden="true">
        {list.map(slot =>
          slot.kind === 'digit' ? (
            <span key={slot.key} data-slot={slot.key} className="relative box-content inline-block opacity-[var(--counter-shown,1)] text-center">
              <span className="invisible">{digits[slot.digit]}</span>
              <span className={WINDOW} style={{ maskImage: MASK, WebkitMaskImage: MASK }}>
                <span className="absolute inset-0">
                  {digits.map((char, n) => (
                    <span key={n} className="absolute inset-0 flex items-center justify-center will-change-transform" data-numeral="" style={{ transform: `translateY(${wrap(n - slot.start) * 100}%)` }}>
                      {char}
                    </span>
                  ))}
                </span>
              </span>
            </span>
          ) : (
            <span key={slot.key} data-slot={slot.key} className="relative inline-flex justify-center opacity-[var(--counter-shown,1)] [clip-path:inset(-0.5em_0)]">
              <span className="inline-block whitespace-pre">{slot.text}</span>
            </span>
          )
        )}
      </span>
    </span>
  );
}
