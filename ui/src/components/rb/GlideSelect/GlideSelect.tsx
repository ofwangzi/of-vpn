'use client';

import React, { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { HugeiconsIcon } from '@hugeicons/react';
import { ArrowDown01Icon, Tick02Icon } from '@hugeicons/core-free-icons';

export interface GlideSelectOption { value: string; label: ReactNode; tag?: string }

export interface GlideSelectProps {
  options?: (string | GlideSelectOption)[];
  value?: string;
  defaultValue?: string;
  onChange?: (value: string, option: GlideSelectOption) => void;
  placeholder?: string;
  showTags?: boolean;
  accentColor?: string;
  surfaceColor?: string;
  highlightColor?: string;
  textColor?: string;
  size?: 'sm' | 'md' | 'lg';
  radius?: number;
  menuWidth?: number;
  placement?: 'top' | 'bottom';
  align?: 'left' | 'right';
  popDuration?: number;
  glideDuration?: number;
  rememberPosition?: boolean;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
}

type Phase = 'closed' | 'open' | 'closing';
const SIZES: Record<string, { chip: number; row: number; font: number }> = {
  sm: { chip: 28, row: 26, font: 12 }, md: { chip: 32, row: 30, font: 13 }, lg: { chip: 44, row: 40, font: 14 },
};
const GAP = 1;
const MENU_GAP = 6;
const DEFAULT_OPTIONS: (string | GlideSelectOption)[] = ['One', 'Two', 'Three'];
const STYLE = '@keyframes gs-swap{from{opacity:.65}}@keyframes gs-menu-in{from{opacity:0;transform:translate3d(0,-5px,0)}to{opacity:1;transform:translate3d(0,0,0)}}';

const norm = (o: string | GlideSelectOption): GlideSelectOption => (typeof o === 'string' ? { value: o, label: o } : o);
const textOf = (it: GlideSelectOption) => (typeof it.label === 'string' ? it.label : it.value);
const typeaheadIndex = (items: GlideSelectOption[], from: number, ch: string) => {
  const c = ch.toLowerCase(), n = items.length;
  for (let k = 1; k <= n; k++) { const i = (from + k) % n; if (textOf(items[i]).toLowerCase().startsWith(c)) return i; }
  return from;
};

const GlideSelect: React.FC<GlideSelectProps> = ({
  options = DEFAULT_OPTIONS, value, defaultValue, onChange, placeholder = 'Select…', showTags = true,
  accentColor = '#f5f5f5', surfaceColor = '#27272a', highlightColor = '#3f3f46', textColor = '#f5f5f5',
  size = 'md', radius = 10, menuWidth = 176, placement = 'bottom', align = 'left',
  popDuration = 180, glideDuration = 220, rememberPosition = true, disabled = false, ariaLabel = 'Select', className = '',
}) => {
  const items = options.map(norm);
  const [inner, setInner] = useState(defaultValue ?? '');
  const current = value ?? inner;
  const selected = items.findIndex(it => it.value === current);
  const [phase, setPhase] = useState<Phase>('closed');
  const [active, setActive] = useState<number | null>(null);
  const [side, setSide] = useState<'top' | 'bottom'>(placement);
  const [menuPos, setMenuPos] = useState<{ left: number; top: number; width: number } | null>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const pillRef = useRef<HTMLSpanElement>(null);
  const instant = useRef(false);
  const closeTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const scrub = useRef<{ id: number; top: number } | null>(null);
  const id = useId();
  const S = SIZES[size] ?? SIZES.md;
  const step = S.row + GAP;
  const popOut = Math.round((popDuration * 2) / 3);

  useLayoutEffect(() => {
    if (phase !== 'open' || !menuRef.current || !triggerRef.current) return;
    const syncPos = () => {
      const el = menuRef.current, tr = triggerRef.current;
      if (!el || !tr) return;
      const r = tr.getBoundingClientRect();
      const mh = el.offsetHeight || 120;
      const w = Math.max(menuWidth, r.width);
      const nextSide: 'top' | 'bottom' =
        placement === 'bottom' && r.bottom + mh + MENU_GAP > window.innerHeight && r.top - mh - MENU_GAP >= 8 ? 'top'
        : placement === 'top' && r.top - mh - MENU_GAP < 8 && r.bottom + mh + MENU_GAP <= window.innerHeight ? 'bottom'
        : placement;
      setSide(nextSide);
      const rawLeft = align === 'right' ? r.right - w : r.left;
      const left = Math.max(8, Math.min(rawLeft, window.innerWidth - w - 8));
      const top = nextSide === 'bottom' ? r.bottom + 4 : Math.max(8, r.top - mh - 4);
      setMenuPos({ left, top, width: w });
    };
    syncPos();
    const p = pillRef.current;
    if (p) {
      p.style.transition = 'none';
      p.style.transform = `translate3d(0, ${Math.max(0, selected) * step}px, 0)`;
      p.style.opacity = '0';
      requestAnimationFrame(() => { if (p) p.style.transition = ''; });
    }
    window.addEventListener('resize', syncPos);
    window.addEventListener('scroll', syncPos, true);
    return () => {
      window.removeEventListener('resize', syncPos);
      window.removeEventListener('scroll', syncPos, true);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase]);

  useLayoutEffect(() => {
    const p = pillRef.current;
    if (!p || phase !== 'open') return;
    if (active === null) { p.style.opacity = '0'; return; }
    p.style.transitionDuration = instant.current || p.style.opacity !== '1' ? '0ms, 120ms' : '';
    p.style.transform = `translate3d(0, ${active * step}px, 0)`;
    p.style.opacity = '1';
    instant.current = false;
  }, [active, phase, step]);

  const open = (viaKey: boolean) => {
    if (disabled) return;
    clearTimeout(closeTimer.current);
    instant.current = true;
    setActive(selected >= 0 ? selected : viaKey ? 0 : null);
    setPhase('open');
  };
  const close = (mode: 'instant' | 'pop') => {
    setActive(null);
    clearTimeout(closeTimer.current);
    const el = menuRef.current;
    if (mode === 'instant' || !el) { setMenuPos(null); return setPhase('closed'); }
    el.style.transitionDuration = ''; el.dataset.state = 'closed';
    setPhase('closing');
    closeTimer.current = setTimeout(() => { setMenuPos(null); setPhase('closed'); }, popOut + 20);
  };
  const pick = (i: number, viaKey: boolean) => {
    const it = items[i];
    if (!it) return close('instant');
    if (it.value !== current) {
      if (value === undefined) setInner(it.value);
      onChange?.(it.value, it);
      if (!viaKey && rootRef.current) rootRef.current.dataset.swap = '';
    }
    close('instant');
    triggerRef.current?.focus({ preventScroll: true });
  };

  const onTriggerKey = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    const k = e.key, n = items.length, cur = active ?? Math.max(0, selected);
    if (phase !== 'open') {
      if (k === 'Enter' || k === ' ' || k === 'ArrowDown' || k === 'ArrowUp') { e.preventDefault(); open(true); }
      return;
    }
    const go = (i: number) => { e.preventDefault(); instant.current = true; setActive(Math.min(n - 1, Math.max(0, i))); };
    if (k === 'ArrowDown' || k === 'ArrowUp') go(active === null ? cur : cur + (k === 'ArrowDown' ? 1 : -1));
    else if (k === 'Home' || k === 'End') go(k === 'Home' ? 0 : n - 1);
    else if (k === 'Enter' || k === ' ') { e.preventDefault(); pick(cur, true); }
    else if (k === 'Escape' || k === 'Tab') { if (k === 'Escape') { e.preventDefault(); e.stopPropagation(); } close('instant'); }
    else if (k.length === 1 && !e.metaKey && !e.ctrlKey && !e.altKey) go(typeaheadIndex(items, cur, k));
  };

  useEffect(() => {
    if (phase === 'closed') return;
    const onDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (!rootRef.current?.contains(target) && !menuRef.current?.contains(target)) close('pop');
    };
    document.addEventListener('pointerdown', onDown, true);
    return () => document.removeEventListener('pointerdown', onDown, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase]);
  useEffect(() => {
    if (disabled && phase !== 'closed') close('instant');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [disabled]);
  useEffect(() => () => clearTimeout(closeTimer.current), []);

  const rowAt = (y: number) => {
    if (!scrub.current) return null;
    const i = Math.floor((y - scrub.current.top) / step);
    return i >= 0 && i < items.length ? i : null;
  };
  const onListDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (scrub.current) return;
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch {}
    scrub.current = { id: e.pointerId, top: e.currentTarget.getBoundingClientRect().top };
    instant.current = true;
    setActive(rowAt(e.clientY));
  };
  const onListMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!scrub.current || scrub.current.id !== e.pointerId) return;
    const i = rowAt(e.clientY);
    if (i !== active) setActive(i);
  };
  const onListUp = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!scrub.current || scrub.current.id !== e.pointerId) return;
    const i = e.type === 'pointerup' ? rowAt(e.clientY) : null;
    scrub.current = null;
    if (i !== null) pick(i, false);
    else if (!rememberPosition) setActive(null);
  };
  const onListOver = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType === 'touch' || scrub.current) return;
    const row = (e.target as HTMLElement).closest<HTMLElement>('[data-index]');
    if (row) { const i = Number(row.dataset.index); if (i !== active) setActive(i); }
  };

  const isApple = typeof document !== 'undefined' && document.documentElement.dataset.style !== 'win11';
  const vars = {
    '--gs-accent': accentColor, '--gs-surface': surfaceColor, '--gs-highlight': highlightColor, '--gs-text': textColor,
    '--gs-radius': `${radius}px`, '--gs-inner-radius': `${radius <= 4 ? 2.5 : Math.max(3, radius - 4)}px`, '--gs-chip': `${S.chip}px`,
    '--gs-row': `${S.row}px`, '--gs-font': `${S.font}px`, '--gs-menu-w': `${menuWidth}px`,
    '--gs-pop': `${popDuration}ms`, '--gs-pop-out': `${popOut}ms`, '--gs-glide': `${glideDuration}ms`,
    '--gs-origin': `${side === 'bottom' ? 'top' : 'bottom'} ${align}`,
  } as CSSProperties;
  const menuNode = phase !== 'closed' ? (
    <div
      ref={menuRef} data-gs="menu" data-state={phase === 'closing' ? 'closed' : 'open'} data-side={side} data-align={align}
      onClick={e => e.stopPropagation()}
      style={{
        ...vars,
        left: menuPos?.left ?? -9999,
        top: menuPos?.top ?? -9999,
        width: menuPos?.width ?? menuWidth,
        visibility: menuPos ? 'visible' : 'hidden',
      }}
      className={`fixed z-[120] p-1.5 [border-radius:var(--gs-radius)] ${isApple ? 'gs-menu-apple' : '[background:var(--gs-surface)] [box-shadow:0_4px_16px_color-mix(in_srgb,#000_22%,transparent)]'} [transform-origin:var(--gs-origin)] data-[state=open]:animate-[gs-menu-in_140ms_cubic-bezier(0.22,1,0.36,1)_both] data-[state=closed]:pointer-events-none data-[state=closed]:opacity-0 data-[state=closed]:transition-opacity data-[state=closed]:duration-100 motion-reduce:animate-none!`}
    >
      <div
        id={`${id}-list`} role="listbox" aria-label={ariaLabel} className="group/list relative z-[1] grid touch-none gap-px"
        data-live={active !== null ? '' : undefined}
        onPointerOver={onListOver} onPointerLeave={() => { if (!scrub.current && !rememberPosition) setActive(null); }}
        onPointerDown={onListDown} onPointerMove={onListMove} onPointerUp={onListUp} onPointerCancel={onListUp} onLostPointerCapture={onListUp}
      >
        <span
          ref={pillRef} data-gs="pill" aria-hidden="true"
          className={`pointer-events-none absolute top-0 right-0 left-0 opacity-0 [height:var(--gs-row)] [border-radius:var(--gs-inner-radius)] ${isApple ? '[background:color-mix(in_srgb,var(--text)_8%,transparent)]' : '[background:var(--gs-highlight)]'} [transition:transform_var(--gs-glide)_cubic-bezier(0.22,1.08,0.36,1),opacity_120ms_ease] motion-reduce:[transition:opacity_120ms_ease]`}
        />
        {items.map((it, i) => (
          <div
            key={it.value} id={`${id}-${i}`} data-gs="item" role="option" aria-selected={i === selected} data-index={i}
            className="relative z-[1] flex cursor-pointer items-center gap-2 pr-2 pl-2.5 select-none [-webkit-tap-highlight-color:transparent] [height:var(--gs-row)] [border-radius:var(--gs-inner-radius)] [color:var(--gs-text)] [font-size:var(--gs-font)] [transition:background-color_120ms_ease] aria-selected:[background:color-mix(in_srgb,var(--gs-highlight)_60%,transparent)] group-data-[live]/list:aria-selected:bg-transparent"
          >
            <span className="min-w-0 flex-1 truncate font-medium">{it.label}</span>
            {showTags && it.tag ? <span className="shrink-0 [color:color-mix(in_srgb,var(--gs-text)_55%,transparent)] [font-size:calc(var(--gs-font)_-_2px)]">{it.tag}</span> : null}
            <span className="inline-flex shrink-0 invisible [color:var(--gs-accent)] data-[on]:visible" data-on={i === selected ? '' : undefined} aria-hidden="true">
              <HugeiconsIcon icon={Tick02Icon} size={13} strokeWidth={2.5} />
            </span>
          </div>
        ))}
      </div>
    </div>
  ) : null;
  return (
    <div
      ref={rootRef}
      className={`group relative inline-block data-[disabled]:opacity-50${className ? ` ${className}` : ''}`}
      data-size={size} data-disabled={disabled ? '' : undefined}
      style={vars}
      onAnimationEnd={e => { if (e.animationName === 'gs-swap' && rootRef.current) delete rootRef.current.dataset.swap; }}
    >
      <style href="glide-select" precedence="default">{STYLE}</style>
      <button
        ref={triggerRef} type="button" data-gs="trigger" role="combobox" aria-haspopup="listbox" aria-expanded={phase === 'open'}
        aria-controls={`${id}-list`} aria-activedescendant={active !== null ? `${id}-${active}` : undefined} aria-label={ariaLabel} disabled={disabled}
        className="group/trigger relative m-0 inline-flex cursor-pointer touch-manipulation items-center gap-1.5 border-0 pr-2 pl-2.5 leading-none font-medium outline-none select-none [-webkit-tap-highlight-color:transparent] [font-family:inherit] [height:var(--gs-chip)] [border-radius:var(--gs-inner-radius)] [background:var(--gs-surface)] [color:var(--gs-text)] [font-size:var(--gs-font)] [transition:background-color_100ms_ease,transform_160ms_cubic-bezier(0.23,1,0.32,1)] disabled:cursor-default enabled:active:scale-[0.97] motion-reduce:enabled:active:scale-100 motion-reduce:[transition:background-color_100ms_ease] aria-expanded:[background:color-mix(in_srgb,var(--gs-highlight)_60%,var(--gs-surface))] [@media(hover:hover)_and_(pointer:fine)]:enabled:hover:[background:color-mix(in_srgb,var(--gs-highlight)_60%,var(--gs-surface))]"
        onPointerDown={e => { if (e.button !== 0 || disabled) return; e.currentTarget.focus({ preventScroll: true }); if (phase === 'open') close('pop'); else open(false); }}
        onKeyDown={onTriggerKey}
      >
        <span className="data-[empty]:opacity-60 group-data-[swap]:animate-[gs-swap_160ms_ease] motion-reduce:group-data-[swap]:animate-none" key={current} data-empty={selected < 0 ? '' : undefined}>
          {selected >= 0 ? items[selected].label : placeholder}
        </span>
        <span className="inline-flex [color:color-mix(in_srgb,var(--gs-text)_55%,transparent)] [transition:transform_200ms_cubic-bezier(0.23,1,0.32,1)] group-aria-expanded/trigger:rotate-180 motion-reduce:transition-none" aria-hidden="true">
          <HugeiconsIcon icon={ArrowDown01Icon} size={12} strokeWidth={2.5} />
        </span>
      </button>
      {menuNode && typeof document !== 'undefined' ? createPortal(menuNode, document.body) : menuNode}
    </div>
  );
};

export default GlideSelect;
