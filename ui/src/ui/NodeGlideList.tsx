import { useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react';

/**
 * 托盘四条快速节点列表。
 * 复用 React Bits Glide Select 的「高亮滑块」逻辑（同样的 --gs-* 变量、200ms glide、cubic-bezier(0.23,1,0.32,1)），
 * 但做成常开列表、去掉下拉触发条——Glide Select 原组件只有下拉形态。
 */
export interface GlideOpt { value: string; label: string; originalName?: string; tag?: string; dimTag?: boolean }
export function NodeGlideList({ options, value, onChange, accentColor, highlightColor, textColor, glideDuration = 200, radius = 10, row = 36 }: {
  options: GlideOpt[]; value: string; onChange: (v: string) => void; accentColor: string; highlightColor: string; textColor: string;
  glideDuration?: number; radius?: number; row?: number;
}) {
  const sel = Math.max(0, options.findIndex(o => o.value === value));
  const [active, setActive] = useState<number>(sel);
  const pill = useRef<HTMLSpanElement>(null);
  const first = useRef(true);
  useLayoutEffect(() => {
    const el = pill.current;
    if (!el) return;
    if (first.current) { el.style.transition = 'none'; first.current = false; requestAnimationFrame(() => (el.style.transition = '')); }
    el.style.transform = `translateY(${active * (row + 2)}px)`;
    el.style.opacity = '1';
  }, [active, row]);
  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      setActive(a => Math.min(options.length - 1, Math.max(0, a + (e.key === 'ArrowDown' ? 1 : -1))));
    } else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onChange(options[active].value); }
  };
  return (
    <div role="listbox" aria-label="快速切换线路" tabIndex={0} onKeyDown={onKey}
      onPointerLeave={() => setActive(sel)}
      className="relative grid grid-cols-1 gap-[2px] outline-none focus-visible:[outline:2px_solid_var(--line2)] focus-visible:outline-offset-2"
      style={{ ['--gs-glide' as string]: `${glideDuration}ms`, borderRadius: radius }}>
      <span ref={pill} aria-hidden="true"
        className="pg-anim pointer-events-none absolute top-0 right-0 left-0 opacity-0 [transition:transform_var(--gs-glide)_cubic-bezier(0.23,1,0.32,1),opacity_150ms_ease]"
        style={{ height: row, borderRadius: radius - 2, background: highlightColor }} />
      {options.map((o, i) => (
        <div key={o.value} role="option" aria-selected={i === sel} data-index={i}
          onPointerEnter={() => setActive(i)} onClick={() => onChange(o.value)}
          className="relative z-[1] flex cursor-pointer items-center gap-2 px-2.5 select-none" style={{ height: row, color: textColor }}>
          <span className={`truncate text-[13px] font-semibold ${o.originalName ? 'max-w-[100px] shrink-0' : 'min-w-0 flex-1'}`} data-testid="node-location">{o.label}</span>
          {o.originalName && <span className="min-w-0 flex-1 truncate text-[11px] font-normal text-[var(--muted)]" data-testid="node-original-name">{o.originalName}</span>}
          {o.tag && <span className={`tnum shrink-0 rounded-full px-2 py-[1px] text-[11.5px] font-medium ${o.dimTag ? 'bg-[var(--sel)] text-[var(--muted)]' : 'bg-[var(--ok-bg)] text-[var(--ok)]'}`}>{o.tag}</span>}
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke={accentColor} strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round"
            className={i === sel ? 'visible' : 'invisible'} aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5" /></svg>
        </div>
      ))}
    </div>
  );
}
