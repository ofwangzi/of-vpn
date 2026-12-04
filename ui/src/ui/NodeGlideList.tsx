import { useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react';

export interface GlideOpt { value: string; label: string; originalName?: string; tag?: string; dimTag?: boolean }

/**
 * 托盘快速节点列表：滑块始终与真实选中项 `value` 保持同步，悬浮时跟手、离开时回到当前选中项。
 */
export function NodeGlideList({ options, value, onChange, accentColor, highlightColor, textColor, radius = 8, row = 36 }: {
  options: GlideOpt[]; value: string; onChange: (v: string) => void; accentColor: string; highlightColor: string; textColor: string;
  glideDuration?: number; radius?: number; row?: number;
}) {
  const sel = Math.max(0, options.findIndex(o => o.value === value));
  const [hover, setHover] = useState<{ sel: number; idx: number } | null>(null);
  const active = hover && hover.sel === sel ? hover.idx : sel;
  const pill = useRef<HTMLSpanElement>(null);
  const first = useRef(true);

  useLayoutEffect(() => {
    const el = pill.current;
    if (!el) return;
    if (first.current) {
      el.style.transition = 'none';
      first.current = false;
      requestAnimationFrame(() => { el.style.transition = ''; });
    }
    el.style.transform = `translateY(${active * (row + 2)}px)`;
    el.style.opacity = '1';
  }, [active, row]);

  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      setHover({ sel, idx: Math.min(options.length - 1, Math.max(0, active + (e.key === 'ArrowDown' ? 1 : -1))) });
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (options[active]) onChange(options[active].value);
    }
  };

  return (
    <div role="listbox" aria-label="快速切换线路" tabIndex={0} onKeyDown={onKey}
      onPointerLeave={() => setHover(null)}
      className="relative grid grid-cols-1 gap-[2px] outline-none focus-visible:[outline:2px_solid_var(--accent)] focus-visible:outline-offset-2"
      style={{ borderRadius: radius }}>
      <span ref={pill} aria-hidden="true"
        className="pg-anim pointer-events-none absolute top-0 right-0 left-0 opacity-0"
        style={{
          height: row,
          borderRadius: Math.max(4, radius - 2),
          background: highlightColor,
          transition: 'transform var(--dur-move) var(--ease-move), opacity var(--dur-micro) ease',
        }} />
      {options.map((o, i) => (
        <div key={o.value} role="option" aria-selected={i === sel} data-index={i}
          onPointerEnter={() => setHover({ sel, idx: i })} onClick={() => onChange(o.value)}
          className="relative z-[1] flex cursor-pointer items-center gap-2 px-2.5 select-none" style={{ height: row, color: textColor }}>
          <span className={`truncate text-[length:var(--fs-caption)] font-semibold ${o.originalName ? 'max-w-[96px] shrink-0' : 'min-w-0 flex-1'}`} data-testid="node-location">{o.label}</span>
          {o.originalName && <span className="min-w-0 flex-1 truncate text-[length:var(--fs-caption)] font-normal text-[var(--muted)]" data-testid="node-original-name">{o.originalName}</span>}
          {o.tag && <span className={`tnum shrink-0 rounded-full px-2 py-[1px] text-[length:var(--fs-caption)] font-medium ${o.dimTag ? 'bg-[var(--sel)] text-[var(--muted)]' : 'bg-[var(--ok-bg)] text-[var(--ok)]'}`}>{o.tag}</span>}
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke={accentColor} strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round"
            className={i === sel ? 'visible' : 'invisible'} aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5" /></svg>
        </div>
      ))}
    </div>
  );
}
