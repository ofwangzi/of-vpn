import { SolidSurface } from './gl/runtime';
import { use, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react';
import { useApp } from '../store';

export interface GlideOpt { value: string; label: string; originalName?: string; tag?: string; dimTag?: boolean }

/**
 * 托盘快速线路列表：滑块始终与真实选中项 `value` 保持同步，悬浮时跟手、离开时回到当前选中项。
 * Apple 风格采用干净无下垂重影的半透选中胶囊，避免遮挡或污染相邻行文字。
 */
export function NodeGlideList({ options, value, onChange, accentColor, highlightColor, textColor, radius = 8, row = 36 }: {
  options: GlideOpt[]; value: string; onChange: (v: string) => void; accentColor: string; highlightColor: string; textColor: string;
  glideDuration?: number; radius?: number; row?: number;
}) {
  const { tr, win11, mode } = useApp();
  const apple = !win11;
  const solid = use(SolidSurface);
  const dark = mode === 'dark';
  const id = useId();
  const sel = options.findIndex(o => o.value === value);
  const [hover, setHover] = useState<{ sel: number; idx: number } | null>(null);
  const active = hover && hover.sel === sel && options[hover.idx] ? hover.idx : Math.max(0, sel);
  const hovered = hover !== null && hover.sel === sel;
  const pill = useRef<HTMLSpanElement>(null);
  const first = useRef(true);

  const pillRadius = apple ? Math.min(12, radius) : Math.max(4, radius - 2);
  const applePillBg = dark
    ? (hovered ? 'rgba(255, 255, 255, 0.13)' : 'rgba(255, 255, 255, 0.095)')
    : (hovered ? 'rgba(15, 23, 42, 0.085)' : 'rgba(15, 23, 42, 0.062)');
  const applePillShadow = dark
    ? 'inset 0 0.5px 0 rgba(255, 255, 255, 0.14), inset 0 0 0 0.5px rgba(255, 255, 255, 0.06)'
    : 'inset 0 0.5px 0 rgba(255, 255, 255, 0.72), inset 0 0 0 0.5px rgba(15, 23, 42, 0.05)';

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
      const idx = Math.min(options.length - 1, Math.max(0, active + (e.key === 'ArrowDown' ? 1 : -1)));
      setHover({ sel, idx });
      document.getElementById(`${id}-${idx}`)?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (options[active]) onChange(options[active].value);
    }
  };

  return (
    <div role="listbox" aria-label={tr('tray.quickSwitch')} tabIndex={0} onKeyDown={onKey}
      aria-activedescendant={options[active] ? `${id}-${active}` : undefined}
      onBlur={() => setHover(null)} onPointerLeave={() => setHover(null)}
      className="relative grid grid-cols-1 gap-[2px] outline-none focus-visible:[outline:2px_solid_var(--accent)] focus-visible:outline-offset-2"
      style={{ borderRadius: radius }}>
      <span ref={pill} aria-hidden="true"
        className="pg-anim pointer-events-none absolute top-0 right-0 left-0 opacity-0"
        style={{
          height: row,
          borderRadius: pillRadius,
          background: solid ? (hovered ? 'var(--hover)' : 'var(--sel)') : apple ? applePillBg : highlightColor,
          boxShadow: apple && !solid ? applePillShadow : undefined,
          transition: 'transform var(--dur-move) var(--ease-move), opacity var(--dur-micro) ease, background 160ms ease',
        }}
      />
      {options.map((o, i) => (
        <div key={o.value} id={`${id}-${i}`} role="option" aria-selected={i === sel} data-index={i}
          onPointerEnter={() => setHover({ sel, idx: i })} onClick={() => onChange(o.value)}
          className="relative z-[1] flex cursor-pointer items-center gap-2 px-2.5 select-none" style={{ height: row, color: textColor }}>
          <span className={`truncate text-[length:var(--fs-caption)] font-semibold ${o.originalName ? 'max-w-[96px] shrink-0' : 'min-w-0 flex-1'}`} data-testid="node-location">{o.label}</span>
          {o.originalName && <span className="min-w-0 flex-1 truncate text-[length:var(--fs-caption)] font-normal text-[var(--muted)]" data-testid="node-original-name">{o.originalName}</span>}
          {o.tag && (
            <span className={`ms-pill tnum shrink-0 ${o.dimTag ? 'pill-mute' : 'pill-ok'}`}>
              <span data-cap-label>{o.tag}</span>
            </span>
          )}
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke={accentColor} strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round"
            className={i === sel ? 'visible' : 'invisible'} aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5" /></svg>
        </div>
      ))}
    </div>
  );
}
