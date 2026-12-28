/** Apple 液态玻璃分段控件 WebGL2 透镜层（稳态 0 fps 休眠，拖滑时透明透镜折射放大选项文字）。 */
import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { pressedLens, scaleOptics, sliderOptics, stepSpring, type Spring } from './physics';
import { getGlassRuntime, roundRect, uiFontFamily, type GlassViewHandle } from './runtime';

interface SlotRect { value: string; label: string; left: number; width: number }
const PAD = 3;
const MARGIN = 26;

export function LiquidSegmented<T extends string>({
  items, value, onChange, label, size = 'sm', onFallback,
}: {
  items: { value: T; label: ReactNode }[]; value: T; onChange: (v: T) => void;
  label: string; size?: 'sm' | 'md'; onFallback: () => void;
}) {
  const trackRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const handleRef = useRef<GlassViewHandle | null>(null);
  const slotsRef = useRef<SlotRect[]>([]);
  const dimsRef = useRef({ w: 120, h: size === 'md' ? 34 : 32 });
  const valueRef = useRef(value);
  const [dims, setDims] = useState({ w: 0, h: size === 'md' ? 34 : 32 });
  const [previewVal, setPreviewVal] = useState<T | null>(null);
  const [lensEngaged, setLensEngaged] = useState(false);
  const lensEngagedRef = useRef(false);
  const simRef = useRef<{ cx: Spring; cw: Spring; press: Spring; pressed: boolean; dragX: number | null; inited: boolean }>({
    cx: { x: 40, v: 0 }, cw: { x: 60, v: 0 }, press: { x: 0, v: 0 }, pressed: false, dragX: null, inited: false,
  });
  const dragRef = useRef<{ pointerId: number; startX: number; moved: boolean; previewVal: T } | null>(null);
  const skipClickRef = useRef(false);
  const skipClickTimerRef = useRef<number | null>(null);
  // Window listeners of an in-progress drag; removed on unmount if the drag never ends.
  const dragCleanupRef = useRef<(() => void) | null>(null);
  const sig = items.map(i => `${i.value}:${typeof i.label === 'string' ? i.label : ''}`).join('|');

  const measure = () => {
    const track = trackRef.current;
    if (!track) return;
    const next: SlotRect[] = [];
    for (const it of items) {
      const el = btnRefs.current[it.value];
      if (el) next.push({ value: it.value, label: el.textContent?.trim() ?? '', left: el.offsetLeft, width: el.offsetWidth });
    }
    slotsRef.current = next;
    const w = track.offsetWidth, h = track.offsetHeight;
    if (w > 0 && h > 0) {
      dimsRef.current = { w, h };
      setDims(prev => (prev.w === w && prev.h === h ? prev : { w, h }));
      const active = next.find(s => s.value === valueRef.current) ?? next[0];
      if (active && !simRef.current.inited) {
        simRef.current.cx = { x: MARGIN + active.left + active.width / 2, v: 0 };
        simRef.current.cw = { x: active.width, v: 0 };
        simRef.current.inited = true;
      }
      handleRef.current?.invalidate();
    }
  };

  useEffect(() => () => {
    dragCleanupRef.current?.();
    if (skipClickTimerRef.current !== null) window.clearTimeout(skipClickTimerRef.current);
  }, []);

  useEffect(() => {
    measure();
    const track = trackRef.current;
    if (!track) return;
    const ro = new ResizeObserver(measure);
    ro.observe(track);
    return () => ro.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sig, size]);

  useEffect(() => { valueRef.current = value; handleRef.current?.invalidate(); }, [value]);

  useEffect(() => {
    const cv = canvasRef.current;
    if (!cv) return;
    const rt = getGlassRuntime();
    if (!rt) { onFallback(); return; }
    const handle = rt.createView(cv, () => {
      const { w, h } = dimsRef.current;
      return {
        width: Math.max(40, w) + MARGIN * 2, height: Math.max(24, h) + MARGIN * 2,
        unit: 1, cursorLight: true, fgUnderLens: 1,
        step(dt, reduced) {
          const slots = slotsRef.current, active = slots.find(s => s.value === valueRef.current) ?? slots[0];
          if (!active) return false;
          const s = simRef.current;
          const targetCx = s.dragX !== null ? s.dragX : MARGIN + active.left + active.width / 2;
          const targetCw = s.dragX !== null
            ? (slots.find(sl => s.dragX! - MARGIN >= sl.left && s.dragX! - MARGIN <= sl.left + sl.width) ?? active).width
            : active.width;
          if (reduced) {
            s.cx = { x: targetCx, v: 0 }; s.cw = { x: targetCw, v: 0 }; s.press = { x: s.pressed ? 1 : 0, v: 0 };
            if (lensEngagedRef.current !== s.pressed) { lensEngagedRef.current = s.pressed; setLensEngaged(s.pressed); }
            return false;
          }
          const travelling = s.dragX === null && Math.abs(s.cx.x - targetCx) > 3.5;
          const a = s.dragX !== null ? stepSpring(s.cx, targetCx, 38, 0.92, dt) : stepSpring(s.cx, targetCx, 17, 0.72, dt);
          const b = stepSpring(s.cw, targetCw, 20, 0.82, dt);
          const c = stepSpring(s.press, s.pressed || travelling ? 1 : 0, 15, 0.62, dt);
          const engaged = s.press.x > 0.14;
          if (engaged !== lensEngagedRef.current) { lensEngagedRef.current = engaged; setLensEngaged(engaged); }
          return a || b || c;
        },
        draw(bg, fg, tokens) {
          const { w: tw, h: th } = dimsRef.current, slots = slotsRef.current, s = simRef.current;
          const radius = Math.min(10, th / 2);
          roundRect(bg, MARGIN, MARGIN, tw, th, radius);
          bg.fillStyle = tokens.segTrack;
          bg.fill();
          if (s.press.x > 0.08 && slots.length > 0) {
            const font = `600 ${size === 'md' ? 14 : 12}px ${uiFontFamily()}`;
            const curVal = dragRef.current?.previewVal ?? valueRef.current;
            for (const sl of slots) {
              const cx = MARGIN + sl.left + sl.width / 2, cy = MARGIN + th / 2 + 0.5;
              const col = sl.value === curVal ? tokens.text : tokens.textMuted;
              for (const ctx of [bg, fg]) {
                ctx.font = font; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'; ctx.fillStyle = col;
                ctx.fillText(sl.label, cx, cy);
              }
            }
          }
          const rest = { w: Math.max(20, s.cw.x), h: Math.max(18, th - PAD * 2) }, big = { w: rest.w + 12, h: th + 8 };
          const o = { ...scaleOptics(sliderOptics, big.h / 120), refraction: 20, magnification: 0.14, dispersion: 0.16, cornerRadius: Math.min(999, Math.max(7, radius - 2) + s.press.x * 16) };
          return { ...pressedLens(s.press.x, rest, big, 0.94, o), x: s.cx.x, y: MARGIN + th / 2, stretchX: 1, stretchY: 1, shiftX: 0, frostCenter: tokens.segFrostCenter, frostEdge: tokens.segFrostEdge };
        },
      };
    });
    if (!handle) { onFallback(); return; }
    handleRef.current = handle;
    return () => { handle.dispose(); handleRef.current = null; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [size]);

  const hitSlot = (localX: number): SlotRect | null => {
    const slots = slotsRef.current;
    if (!slots.length) return null;
    let best = slots[0], bestDist = Infinity;
    for (const s of slots) {
      if (localX >= s.left && localX <= s.left + s.width) return s;
      const d = Math.abs(localX - (s.left + s.width / 2));
      if (d < bestDist) { bestDist = d; best = s; }
    }
    return best;
  };

  const clampCenterX = (clientX: number): number => {
    const track = trackRef.current, slots = slotsRef.current;
    if (!track || !slots.length) return MARGIN + 40;
    const localX = clientX - track.getBoundingClientRect().left;
    const first = slots[0], last = slots[slots.length - 1];
    return MARGIN + Math.max(first.left + first.width / 2, Math.min(last.left + last.width / 2, localX));
  };

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || !trackRef.current) return;
    measure();
    const hit = hitSlot(e.clientX - trackRef.current.getBoundingClientRect().left);
    if (!hit) return;
    const s = simRef.current, hitVal = hit.value as T;
    s.pressed = true;
    dragRef.current = { pointerId: e.pointerId, startX: e.clientX, moved: false, previewVal: hitVal };
    if (hitVal === value) s.dragX = clampCenterX(e.clientX);
    else { s.dragX = null; setPreviewVal(hitVal); }
    handleRef.current?.invalidate();

    const onWinMove = (ev: PointerEvent) => {
      const d = dragRef.current;
      if (!d || ev.pointerId !== d.pointerId || (!d.moved && Math.abs(ev.clientX - d.startX) < 3)) return;
      d.moved = true;
      const cx = clampCenterX(ev.clientX);
      s.dragX = cx;
      const target = hitSlot(cx - MARGIN);
      if (target) { d.previewVal = target.value as T; setPreviewVal(target.value as T); }
      handleRef.current?.invalidate();
    };
    const cleanup = () => {
      dragCleanupRef.current = null;
      window.removeEventListener('pointermove', onWinMove);
      window.removeEventListener('pointerup', onWinUp);
      window.removeEventListener('pointercancel', onWinCancel);
      window.removeEventListener('blur', onWinCancel);
    };
    const finish = (commit: boolean) => {
      const d = dragRef.current;
      if (!d) return;
      dragRef.current = null; s.pressed = false; s.dragX = null; setPreviewVal(null);
      if (d.moved) {
        skipClickRef.current = true;
        if (skipClickTimerRef.current !== null) window.clearTimeout(skipClickTimerRef.current);
        skipClickTimerRef.current = window.setTimeout(() => { skipClickRef.current = false; skipClickTimerRef.current = null; }, 60);
      }
      if (commit && d.previewVal !== valueRef.current) onChange(d.previewVal);
      handleRef.current?.invalidate();
    };
    const onWinUp = () => { cleanup(); finish(true); };
    const onWinCancel = () => { cleanup(); finish(false); };
    dragCleanupRef.current?.();
    dragCleanupRef.current = cleanup;
    window.addEventListener('pointermove', onWinMove);
    window.addEventListener('pointerup', onWinUp, { once: true });
    window.addEventListener('pointercancel', onWinCancel, { once: true });
    window.addEventListener('blur', onWinCancel, { once: true });
  };

  const onKey = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    const next = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? (i + 1) % items.length
      : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? (i - 1 + items.length) % items.length : null;
    if (next === null) return;
    e.preventDefault();
    const target = items[next];
    onChange(target.value);
    btnRefs.current[target.value]?.focus();
  };

  const hCls = size === 'md' ? 'h-[34px]' : 'h-[32px]';
  const itemHCls = size === 'md' ? 'h-[28px] px-3 text-[13.5px]' : 'h-[26px] px-2.5 text-[13px]';
  const displayVal = previewVal ?? value;

  return (
    <div
      ref={trackRef} role="radiogroup" aria-label={label} data-liquid-segmented="webgl2" onPointerDown={onPointerDown}
      className={`relative inline-flex shrink-0 touch-none items-center overflow-visible rounded-[var(--r-ctrl)] p-[3px] select-none ${hCls}`}
      style={{ zIndex: lensEngaged ? 35 : undefined }}
    >
      <canvas
        ref={canvasRef} aria-hidden="true" tabIndex={-1} className="pointer-events-none absolute"
        style={{ left: -MARGIN, top: -MARGIN, width: (dims.w || 120) + MARGIN * 2, height: dims.h + MARGIN * 2, zIndex: lensEngaged ? 20 : 0 }}
      />
      {items.map((it, i) => (
        <button
          key={it.value} ref={el => { btnRefs.current[it.value] = el; }} type="button" role="radio"
          aria-checked={it.value === value} tabIndex={it.value === value ? 0 : -1}
          onClick={() => { if (skipClickRef.current) { skipClickRef.current = false; return; } if (it.value !== value) onChange(it.value); }}
          onKeyDown={e => onKey(e, i)}
          className={`relative z-10 inline-flex shrink-0 cursor-pointer items-center justify-center rounded-[var(--r-ctrl-inner)] font-medium whitespace-nowrap transition-opacity duration-75 ${itemHCls} ${it.value === displayVal ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}
          style={{ opacity: lensEngaged ? 0 : 1 }}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}
