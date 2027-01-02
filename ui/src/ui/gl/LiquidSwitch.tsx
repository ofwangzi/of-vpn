/**
 * Apple 液态玻璃开关（1:1 移植自 bilalgursen/liquid-glass Switch.tsx，MIT License）。
 *
 * - 按住膨胀为 1.55× 透明折射透镜，实时弯曲放大下方滑轨；
 * - 支持自由拖拽与轻拂甩动（FLICK 速度 ≥ 0.11px/ms 即翻转）；
 * - 完整保留原生 button[role="switch"] 键盘焦点、aria-checked 与禁用态；
 * - WebGL2 不可用、forced-colors 或 reducedTransparency 时自动退化为原生 CSS 开关。
 */
import { useEffect, useRef, useState, type PointerEvent } from 'react';
import { PRESS, pressedLens, saturate, scaleOptics, sliderOptics, stepSpring, type Spring } from './physics';
import { drawTrack, getGlassRuntime, type GlassViewHandle } from './runtime';

const TRACK = { w: 120, h: 60 };
const KNOB = { w: 72, h: 51 };
const PAD = (TRACK.h - KNOB.h) / 2;
const MARGIN = { x: 46, top: 36, bottom: 72 };
const FLICK = { speed: 0.11, window: 80 };

export function LiquidSwitch({
  glass = true,
  checked,
  onChange,
  disabled,
  label,
  size = 'sm',
  onFallback,
}: {
  glass?: boolean;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  label: string;
  size?: 'sm' | 'lg';
  onFallback?: () => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const handleRef = useRef<GlassViewHandle | null>(null);
  const checkedRef = useRef(checked);

  const heightPx = size === 'lg' ? 28 : 24;
  const unit = heightPx / TRACK.h;
  const w = Math.round(TRACK.w * unit);
  const h = heightPx;
  const travel = TRACK.w - KNOB.w - PAD * 2;
  const lensScale = 1.55;
  const refraction = 26;
  const knobBounce = 0.3;

  const simRef = useRef<{
    pos: Spring;
    press: Spring;
    pressed: boolean;
    dragPos: number | null;
  }>({
    pos: { x: checked ? 1 : 0, v: 0 },
    press: { x: 0, v: 0 },
    pressed: false,
    dragPos: null,
  });

  const dragRef = useRef<{
    id: number;
    startX: number;
    startPos: number;
    moved: boolean;
    trail: { x: number; t: number }[];
  } | null>(null);
  const skipNextClickRef = useRef(false);
  const skipClickTimerRef = useRef<number | null>(null);
  const [glFailed, setGlFailed] = useState(false);
  const runtime = glass && !glFailed ? getGlassRuntime() : null;

  useEffect(() => () => {
    if (skipClickTimerRef.current !== null) window.clearTimeout(skipClickTimerRef.current);
  }, []);

  // 外部受控状态变化时同步 Ref 并唤醒共享 WebGL2 渲染循环做弹簧滑动
  useEffect(() => {
    checkedRef.current = checked;
    handleRef.current?.invalidate();
  }, [checked]);

  useEffect(() => {
    if (!runtime) {
      if (glass) onFallback?.();
      return;
    }
    const cv = canvasRef.current;
    if (!cv) return;
    const s = simRef.current;
    s.pos = { x: checkedRef.current ? 1 : 0, v: 0 };
    s.press = { x: 0, v: 0 };
    const handle = runtime.createView(cv, () => ({
      width: (TRACK.w + MARGIN.x * 2) * unit,
      height: (TRACK.h + MARGIN.top + MARGIN.bottom) * unit,
      unit,
      cursorLight: true,
      step(dt, reduced) {
        const target = s.dragPos ?? (checkedRef.current ? 1 : 0);
        if (reduced) {
          s.pos.x = target;
          s.pos.v = 0;
          s.press.x = s.pressed ? 1 : 0;
          s.press.v = 0;
          return false;
        }
        const travelling = s.dragPos === null && Math.abs(s.pos.x - target) > 0.08;
        const a = s.dragPos !== null
          ? stepSpring(s.pos, target, 40, 1, dt)
          : stepSpring(s.pos, target, 15, 1 - knobBounce, dt);
        const b = stepSpring(s.press, s.pressed || travelling ? 1 : 0, PRESS.omega, PRESS.zeta, dt);
        return a || b;
      },
      draw(bg, _fg, tokens) {
        drawTrack(bg, {
          x: MARGIN.x * unit,
          y: (MARGIN.top + TRACK.h / 2) * unit,
          length: TRACK.w * unit,
          height: TRACK.h * unit,
          fillEnd: (MARGIN.x + TRACK.w) * unit,
          track: tokens.track,
          accent: tokens.accent,
          fillOpacity: saturate(s.pos.x),
        });
        const k = (KNOB.h * lensScale) / 120;
        const o = { ...scaleOptics(sliderOptics, k), refraction, cornerRadius: 999 };
        const lens = pressedLens(s.press.x, KNOB, { w: KNOB.w * lensScale, h: KNOB.h * lensScale }, 1, o);
        return {
          ...lens,
          x: MARGIN.x + PAD + KNOB.w / 2 + s.pos.x * travel,
          y: MARGIN.top + TRACK.h / 2,
          stretchX: 1,
          stretchY: 1,
          shiftX: 0,
          frostCenter: '#ffffff',
          frostEdge: '#e9ebef',
        };
      },
    }));

    if (!handle) {
      queueMicrotask(() => setGlFailed(true));
      return;
    }
    handleRef.current = handle;
    return () => {
      handle.dispose();
      handleRef.current = null;
      dragRef.current = null;
      s.pressed = false;
      s.dragPos = null;
    };
  }, [runtime, glass, unit, travel, onFallback]);

  const localX = (e: PointerEvent<HTMLButtonElement>) => e.clientX - e.currentTarget.getBoundingClientRect().left;

  const onPointerDown = (e: PointerEvent<HTMLButtonElement>) => {
    if (disabled || e.button !== 0 || dragRef.current) return;
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch { /* 兼容非硬件合成指针事件 */ }
    simRef.current.pressed = true;
    dragRef.current = {
      id: e.pointerId,
      startX: localX(e),
      startPos: checked ? 1 : 0,
      moved: false,
      trail: [{ x: localX(e), t: e.timeStamp }],
    };
    handleRef.current?.invalidate();
  };

  const onPointerMove = (e: PointerEvent<HTMLButtonElement>) => {
    const d = dragRef.current;
    if (!d || e.pointerId !== d.id) return;
    const x = localX(e);
    d.trail.push({ x, t: e.timeStamp });
    while (d.trail.length > 2 && e.timeStamp - d.trail[0].t > FLICK.window) d.trail.shift();
    const dx = x - d.startX;
    if (!d.moved && Math.abs(dx) < 3) return;
    d.moved = true;
    simRef.current.dragPos = saturate(d.startPos + dx / (travel * unit));
    handleRef.current?.invalidate();
  };

  const onPointerUp = (e: PointerEvent<HTMLButtonElement>) => {
    const d = dragRef.current;
    if (!d || e.pointerId !== d.id) return;
    dragRef.current = null;
    const s = simRef.current;
    s.pressed = false;
    if (e.type === 'pointercancel') {
      s.dragPos = null;
      handleRef.current?.invalidate();
      return;
    }
    const first = d.trail[0];
    const span = e.timeStamp - first.t;
    const speed = span > 0 && span <= FLICK.window * 2 ? (localX(e) - first.x) / span : 0;
    const next = !d.moved ? !checked : Math.abs(speed) >= FLICK.speed ? speed > 0 : (s.dragPos ?? 0) > 0.5;
    s.dragPos = null;
    skipNextClickRef.current = true;
    if (skipClickTimerRef.current !== null) window.clearTimeout(skipClickTimerRef.current);
    skipClickTimerRef.current = window.setTimeout(() => {
      skipNextClickRef.current = false;
      skipClickTimerRef.current = null;
    }, 60);
    if (next !== checked) onChange(next);
    handleRef.current?.invalidate();
  };

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      data-on={checked || undefined}
      data-size={!runtime && size === 'lg' ? 'lg' : undefined}
      data-liquid-switch={runtime ? 'webgl2' : undefined}
      onPointerDown={runtime ? onPointerDown : undefined}
      onPointerMove={runtime ? onPointerMove : undefined}
      onPointerUp={runtime ? onPointerUp : undefined}
      onPointerCancel={runtime ? onPointerUp : undefined}
      onClick={() => {
        // 键盘 Space/Enter 或无障碍点击由此触发；指针点击已在 pointerup 完成翻转
        if (skipNextClickRef.current) {
          skipNextClickRef.current = false;
          return;
        }
        onChange(!checked);
      }}
      className={runtime
        ? 'relative block shrink-0 cursor-pointer touch-none rounded-full border-0 bg-transparent p-0 disabled:cursor-not-allowed disabled:opacity-40'
        : 'app-switch'}
      style={runtime ? { width: w, height: h } : undefined}
    >
      {runtime ? (
        <canvas
          ref={canvasRef}
          aria-hidden="true"
          tabIndex={-1}
          className="pointer-events-none absolute"
          style={{
            left: -MARGIN.x * unit,
            top: -MARGIN.top * unit,
            width: (TRACK.w + MARGIN.x * 2) * unit,
            height: (TRACK.h + MARGIN.top + MARGIN.bottom) * unit,
          }}
        />
      ) : <span className="app-switch-thumb" />}
    </button>
  );
}
