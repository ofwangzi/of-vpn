/**
 * 弹出菜单双层液态玻璃壳层（仅用于右键菜单与线路优选弹窗）：
 * - Pass 1：直接施加在父级弹层根元素上的硬件 backdrop-filter 磨砂与双层边框投影；
 * - Pass 2：透明 WebGL2 晶体光学膜叠加边缘折射高光与棱镜微色散；
 * - 静止 0 fps 休眠，Win11 / 降低透明度模式自动静默退化。
 */
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useApp } from '../../store';
import { PRESS, stepSpring, type Spring } from './physics';
import { getGlassRuntime, useLiquidGlassEnabled, type GlassViewHandle } from './runtime';

const MARGIN = 26;

export function LiquidGlassSurface({
  enabled,
  radius,
  engaged = false,
  className = '',
}: {
  enabled: boolean;
  variant?: 'popup';
  radius: number;
  engaged?: boolean;
  className?: string;
}) {
  const { mode } = useApp();
  const active = useLiquidGlassEnabled(enabled, false);
  const hostRef = useRef<HTMLSpanElement>(null);
  const parentRef = useRef<HTMLElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const handleRef = useRef<GlassViewHandle | null>(null);
  const dimsRef = useRef({ w: 0, h: 0 });
  const engagedRef = useRef(engaged);
  const [dims, setDims] = useState({ w: 0, h: 0 });
  const [parentReady, setParentReady] = useState(false);
  const simRef = useRef<{ press: Spring; enter: Spring }>({
    press: { x: engaged ? 1 : 0, v: 0 },
    enter: { x: 0.94, v: 0 },
  });

  useLayoutEffect(() => {
    const p = hostRef.current?.parentElement ?? null;
    parentRef.current = p;
    setParentReady(Boolean(p));
    return () => { parentRef.current = null; };
  }, [active]);

  useEffect(() => {
    const p = parentRef.current;
    if (!active || !p) return;
    const isDark = mode === 'dark';
    const blur = 'blur(18px) saturate(1.80) brightness(1.04)';
    const shadow = isDark
      ? 'inset 0 1px 0 rgba(255, 255, 255, 0.34), inset 0 0 0 0.75px rgba(255, 255, 255, 0.18), 0 0 0 0.5px rgba(0, 0, 0, 0.50), 0 18px 42px -10px rgba(0, 0, 0, 0.56), 0 4px 12px -4px rgba(0, 0, 0, 0.32)'
      : 'inset 0 1px 0 rgba(255, 255, 255, 0.95), inset 0 0 0 1px rgba(255, 255, 255, 0.76), 0 0 0 0.75px rgba(15, 23, 42, 0.10), 0 16px 38px -10px rgba(15, 23, 42, 0.16), 0 4px 12px -4px rgba(15, 23, 42, 0.08)';
    p.style.setProperty('background', isDark ? 'rgba(28, 28, 34, 0.60)' : 'rgba(255, 255, 255, 0.62)');
    p.style.setProperty('backdrop-filter', blur);
    p.style.setProperty('-webkit-backdrop-filter', blur);
    p.style.setProperty('box-shadow', shadow);
    return () => {
      p.style.removeProperty('background');
      p.style.removeProperty('backdrop-filter');
      p.style.removeProperty('-webkit-backdrop-filter');
      p.style.removeProperty('box-shadow');
    };
  }, [active, mode, parentReady]);

  useEffect(() => {
    engagedRef.current = engaged;
    handleRef.current?.invalidate();
  }, [engaged]);

  useEffect(() => {
    if (!active || !hostRef.current) return;
    const host = hostRef.current;
    const measure = () => {
      const w = host.offsetWidth;
      const h = host.offsetHeight;
      if (w > 4 && h > 4) {
        dimsRef.current = { w, h };
        setDims(prev => (prev.w === w && prev.h === h ? prev : { w, h }));
        handleRef.current?.invalidate();
      }
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(host);
    return () => ro.disconnect();
  }, [active]);

  useEffect(() => {
    if (!active || !canvasRef.current) return;
    const rt = getGlassRuntime();
    if (!rt) return;
    const handle = rt.createView(canvasRef.current, () => {
      const { w, h } = dimsRef.current;
      return {
        width: Math.max(24, w) + MARGIN * 2,
        height: Math.max(20, h) + MARGIN * 2,
        unit: 1,
        cursorLight: true,
        overlayOnly: true,
        step(dt, reduced) {
          const s = simRef.current;
          const targetP = engagedRef.current ? 1 : 0;
          if (reduced) { s.press = { x: targetP, v: 0 }; s.enter = { x: 1, v: 0 }; return false; }
          return stepSpring(s.press, targetP, PRESS.omega, PRESS.zeta, dt) || stepSpring(s.enter, 1, 22, 0.76, dt);
        },
        draw(_bg, _fg, tokens, theme) {
          const { w: bw, h: bh } = dimsRef.current;
          if (bw < 6 || bh < 6) {
            return {
              x: MARGIN + 12, y: MARGIN + 10, hx: 1, hy: 1, radius: 1, bevel: 2,
              refract: 0, mag: 0, disp: 0, blurCenter: 0, blurEdge: 0, frost: 0,
              rim: 0, caustic: 0, inner: 0, topRefl: 0, shadowOpacity: 0,
              shadowSoftness: 1, shadowOffset: 0, stretchX: 1, stretchY: 1, shiftX: 0, visible: false,
            };
          }
          const dark = theme === 'dark';
          return {
            x: MARGIN + bw / 2, y: MARGIN + bh / 2, hx: bw / 2, hy: bh / 2,
            radius: Math.min(radius, Math.min(bw, bh) / 2 - 1),
            bevel: Math.min(28, Math.max(8, Math.min(bw, bh) * 0.25)),
            refract: 0, mag: 0, disp: dark ? 0.28 : 0.32, blurCenter: 0, blurEdge: 0, frost: 0,
            rim: dark ? 0.54 : 0.84, caustic: dark ? 0.16 : 0.22, inner: dark ? 0.38 : 0.14, topRefl: dark ? 0.32 : 0.40,
            shadowOpacity: dark ? 0.20 : 0.06, shadowSoftness: 18, shadowOffset: 8,
            stretchX: simRef.current.enter.x, stretchY: simRef.current.enter.x, shiftX: 0, surface: tokens.surface,
          };
        },
      };
    });
    if (!handle) return;
    handleRef.current = handle;
    return () => { handle.dispose(); handleRef.current = null; };
  }, [active, radius]);

  if (!active) return null;

  return (
    <span ref={hostRef} aria-hidden="true" data-liquid-surface="popup"
      className={`pointer-events-none absolute inset-0 z-0 overflow-visible ${className}`.trim()} style={{ borderRadius: radius }}>
      <canvas ref={canvasRef} aria-hidden="true" tabIndex={-1} className="pointer-events-none absolute"
        style={{ left: -MARGIN, top: -MARGIN, width: (dims.w || 24) + MARGIN * 2, height: (dims.h || 20) + MARGIN * 2 }} />
    </span>
  );
}
