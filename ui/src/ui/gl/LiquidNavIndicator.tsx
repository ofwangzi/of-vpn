/**
 * 侧栏导航活动指示器（双层真折射透镜 + 共享 WebGL2 透明晶体膜 + 闭式解析解弹簧）。
 *
 * 关键修复：Pass 1 的 Snell 折射 backdrop-filter 直接挂在 hostRef 自身（绝不放进被 transform 隔离的子节点），
 * 保证在拖动与滑行全程 100% 穿透采样并实时物理弯曲下方的真实文字与图标。
 */
import { useEffect, useRef, useState } from 'react';
import { useApp } from '../../store';
import { useLiquidGlass } from '../liquidGlass';
import { PRESS, stepSpring, type Spring } from './physics';
import { getGlassRuntime, useLiquidGlassEnabled, type GlassViewHandle } from './runtime';

const MARGIN_X = 10;
const MARGIN_Y = 24;

export function LiquidNavIndicator({
  enabled,
  targetY,
  height,
  dragging,
  lensActive,
  crossGroup,
  seq,
}: {
  enabled: boolean;
  targetY: number;
  height: number;
  dragging: boolean;
  lensActive: boolean;
  crossGroup: boolean;
  seq: number;
}) {
  const { mode, visible, win11 } = useApp();
  const glActive = useLiquidGlassEnabled(enabled, false);
  const hostRef = useRef<HTMLSpanElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const handleRef = useRef<GlassViewHandle | null>(null);
  const widthRef = useRef(176);
  const [boxW, setBoxW] = useState(176);

  const engaged = dragging || lensActive;
  const propsRef = useRef({ targetY, height, dragging, lensActive });
  const simRef = useRef<{
    y: Spring;
    press: Spring;
    inited: boolean;
  }>({
    y: { x: targetY, v: 0 },
    press: { x: 0, v: 0 },
    inited: false,
  });

  // Pass 1：直接挂在 hostRef 自身，拖动或同组滑行时 100% 真采样下方真实文字与图标并 Snell 弯曲折射
  useLiquidGlass(hostRef, {
    enabled: glActive && visible && engaged,
    variant: 'lens',
    radius: engaged ? 13 : 10,
    mode,
  });

  useEffect(() => {
    propsRef.current = { targetY, height, dragging, lensActive };
    const host = hostRef.current;
    if (crossGroup && !dragging) {
      simRef.current.y = { x: targetY, v: 0 };
      simRef.current.press = { x: 0, v: 0 };
      if (host) {
        host.style.transform = `translate3d(0, ${targetY}px, 0)`;
        // 复用同一 WebGL2 画布不重建，仅用轻量 WAAPI 淡入表现跨组切换，彻底根治换组后玻璃消失
        if (seq > 0 && typeof host.animate === 'function' && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
          host.getAnimations().forEach(a => a.cancel());
          host.animate(
            [{ opacity: 0 }, { opacity: 1 }],
            { duration: 220, easing: 'cubic-bezier(0.22, 1, 0.36, 1)' },
          );
        }
      }
    } else if (!simRef.current.inited) {
      simRef.current.y = { x: targetY, v: 0 };
      simRef.current.inited = true;
      if (host) host.style.transform = `translate3d(0, ${targetY}px, 0)`;
    }
    handleRef.current?.invalidate();
  }, [targetY, height, dragging, lensActive, crossGroup, seq]);

  useEffect(() => {
    if (!glActive) return;
    const host = hostRef.current;
    if (!host) return;
    const sync = () => {
      const w = host.offsetWidth;
      if (w > 20) {
        widthRef.current = w;
        setBoxW(prev => (prev === w ? prev : w));
        handleRef.current?.invalidate();
      }
    };
    sync();
    const ro = new ResizeObserver(sync);
    ro.observe(host);
    return () => ro.disconnect();
  }, [glActive]);

  useEffect(() => {
    if (!glActive) return;
    const cv = canvasRef.current;
    if (!cv) return;
    const rt = getGlassRuntime();
    if (!rt) return;

    const handle = rt.createView(cv, () => {
      const w = widthRef.current;
      const h = propsRef.current.height;
      return {
        width: w + MARGIN_X * 2,
        height: h + MARGIN_Y * 2,
        unit: 1,
        cursorLight: true,
        overlayOnly: true,
        step(dt, reduced) {
          const p = propsRef.current;
          const s = simRef.current;
          if (reduced) {
            s.y = { x: p.targetY, v: 0 };
            s.press = { x: p.dragging || p.lensActive ? 1 : 0, v: 0 };
            if (hostRef.current) {
              hostRef.current.style.transform = `translate3d(0, ${s.y.x.toFixed(2)}px, 0)`;
            }
            return false;
          }
          const a = p.dragging
            ? stepSpring(s.y, p.targetY, 44, 0.94, dt)
            : stepSpring(s.y, p.targetY, 18, 0.74, dt);
          const movingFast = !p.dragging && Math.abs(s.y.x - p.targetY) > 2.5;
          const b = stepSpring(s.press, p.dragging || p.lensActive || movingFast ? 1 : 0, PRESS.omega, PRESS.zeta, dt);

          if (hostRef.current) {
            const sx = p.dragging ? 1 + s.press.x * 0.024 : 1 + s.press.x * 0.012;
            const sy = p.dragging ? 1 + s.press.x * 0.16 : 1 + s.press.x * 0.08;
            hostRef.current.style.transform = `translate3d(0, ${s.y.x.toFixed(2)}px, 0) scale(${sx.toFixed(3)}, ${sy.toFixed(3)})`;
          }
          return a || b;
        },
        draw(_bg, _fg, tokens, theme) {
          const w = widthRef.current;
          const h = propsRef.current.height;
          const s = simRef.current;
          const p = Math.max(0, Math.min(1, s.press.x));
          const exactRadius = Math.min(10 + p * 4, Math.min(w, h) / 2 - 1);

          return {
            x: MARGIN_X + w / 2,
            y: MARGIN_Y + h / 2,
            hx: w / 2,
            hy: h / 2,
            radius: exactRadius,
            bevel: 12,
            refract: 0,
            mag: 0,
            disp: theme === 'dark' ? 0.08 + p * 0.46 : 0.10 + p * 0.48,
            blurCenter: 0,
            blurEdge: 0,
            frost: 0,
            rim: theme === 'dark' ? 0.22 + p * 0.56 : 0.42 + p * 0.46,
            caustic: theme === 'dark' ? 0.04 + p * 0.16 : 0.08 + p * 0.20,
            inner: theme === 'dark' ? 0.32 - p * 0.14 : 0.09,
            topRefl: theme === 'dark' ? 0.16 + p * 0.28 : 0.32 + p * 0.28,
            shadowOpacity: theme === 'dark' ? 0.12 + p * 0.20 : 0.05 + p * 0.09,
            shadowSoftness: 14 + p * 8,
            shadowOffset: 4 + p * 5,
            stretchX: 1,
            stretchY: 1,
            shiftX: 0,
            surface: tokens.surface,
          };
        },
      };
    });

    if (!handle) return;
    handleRef.current = handle;
    return () => {
      handle.dispose();
      handleRef.current = null;
    };
  }, [glActive]);

  if (!glActive) {
    const transform = enabled && (dragging || lensActive)
      ? `translate3d(0, ${targetY}px, 0) scale(${dragging ? '1.02, 1.15' : '1.01, 1.08'})`
      : `translate3d(0, ${targetY}px, 0)`;
    return (
      <span
        key={seq}
        aria-hidden="true"
        data-testid="nav-highlight"
        data-lens-active={enabled && (lensActive || dragging) ? 'true' : undefined}
        data-dragging={dragging ? 'true' : undefined}
        data-cross-group={crossGroup && !dragging ? 'true' : undefined}
        className={`nav-indicator pointer-events-none absolute top-0 ${win11 ? 'right-[11px] left-[20px]' : 'right-[12px] left-[12px]'}`}
        style={{ height, transform }}
      />
    );
  }

  const isDark = mode === 'dark';
  const lensBg = engaged
    ? (isDark ? 'rgba(255, 255, 255, 0.055)' : 'rgba(255, 255, 255, 0.26)')
    : (isDark ? 'rgba(14, 14, 18, 0.54)' : 'rgba(255, 255, 255, 0.86)');

  return (
    <span
      ref={hostRef}
      aria-hidden="true"
      data-testid="nav-highlight"
      data-liquid-nav="webgl2"
      data-lens-active={engaged ? 'true' : undefined}
      data-dragging={dragging ? 'true' : undefined}
      className="nav-indicator nav-indicator-webgl pointer-events-none absolute top-0 right-[12px] left-[12px] overflow-visible"
      style={{
        height,
        borderRadius: engaged ? 13 : 10,
        background: lensBg,
        backdropFilter: engaged ? 'blur(2px) saturate(1.85) brightness(1.08)' : undefined,
        WebkitBackdropFilter: engaged ? 'blur(2px) saturate(1.85) brightness(1.08)' : undefined,
        transform: `translate3d(0, ${targetY}px, 0)`,
        zIndex: engaged ? 20 : 1,
      }}
    >
      <canvas
        ref={canvasRef}
        aria-hidden="true"
        tabIndex={-1}
        className="pointer-events-none absolute"
        style={{
          left: -MARGIN_X,
          top: -MARGIN_Y,
          width: boxW + MARGIN_X * 2,
          height: height + MARGIN_Y * 2,
        }}
      />
    </span>
  );
}
