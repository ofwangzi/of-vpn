/**
 * 全站交互按钮液态玻璃物理增强桥接器（按需瞬态挂载，零静态 DOM 负担，静默 0 fps）。
 *
 * 仅在 Apple 风格且未启用降低透明度 / 高对比度 / 减弱动效时生效：
 * - 当指针悬停或按下任意 .btn-accent / .btn / .btn-danger 时，启动 HOVER_X / HOVER_Y 双轴异相位
 *   果冻弹性缩放 + 局部追光玻璃反光（完全不覆盖或遮挡按钮原生文字，保障 APCA 100% 达标与文字锐利）；
 * - 弹簧归零后自动清空 inline transform 与光晕变量，保证静默态零重排、零内存驻留。
 */
import { useEffect } from 'react';
import { HOVER_X, HOVER_Y, stepSpring, type Spring } from './physics';

interface BtnSim {
  el: HTMLElement;
  sx: Spring;
  sy: Spring;
  glow: Spring;
  hover: boolean;
  pressed: boolean;
  gx: number;
  gy: number;
}

const TARGET_SELECTOR = 'button.btn-accent, button.btn, button.btn-danger, a.btn-accent, a.btn, button[data-gs="trigger"], button[data-testid="node-copies-toggle"]';

export function useLiquidButtonPhysics(enabled: boolean): void {
  useEffect(() => {
    if (!enabled || typeof window === 'undefined') return;
    const reducedMq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const forcedMq = window.matchMedia('(forced-colors: active)');

    const active = new Map<HTMLElement, BtnSim>();
    let raf = 0;
    let last = 0;

    const matchButton = (target: EventTarget | null): HTMLElement | null => {
      if (!(target instanceof Element)) return null;
      const el = target.closest(TARGET_SELECTOR) as HTMLElement | null;
      if (!el || el.closest('.dialog-panel, .page-detail') || el.hasAttribute('disabled') || el.getAttribute('aria-disabled') === 'true' || el.hasAttribute('data-glass-host')) return null;
      return el;
    };

    const getSim = (el: HTMLElement): BtnSim => {
      let s = active.get(el);
      if (!s) {
        s = {
          el,
          sx: { x: 1, v: 0 },
          sy: { x: 1, v: 0 },
          glow: { x: 0, v: 0 },
          hover: false,
          pressed: false,
          gx: 50,
          gy: 50,
        };
        active.set(el, s);
      }
      return s;
    };

    const wake = () => {
      if (!raf && active.size > 0) raf = requestAnimationFrame(tick);
    };

    const resetEl = (el: HTMLElement) => {
      el.style.removeProperty('transform');
      el.style.removeProperty('--gl-btn-gx');
      el.style.removeProperty('--gl-btn-gy');
      el.style.removeProperty('--gl-btn-glow');
    };

    function tick(now: number) {
      raf = 0;
      const dt = last ? Math.min((now - last) / 1000, 1 / 30) : 1 / 60;
      last = now;
      const skip = reducedMq.matches || forcedMq.matches;

      for (const [el, s] of active) {
        if (!el.isConnected || skip) {
          resetEl(el);
          active.delete(el);
          continue;
        }
        const tx = s.pressed ? 1.032 : s.hover ? 1.016 : 1;
        const ty = s.pressed ? 1.044 : s.hover ? 1.022 : 1;
        const tg = s.pressed ? 1 : s.hover ? 0.42 : 0;

        const a = stepSpring(s.sx, tx, HOVER_X.omega, HOVER_X.zeta, dt);
        const b = stepSpring(s.sy, ty, HOVER_Y.omega, HOVER_Y.zeta, dt);
        const c = stepSpring(s.glow, tg, 18, 0.85, dt);

        if (!a && !b && !c && !s.hover && !s.pressed) {
          resetEl(el);
          active.delete(el);
          continue;
        }

        el.style.transform = `scale(${s.sx.x.toFixed(4)}, ${s.sy.x.toFixed(4)})`;
        el.style.setProperty('--gl-btn-gx', `${s.gx.toFixed(1)}%`);
        el.style.setProperty('--gl-btn-gy', `${s.gy.toFixed(1)}%`);
        el.style.setProperty('--gl-btn-glow', s.glow.x.toFixed(3));
      }

      if (active.size > 0) raf = requestAnimationFrame(tick);
      else last = 0;
    }

    const updateGlowPos = (s: BtnSim, e: PointerEvent) => {
      const r = s.el.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) {
        s.gx = Math.max(0, Math.min(100, ((e.clientX - r.left) / r.width) * 100));
        s.gy = Math.max(0, Math.min(100, ((e.clientY - r.top) / r.height) * 100));
      }
    };

    let currentHover: HTMLElement | null = null;

    const onPointerOver = (e: PointerEvent) => {
      if (reducedMq.matches || forcedMq.matches) return;
      const el = matchButton(e.target);
      if (el === currentHover) return;
      if (currentHover) {
        const prev = active.get(currentHover);
        if (prev) prev.hover = false;
      }
      currentHover = el;
      if (el) {
        const s = getSim(el);
        s.hover = true;
        updateGlowPos(s, e);
        wake();
      } else if (active.size > 0) {
        wake();
      }
    };

    const onPointerMove = (e: PointerEvent) => {
      if (!currentHover) return;
      const s = active.get(currentHover);
      if (!s) return;
      updateGlowPos(s, e);
      s.el.style.setProperty('--gl-btn-gx', `${s.gx.toFixed(1)}%`);
      s.el.style.setProperty('--gl-btn-gy', `${s.gy.toFixed(1)}%`);
    };

    const onPointerDown = (e: PointerEvent) => {
      if (e.button !== 0 || reducedMq.matches || forcedMq.matches) return;
      const el = matchButton(e.target);
      if (!el) return;
      const s = getSim(el);
      s.hover = true;
      s.pressed = true;
      updateGlowPos(s, e);
      wake();
    };

    const onPointerUp = () => {
      let changed = false;
      for (const s of active.values()) {
        if (s.pressed) {
          s.pressed = false;
          changed = true;
        }
      }
      if (changed) wake();
    };

    const onDocLeave = () => {
      currentHover = null;
      for (const s of active.values()) {
        s.hover = false;
        s.pressed = false;
      }
      wake();
    };

    document.addEventListener('pointerover', onPointerOver, { passive: true });
    document.addEventListener('pointermove', onPointerMove, { passive: true });
    document.addEventListener('pointerdown', onPointerDown, { passive: true });
    window.addEventListener('pointerup', onPointerUp, { passive: true });
    window.addEventListener('pointercancel', onPointerUp, { passive: true });
    window.addEventListener('blur', onDocLeave, { passive: true });
    document.documentElement.addEventListener('pointerleave', onDocLeave, { passive: true });

    return () => {
      if (raf) cancelAnimationFrame(raf);
      for (const el of active.keys()) resetEl(el);
      active.clear();
      document.removeEventListener('pointerover', onPointerOver);
      document.removeEventListener('pointermove', onPointerMove);
      document.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('pointercancel', onPointerUp);
      window.removeEventListener('blur', onDocLeave);
      document.documentElement.removeEventListener('pointerleave', onDocLeave);
    };
  }, [enabled]);
}
