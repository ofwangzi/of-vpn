import { useEffect, useState } from 'react';
import Orb from '../components/rb/Orb/Orb';
import { useApp } from '../store';
import type { Mode } from '../theme';
import { Glass } from './Glass';
import { computeTextInset } from './capsuleOptics';
import { ORB, type OrbState, type useOrbSpeech } from './orbState';

const _q = new URLSearchParams(location.search);
const TUNE = { glow: Number(_q.get('og') ?? 2), bleed: Number(_q.get('ob') ?? 3), hl: Number(_q.get('oh') ?? 1.2) };
const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

/** 静态快照：CSS 渐变光环，用于侧栏小标、减弱动效、以及「同一时间只跑一个 WebGL 光球」时的其他位置。 */
export function OrbStatic({ state, size, mode }: { state: OrbState; size: number; mode: Mode }) {
  const [a, b, c] = ORB[state].colors;
  return (
    <span aria-hidden="true" className="relative inline-block shrink-0 rounded-full transition-[filter] duration-300"
      style={{
        width: size, height: size,
        background: `radial-gradient(circle at 50% 50%, ${mode === 'dark' ? 'rgba(10,12,18,0.95)' : 'rgba(255,255,255,0.9)'} 0 34%, transparent 35%),
          conic-gradient(from 200deg, ${a}, ${b}, ${c}, ${b}, ${a})`,
        WebkitMaskImage: 'radial-gradient(circle, #000 60%, transparent 71%)',
        maskImage: 'radial-gradient(circle, #000 60%, transparent 71%)',
        filter: 'saturate(1.1)',
      }} />
  );
}

/** 实时光球：WebGL，只在一个位置渲染；页面隐藏时 Orb 内部自动停 rAF，减弱动效时退回静态快照。 */
export function OrbLive({ state, size, bg }: { state: OrbState; size: number; bg?: string }) {
  const { t, mode, visible } = useApp();
  const s = ORB[state];
  if (reduced()) return <OrbStatic state={state} size={size} mode={mode} />;
  return (
    <span className="relative inline-block shrink-0" style={{ width: size, height: size }} aria-hidden="true">
      <span className="absolute" style={{ inset: -size * 0.14, WebkitMaskImage: 'radial-gradient(circle closest-side, #000 80%, transparent 100%)', maskImage: 'radial-gradient(circle closest-side, #000 80%, transparent 100%)' }}>
        <Orb colors={s.colors} backgroundColor={bg ?? t.bg} speed={s.speed} forceHoverState={s.hover} hoverIntensity={s.intensity}
          paused={!visible} rotateOnHover followCursor={false} clickPulse={false} intro glow={TUNE.glow} bleed={TUNE.bleed} highlight={TUNE.hl} size={1} dpr={2} />
      </span>
    </span>
  );
}

export function OrbBubble({ msg, compact = false, glass = false }: { msg: ReturnType<typeof useOrbSpeech>; compact?: boolean; glass?: boolean }) {
  const { uiStyle } = useApp();
  const [shown, setShown] = useState(msg);
  const [vis, setVis] = useState(false);
  useEffect(() => {
    if (msg) {
      const f = requestAnimationFrame(() => { setShown(msg); setVis(true); });
      return () => cancelAnimationFrame(f);
    }
    const f = requestAnimationFrame(() => setVis(false));
    const h = setTimeout(() => setShown(null), 220);
    return () => { cancelAnimationFrame(f); clearTimeout(h); };
  }, [msg]);
  if (!shown) return null;
  const color = shown.tone === 'bad' ? 'var(--bad)' : shown.tone === 'ok' ? 'var(--text)' : 'var(--muted)';
  const motion = { opacity: vis ? 1 : 0, transform: vis ? 'none' : 'translateY(4px) scale(0.97)', transformOrigin: 'bottom left' } as const;
  if (glass) {
    // 浮在地图上的液态玻璃气泡（采用胶囊圆弧文字边距补偿，保证文字远离圆角拐角）
    const padX = computeTextInset(34, 0.42);
    return (
      <div role="status" aria-live="polite" className="pg-anim transition-[opacity,transform] duration-200 ease-out" style={motion}>
        <Glass w="fit-content" h="auto" r={uiStyle === "classic" ? 17 : 8} tint="regular" style={{ maxWidth: 360, minHeight: 34, padding: `6px ${padX}px` }}>
          {/* 完整显示整句，最多两行，不截断 */}
          <span className="block text-[length:var(--fs-caption)] leading-[1.45] font-medium" style={{ color, display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>{shown.text}</span>
        </Glass>
      </div>
    );
  }
  return (
    <div role="status" aria-live="polite"
      className={`pg-anim relative inline-flex max-w-full items-center border border-[var(--line2)] bg-[var(--elevated)] transition-[opacity,transform] duration-200 ease-out ${uiStyle === "classic" ? "rounded-[12px] rounded-tl-[4px] shadow-[0_6px_18px_-10px_rgba(0,0,0,0.35)]" : "rounded-[8px]"} ${compact ? 'px-2.5 py-1 text-[length:var(--fs-caption)]' : 'px-3 py-1.5 text-[length:var(--fs-caption)]'}`}
      style={{ ...motion, transformOrigin: 'top left', color }}>
      <span className="whitespace-normal">{shown.text}</span>
    </div>
  );
}
