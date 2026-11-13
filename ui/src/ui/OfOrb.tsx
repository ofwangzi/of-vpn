import { useEffect, useRef, useState } from 'react';
import Orb from '../components/rb/Orb/Orb';
import { useApp, type Conn, type TestState } from '../store';
import type { Mode } from '../theme';
import { Glass } from './Glass';

/** of = 会随状态变色的「助理光球」（React Bits Orb）。 */
export type OrbState = 'off' | 'connecting' | 'on' | 'testing' | 'down';

export const ORB: Record<OrbState, { colors: [string, string, string]; speed: number; hover: boolean; intensity: number; label: string }> = {
  off: { colors: ['#9AA6BC', '#6B7A94', '#2E3647'], speed: 0.45, hover: false, intensity: 0.6, label: '未连接' },
  connecting: { colors: ['#8B6CFF', '#4C8DFF', '#2A1F8F'], speed: 1.8, hover: true, intensity: 1.2, label: '连接中' },
  on: { colors: ['#3FE0B0', '#38C6EA', '#0E5E5A'], speed: 0.75, hover: false, intensity: 0.8, label: '已连接' },
  testing: { colors: ['#45E3C0', '#5AA8FF', '#14506B'], speed: 2.4, hover: true, intensity: 1.5, label: '测速中' },
  down: { colors: ['#FF6474', '#E8455A', '#5A0F1A'], speed: 0.6, hover: false, intensity: 0.7, label: '已断开' },
};

export function orbStateOf(conn: Conn, test: TestState): OrbState {
  if (conn === 'on' && test === 'running') return 'testing';
  return conn;
}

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

/** 助理气泡：状态变化时冒出一句话，几秒后淡出。 */
export function useOrbSpeech() {
  const { conn, node, test, ready } = useApp();
  const [msg, setMsg] = useState<{ text: string; tone: 'ok' | 'bad' | 'muted'; id: number } | null>(null);
  const prev = useRef({ conn, nodeId: node.id, test });
  const id = useRef(0);
  const seen = useRef(false);
  useEffect(() => {
    const p = prev.current;
    // the first backend snapshot is not a state change
    if (!ready || !seen.current) { prev.current = { conn, nodeId: node.id, test }; seen.current = ready; return; }
    let next: { text: string; tone: 'ok' | 'bad' | 'muted' } | null = null;
    if (conn !== p.conn) {
      if (conn === 'connecting') next = { text: '正在按延迟挑选节点…', tone: 'muted' };
      if (conn === 'on') next = { text: `已连接 ${node.city} ${node.group}${node.ms != null ? `，延迟 ${node.ms} ms` : ''}`, tone: 'ok' };
      if (conn === 'down') next = { text: '节点全部失联，我已阻断流量，有可用节点会马上告诉你', tone: 'bad' };
      if (conn === 'off') next = { text: '已断开连接', tone: 'muted' };
    } else if (node.id !== p.nodeId && conn === 'on') {
      next = { text: `已切换到 ${node.city} ${node.group}${node.ms != null ? `，延迟 ${node.ms} ms` : ''}`, tone: 'ok' };
    } else if (test !== p.test) {
      if (test === 'running') next = { text: '正在测速，只测 Cloudflare 官方 IP 段', tone: 'muted' };
      if (test === 'done') next = { text: '优选 IP 已更新，保留前 5 个', tone: 'ok' };
    }
    prev.current = { conn, nodeId: node.id, test };
    if (!next) return;
    const my = ++id.current;
    setMsg({ ...next, id: my });
    const h = setTimeout(() => setMsg(m => (m && m.id === my ? null : m)), conn === 'down' ? 6000 : 4000);
    return () => clearTimeout(h);
  }, [conn, node, test, ready]);
  return msg;
}

export function OrbBubble({ msg, compact = false, glass = false }: { msg: ReturnType<typeof useOrbSpeech>; compact?: boolean; glass?: boolean }) {
  const { uiStyle } = useApp();
  const [shown, setShown] = useState(msg);
  const [vis, setVis] = useState(false);
  useEffect(() => {
    if (msg) { setShown(msg); requestAnimationFrame(() => setVis(true)); return; }
    setVis(false);
    const h = setTimeout(() => setShown(null), 220);
    return () => clearTimeout(h);
  }, [msg]);
  if (!shown) return null;
  const color = shown.tone === 'bad' ? 'var(--bad)' : shown.tone === 'ok' ? 'var(--text)' : 'var(--muted)';
  const motion = { opacity: vis ? 1 : 0, transform: vis ? 'none' : 'translateY(4px) scale(0.97)', transformOrigin: 'bottom left' } as const;
  if (glass) {
    // 浮在地图上的液态玻璃气泡（不放在玻璃胶囊里，避免玻璃叠玻璃）
    return (
      <div role="status" aria-live="polite" className="pg-anim transition-[opacity,transform] duration-200 ease-out" style={motion}>
        <Glass w="fit-content" h="auto" r={uiStyle === "classic" ? 11 : 8} tint="regular" style={{ maxWidth: 360, minHeight: 34 }}>
          {/* 完整显示整句，最多两行，不截断 */}
          <span className="block px-1.5 py-0.5 text-[12.5px] leading-[1.45] font-medium" style={{ color, display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>{shown.text}</span>
        </Glass>
      </div>
    );
  }
  return (
    <div role="status" aria-live="polite"
      className={`pg-anim relative inline-flex max-w-full items-center border border-[var(--line2)] bg-[var(--elevated)] transition-[opacity,transform] duration-200 ease-out ${uiStyle === "classic" ? "rounded-[10px] rounded-tl-[4px] shadow-[0_6px_18px_-10px_rgba(0,0,0,0.35)]" : "rounded-[8px]"} ${compact ? 'px-2.5 py-1 text-[12px]' : 'px-3 py-1.5 text-[12px]'}`}
      style={{ ...motion, transformOrigin: 'top left', color }}>
      <span className="whitespace-normal">{shown.text}</span>
    </div>
  );
}
