import { useMemo } from 'react';
import { DOTS, ASPECT, project, HOME_GEO } from '../worldDots';
import type { Mode } from '../theme';
import type { OrbState } from './orbState';
import { useApp } from '../store';

/** 点阵世界地图（静态 SVG，Natural Earth 公有领域数据离线生成）。颜色跟随 of 光球状态，切换节点时出口标记移动、弧线重画（300ms）。 */
const DOT: Record<Mode, Record<OrbState, string>> = {
  dark: { off: 'rgba(243,240,232,0.13)', connecting: 'rgba(160,150,255,0.22)', on: 'rgba(120,226,206,0.22)', testing: 'rgba(120,200,240,0.24)', down: 'rgba(255,120,132,0.17)' },
  light: { off: 'rgba(26,25,22,0.15)', connecting: 'rgba(58,46,170,0.2)', on: 'rgba(14,96,88,0.22)', testing: 'rgba(20,80,130,0.22)', down: 'rgba(150,32,44,0.18)' },
};
const ARC: Record<Mode, Record<OrbState, string>> = {
  dark: { off: 'rgba(243,240,232,0.3)', connecting: '#9C8CFF', on: '#5EE3C8', testing: '#6CC8FF', down: 'rgba(243,240,232,0.38)' },
  light: { off: 'rgba(26,25,22,0.3)', connecting: '#5B47D6', on: '#138A78', testing: '#1F6FB0', down: 'rgba(26,25,22,0.38)' },
};

export function WorldMap({ width, state, mode, exitGeo, exitLabel, nodeKey, labels = true, dotR = 1.35, maxHeight }: {
  width: number; state: OrbState; mode: Mode; exitGeo: [number, number]; exitLabel: string; nodeKey: string; labels?: boolean; dotR?: number;
  /** Home reserves the area above the status capsule. The tray uses its own viewport. */
  maxHeight?: number;
}) {
  const { tr } = useApp();
  // Fit the whole projection above the capsule. Leave room for the last dot at x=1.
  const fitted = maxHeight !== undefined;
  const mapW = fitted ? Math.min(width - 2 * dotR, maxHeight * ASPECT) : width;
  const H = mapW / ASPECT;
  const left = (width - mapW) / 2;
  // Keep a quarter of each cell clear between dots on the 35-row grid.
  const radius = fitted ? Math.min(dotR, (H / 35) * 0.375) : dotR;
  const dots = useMemo(() => DOTS.map(([x, y]) => `M${(left + x * mapW).toFixed(1)} ${(y * H).toFixed(1)}h0`).join(''), [left, mapW, H]);
  const [homeX, homeY] = project(...HOME_GEO);
  const [exitX, exitY] = project(...exitGeo);
  const hx = left + homeX * mapW, hy = homeY * H;
  // Keep the exit halo and the entire curve in view without moving the land.
  const inset = (value: number, size: number) => fitted ? Math.max(11, Math.min(value, size - 11)) : value;
  const ex = inset(left + exitX * mapW, width), ey = inset(exitY * H, H);
  const arcH = Math.max(18, Math.hypot(ex - hx, ey - hy) * 0.2);
  const cx = (hx + ex) / 2;
  const arcTop = Math.min(hy, ey) - arcH;
  const cy = fitted ? Math.max(1, arcTop) : arcTop;
  const arcPath = `M${hx} ${hy} Q${cx} ${cy} ${ex} ${ey}`;
  const showArc = state !== 'off';
  const showHome = showArc || !fitted;
  const down = state === 'down';
  const arcColor = ARC[mode][state];
  const anchorEnd = ex > width - 110;
  const labelAbove = ey > H - 90;
  return (
    <svg width={width} height={H} viewBox={`0 0 ${width} ${H}`} aria-hidden="true" className="pointer-events-none block" data-testid="world-map">
      <path d={dots} stroke={DOT[mode][state]} strokeWidth={radius * 2} strokeLinecap="round" style={{ transition: 'stroke 300ms ease' }} />
      {showArc && (
        <path key={`${nodeKey}-${state}`} d={arcPath} pathLength={1} fill="none" stroke={arcColor} strokeWidth={1.6} strokeLinecap="round"
          className={`pg-anim ${state === 'connecting' ? 'map-arc-flow' : down ? '' : 'map-arc-draw'}`}
          strokeDasharray={down ? '0.018 0.03' : state === 'connecting' ? '0.25 0.75' : '1 1'} style={{ transition: 'stroke 300ms ease' }} />
      )}
      {showHome && <circle cx={hx} cy={hy} r={3.2} fill={mode === 'dark' ? 'rgba(243,240,232,0.8)' : 'rgba(26,25,22,0.7)'} />}
      {labels && showHome && <text x={hx - 7} y={hy + 4} fontSize={12} textAnchor="end" fill="var(--muted)">{tr('common.localDevice')}</text>}
      {showArc && (
        <g className="pg-anim" style={{ transform: `translate(${ex}px, ${ey}px)`, transition: 'transform 300ms cubic-bezier(.2,.8,.2,1)' }}>
          <circle r={11} fill={arcColor} opacity={0.16} className={state === 'connecting' ? 'map-ping' : ''} />
          {down ? (
            <path d="M-3.5 -3.5L3.5 3.5M3.5 -3.5L-3.5 3.5" stroke="var(--bad)" strokeWidth={1.8} strokeLinecap="round" />
          ) : <circle r={4.2} fill={arcColor} />}
          {labels && (
            <text x={anchorEnd ? -10 : 10} y={labelAbove ? -10 : 4} fontSize={12} fontWeight={600} textAnchor={anchorEnd ? 'end' : 'start'}
              fill={down ? 'var(--bad)' : 'var(--text)'}>{exitLabel}</text>
          )}
        </g>
      )}
    </svg>
  );
}
