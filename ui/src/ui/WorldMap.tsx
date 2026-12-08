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

export function WorldMap({ width, state, mode, exitGeo, exitLabel, nodeKey, labels = true, dotR = 1.35, band, cover }: {
  width: number; state: OrbState; mode: Mode; exitGeo: [number, number]; exitLabel: string; nodeKey: string; labels?: boolean; dotR?: number;
  /** 标记与弧线必须落在 [top, bottom] 这条净空带里（地图坐标）。超出时整张地图上移。 */
  band?: { top: number; bottom: number };
  /** 地图底部至少要铺到这里（地图坐标），限制上移量，避免容器底部露白。 */
  cover?: number;
}) {
  const { tr } = useApp();
  const H = width / ASPECT;
  const dots = useMemo(() => DOTS.map(([x, y]) => `M${(x * width).toFixed(1)} ${(y * H).toFixed(1)}h0`).join(''), [width, H]);
  const [hx, hy] = project(...HOME_GEO).map((v, i) => v * (i ? H : width)) as [number, number];
  const [ex, ey] = project(...exitGeo).map((v, i) => v * (i ? H : width)) as [number, number];
  const dist = Math.hypot(ex - hx, ey - hy);
  // 整张地图上移，让两个端点都落在净空带里；上移量不能超过 cover，否则容器底部会露白
  const need = band ? Math.min(0, band.bottom - Math.max(hy, ey)) : 0;
  const shift = cover === undefined ? need : Math.max(need, cover - H);
  // 弧顶不能顶出容器上沿：0.28 的系数在 168px 高的首页英雄区里会把弧顶推到 y<0 被裁掉
  const arcH = Math.max(18, dist * 0.2);
  const arc = band ? Math.min(arcH, Math.max(18, band.bottom - band.top - 14)) : arcH;
  const cx = (hx + ex) / 2, cy = Math.min(hy, ey) - arc;
  const arcPath = `M${hx} ${hy} Q${cx} ${cy} ${ex} ${ey}`;
  const showArc = state !== 'off';
  const down = state === 'down';
  const arcColor = ARC[mode][state];
  const anchorEnd = ex > width - 110;
  const labelAbove = ey > H - 90;
  return (
    <svg width={width} height={H} viewBox={`0 0 ${width} ${H}`} aria-hidden="true" className="pointer-events-none block">
      <g transform={`translate(0 ${shift.toFixed(1)})`}>
        <path d={dots} stroke={DOT[mode][state]} strokeWidth={dotR * 2} strokeLinecap="round" style={{ transition: 'stroke 300ms ease' }} />
        {showArc && (
          <path key={`${nodeKey}-${state}`} d={arcPath} pathLength={1} fill="none" stroke={arcColor} strokeWidth={1.6} strokeLinecap="round"
            className={`pg-anim ${state === 'connecting' ? 'map-arc-flow' : down ? '' : 'map-arc-draw'}`}
            strokeDasharray={down ? '0.018 0.03' : state === 'connecting' ? '0.25 0.75' : '1 1'} style={{ transition: 'stroke 300ms ease' }} />
        )}
        <circle cx={hx} cy={hy} r={3.2} fill={mode === 'dark' ? 'rgba(243,240,232,0.8)' : 'rgba(26,25,22,0.7)'} />
        {labels && <text x={hx - 7} y={hy + 4} fontSize={12} textAnchor="end" fill="var(--muted)">{tr('common.localDevice')}</text>}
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
      </g>
    </svg>
  );
}
