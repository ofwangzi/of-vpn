import { useId } from 'react';
import type { Mode } from '../theme';
import { ORB, type OrbState } from './orbState';
import { WM } from './wordmarkPaths';

/** ofVPN 字标（方向 2「光球 o」）：品牌只落在 of 上，o 的圆环承载状态色，不再单独放小圆圈。 */
export function Wordmark({ height, state, mode, full = true, label = 'ofVPN' }: {
  height: number; state: OrbState; mode: Mode; full?: boolean; label?: string;
}) {
  const id = useId().replace(/:/g, '');
  const [a, b, c] = ORB[state].colors;
  const [g0, g1] = mode === 'dark' ? [a, b] : [b, c];
  const w = full ? WM.wFull : WM.wMark;
  const stop = { transition: 'stop-color 300ms ease' } as const;
  return (
    <svg role="img" aria-label={label} viewBox={`${WM.vb[0]} ${WM.vb[1]} ${w} ${WM.h}`} height={height} width={(height * w) / WM.h} className="block shrink-0">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor={g0} style={stop} /><stop offset="1" stopColor={g1} style={stop} />
        </linearGradient>
      </defs>
      <circle cx={WM.ring.cx} cy={WM.ring.cy} r={WM.ring.r} fill="none" stroke={`url(#${id})`} strokeWidth={WM.ring.sw} />
      <path d={WM.f} fill="var(--text)" />
      {full && <path d={WM.vpn} fill="var(--muted)" />}
    </svg>
  );
}
