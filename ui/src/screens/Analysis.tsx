import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import Counter from '../components/rb/Counter/Counter';
import { trFailoverWhy } from '../i18n';
import { useApp } from '../store';
import { ConnStatus } from '../ui/shared';
import { Metric, PageHeader, Section, SegmentedControl } from '../ui/kit';
import type { Stats } from '../backend';

const GBy = 1024 ** 3;
const pad = (n: number) => String(n).padStart(2, '0');

type FailoverTone = 'bad' | 'warn' | 'info';

interface TrafficPoint {
  label: string;
  short: string;
  down: number; // GB
  up: number; // GB
}

interface ShareItem {
  name: string;
  pct: number;
  hours: number;
  color: string;
}

interface FailoverItem {
  id: number;
  at: string;
  from: string;
  to: string;
  why: string;
  tone: FailoverTone;
  latIdx: number | null;
  in24h: boolean;
}

/** 测量图表容器真实 CSS 宽度，确保 SVG 1:1 逻辑像素渲染、字号严格对齐 --fs-caption(12px) 不被等比微缩。 */
function useChartWidth(fallback = 396) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(fallback);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const cw = Math.round(el.clientWidth);
      if (cw > 120) setW(cw);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

function fmtAt(ms: number, wd: string[], todayLabel: string, yesterdayLabel: string) {
  const d = new Date(ms), now = new Date();
  // 按自然日历差计算天数，避免夏令时（23h/25h）造成毫秒除法偏移。
  const utcDay = (x: Date) => Date.UTC(x.getFullYear(), x.getMonth(), x.getDate());
  const diff = Math.round((utcDay(now) - utcDay(d)) / 86400e3);
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return `${diff === 0 ? todayLabel : diff === 1 ? yesterdayLabel : wd[d.getDay()]} ${hm}`;
}

/** 按换线触发原因映射低疲劳语义分级：严重断流(bad) / 超时波动(warn) / 延迟或策略切换(info)。 */
function failoverTone(why: string): FailoverTone {
  const s = why.toLowerCase();
  if (/丢包|握手|失败|loss|handshake|fail/.test(s)) return 'bad';
  if (/超时|timeout/.test(s)) return 'warn';
  return 'info';
}

/** 计算友好整刻度上限，避免 Y 轴出现 70.6 / 2.46 这类难以心算的刻度。 */
function niceCeil(val: number): number {
  if (val <= 0) return 10;
  const exp = 10 ** Math.floor(Math.log10(val));
  const n = val / exp;
  const nice = n <= 1.2 ? 1.2 : n <= 1.5 ? 1.5 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 3 ? 3 : n <= 4 ? 4 : n <= 5 ? 5 : n <= 6 ? 6 : n <= 8 ? 8 : 10;
  return nice * exp;
}

/** 单调三次贝塞尔样条（Monotone Cubic Spline），保证曲线丝滑无过冲震荡。 */
function monotonePath(pts: { x: number; y: number }[]): string {
  const n = pts.length;
  if (n === 0) return '';
  if (n === 1) return `M${pts[0].x.toFixed(1)},${pts[0].y.toFixed(1)}`;
  const d: number[] = [];
  for (let i = 0; i < n - 1; i++) {
    const dx = pts[i + 1].x - pts[i].x || 1;
    d.push((pts[i + 1].y - pts[i].y) / dx);
  }
  const m: number[] = [d[0]];
  for (let i = 1; i < n - 1; i++) {
    m.push(d[i - 1] * d[i] <= 0 ? 0 : (d[i - 1] + d[i]) / 2);
  }
  m.push(d[n - 2]);
  let p = `M${pts[0].x.toFixed(1)},${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < n - 1; i++) {
    const dx = (pts[i + 1].x - pts[i].x) / 3;
    const c1x = pts[i].x + dx;
    const c1y = pts[i].y + m[i] * dx;
    const c2x = pts[i + 1].x - dx;
    const c2y = pts[i + 1].y - m[i + 1] * dx;
    p += ` C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${pts[i + 1].x.toFixed(1)},${pts[i + 1].y.toFixed(1)}`;
  }
  return p;
}

const SHARE_COLORS = ['var(--chart-down)', 'var(--chart-up)', 'var(--chart-3)', 'var(--chart-neutral)'];

function derive(
  st: Stats | null,
  wd: string[],
  todayLabel: string,
  yesterdayLabel: string,
  nowLabel: string,
  otherLabel: string,
  locale: 'zh-CN' | 'en',
) {
  const hours = st?.hours ?? [];
  const nowH = Math.floor(Date.now() / 3600e3);
  const byH = new Map(hours.map(h => [h.h, h]));

  // 仅保留真实延迟采样，无采样的时段输出 null，不前向填充、不污染统计摘要。
  const LAT24: { t: string; v: number | null }[] = Array.from({ length: 24 }, (_, i) => {
    const h = nowH - 23 + i;
    const b = byH.get(h);
    const v = b && b.latN > 0 ? Math.round(b.latSum / b.latN) : null;
    return {
      t: i === 23 ? nowLabel : `${pad(new Date(h * 3600e3).getHours())}:00`,
      v,
    };
  });
  const hasLat = LAT24.some(d => d.v !== null && d.v > 0);

  const nowDate = new Date();
  const y = nowDate.getFullYear();
  const m = nowDate.getMonth();
  const day = nowDate.getDate();
  const curHour = nowDate.getHours();
  // 「今日」按本地自然日 00:00–23:00 聚合，确保柱状图之和与顶部「今日」KPI 严格一致。
  const HOURS24: TrafficPoint[] = Array.from({ length: 24 }, (_, hh) => {
    const startMs = new Date(y, m, day, hh, 0, 0, 0).getTime();
    const endMs = new Date(y, m, day, hh + 1, 0, 0, 0).getTime();
    let up = 0, down = 0;
    for (const h of hours) {
      const ts = h.h * 3600e3;
      if (ts >= startMs && ts < endMs) { up += h.up; down += h.down; }
    }
    const isNow = hh === curHour;
    return {
      label: isNow ? nowLabel : `${pad(hh)}:00`,
      short: isNow ? nowLabel : String(hh),
      up: up / GBy,
      down: down / GBy,
    };
  });

  // 按日历天计算近 7 天起止时间戳，避免夏令时切换日出现 23/25 小时错位。
  const WEEK: TrafficPoint[] = Array.from({ length: 7 }, (_, k) => {
    const offset = 6 - k;
    const start = new Date(y, m, day - offset, 0, 0, 0, 0).getTime();
    const end = new Date(y, m, day - offset + 1, 0, 0, 0, 0).getTime();
    let up = 0, down = 0;
    for (const h of hours) {
      const ts = h.h * 3600e3;
      if (ts >= start && ts < end) { up += h.up; down += h.down; }
    }
    const dayName = k === 6 ? todayLabel : wd[new Date(start).getDay()];
    return {
      label: dayName,
      short: k === 6 ? todayLabel : locale === 'zh-CN' ? dayName.replace('周', '') : dayName,
      up: up / GBy,
      down: down / GBy,
    };
  });

  const gs = Object.entries(st?.groupSecs ?? {}).sort((a, b) => b[1] - a[1]);
  const totSecs = gs.reduce((a, [, v]) => a + v, 0);
  const top = gs.slice(0, 3);
  const rest = gs.slice(3).reduce((a, [, v]) => a + v, 0);
  const SHARE: ShareItem[] = totSecs
    ? [...top, ...(rest ? [[otherLabel, rest] as [string, number]] : [])].map(([name, secs], i) => ({
        name,
        pct: Math.round((secs / totSecs) * 100),
        hours: Math.round((secs / 3600) * 10) / 10,
        color: SHARE_COLORS[i % SHARE_COLORS.length],
      }))
    : [];

  const weekAgo = Date.now() - 7 * 86400e3;
  const FAILOVER: FailoverItem[] = (st?.failover ?? []).map((f, idx) => {
    const fh = Math.floor(f.at / 3600e3);
    const in24h = fh >= nowH - 23 && fh <= nowH;
    return {
      id: idx,
      at: fmtAt(f.at, wd, todayLabel, yesterdayLabel),
      from: f.from,
      to: f.to,
      why: f.why,
      tone: failoverTone(f.why),
      latIdx: in24h ? fh - (nowH - 23) : null,
      in24h,
    };
  });
  const failWeek = (st?.failover ?? []).filter(f => f.at >= weekAgo).length;

  return { LAT24, hasLat, HOURS24, WEEK, SHARE, FAILOVER, failWeek, onlineSecs: totSecs };
}

/** 1. 流量上下镜像流动柱图（无线纯净版）：去除网格线与刻板坐标轴，采用居中留缝的圆润柔光渐变胶囊柱，悬停聚焦并浮现精确读数。 */
function TrafficMirrorChart({
  data,
  isDay,
  ariaLabel,
  downLabel,
  upLabel,
  avgText,
  peakText,
  totalFmt,
  fmtVal,
}: {
  data: TrafficPoint[];
  isDay: boolean;
  ariaLabel: string;
  downLabel: string;
  upLabel: string;
  avgText: string;
  peakText: string;
  totalFmt: (val: string) => string;
  fmtVal: (v: number) => string;
}) {
  const uid = useId().replace(/:/g, '');
  const [stageRef, W] = useChartWidth(396);
  // 绑定当前模式 key，切换「今日 ↔ 本周」时自动失效旧悬停索引，无需 effect 同步 setState
  const modeKey = isDay ? 'd' : 'w';
  const [hover, setHover] = useState<{ mode: string; idx: number } | null>(null);
  const hoverIdx = hover && hover.mode === modeKey && hover.idx < data.length ? hover.idx : null;

  const toUnit = (gb: number) => (isDay ? gb * 1024 : gb);
  const downs = data.map(d => toUnit(d.down));
  const ups = data.map(d => toUnit(d.up));
  // 上下行共享同一比例尺与对称区间，确保相同字节数具有相同视觉高度且无幽灵零柱。
  const maxTraffic = niceCeil(Math.max(1, ...downs, ...ups));

  const H = 160;
  const padX = 4, padT = 10, midY = 74, gap = 4;
  const barSpan = midY - padT - gap / 2;
  const plotW = Math.max(80, W - padX * 2);
  const step = plotW / Math.max(1, data.length);
  const barW = isDay ? Math.min(8.5, Math.max(5, step * 0.52)) : Math.min(20, step * 0.36);
  const pillR = barW / 2;
  const hovered = hoverIdx !== null ? data[hoverIdx] : null;
  const tipLeftPct = hoverIdx !== null ? Math.max(20, Math.min(80, ((padX + step * (hoverIdx + 0.5)) / W) * 100)) : 50;

  return (
    <div className="flex flex-1 flex-col justify-between gap-2.5">
      <div ref={stageRef} className="relative w-full select-none" onMouseLeave={() => setHover(null)}>
        <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} className="block h-[160px] w-full overflow-visible" role="img" aria-label={ariaLabel}>
          <defs>
            <linearGradient id={`${uid}-down`} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor="var(--chart-down)" />
              <stop offset="100%" stopColor="var(--chart-down-soft)" stopOpacity="0.88" />
            </linearGradient>
            <linearGradient id={`${uid}-up`} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor="var(--chart-up-soft)" stopOpacity="0.90" />
              <stop offset="100%" stopColor="var(--chart-up)" />
            </linearGradient>
          </defs>

          <line x1={padX} x2={W - padX} y1={midY} y2={midY} stroke="var(--line)" strokeOpacity="0.55" />

          {data.map((d, i) => {
            const cx = padX + step * (i + 0.5);
            const dv = downs[i];
            const uv = ups[i];
            const dh = dv > 0 ? Math.max(barW, (dv / maxTraffic) * barSpan) : 0;
            const uh = uv > 0 ? Math.max(barW, (uv / maxTraffic) * barSpan) : 0;
            const isHovered = hoverIdx === i;
            const isDimmed = hoverIdx !== null && !isHovered;
            const w = isHovered ? barW * 1.18 : barW;
            const x = cx - w / 2;
            const r = Math.min(pillR * 1.18, w / 2);
            const dY = midY - gap / 2 - dh;
            const uY = midY + gap / 2;
            const showX = !isDay || i === 0 || i === 6 || i === 12 || i === 18 || i === data.length - 1;
            const isLast = i === data.length - 1;
            return (
              <g
                key={`${modeKey}-${i}`}
                className="cursor-pointer"
                onMouseEnter={() => setHover({ mode: modeKey, idx: i })}
                onFocus={() => setHover({ mode: modeKey, idx: i })}
                onBlur={() => setHover(null)}
                tabIndex={0}
                style={{ opacity: isDimmed ? 0.38 : 1, transition: 'opacity 160ms ease' }}
              >
                <rect x={padX + step * i} y={padT - 4} width={step} height={H - padT - 18} fill="transparent" />
                <g
                  className="traffic-bar-enter"
                  style={{
                    transformOrigin: `${cx}px ${midY}px`,
                    ['--bar-i' as string]: Math.min(i, 16),
                  }}
                >
                  {dh > 0 && (
                    <rect
                      x={x}
                      y={dY}
                      width={w}
                      height={dh}
                      rx={r}
                      ry={r}
                      fill={`url(#${uid}-down)`}
                    />
                  )}
                  {uh > 0 && (
                    <rect
                      x={x}
                      y={uY}
                      width={w}
                      height={uh}
                      rx={r}
                      ry={r}
                      fill={`url(#${uid}-up)`}
                    />
                  )}
                </g>
                {showX && (
                  <text
                    x={isLast && isDay ? W - padX : i === 0 && isDay ? padX : cx}
                    y={H - 3}
                    textAnchor={isLast && isDay ? 'end' : i === 0 && isDay ? 'start' : 'middle'}
                    fontSize="12"
                    fill={isHovered || isLast ? 'var(--text)' : 'var(--muted)'}
                    fontWeight={isHovered || isLast ? 600 : 400}
                    className="tnum"
                  >
                    {d.short}
                  </text>
                )}
              </g>
            );
          })}
        </svg>

        {hovered && (
          <div
            className="pointer-events-none absolute top-0 z-20 -translate-x-1/2 -translate-y-1.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--elevated)] px-2.5 py-1.5 text-[length:var(--fs-caption)] whitespace-nowrap shadow-[var(--shadow-2)]"
            style={{ left: `${tipLeftPct}%` }}
          >
            <div className="mb-0.5 flex items-center gap-1.5 font-semibold text-[var(--text)]">
              <span>{hovered.label}</span>
              <span className="tnum font-normal text-[var(--muted)]">{totalFmt(fmtVal(toUnit(hovered.down + hovered.up)))}</span>
            </div>
            <div className="flex items-center gap-1.5 text-[var(--muted)]">
              <span className="size-[7px] shrink-0 rounded-full" style={{ background: 'var(--chart-down)' }} />
              <span>{downLabel}</span>
              <strong className="tnum ml-auto pl-2 font-semibold text-[var(--text)]">{fmtVal(toUnit(hovered.down))}</strong>
            </div>
            <div className="flex items-center gap-1.5 text-[var(--muted)]">
              <span className="size-[7px] shrink-0 rounded-full" style={{ background: 'var(--chart-up)' }} />
              <span>{upLabel}</span>
              <strong className="tnum ml-auto pl-2 font-semibold text-[var(--text)]">{fmtVal(toUnit(hovered.up))}</strong>
            </div>
          </div>
        )}
      </div>

      {/* 所有分析卡片底栏统一 --fs-caption(12px) 与 pt-2.5 分割基线 */}
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-[var(--line)] pt-2.5 text-[length:var(--fs-caption)] text-[var(--muted)]">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="inline-flex items-center gap-1.5"><span className="size-[7px] rounded-full" style={{ background: 'var(--chart-down)' }} />{downLabel}</span>
          <span className="inline-flex items-center gap-1.5"><span className="size-[7px] rounded-full" style={{ background: 'var(--chart-up)' }} />{upLabel}</span>
          <span className="tnum">{avgText}</span>
        </div>
        <span className="tnum whitespace-nowrap">{peakText}</span>
      </div>
    </div>
  );
}

/** 2. 线路使用占比分段圆环图：清晰圆头间隙 + 环心 20px 标准数字 + 右侧「时长 + 占比」双向联动。 */
function ShareDonut({
  items,
  totalHours,
  weekOnlineLabel,
  note,
  emptyText,
}: {
  items: ShareItem[];
  totalHours: number;
  weekOnlineLabel: string;
  note: string;
  emptyText: string;
}) {
  const [activeIdx, setActiveIdx] = useState<number | null>(null);
  const cx = 64, cy = 64, r = 49, sw = 11;
  const C = 2 * Math.PI * r;
  const gapPx = items.length > 1 ? 16 : 0;

  const segs: (ShareItem & { len: number; dashOffset: number })[] = [];
  let acc = 0;
  for (const it of items) {
    const rawLen = (it.pct / 100) * C;
    const len = Math.max(2, rawLen - gapPx);
    segs.push({ ...it, len, dashOffset: -acc - gapPx / 2 });
    acc += rawLen;
  }

  const active = activeIdx !== null ? items[activeIdx] : null;
  return (
    <div className="flex flex-1 flex-col justify-between gap-2.5">
      {/* 980×640 双栏窄卡片中自动上下排布并 2×2 展示图例，保证协议名完整不被压成单字母；宽屏 >=1160px 维持左右并排 */}
      <div className="flex flex-1 flex-col items-center justify-center gap-3 py-1 min-[1160px]:flex-row min-[1160px]:gap-4">
        <div className="relative h-[108px] w-[108px] shrink-0 min-[1160px]:h-[124px] min-[1160px]:w-[124px]">
          <svg viewBox="0 0 128 128" width={128} height={128} className="block h-full w-full" aria-hidden="true">
            {segs.map((s, i) => (
              <circle
                key={`${s.name}-${i}`}
                cx={cx}
                cy={cy}
                r={r}
                fill="none"
                stroke={s.color}
                strokeWidth={activeIdx === i ? sw + 2.5 : sw}
                strokeLinecap="round"
                strokeDasharray={`${s.len.toFixed(2)} ${(C - s.len).toFixed(2)}`}
                strokeDashoffset={s.dashOffset.toFixed(2)}
                transform={`rotate(-90 ${cx} ${cy})`}
                className="cursor-pointer transition-[stroke-width,opacity] duration-150"
                style={{ opacity: activeIdx === null || activeIdx === i ? 1 : 0.28 }}
                onMouseEnter={() => setActiveIdx(i)}
                onMouseLeave={() => setActiveIdx(null)}
              />
            ))}
          </svg>
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="tnum text-[length:var(--fs-title)] leading-[1.1] font-bold tracking-[-0.02em] text-[var(--text)]">
              {active ? `${active.pct}%` : `${totalHours}h`}
            </span>
            <span className="mt-0.5 max-w-[78px] truncate text-[length:var(--fs-micro)] text-[var(--muted)]">
              {active ? `${active.name} · ${active.hours}h` : weekOnlineLabel}
            </span>
          </div>
        </div>

        <div className="bounded-list scroll-thin grid max-h-[min(26vh,180px)] w-full min-w-0 grid-cols-2 gap-x-2 gap-y-1 min-[1160px]:flex min-[1160px]:flex-1 min-[1160px]:flex-col min-[1160px]:justify-center min-[1160px]:gap-1 min-[1160px]:self-stretch">
          {items.map((it, i) => (
            <div
              key={`${it.name}-${i}`}
              onMouseEnter={() => setActiveIdx(i)}
              onMouseLeave={() => setActiveIdx(null)}
              className={`grid cursor-pointer grid-cols-[8px_minmax(0,1fr)_auto] items-center gap-1.5 rounded-[var(--r-ctrl)] px-2 py-1 text-[length:var(--fs-caption)] transition-[background-color,opacity] duration-150 min-[1160px]:grid-cols-[8px_minmax(0,1fr)_auto_auto] min-[1160px]:gap-2 min-[1160px]:py-1.5 ${
                activeIdx === i ? 'bg-[var(--sel)]' : 'hover:bg-[var(--sel)]'
              }`}
              style={{ opacity: activeIdx === null || activeIdx === i ? 1 : 0.42 }}
            >
              <span className="size-[8px] shrink-0 rounded-full" style={{ background: it.color }} />
              <span className="min-w-0 truncate font-medium text-[var(--text)]" title={it.name}>{it.name}</span>
              <span className="tnum hidden text-[length:var(--fs-caption)] text-[var(--muted)] min-[1160px]:inline">{it.hours}h</span>
              <span className="tnum text-right font-semibold text-[var(--text)] min-[1160px]:min-w-[34px]">{it.pct}%</span>
            </div>
          ))}
        </div>
      </div>

      <p className="border-t border-[var(--line)] pt-2.5 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        {items.length ? note : emptyText}
      </p>
    </div>
  );
}

/** 3. 延迟趋势 24h：1:1 像素 SVG（所有刻度与峰谷标注严格 12px）+ 按点纯净渐变线 + 薄纱面积 + 换线联动。 */
function LatencyTrendChart({
  data,
  failovers,
  highlightedFoId,
  smoothText,
  elevatedText,
  vsAvgFmt,
  eventTipFmt,
  eventLegendText,
  scrubHint,
  locale,
}: {
  data: { t: string; v: number | null }[];
  failovers: FailoverItem[];
  highlightedFoId: number | null;
  smoothText: string;
  elevatedText: string;
  vsAvgFmt: (delta: string) => string;
  eventTipFmt: (why: string) => string;
  eventLegendText: string;
  scrubHint: string;
  locale: 'zh-CN' | 'en';
}) {
  const uid = useId().replace(/:/g, '');
  const [stageRef, W] = useChartWidth(396);
  const svgRef = useRef<SVGSVGElement>(null);
  const [scrubIdx, setScrubIdx] = useState<number | null>(null);

  const vals = data.map(d => d.v).filter((v): v is number => v !== null && v > 0);
  const rawMin = vals.length ? Math.min(...vals) : 30;
  const rawMax = vals.length ? Math.max(...vals) : 70;
  const yMin = Math.max(0, Math.floor((rawMin - 8) / 10) * 10);
  const yMax = Math.max(yMin + 30, Math.ceil((rawMax + 8) / 10) * 10);
  const yMid = Math.round((yMin + yMax) / 2);
  const avg = vals.length ? Math.round(vals.reduce((a, b) => a + b, 0) / vals.length) : 0;

  const H = 160;
  const padL = 8, padR = 46, padT = 26, padB = 26;
  const plotW = Math.max(80, W - padL - padR);
  const plotH = H - padT - padB;
  const baseY = padT + plotH;

  const xOf = (i: number) => padL + (i / Math.max(1, data.length - 1)) * plotW;
  const yOf = (v: number) => padT + ((yMax - Math.max(yMin, Math.min(yMax, v))) / (yMax - yMin)) * plotH;

  const pts = data.map((d, i) => ({ x: xOf(i), y: d.v !== null && d.v > 0 ? yOf(d.v) : null, ...d }));
  // 按连续有效采样切分折线段，在缺失时段自然断开，绝不虚构连接线。
  const segments: { x: number; y: number; idx: number }[][] = [];
  let curSeg: { x: number; y: number; idx: number }[] = [];
  pts.forEach((p, idx) => {
    if (p.y !== null) {
      curSeg.push({ x: p.x, y: p.y, idx });
    } else if (curSeg.length > 0) {
      segments.push(curSeg);
      curSeg = [];
    }
  });
  if (curSeg.length > 0) segments.push(curSeg);

  let peakIdx: number | null = null;
  let minIdx: number | null = null;
  let lastValidIdx: number | null = null;
  data.forEach((d, i) => {
    if (d.v === null || d.v <= 0) return;
    lastValidIdx = i;
    if (peakIdx === null || d.v > (data[peakIdx].v ?? 0)) peakIdx = i;
    if (minIdx === null || d.v < (data[minIdx].v ?? Infinity)) minIdx = i;
  });

  const foIn24 = failovers.filter(f => f.in24h && f.latIdx !== null);
  const foByIdx = new Map(foIn24.map(f => [f.latIdx!, f]));

  const elevatedThreshold = Math.max(55, avg + 7);
  const tones = data.map((d, i): 'low' | 'high' | 'bad' => {
    const fo = foByIdx.get(i);
    if (fo && fo.tone === 'bad') return 'bad';
    if ((fo && fo.tone === 'warn') || (d.v !== null && d.v >= elevatedThreshold)) return 'high';
    return 'low';
  });
  const toneColor = (tone: 'low' | 'high' | 'bad') => (tone === 'bad' ? 'var(--lat-bad)' : tone === 'high' ? 'var(--lat-high)' : 'var(--lat-low)');

  const stops: { offset: string; color: string }[] = [];
  const pushStop = (pct: number, color: string) => stops.push({ offset: `${Math.max(0, Math.min(100, pct)).toFixed(2)}%`, color });
  for (let i = 0; i < tones.length; i++) {
    const pct = (i / Math.max(1, tones.length - 1)) * 100;
    const cur = tones[i];
    if (i === 0) { pushStop(0, toneColor(cur)); continue; }
    const prev = tones[i - 1];
    if (cur === prev) {
      pushStop(pct, toneColor(cur));
    } else {
      const prevPct = ((i - 1) / Math.max(1, tones.length - 1)) * 100;
      const span = pct - prevPct;
      const tStart = prevPct + span * 0.28;
      const tEnd = prevPct + span * 0.72;
      pushStop(tStart, toneColor(prev));
      if ((prev === 'low' && cur === 'bad') || (prev === 'bad' && cur === 'low')) {
        pushStop((tStart + tEnd) / 2, 'var(--lat-high)');
      }
      pushStop(tEnd, toneColor(cur));
      pushStop(pct, toneColor(cur));
    }
  }

  const linkedFo = highlightedFoId !== null ? foIn24.find(f => f.id === highlightedFoId) ?? null : null;
  const activeIdx = scrubIdx !== null ? scrubIdx : (linkedFo?.latIdx ?? null);
  const activePt = activeIdx !== null ? pts[activeIdx] : null;
  const activeFo = activeIdx !== null ? foByIdx.get(activeIdx) ?? null : null;

  const onMove = (e: React.MouseEvent<SVGRectElement>) => {
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / Math.max(1, rect.width)) * W;
    const ratio = Math.max(0, Math.min(1, (relX - padL) / plotW));
    setScrubIdx(Math.round(ratio * (data.length - 1)));
  };

  return (
    <div className="flex flex-1 flex-col justify-between gap-2.5">
      <div ref={stageRef} className="relative w-full select-none">
        <svg ref={svgRef} viewBox={`0 0 ${W} ${H}`} width={W} height={H} className="block h-[160px] w-full overflow-visible">
          <defs>
            <linearGradient id={`${uid}-grad`} gradientUnits="userSpaceOnUse" x1={padL} y1="0" x2={W - padR} y2="0">
              {stops.map((s, idx) => <stop key={idx} offset={s.offset} stopColor={s.color} />)}
            </linearGradient>
            <linearGradient id={`${uid}-fade`} gradientUnits="userSpaceOnUse" x1="0" y1={padT} x2="0" y2={baseY}>
              <stop offset="0%" stopColor="#ffffff" stopOpacity="0.18" />
              <stop offset="65%" stopColor="#ffffff" stopOpacity="0.06" />
              <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
            </linearGradient>
            <mask id={`${uid}-mask`}>
              <rect x={padL} y={padT} width={plotW} height={plotH} fill={`url(#${uid}-fade)`} />
            </mask>
          </defs>

          {/* 右侧 12px 标准整刻度 Y 轴 */}
          {[yMin, yMid, yMax].map(val => {
            const yy = yOf(val);
            return (
              <g key={val}>
                <line x1={padL} x2={W - padR} y1={yy} y2={yy} stroke="var(--line)" strokeDasharray="3 4" />
                <text x={W - padR + 8} y={yy + 4} fontSize="12" fill="var(--muted)" className="tnum">{val} ms</text>
              </g>
            );
          })}

          {avg > 0 && (
            <line x1={padL} x2={W - padR} y1={yOf(avg)} y2={yOf(avg)} stroke="var(--faint)" strokeOpacity="0.45" strokeDasharray="4 4" />
          )}

          {segments.map((seg, si) => {
            if (seg.length === 1) {
              return (
                <circle
                  key={`solo-${si}`}
                  cx={seg[0].x}
                  cy={seg[0].y}
                  r={3.2}
                  fill={toneColor(tones[seg[0].idx])}
                  stroke="var(--surface)"
                  strokeWidth={1.5}
                />
              );
            }
            const segLine = monotonePath(seg);
            const segArea = `${segLine} L${seg[seg.length - 1].x.toFixed(1)},${baseY.toFixed(1)} L${seg[0].x.toFixed(1)},${baseY.toFixed(1)} Z`;
            return (
              <g key={`seg-${si}`}>
                <path d={segArea} fill={`url(#${uid}-grad)`} mask={`url(#${uid}-mask)`} />
                <path d={segLine} fill="none" stroke={`url(#${uid}-grad)`} strokeWidth="2.2" strokeLinecap="round" />
              </g>
            );
          })}

          {/* 峰谷直标：严格使用 12px 清晰字号并防止超出左右边界 */}
          {peakIdx !== null && pts[peakIdx]?.y !== null && pts[peakIdx].v !== null && (
            <g>
              <circle cx={pts[peakIdx].x} cy={pts[peakIdx].y!} r={3.6} fill="var(--surface)" stroke="var(--lat-high)" strokeWidth={2.2} />
              <text
                x={Math.max(padL + 42, Math.min(W - padR - 42, pts[peakIdx].x))}
                y={pts[peakIdx].y! - 10}
                textAnchor="middle"
                fontSize="12"
                fontWeight="600"
                fill="var(--warn)"
                className="tnum"
              >
                {pts[peakIdx].v} ms · {pts[peakIdx].t}
              </text>
            </g>
          )}
          {minIdx !== null && minIdx !== peakIdx && pts[minIdx]?.y !== null && pts[minIdx].v !== null && (
            <g>
              <circle cx={pts[minIdx].x} cy={pts[minIdx].y!} r={3.2} fill="var(--surface)" stroke="var(--lat-low)" strokeWidth={2} />
              <text
                x={Math.max(padL + 24, Math.min(W - padR - 24, pts[minIdx].x))}
                y={Math.min(baseY - 2, pts[minIdx].y! + 16)}
                textAnchor="middle"
                fontSize="12"
                fontWeight="600"
                fill="var(--ok)"
                className="tnum"
              >
                {pts[minIdx].v} ms
              </text>
            </g>
          )}

          {foIn24.map(f => {
            const p = pts[f.latIdx!];
            if (!p) return null;
            const py = p.y ?? baseY;
            const col = f.tone === 'bad' ? 'var(--lat-bad)' : 'var(--lat-high)';
            const lit = highlightedFoId === f.id;
            return (
              <g key={f.id}>
                <line x1={p.x} x2={p.x} y1={py} y2={baseY} stroke={col} strokeOpacity="0.34" strokeDasharray="2 2" />
                <circle cx={p.x} cy={py} r={10} fill={col} opacity={lit ? 0.26 : 0} style={{ transition: 'opacity 150ms ease' }} />
                <circle cx={p.x} cy={py} r={4} fill={col} stroke="var(--surface)" strokeWidth={2} />
              </g>
            );
          })}

          {lastValidIdx !== null && pts[lastValidIdx]?.y !== null && (
            <circle cx={pts[lastValidIdx].x} cy={pts[lastValidIdx].y!} r={3.6} fill={toneColor(tones[lastValidIdx])} stroke="var(--surface)" strokeWidth={1.5} />
          )}

          {[0, 6, 12, 18, data.length - 1].map(i => (
            <text
              key={i}
              x={pts[i]?.x ?? 0}
              y={H - 3}
              textAnchor={i === 0 ? 'start' : i === data.length - 1 ? 'end' : 'middle'}
              fontSize="12"
              fill={i === data.length - 1 ? 'var(--text)' : 'var(--muted)'}
              fontWeight={i === data.length - 1 ? 600 : 400}
              className="tnum"
            >
              {data[i]?.t}
            </text>
          ))}

          {activePt && activeIdx !== null && (
            <g className="pointer-events-none">
              <line x1={activePt.x} x2={activePt.x} y1={padT} y2={baseY} stroke="var(--line2)" strokeDasharray="3 3" />
              {activePt.y !== null && (
                <circle cx={activePt.x} cy={activePt.y} r={4.8} fill={toneColor(tones[activeIdx])} stroke="var(--surface)" strokeWidth={2.2} />
              )}
            </g>
          )}

          <rect x={padL} y={padT - 8} width={plotW} height={plotH + 16} fill="transparent" className="cursor-crosshair" onMouseMove={onMove} onMouseLeave={() => setScrubIdx(null)} />
        </svg>

        {activePt && activeIdx !== null && (
          <div
            className="pointer-events-none absolute top-0 z-20 -translate-x-1/2 -translate-y-1.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--elevated)] px-2.5 py-1.5 text-[length:var(--fs-caption)] whitespace-nowrap shadow-[var(--shadow-2)]"
            style={{ left: `${Math.max(20, Math.min(78, (activePt.x / W) * 100))}%` }}
          >
            <div className="tnum flex items-center gap-1.5 font-semibold text-[var(--text)]">
              <span>{activePt.t} · {activePt.v !== null && activePt.v > 0 ? `${activePt.v} ms` : '—'}</span>
              {activePt.v !== null && activePt.v > 0 && (
                <span style={{ color: activePt.v < elevatedThreshold ? 'var(--ok)' : 'var(--warn)' }}>
                  {activePt.v < elevatedThreshold ? smoothText : elevatedText}
                </span>
              )}
            </div>
            {activeFo ? (
              <div className="mt-0.5 flex items-center gap-1.5 text-[var(--muted)]">
                <span className="size-[7px] shrink-0 rounded-full" style={{ background: activeFo.tone === 'bad' ? 'var(--lat-bad)' : 'var(--lat-high)' }} />
                <span>{eventTipFmt(trFailoverWhy(activeFo.why, locale))}</span>
              </div>
            ) : activePt.v !== null && activePt.v > 0 ? (
              <div className="tnum mt-0.5 text-[var(--muted)]">
                {vsAvgFmt(`${activePt.v - avg >= 0 ? '+' : ''}${activePt.v - avg}`)}
              </div>
            ) : null}
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-[var(--line)] pt-2.5 text-[length:var(--fs-caption)] text-[var(--muted)]">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="size-[7px] rounded-full" style={{ background: 'var(--lat-low)' }} />
            <span className="tnum">&lt; {elevatedThreshold} ms</span> {smoothText}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="size-[6.5px] rotate-45 rounded-[1px]" style={{ background: 'var(--lat-high)' }} />
            <span className="tnum">≥ {elevatedThreshold} ms</span> {elevatedText}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="size-[8px] rounded-full border-[1.5px]" style={{ borderColor: 'var(--lat-bad)', background: 'color-mix(in srgb, var(--lat-bad) 26%, transparent)' }} />
            {eventLegendText}
          </span>
        </div>
        <span className="hidden text-[var(--faint)] min-[960px]:inline">{scrubHint}</span>
      </div>
    </div>
  );
}

/** 4. 贯通连续垂直时间轴：单根连续竖线动态对齐首尾圆心（零断裂），悬停 24h 记录联动点亮左侧延迟锚点。 */
function FailoverTimeline({
  items,
  hoveredId,
  onHover,
  emptyText,
  locatedText,
  outOf24hText,
  locale,
}: {
  items: FailoverItem[];
  hoveredId: number | null;
  onHover: (id: number | null) => void;
  emptyText: string;
  locatedText: string;
  outOf24hText: string;
  locale: 'zh-CN' | 'en';
}) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const [linePos, setLinePos] = useState<{ left: number; top: number; height: number } | null>(null);

  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (!el || items.length < 2) { setLinePos(null); return; }
    const measure = () => {
      const nodes = el.querySelectorAll<HTMLElement>('[data-fo-node]');
      if (nodes.length < 2) { setLinePos(null); return; }
      const wr = el.getBoundingClientRect();
      const first = nodes[0].getBoundingClientRect();
      const last = nodes[nodes.length - 1].getBoundingClientRect();
      setLinePos({
        left: first.left + first.width / 2 - wr.left - 0.75,
        top: first.top + first.height / 2 - wr.top,
        height: Math.max(0, last.top + last.height / 2 - (first.top + first.height / 2)),
      });
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [items]);

  if (items.length === 0) {
    return <p className="py-[var(--sp-2)] text-[length:var(--fs-caption)] text-[var(--muted)]">{emptyText}</p>;
  }

  return (
    <div ref={wrapRef} className="relative flex flex-col gap-0.5">
      {linePos && (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute z-[1] w-[1.5px]"
          style={{
            left: linePos.left,
            top: linePos.top,
            height: linePos.height,
            background: 'linear-gradient(180deg, var(--line2) 0%, var(--line2) 86%, transparent 100%)',
          }}
        />
      )}
      {items.map(f => {
        const dotCol = f.tone === 'bad' ? 'var(--lat-bad)' : f.tone === 'warn' ? 'var(--lat-high)' : 'var(--info)';
        const pillCls = f.tone === 'bad' ? 'pill-bad' : f.tone === 'warn' ? 'pill-warn' : 'pill-info';
        const active = hoveredId === f.id;
        return (
          <div
            key={f.id}
            onMouseEnter={() => onHover(f.id)}
            onMouseLeave={() => onHover(null)}
            className={`relative z-[2] flex cursor-pointer items-start gap-2.5 rounded-[var(--r-ctrl)] px-2 py-1.5 transition-colors duration-150 ${
              active ? 'bg-[var(--sel)]' : 'hover:bg-[var(--sel)]'
            }`}
          >
            <span
              data-fo-node
              aria-hidden="true"
              className="mt-[4px] size-[10px] shrink-0 rounded-full ring-[3px] ring-[var(--surface)] transition-transform duration-150"
              style={{ background: dotCol, transform: active ? 'scale(1.2)' : undefined }}
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-baseline justify-between gap-2 text-[length:var(--fs-caption)]">
                <span className="min-w-0 truncate font-semibold text-[var(--text)]">
                  {f.from} <span className="font-normal text-[var(--muted)]">→</span> {f.to}
                </span>
                <span className="tnum shrink-0 whitespace-nowrap text-[length:var(--fs-caption)] text-[var(--muted)]">{f.at}</span>
              </div>
              <div className="mt-1 flex items-center gap-1.5">
                {f.why && (
                  <span className={`pill ${pillCls} !h-[20px] !min-w-0`} style={{ ['--cap-h' as string]: '20px', ['--cap-pad-text' as string]: '8px' }}>
                    <span data-cap-label>{trFailoverWhy(f.why, locale)}</span>
                  </span>
                )}
                {f.in24h ? (
                  <span className={`text-[length:var(--fs-micro)] text-[var(--accent)] transition-opacity duration-150 ${active ? 'opacity-100' : 'opacity-0'}`}>
                    {locatedText}
                  </span>
                ) : (
                  <span className="text-[length:var(--fs-micro)] text-[var(--faint)]">{outOf24hText}</span>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

export default function Analysis() {
  const { stats, statsErr, loadStats, visible, locale, tr } = useApp();
  useEffect(() => {
    if (!visible) return;
    loadStats();
    const h = window.setInterval(() => { loadStats(); }, 30000);
    return () => clearInterval(h);
  }, [visible, loadStats]);

  const wd = useMemo(
    () => [tr('analysis.wd0'), tr('analysis.wd1'), tr('analysis.wd2'), tr('analysis.wd3'), tr('analysis.wd4'), tr('analysis.wd5'), tr('analysis.wd6')],
    [tr],
  );
  const { LAT24, hasLat, HOURS24, WEEK, SHARE, FAILOVER, failWeek, onlineSecs } = useMemo(
    () => derive(stats, wd, tr('analysis.todayLabel'), tr('analysis.yesterdayLabel'), tr('analysis.now'), tr('common.other'), locale),
    [stats, wd, tr, locale],
  );

  const [range, setRange] = useState<'today' | 'week'>('today');
  const [hoveredFoId, setHoveredFoId] = useState<number | null>(null);

  const today = WEEK[WEEK.length - 1];
  const week = useMemo(() => WEEK.reduce((a, b) => ({ up: a.up + b.up, down: a.down + b.down }), { up: 0, down: 0 }), [WEEK]);
  const totals = range === 'today' ? today : week;
  const totalBytes = Math.max(0.0001, totals.down + totals.up);
  const downPct = Math.round((totals.down / totalBytes) * 100);
  const upPct = Math.max(0, 100 - downPct);

  const isDay = range === 'today';
  const series = isDay ? HOURS24 : WEEK;
  const toUnit = (gb: number) => (isDay ? gb * 1024 : gb);
  const fmtVal = (v: number) => (isDay ? `${Math.round(v)} MB` : `${v.toFixed(2)} GB`);
  const avgDown = series.reduce((s, d) => s + toUnit(d.down), 0) / Math.max(1, series.length);
  const peak = series.reduce((best, d) => (d.down + d.up > best.down + best.up ? d : best), series[0] ?? { label: '—', short: '—', down: 0, up: 0 });
  const totalHours = Math.round((onlineSecs / 3600) * 10) / 10;

  const cnt = { locale, tabular: true, duration: 0.4, bounce: 0.1, stagger: 0.025, motionBlur: false, intro: false, fontSize: 24, fontWeight: 600 } as const;
  const latVals = LAT24.map(d => d.v).filter((v): v is number => v !== null && v > 0);
  const latMin = latVals.length ? Math.min(...latVals) : 0;
  const latAvg = latVals.length ? Math.round(latVals.reduce((a, b) => a + b, 0) / latVals.length) : 0;
  const latMax = latVals.length ? Math.max(...latVals) : 0;

  if (statsErr || !stats) {
    return (
      <div className="page-grid">
        <ConnStatus />
        <PageHeader title={tr('analysis.title')} subtitle={tr('analysis.subtitle')} />
        {statsErr ? (
          <div className="card flex items-center gap-[var(--sp-3)] px-[var(--sp-4)] py-[var(--sp-3)]">
            <span className="text-[length:var(--fs-caption)] text-[var(--bad)]">{tr('analysis.readErr', { err: statsErr })}</span>
            <button type="button" className="btn" onClick={loadStats}>{tr('common.retry')}</button>
          </div>
        ) : (
          <div className="py-[var(--sp-6)] text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('analysis.loading')}</div>
        )}
      </div>
    );
  }

  return (
    <div className="page-grid">
      <ConnStatus />
      <PageHeader title={tr('analysis.title')} subtitle={tr('analysis.subtitle')} />

      {/* 顶部四格汇总 KPI：4 等分（各占 3/12 列），中缝精准落在 50% */}
      <div className="card grid grid-cols-2 divide-x divide-[var(--line)] sm:grid-cols-4">
        <Metric label={
          <span className="flex items-center justify-between gap-2">
            <span>{tr('home.metricDownload')}</span>
            {totals.down + totals.up > 0 && (
              <span className="pill pill-info !h-[18px] !min-w-0 text-[length:var(--fs-micro)]" style={{ ['--cap-h' as string]: '18px', ['--cap-pad-text' as string]: '7px' }}>
                <span data-cap-label>{tr('analysis.ratioShare', { pct: downPct })}</span>
              </span>
            )}
          </span>
        }>
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={totals.down} decimals={1} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">GB</span></span>
        </Metric>
        <Metric label={
          <span className="flex items-center justify-between gap-2">
            <span>{tr('home.metricUpload')}</span>
            {totals.down + totals.up > 0 && (
              <span className="pill pill-mute !h-[18px] !min-w-0 text-[length:var(--fs-micro)]" style={{ ['--cap-h' as string]: '18px', ['--cap-pad-text' as string]: '7px' }}>
                <span data-cap-label>{tr('analysis.ratioShare', { pct: upPct })}</span>
              </span>
            )}
          </span>
        }>
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={totals.up} decimals={2} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">GB</span></span>
        </Metric>
        <Metric label={
          <span className="flex items-center justify-between gap-2">
            <span>{tr('analysis.duration')}</span>
            <span className="pill pill-mute !h-[18px] !min-w-0 text-[length:var(--fs-micro)]" style={{ ['--cap-h' as string]: '18px', ['--cap-pad-text' as string]: '7px' }}>
              <span data-cap-label>{tr('analysis.kpiThisWeek')}</span>
            </span>
          </span>
        }>
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={totalHours} decimals={1} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">{tr('analysis.hoursUnit')}</span></span>
        </Metric>
        <Metric label={
          <span className="flex items-center justify-between gap-2">
            <span>{tr('analysis.failovers7d')}</span>
            <span className="pill pill-mute !h-[18px] !min-w-0 text-[length:var(--fs-micro)]" style={{ ['--cap-h' as string]: '18px', ['--cap-pad-text' as string]: '7px' }}>
              <span data-cap-label>{tr('analysis.kpiLast7d')}</span>
            </span>
          </span>
        }>
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={failWeek} decimals={0} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">{tr('analysis.timesUnit')}</span></span>
        </Metric>
      </div>

      {/* 第一行：严格 6/12 + 6/12 对称双栏，中缝与上方 KPI 中轴 0px 误差共线 */}
      <div className="grid-2-sym">
        <Section
          title={tr('analysis.trafficTitle')}
          className="flex flex-col"
          bodyClassName="flex flex-1 flex-col"
          actions={
            <SegmentedControl<'today' | 'week'>
              label={tr('analysis.trafficRangeAria')}
              value={range}
              onChange={setRange}
              items={[{ value: 'today', label: tr('analysis.today') }, { value: 'week', label: tr('analysis.week') }]}
            />
          }
        >
          <TrafficMirrorChart
            data={series}
            isDay={isDay}
            ariaLabel={isDay ? tr('analysis.aria24h') : tr('analysis.aria7d')}
            downLabel={tr('home.metricDownload')}
            upLabel={tr('home.metricUpload')}
            avgText={isDay ? tr('analysis.avgHourly', { val: fmtVal(avgDown) }) : tr('analysis.avgDaily', { val: fmtVal(avgDown) })}
            peakText={tr('analysis.peakLabel', { label: peak.label, val: fmtVal(toUnit(peak.down + peak.up)) })}
            totalFmt={val => tr('analysis.totalVal', { val })}
            fmtVal={fmtVal}
          />
        </Section>

        <Section
          title={tr('analysis.shareTitle')}
          className="flex flex-col"
          bodyClassName="flex flex-1 flex-col"
          actions={<span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('analysis.byDuration')}</span>}
        >
          <ShareDonut
            items={SHARE}
            totalHours={totalHours}
            weekOnlineLabel={tr('analysis.weekOnline')}
            note={tr('analysis.shareNote')}
            emptyText={tr('analysis.shareEmpty')}
          />
        </Section>
      </div>

      {/* 第二行：严格 6/12 + 6/12 对称双栏 */}
      <div className="grid-2-sym">
        <Section
          title={tr('analysis.latencyTitle')}
          className="flex flex-col"
          bodyClassName="flex flex-1 flex-col"
          actions={
            hasLat && latVals.length ? (
              <span className="tnum text-[length:var(--fs-caption)] text-[var(--muted)]">
                {tr('analysis.latencyStat', { min: latMin, avg: latAvg, max: latMax })}
              </span>
            ) : (
              <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('analysis.noData')}</span>
            )
          }
        >
          {hasLat && latVals.length ? (
            <LatencyTrendChart
              data={LAT24}
              failovers={FAILOVER}
              highlightedFoId={hoveredFoId}
              smoothText={tr('analysis.latSmooth')}
              elevatedText={tr('analysis.latElevated')}
              vsAvgFmt={delta => tr('analysis.latVsAvg', { delta })}
              eventTipFmt={why => tr('analysis.latEventTip', { why })}
              eventLegendText={tr('analysis.latEventLegend')}
              scrubHint={tr('analysis.latScrubHint')}
              locale={locale}
            />
          ) : (
            <p className="py-[var(--sp-6)] text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('analysis.noData')}</p>
          )}
        </Section>

        <Section
          title={tr('analysis.failoverTitle')}
          className="flex flex-col"
          bodyClassName="bounded-list scroll-thin max-h-[min(32vh,260px)]"
          actions={FAILOVER.some(f => f.in24h) ? <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('analysis.failoverSyncHint')}</span> : undefined}
        >
          <FailoverTimeline
            items={FAILOVER}
            hoveredId={hoveredFoId}
            onHover={setHoveredFoId}
            emptyText={tr('analysis.failoverEmpty')}
            locatedText={tr('analysis.failoverLocated')}
            outOf24hText={tr('analysis.failoverOutOf24h')}
            locale={locale}
          />
        </Section>
      </div>
    </div>
  );
}
