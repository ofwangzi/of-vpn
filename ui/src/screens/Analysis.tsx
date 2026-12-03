import { useEffect, useMemo, useState, type ReactNode } from 'react';
import MagicBento, { type MagicBentoItem } from '../components/rb/MagicBento/MagicBento';
import Counter from '../components/rb/Counter/Counter';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import { useApp } from '../store';
import { IDown, IUp } from '../ui/icons';

import type { CfIp, Stats } from '../backend';

const WD = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
const GBy = 1024 ** 3;
const pad = (n: number) => String(n).padStart(2, '0');
function fmtAt(ms: number) {
  const d = new Date(ms), now = new Date();
  const day0 = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day0(now) - day0(d)) / 86400e3);
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return `${diff === 0 ? '今天' : diff === 1 ? '昨天' : WD[d.getDay()]} ${hm}`;
}
/** Derive the prototype's view data from local stats (hourly UTC buckets → local days). */
function derive(st: Stats | null, cf: CfIp[], prev: CfIp[]) {
  const hours = st?.hours ?? [];
  const nowH = Math.floor(Date.now() / 3600e3);
  const byH = new Map(hours.map(h => [h.h, h]));
  // 24h latency (hourly averages; carry the last value over empty hours)
  let last = 0;
  const LAT24 = Array.from({ length: 24 }, (_, i) => {
    const b = byH.get(nowH - 23 + i);
    if (b && b.latN) last = Math.round(b.latSum / b.latN);
    return last;
  });
  const hasLat = hours.some(h => h.latN > 0 && h.h > nowH - 24);
  // 7 local days
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const WEEK = Array.from({ length: 7 }, (_, k) => {
    const start = today.getTime() - (6 - k) * 86400e3, end = start + 86400e3;
    let up = 0, down = 0;
    for (const h of hours) { const t = h.h * 3600e3; if (t >= start && t < end) { up += h.up; down += h.down; } }
    return { d: k === 6 ? '今天' : WD[new Date(start).getDay()], up: up / GBy, down: down / GBy };
  });
  const gs = Object.entries(st?.groupSecs ?? {}).sort((a, b) => b[1] - a[1]);
  const tot = gs.reduce((a, [, v]) => a + v, 0);
  const top = gs.slice(0, 3);
  const rest = gs.slice(3).reduce((a, [, v]) => a + v, 0);
  const SHARE = tot ? [...top, ...(rest ? [['其他', rest] as [string, number]] : [])].map(([g, v]) => ({ g, p: Math.round((v / tot) * 100) })) : [];
  const weekAgo = Date.now() - 7 * 86400e3;
  const FAILOVER = (st?.failover ?? []).slice(0, 4).map(f => ({ at: fmtAt(f.at), from: f.from, to: f.to, why: f.why }));
  const failWeek = (st?.failover ?? []).filter(f => f.at >= weekAgo).length;
  const pm = new Map(prev.map(x => [x.ip, Math.round(x.ms)]));
  const PREF = cf.slice(0, 5).map(x => ({ ip: x.ip, ms: Math.round(x.ms), prev: pm.get(x.ip) ?? Math.round(x.ms) }));
  return { LAT24, hasLat, WEEK, SHARE, FAILOVER, failWeek, PREF, onlineSecs: tot };
}

const H = ({ children, right }: { children: ReactNode; right?: ReactNode }) => (
  <div className="flex items-center justify-between gap-2 text-[12px] text-[var(--muted)]"><span className="truncate">{children}</span>{right}</div>
);

function Spark({ data, color, w = 520, h = 92 }: { data: number[]; color: string; w?: number; h?: number }) {
  const min = Math.min(...data) - 6, max = Math.max(...data) + 6;
  const x = (i: number) => (i / (data.length - 1)) * w;
  const y = (v: number) => h - ((v - min) / (max - min)) * h;
  const line = data.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(' ');
  const avg = data.reduce((a, b) => a + b, 0) / data.length;
  return (
    <svg viewBox={`0 0 ${w} ${h + 16}`} preserveAspectRatio="none" className="h-full w-full overflow-visible" aria-hidden="true">
      <defs>
        <linearGradient id="lat-fill" x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor={color} stopOpacity="0.18" /><stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <line x1="0" x2={w} y1={y(avg)} y2={y(avg)} stroke="currentColor" strokeOpacity="0.18" strokeDasharray="3 4" vectorEffect="non-scaling-stroke" />
      <path d={`${line} L${w} ${h} L0 ${h} Z`} fill="url(#lat-fill)" />
      <path d={line} fill="none" stroke={color} strokeWidth="1.8" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
      <circle cx={x(data.length - 1)} cy={y(data[data.length - 1])} r="3" fill={color} />
    </svg>
  );
}

export default function Analysis() {
  const { rCard, t, mode, stats, statsErr, loadStats, cfIps, prevCfIps, cfTestedAt, visible } = useApp();
  const [nowMs, setNowMs] = useState(() => Date.now());
  // refresh while the page is visible (local file read in the backend, cheap)
  useEffect(() => { if (!visible) return; loadStats(); const h = window.setInterval(() => { loadStats(); setNowMs(Date.now()); }, 30000); return () => clearInterval(h); }, [visible, loadStats]);
  const { LAT24, hasLat, WEEK, SHARE, FAILOVER, failWeek, PREF, onlineSecs } = useMemo(() => derive(stats, cfIps, prevCfIps), [stats, cfIps, prevCfIps]);
  const [range, setRange] = useState('今日');
  const today = WEEK[WEEK.length - 1];
  const week = useMemo(() => WEEK.reduce((a, b) => ({ up: a.up + b.up, down: a.down + b.down }), { up: 0, down: 0 }), [WEEK]);
  const tr = range === '今日' ? today : week;
  const maxDown = Math.max(0.001, ...WEEK.map(w => w.down));
  const cnt = { locale: 'zh-CN', tabular: true, duration: 0.45, bounce: 0.12, stagger: 0.03, motionBlur: false, intro: false } as const;
  const groupColor = (i: number) => `color-mix(in srgb, ${t.text} ${[88, 62, 40, 22][i]}%, transparent)`;

  const items: MagicBentoItem[] = [
    {
      id: 'traffic', colSpan: 2,
      content: (
        <div className="flex h-full flex-col gap-2">
          <H right={
            <RubberSegment items={['今日', '本周']} value={range} onChange={setRange} size="sm" radius={rCard} inset={2} stretch={80} squash={3} glide={75}
              trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="流量范围" />
          }>流量</H>
          <div className="flex min-h-0 flex-1 items-end gap-5">
            <div className="flex flex-col gap-1.5">
              <div className="flex items-baseline gap-1.5"><span className="text-[var(--muted)]"><IDown /></span>
                <Counter value={tr.down} decimals={1} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">GB 下载</span>} fontSize={22} fontWeight={600} {...cnt} /></div>
              <div className="flex items-baseline gap-1.5"><span className="text-[var(--muted)]"><IUp /></span>
                <Counter value={tr.up} decimals={2} suffix={<span className="ml-1 text-[12px] font-normal text-[var(--muted)]">GB 上传</span>} fontSize={15} fontWeight={600} {...cnt} /></div>
            </div>
            <div className="ml-auto flex h-full max-h-[78px] items-end gap-[6px]" aria-label="近 7 天下载">
              {WEEK.map((w, i) => (
                <div key={w.d} className="flex h-full flex-col items-center justify-end gap-1">
                  <div className="w-[14px] rounded-[4px]" style={{ height: `${(w.down / maxDown) * 54}px`, background: i === WEEK.length - 1 ? t.ok : `color-mix(in srgb, ${t.text} 20%, transparent)` }} />
                  <span className="text-[10px] leading-none text-[var(--muted)]">{w.d.replace('周', '')}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      ),
    },
    {
      id: 'uptime',
      content: (
        <div className="flex h-full flex-col gap-2">
          <H>连接时长</H>
          <div className="flex items-baseline gap-1"><Counter value={Math.round((onlineSecs / 3600) * 10) / 10} decimals={1} fontSize={26} fontWeight={600} {...cnt} /><span className="text-[13px] text-[var(--muted)]">小时 已连接</span></div>
          <div className="mt-auto grid grid-cols-2 gap-x-3 gap-y-1 text-[12px]">
            <span className="text-[var(--muted)]">累计在线</span><span className="tnum text-right">{Math.floor(onlineSecs / 3600)} 时 {Math.floor((onlineSecs % 3600) / 60)} 分</span>
            <span className="text-[var(--muted)]">7 天切换</span><span className="tnum text-right">{failWeek} 次</span>
          </div>
        </div>
      ),
    },
    {
      id: 'share', rowSpan: 2,
      content: (
        <div className="flex h-full flex-col gap-3">
          <H>线路使用占比 · 本周</H>
          <div className="flex h-2 w-full overflow-hidden rounded-full">
            {SHARE.length === 0 && <span className="w-full bg-[var(--sel)]" />}
            {SHARE.map((s, i) => <span key={s.g} style={{ width: `${s.p}%`, background: groupColor(i) }} className={i ? 'ml-[2px]' : ''} />)}
          </div>
          <div className="flex flex-col gap-2.5">
            {SHARE.map((s, i) => (
              <div key={s.g} className="flex flex-col gap-1">
                <div className="flex items-center gap-2 text-[12.5px]">
                  <span className="size-2 rounded-[3px]" style={{ background: groupColor(i) }} />
                  <span>{s.g}</span>
                  <span className="tnum ml-auto font-semibold">{s.p}%</span>
                </div>
                <div className="h-1 rounded-full bg-[var(--sel)]"><div className="h-1 rounded-full" style={{ width: `${s.p}%`, background: groupColor(i) }} /></div>
              </div>
            ))}
          </div>
          <div className="mt-auto text-[11.5px] leading-relaxed text-[var(--muted)]">{SHARE.length ? '按连接时长统计，自动选择会优先低延迟分组。' : '连接后开始统计。'}</div>
        </div>
      ),
    },
    {
      id: 'latency', colSpan: 3,
      content: (
        <div className="flex h-full flex-col gap-2">
          <H right={!hasLat ? <span className="text-[12px]">暂无数据</span> : <span className="tnum text-[12px]">最低 <b className="font-semibold text-[var(--text)]">{Math.min(...LAT24.filter(Boolean))}</b> · 平均 <b className="font-semibold text-[var(--text)]">{Math.round(LAT24.filter(Boolean).reduce((a, b) => a + b, 0) / Math.max(1, LAT24.filter(Boolean).length))}</b> · 最高 <b className="font-semibold text-[var(--text)]">{Math.max(...LAT24)}</b> ms</span>}>
            延迟趋势 · 24 小时
          </H>
          <div className="relative min-h-0 flex-1 text-[var(--text)]">{hasLat && <Spark data={LAT24} color={t.ok} />}</div>
          <div className="tnum flex justify-between text-[10.5px] text-[var(--muted)]">{[24, 18, 12, 6].map(h => <span key={h}>{pad(new Date(nowMs - h * 3600e3).getHours())}:00</span>)}<span>现在</span></div>
        </div>
      ),
    },
    {
      id: 'failover', colSpan: 2,
      content: (
        <div className="flex h-full flex-col gap-2">
          <H>自动换线记录</H>
          {FAILOVER.length === 0 && <div className="text-[12px] text-[var(--muted)]">还没有切换记录</div>}
          <ol className="relative flex flex-col gap-[7px] pl-4">
            <span className="absolute top-1.5 bottom-1.5 left-[3px] w-px bg-[var(--line2)]" aria-hidden="true" />
            {FAILOVER.map((f, i) => (
              <li key={i} className="relative grid grid-cols-[64px_1fr] items-baseline gap-2 text-[12px] leading-tight">
                <span className="absolute top-[4px] left-[-16px] size-[7px] rounded-full border border-[var(--surface)]" style={{ background: i === 0 ? t.ok : t.muted }} />
                <span className="tnum whitespace-nowrap text-[var(--muted)]">{f.at}</span>
                <span className="min-w-0 truncate">{f.from} <span className="text-[var(--muted)]">→</span> {f.to}<span className="ml-1.5 text-[var(--muted)]">{f.why}</span></span>
              </li>
            ))}
          </ol>
        </div>
      ),
    },
    {
      id: 'pref', colSpan: 2,
      content: (
        <div className="flex h-full flex-col gap-2">
          <H right={<span className="text-[11.5px]">{cfTestedAt ? `上次测速 ${fmtAt(cfTestedAt * 1000)}` : '还没测速'}</span>}>测速记录 · 前 5</H>
          <div className="flex flex-col gap-[5px]">
            {PREF.map((p, i) => {
              const d = p.ms - p.prev;
              return (
                <div key={p.ip} className="grid grid-cols-[14px_118px_1fr_48px_40px] items-center gap-2 text-[12px] leading-none">
                  <span className="tnum text-[var(--muted)]">{i + 1}</span>
                  <span className="mono tnum">{p.ip}</span>
                  <span className="h-1 rounded-full bg-[var(--sel)]"><span className="block h-1 rounded-full" style={{ width: `${Math.min(100, (p.ms / Math.max(50, ...PREF.map(x => x.ms))) * 100)}%`, background: t.ok }} /></span>
                  <span className="tnum text-right font-medium text-[var(--ok)]">{p.ms} ms</span>
                  <span className={`tnum text-right text-[11px] ${d < 0 ? 'text-[var(--ok)]' : d > 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>{d === 0 ? '持平' : `${d > 0 ? '+' : ''}${d}`}</span>
                </div>
              );
            })}
          </div>
        </div>
      ),
    },
  ];

  const dark = mode === 'dark';
  if (statsErr || !stats) {
    return (
      <div className="flex flex-col gap-4">
        <div className="flex h-9 items-center justify-between">
          <h1 className="page-title">分析</h1>
          <span className="text-[12px] text-[var(--muted)]">只在本机统计，不上传</span>
        </div>
        {statsErr ? (
          <div className="flex items-center gap-3 rounded-[var(--r-card)] border border-[var(--line)] px-4 py-3">
            <span className="text-[13px] text-[var(--bad)]">读不到统计：{statsErr}</span>
            <button type="button" className="btn h-8 text-[12px]" onClick={loadStats}>重试</button>
          </div>
        ) : (
          <div className="py-8 text-[13px] text-[var(--muted)]">正在读取统计…</div>
        )}
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      <div className="flex h-9 items-center justify-between">
        <h1 className="page-title">分析</h1>
        <span className="text-[12px] text-[var(--muted)]">只在本机统计，不上传</span>
      </div>
      <MagicBento
        items={items} columns={4} rowHeight={150} gap={12} radius={rCard} theme={mode} glowColor={t.ok}
        textAutoHide={false} enableBorderGlow enableSpotlight spotlightRadius={220} enableStars={false} particleCount={0}
        enableTilt={false} enableMagnetism={false} clickEffect={false} intro={false}
        style={{
          ['--mb-surface' as string]: t.surface, ['--mb-edge' as string]: t.line, ['--mb-highlight' as string]: 'transparent',
          ['--mb-shadow' as string]: 'none', ['--mb-ink' as string]: t.text, ['--mb-muted' as string]: t.muted, ['--mb-line' as string]: t.line,
          ['--mb-glow-alpha' as string]: dark ? 0.16 : 0.12, ['--mb-spot-alpha' as string]: dark ? 0.02 : 0.015,
          ['--mb-pad' as string]: '16px',
        }}
      />
    </div>
  );
}
