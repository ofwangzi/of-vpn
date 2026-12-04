import { useEffect, useMemo, useState } from 'react';
import Counter from '../components/rb/Counter/Counter';
import { useApp } from '../store';
import { ConnStatus } from '../ui/shared';
import { LinkButton, Metric, PageHeader, Section, SegmentedControl } from '../ui/kit';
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

function derive(st: Stats | null, cf: CfIp[], prev: CfIp[]) {
  const hours = st?.hours ?? [];
  const nowH = Math.floor(Date.now() / 3600e3);
  const byH = new Map(hours.map(h => [h.h, h]));
  let last = 0;
  const LAT24 = Array.from({ length: 24 }, (_, i) => {
    const b = byH.get(nowH - 23 + i);
    if (b && b.latN) last = Math.round(b.latSum / b.latN);
    return last;
  });
  const hasLat = hours.some(h => h.latN > 0 && h.h > nowH - 24);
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
          <stop offset="0" stopColor={color} stopOpacity="0.22" /><stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <line x1="0" x2={w} y1={y(avg)} y2={y(avg)} stroke="currentColor" strokeOpacity="0.18" strokeDasharray="3 4" vectorEffect="non-scaling-stroke" />
      <path d={`${line} L${w} ${h} L0 ${h} Z`} fill="url(#lat-fill)" />
      <path d={line} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
      <circle cx={x(data.length - 1)} cy={y(data[data.length - 1])} r="3.5" fill={color} />
    </svg>
  );
}

export default function Analysis() {
  const { t, stats, statsErr, loadStats, cfIps, prevCfIps, visible, setPage } = useApp();
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => { if (!visible) return; loadStats(); const h = window.setInterval(() => { loadStats(); setNowMs(Date.now()); }, 30000); return () => clearInterval(h); }, [visible, loadStats]);
  const { LAT24, hasLat, WEEK, SHARE, FAILOVER, failWeek, PREF, onlineSecs } = useMemo(() => derive(stats, cfIps, prevCfIps), [stats, cfIps, prevCfIps]);
  const [range, setRange] = useState<'今日' | '本周'>('今日');
  const [hoverDay, setHoverDay] = useState<number | null>(null);
  const today = WEEK[WEEK.length - 1];
  const week = useMemo(() => WEEK.reduce((a, b) => ({ up: a.up + b.up, down: a.down + b.down }), { up: 0, down: 0 }), [WEEK]);
  const tr = range === '今日' ? today : week;
  const maxTotal = Math.max(0.1, ...WEEK.map(w => w.down + w.up));
  const fmtGb = (v: number) => (v >= 10 ? `${v.toFixed(1)}G` : v >= 0.1 ? `${v.toFixed(1)}G` : v > 0 ? `${Math.round(v * 1024)}M` : '0');
  const focusedDay = hoverDay !== null ? WEEK[hoverDay] : null;
  const cnt = { locale: 'zh-CN', tabular: true, duration: 0.4, bounce: 0.1, stagger: 0.025, motionBlur: false, intro: false, fontSize: 24, fontWeight: 600 } as const;
  const sharePalette = [t.accent, t.info, t.ok, 'var(--muted)'];
  const lat = LAT24.filter(Boolean);
  const latStat = hasLat && lat.length
    ? <span className="tnum">最低 <b className="font-semibold text-[var(--text)]">{Math.min(...lat)}</b> · 平均 <b className="font-semibold text-[var(--text)]">{Math.round(lat.reduce((a, b) => a + b, 0) / lat.length)}</b> · 最高 <b className="font-semibold text-[var(--text)]">{Math.max(...lat)}</b> ms</span>
    : <span>暂无数据</span>;

  if (statsErr || !stats) {
    return (
      <div className="flex flex-col gap-[var(--sp-4)]">
        <ConnStatus />
        <PageHeader title="分析" subtitle="只在本机统计，不上传" />
        {statsErr ? (
          <div className="card flex items-center gap-[var(--sp-3)] px-[var(--sp-4)] py-[var(--sp-3)]">
            <span className="text-[length:var(--fs-caption)] text-[var(--bad)]">读不到统计：{statsErr}</span>
            <button type="button" className="btn" onClick={loadStats}>重试</button>
          </div>
        ) : (
          <div className="py-[var(--sp-6)] text-center text-[length:var(--fs-caption)] text-[var(--muted)]">正在读取统计…</div>
        )}
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-[var(--sp-4)]">
      <ConnStatus />
      <PageHeader title="分析" subtitle="只在本机统计，不上传" />

      <div className="card grid grid-cols-2 divide-x divide-[var(--line)] sm:grid-cols-4">
        <Metric label="下载">
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={tr.down} decimals={1} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">GB</span></span>
        </Metric>
        <Metric label="上传">
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={tr.up} decimals={2} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">GB</span></span>
        </Metric>
        <Metric label="连接时长">
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={Math.round((onlineSecs / 3600) * 10) / 10} decimals={1} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">小时</span></span>
        </Metric>
        <Metric label="7 天切换">
          <span className="inline-flex items-baseline gap-[4px]"><Counter value={failWeek} decimals={0} {...cnt} /><span className="text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">次</span></span>
        </Metric>
      </div>

      <div className="grid gap-[var(--sp-4)] min-[900px]:grid-cols-[1.15fr_1fr]">
        <Section title="流量" actions={
          <SegmentedControl<'今日' | '本周'> label="流量范围" value={range} onChange={setRange}
            items={[{ value: '今日', label: '今日' }, { value: '本周', label: '本周' }]} />
        }>
          <div className="relative pt-[6px]" aria-label="近 7 天上下行流量">
            {/* Y 轴参考线与刻度 */}
            <div className="pointer-events-none absolute inset-x-0 top-[6px] bottom-[22px] flex flex-col justify-between" aria-hidden="true">
              {[maxTotal, maxTotal / 2, 0].map((tick, idx) => (
                <div key={idx} className="flex items-center gap-[6px]">
                  <span className="tnum w-[34px] shrink-0 text-right text-[10px] leading-none text-[var(--faint)]">{fmtGb(tick)}</span>
                  <span className="h-px flex-1 border-t border-dashed border-[var(--line)]" />
                </div>
              ))}
            </div>
            <div className="relative flex h-[116px] items-end gap-[var(--sp-2)] pl-[42px]">
              {WEEK.map((w, i) => {
                const isToday = i === WEEK.length - 1;
                const active = hoverDay === i || (hoverDay === null && isToday);
                const total = w.down + w.up;
                const totalH = total > 0 ? Math.max(6, Math.round((total / maxTotal) * 82)) : 3;
                const upH = total > 0 ? Math.max(w.up > 0 ? 2 : 0, Math.round((w.up / total) * totalH)) : 0;
                const downH = Math.max(total > 0 ? 3 : 3, totalH - upH);
                return (
                  <button key={w.d} type="button" onMouseEnter={() => setHoverDay(i)} onMouseLeave={() => setHoverDay(null)}
                    onFocus={() => setHoverDay(i)} onBlur={() => setHoverDay(null)}
                    className="group flex h-full flex-1 cursor-pointer flex-col items-center justify-end gap-[4px] outline-none">
                    <span className={`tnum text-[10px] leading-none transition-opacity ${active ? 'font-medium text-[var(--text)] opacity-100' : 'text-[var(--muted)] opacity-0 group-hover:opacity-100'}`}>
                      {fmtGb(total)}
                    </span>
                    <span className="flex w-full max-w-[26px] flex-col overflow-hidden rounded-[5px] transition-transform duration-150 group-hover:-translate-y-[1px]" style={{ height: `${totalH}px` }}>
                      {upH > 0 && <span style={{ height: `${upH}px`, background: active ? t.info : `color-mix(in srgb, ${t.info} 42%, transparent)` }} />}
                      <span className="flex-1" style={{ minHeight: `${downH}px`, background: active ? t.accent : `color-mix(in srgb, ${t.accent} 28%, transparent)` }} />
                    </span>
                    <span className={`text-[length:var(--fs-caption)] leading-none ${active ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)]'}`}>{w.d.replace('周', '')}</span>
                  </button>
                );
              })}
            </div>
          </div>
          <div className="mt-[var(--sp-2)] flex flex-wrap items-center justify-between gap-2 border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)] text-[var(--muted)]">
            <span>
              {focusedDay ? (
                <>
                  <span className="font-medium text-[var(--text)]">{focusedDay.d}</span>：下载 {focusedDay.down.toFixed(2)} GB · 上传 {focusedDay.up.toFixed(2)} GB
                </>
              ) : (
                <>
                  <span className="font-medium text-[var(--text)]">{range === '今日' ? '今天' : '近 7 天'}</span>：下载 {tr.down.toFixed(1)} GB · 上传 {tr.up.toFixed(2)} GB
                </>
              )}
            </span>
            <span className="flex items-center gap-[var(--sp-3)]">
              <span className="inline-flex items-center gap-1"><span className="size-2 rounded-[2px]" style={{ background: t.accent }} />下载</span>
              <span className="inline-flex items-center gap-1"><span className="size-2 rounded-[2px]" style={{ background: t.info }} />上传</span>
            </span>
          </div>
        </Section>

        <Section title="线路使用占比 · 本周">
          <div className="flex h-[8px] w-full overflow-hidden rounded-full bg-[var(--sel)]">
            {SHARE.map((s, i) => <span key={s.g} style={{ width: `${s.p}%`, background: sharePalette[i % sharePalette.length] }} className={i ? 'ml-[2px]' : ''} />)}
          </div>
          <div className="mt-[var(--sp-3)] flex flex-col gap-[var(--sp-2)]">
            {SHARE.map((s, i) => (
              <div key={s.g} className="flex items-center gap-[var(--sp-2)] text-[length:var(--fs-caption)]">
                <span className="size-2.5 shrink-0 rounded-full" style={{ background: sharePalette[i % sharePalette.length] }} />
                <span className="min-w-0 truncate">{s.g}</span>
                <span className="tnum ml-auto font-semibold">{s.p}%</span>
              </div>
            ))}
          </div>
          <p className="mt-[var(--sp-3)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{SHARE.length ? '按连接时长统计，自动选择优先使用低延迟分组。' : '连接后开始统计。'}</p>
        </Section>
      </div>

      <div className="grid gap-[var(--sp-4)] min-[900px]:grid-cols-[1.15fr_1fr]">
        <Section title="延迟趋势 · 24 小时" actions={<span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{latStat}</span>}>
          <div className="relative h-[92px] text-[var(--text)]">{hasLat && <Spark data={LAT24} color={t.accent} />}</div>
          <div className="tnum mt-[var(--sp-1)] flex justify-between text-[length:var(--fs-caption)] text-[var(--muted)]">{[24, 18, 12, 6].map(h => <span key={h}>{pad(new Date(nowMs - h * 3600e3).getHours())}:00</span>)}<span>现在</span></div>
        </Section>

        <Section title="自动换线记录">
          {FAILOVER.length === 0 ? (
            <p className="py-[var(--sp-2)] text-[length:var(--fs-caption)] text-[var(--muted)]">还没有切换记录。</p>
          ) : (
            <ol className="flex flex-col">
              {FAILOVER.map((f, i) => {
                const isLast = i === FAILOVER.length - 1;
                return (
                  <li key={i} className="flex gap-[var(--sp-3)]">
                    {/* 左侧固定居中时间轴轨道：圆点与竖线严格同轴对齐 */}
                    <div className="flex w-[14px] shrink-0 flex-col items-center" aria-hidden="true">
                      <span className={`mt-[5px] size-[8px] shrink-0 rounded-full ring-2 ring-[var(--surface)] ${i === 0 ? 'bg-[var(--accent)]' : 'bg-[var(--faint)]'}`} />
                      {!isLast && <span className="mt-[3px] w-px flex-1 bg-[var(--line2)]" />}
                    </div>
                    <div className={`min-w-0 flex-1 ${isLast ? 'pb-0' : 'pb-[var(--sp-3)]'}`}>
                      <div className="flex items-baseline justify-between gap-[var(--sp-2)] text-[length:var(--fs-caption)]">
                        <span className="min-w-0 break-words font-medium text-[var(--text)]">
                          {f.from} <span className="text-[var(--muted)]">→</span> {f.to}
                        </span>
                        <span className="tnum shrink-0 whitespace-nowrap text-[11px] text-[var(--muted)]">{f.at}</span>
                      </div>
                      {f.why && <p className="mt-[2px] text-[11.5px] leading-snug text-[var(--muted)]">{f.why}</p>}
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
        </Section>
      </div>

      <Section title="测速记录 · 前 5" actions={<LinkButton onClick={() => setPage('cf')}>在优选页查看</LinkButton>}>
        <div className="flex flex-col gap-[6px]">
          <div className="grid grid-cols-[18px_118px_1fr_54px_46px] items-center gap-[var(--sp-2)] text-[length:var(--fs-caption)] leading-none text-[var(--muted)]" aria-hidden="true">
            <span>#</span><span>地址</span><span>相对耗时</span><span className="text-right">延迟</span><span className="text-right">较上次</span>
          </div>
          {PREF.map((p, i) => {
            const d = p.ms - p.prev;
            return (
              <div key={p.ip} className="grid grid-cols-[18px_118px_1fr_54px_46px] items-center gap-[var(--sp-2)] text-[length:var(--fs-caption)] leading-none">
                <span className={`tnum ${i === 0 ? 'font-semibold text-[var(--accent)]' : 'text-[var(--muted)]'}`}>{i + 1}</span>
                <span className="mono tnum">{p.ip}</span>
                <span className="h-[5px] overflow-hidden rounded-full bg-[var(--sel)]"><span className="block h-full rounded-full" style={{ width: `${Math.min(100, (p.ms / Math.max(50, ...PREF.map(x => x.ms))) * 100)}%`, background: i === 0 ? t.ok : 'var(--muted)' }} /></span>
                <span className={`tnum text-right ${i === 0 ? 'font-semibold text-[var(--ok)]' : ''}`}>{p.ms} ms</span>
                <span className={`tnum text-right ${d < 0 ? 'text-[var(--ok)]' : d > 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>{d === 0 ? '持平' : `${d > 0 ? '+' : ''}${d}`}</span>
              </div>
            );
          })}
        </div>
      </Section>
    </div>
  );
}
