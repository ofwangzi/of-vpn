import { useMemo, useState, type ReactNode } from 'react';
import MagicBento, { type MagicBentoItem } from '../components/rb/MagicBento/MagicBento';
import Counter from '../components/rb/Counter/Counter';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import { useApp } from '../store';
import { IDown, IUp } from '../ui/icons';

// 全部为示例数据
const LAT24 = [44, 43, 41, 40, 39, 41, 46, 52, 58, 55, 49, 47, 45, 48, 53, 61, 66, 59, 51, 47, 44, 43, 42, 42];
const WEEK = [
  { d: '周六', up: 0.31, down: 2.6 }, { d: '周日', up: 0.52, down: 4.9 }, { d: '周一', up: 0.38, down: 3.1 }, { d: '周二', up: 0.44, down: 3.6 },
  { d: '周三', up: 0.29, down: 2.4 }, { d: '周四', up: 0.47, down: 4.1 }, { d: '今天', up: 0.42, down: 3.8 },
];
const SHARE = [
  { g: 'REALITY', p: 46 }, { g: 'CF WS', p: 31 }, { g: 'CF gRPC', p: 15 }, { g: 'Hysteria2', p: 8 },
];
const FAILOVER = [
  { at: '今天 14:02', from: '芝加哥 · REALITY', to: '洛杉矶 · REALITY', why: '3 次超时' },
  { at: '今天 09:47', from: '东京 · Hysteria2', to: '圣何塞 · CF WS', why: '丢包 20%' },
  { at: '昨天 22:15', from: '西雅图 · CF WS', to: '阿什本 · CF gRPC', why: '握手失败' },
  { at: '周三 18:30', from: '迈阿密 · REALITY', to: '芝加哥 · REALITY', why: '延迟过高' },
];
const PREF = [
  { ip: '198.51.100.12', ms: 31, prev: 34 }, { ip: '198.51.100.27', ms: 34, prev: 33 }, { ip: '198.51.100.33', ms: 36, prev: 41 },
  { ip: '198.51.100.48', ms: 39, prev: 39 }, { ip: '198.51.100.61', ms: 42, prev: 47 },
];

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
  const { t, mode } = useApp();
  const [range, setRange] = useState('今日');
  const today = WEEK[WEEK.length - 1];
  const week = useMemo(() => WEEK.reduce((a, b) => ({ up: a.up + b.up, down: a.down + b.down }), { up: 0, down: 0 }), []);
  const tr = range === '今日' ? today : week;
  const maxDown = Math.max(...WEEK.map(w => w.down));
  const cnt = { locale: 'zh-CN', tabular: true, duration: 0.45, bounce: 0.12, stagger: 0.03, motionBlur: false, intro: false } as const;
  const groupColor = (i: number) => `color-mix(in srgb, ${t.text} ${[88, 62, 40, 22][i]}%, transparent)`;

  const items: MagicBentoItem[] = [
    {
      id: 'traffic', colSpan: 2,
      content: (
        <div className="flex h-full flex-col gap-2">
          <H right={
            <RubberSegment items={['今日', '本周']} value={range} onChange={setRange} size="sm" radius={8} inset={2} stretch={80} squash={3} glide={75}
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
          <H>在线时长 · 稳定性</H>
          <div className="flex items-baseline gap-1"><Counter value={99.6} decimals={1} fontSize={26} fontWeight={600} {...cnt} /><span className="text-[13px] text-[var(--muted)]">% 在线</span></div>
          <div className="mt-auto grid grid-cols-2 gap-x-3 gap-y-1 text-[12px]">
            <span className="text-[var(--muted)]">本周在线</span><span className="tnum text-right">41 时 18 分</span>
            <span className="text-[var(--muted)]">断开</span><span className="tnum text-right">2 次</span>
            <span className="text-[var(--muted)]">故障切换</span><span className="tnum text-right">4 次</span>
          </div>
        </div>
      ),
    },
    {
      id: 'share', rowSpan: 2,
      content: (
        <div className="flex h-full flex-col gap-3">
          <H>节点使用占比 · 本周</H>
          <div className="flex h-2 w-full overflow-hidden rounded-full">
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
          <div className="mt-auto text-[11.5px] leading-relaxed text-[var(--muted)]">按连接时长统计，自动选择会优先低延迟分组。</div>
        </div>
      ),
    },
    {
      id: 'latency', colSpan: 3,
      content: (
        <div className="flex h-full flex-col gap-2">
          <H right={<span className="tnum text-[12px]">最低 <b className="font-semibold text-[var(--text)]">{Math.min(...LAT24)}</b> · 平均 <b className="font-semibold text-[var(--text)]">{Math.round(LAT24.reduce((a, b) => a + b) / LAT24.length)}</b> · 最高 <b className="font-semibold text-[var(--text)]">{Math.max(...LAT24)}</b> ms</span>}>
            延迟趋势 · 24 小时
          </H>
          <div className="relative min-h-0 flex-1 text-[var(--text)]"><Spark data={LAT24} color={t.ok} /></div>
          <div className="tnum flex justify-between text-[10.5px] text-[var(--muted)]"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>现在</span></div>
        </div>
      ),
    },
    {
      id: 'failover', colSpan: 2,
      content: (
        <div className="flex h-full flex-col gap-2">
          <H right={<span className="text-[11.5px]">从不回落直连</span>}>故障切换记录</H>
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
          <H right={<span className="text-[11.5px]">上次测速 今天 08:00 · Cloudflare 官方段</span>}>优选 IP 测速历史 · 前 5</H>
          <div className="flex flex-col gap-[5px]">
            {PREF.map((p, i) => {
              const d = p.ms - p.prev;
              return (
                <div key={p.ip} className="grid grid-cols-[14px_118px_1fr_48px_40px] items-center gap-2 text-[12px] leading-none">
                  <span className="tnum text-[var(--muted)]">{i + 1}</span>
                  <span className="mono tnum">{p.ip}</span>
                  <span className="h-1 rounded-full bg-[var(--sel)]"><span className="block h-1 rounded-full" style={{ width: `${(p.ms / 50) * 100}%`, background: t.ok }} /></span>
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
  return (
    <div className="flex flex-col gap-4">
      <div className="flex h-9 items-center justify-between">
        <h1 className="text-[15px] font-semibold">分析</h1>
        <span className="text-[12px] text-[var(--muted)]">示例数据 · 只在本机统计，不上传</span>
      </div>
      <MagicBento
        items={items} columns={4} rowHeight={150} gap={12} radius={12} theme={mode} glowColor={t.ok}
        textAutoHide={false} enableBorderGlow enableSpotlight spotlightRadius={220} enableStars={false} particleCount={0}
        enableTilt={false} enableMagnetism={false} clickEffect={false} intro={false}
        style={{
          ['--mb-surface' as string]: t.surface, ['--mb-edge' as string]: t.line, ['--mb-highlight' as string]: 'transparent',
          ['--mb-shadow' as string]: 'none', ['--mb-ink' as string]: t.text, ['--mb-muted' as string]: t.muted, ['--mb-line' as string]: t.line,
          ['--mb-glow-alpha' as string]: dark ? 0.32 : 0.24, ['--mb-spot-alpha' as string]: dark ? 0.035 : 0.025,
          ['--mb-pad' as string]: '16px',
        }}
      />
    </div>
  );
}
