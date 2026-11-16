// 优选 IP page: what the test picked, which lines it actually changes, and what it bought them.
//
// The three questions the numbers have to answer:
//   * which address — the ranked list (rank 1 is what every `-优选1` line uses);
//   * which lines — only the own subscription, and only VLESS + TLS + WS/gRPC over a domain; the
//     rest are listed with the reason instead of silently disappearing;
//   * how much — the address the line uses today vs rank 1, both a direct TCP connect to :443, so
//     the two numbers are the same leg 优选 IP replaces and the difference is real.
import { useApp } from '../store';
import type { UiCfLine } from '../backend';
import { Tip } from '../ui/shared';
import { Panel } from '../ui/Win';

const fmtAgo = (secs: number | null): string => {
  if (!secs) return '还没测过';
  const s = Math.max(0, Math.floor(Date.now() / 1000) - secs);
  if (s < 60) return '刚刚';
  if (s < 3600) return `${Math.floor(s / 60)} 分钟前`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时前`;
  return `${Math.floor(s / 86400)} 天前`;
};
const ms = (v: number) => (v >= 100 ? Math.round(v) : Math.round(v * 10) / 10);

/** The address list: rank, IP, a bar relative to the slowest one, latency and throughput. */
function IpList() {
  const { cfIps, prevCfIps, t } = useApp();
  const max = Math.max(50, ...cfIps.map(x => x.ms));
  return (
    <div className="flex flex-col gap-[5px]" data-testid="cf-ips">
      {cfIps.map((x, i) => {
        const prev = prevCfIps.find(p => p.ip === x.ip)?.ms;
        const d = prev === undefined ? 0 : x.ms - prev;
        return (
          <div key={x.ip} className="grid grid-cols-[16px_112px_1fr_56px_64px_44px] items-center gap-2 text-[12px] leading-none">
            <span className={`tnum ${i === 0 ? 'font-semibold text-[var(--text)]' : 'text-[var(--muted)]'}`}>{i + 1}</span>
            <span className="mono tnum">{x.ip}</span>
            <span className="h-1.5 rounded-full bg-[var(--sel)]">
              <span className="block h-1.5 rounded-full" style={{ width: `${Math.min(100, (x.ms / max) * 100)}%`, background: i === 0 ? t.ok : 'var(--muted)' }} />
            </span>
            <span className={`tnum text-right ${i === 0 ? 'font-medium text-[var(--ok)]' : ''}`}>{ms(x.ms)} ms</span>
            <span className="tnum text-right text-[11px] text-[var(--muted)]">{x.mbps ? `${ms(x.mbps)} Mbps` : '—'}</span>
            <span className={`tnum text-right text-[11px] ${d < 0 ? 'text-[var(--ok)]' : d > 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {prev === undefined ? '' : d === 0 ? '持平' : `${d > 0 ? '+' : ''}${ms(d)}`}
            </span>
          </div>
        );
      })}
    </div>
  );
}

function Row({ r, max }: { r: UiCfLine; max: number }) {
  const gain = r.baseMs !== null && r.bestMs !== null ? r.baseMs - r.bestMs : null;
  const pct = gain !== null && r.baseMs ? Math.round((gain / r.baseMs) * 100) : null;
  return (
    <div className="grid grid-cols-[minmax(0,1.4fr)_92px_minmax(0,1fr)] items-center gap-3 border-t border-[var(--line)] py-2 first:border-t-0"
      data-testid="cf-line" data-node={r.node} data-active={r.active || undefined}>
      <div className="min-w-0">
        <div className="flex items-baseline gap-1.5">
          <span className={`truncate text-[length:var(--fs-body)] ${r.capable ? '' : 'text-[var(--muted)]'}`}>{r.node}</span>
          {r.active && <span className="shrink-0 rounded-[3px] border border-[var(--line2)] px-1 text-[10.5px] text-[var(--muted)]">已优选</span>}
        </div>
        <div className="mono mt-0.5 truncate text-[11.5px] text-[var(--muted)]" title={r.server}>{r.reason || r.server}</div>
      </div>

      {r.active && r.baseMs !== null && r.bestMs !== null ? (
        <>
          <div className="tnum text-right text-[12px] leading-tight">
            <div>{ms(r.baseMs)} → <span className="font-medium text-[var(--text)]">{ms(r.bestMs)}</span> ms</div>
            <div className={`text-[11px] ${gain! > 0 ? 'text-[var(--ok)]' : gain! < 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {gain! === 0 ? '持平' : `${gain! > 0 ? '快' : '慢'} ${ms(Math.abs(gain!))} ms`}
              {pct !== null && gain !== 0 ? ` · ${Math.abs(pct)}%` : ''}
            </div>
          </div>
          {/* full width = slowest line here; grey = what DNS hands us, green = what 优选 gives */}
          <span className="relative block h-1.5 rounded-full bg-[var(--sel)]" title={`${r.bestIp ?? ''}`}>
            <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--muted)] opacity-50" style={{ width: `${Math.min(100, (r.baseMs / max) * 100)}%` }} />
            <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--ok)]" style={{ width: `${Math.min(100, (r.bestMs / max) * 100)}%` }} />
          </span>
        </>
      ) : (
        <>
          <div className="tnum text-right text-[12px] text-[var(--muted)]">{r.baseMs !== null ? `${ms(r.baseMs)} ms` : '—'}</div>
          <div className="text-[11.5px] text-[var(--muted)]">
            {r.capable ? '还没测过这条线路的对比' : '这条线路不会多出「-优选」副本'}
          </div>
        </>
      )}
    </div>
  );
}

export default function Optimize() {
  const { cfLines, cfThirdParty, cfTestedAt, cfIps, cfMode, setCfMode, runTest, cancelTest, test, rCtrl } = useApp();
  const active = cfLines.filter(l => l.active);
  const max = Math.max(1, ...cfLines.map(l => l.baseMs ?? 0));
  const measured = active.filter(l => l.bestMs !== null);
  const faster = measured.filter(l => (l.bestMs ?? 0) < (l.baseMs ?? 0)).length;
  const slower = measured.length - faster;
  const avgPct = measured.length
    ? Math.round(measured.reduce((a, l) => a + (l.baseMs ? (1 - (l.bestMs ?? 0) / l.baseMs) : 0), 0) / measured.length * 100)
    : null;

  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center justify-between gap-3">
        <h1 className="page-title">优选 IP</h1>
        <div className="flex items-center gap-3">
          <span className="text-[11.5px] text-[var(--muted)]">上次测速 {fmtAgo(cfTestedAt)}</span>
          <Tip content={test === 'running' ? '停下来，已经测到的结果不会保存' : '测一遍 Cloudflare 官方地址段，挑最快的 5 个'}>
            <button type="button" onClick={test === 'running' ? cancelTest : runTest}
              className={`${test === 'running' ? 'btn' : 'btn-accent'} h-7 text-[12px]`} data-testid="cf-run">
              {test === 'running' ? '取消测速' : '立即测速'}
            </button>
          </Tip>
        </div>
      </div>

      <Panel title={`选中的地址 · 前 ${Math.max(cfIps.length, 5)}`} right={
        <span className="text-[11.5px] text-[var(--muted)]">
          {cfMode === 'none' ? '优选已关闭' : '按下载速度排，第 1 个最快'}
        </span>
      }>
        {cfIps.length ? <IpList /> : (
          <div className="py-6 text-center text-[13px] text-[var(--muted)]" data-testid="cf-empty">
            还没有测过。点「立即测速」，会在 Cloudflare 官方地址段里挑 5 个最快的地址。
          </div>
        )}
        <div className="mt-2 border-t border-[var(--line)] pt-2 text-[11.5px] leading-relaxed text-[var(--muted)]">
          测速是拿本机直连 <span className="mono">:443</span> 的握手时间，再做一次小文件下载排名。
          符合条件的线路会按这 5 个地址各复制一条，名字后面加 <span className="mono">-优选1…5</span>，
          自动选线时挑最快的用。「连接」页里能看到当前走的是哪一条。
        </div>
      </Panel>

      <Panel title="哪些线路会用到" right={
        <span className="text-[11.5px] text-[var(--muted)]" data-testid="cf-summary">
          {active.length} 条生效
          {measured.length ? ` · 平均快 ${avgPct ?? 0}%` : ''}
        </span>
      }>
        {cfLines.length ? (
          <div>{cfLines.map(r => <Row key={r.node} r={r} max={max} />)}</div>
        ) : (
          <div className="py-6 text-center text-[13px] text-[var(--muted)]" data-testid="cf-nolines">
            自有订阅里还没有线路。导入订阅之后，这里会列出每条线路会不会被优选、以及优选的收益。
          </div>
        )}
        {cfThirdParty > 0 && (
          <div className="border-t border-[var(--line)] pt-2 text-[11.5px] leading-relaxed text-[var(--muted)]">
            另外 {cfThirdParty} 条第三方订阅的线路形状也符合，但优选只在自有订阅上生效，不会改动别人的线路。
          </div>
        )}
      </Panel>

      <Panel title="生效范围">
        <div className="flex items-center justify-between gap-3 py-1">
          <div className="min-w-0">
            <div className="text-[length:var(--fs-body)]">对所有符合条件的线路生效</div>
            <div className="mt-0.5 text-[12px] leading-snug text-[var(--muted)]">
              关掉之后，所有线路都按订阅里的原始地址连接，已测出的地址仍然保留。
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1 rounded-[var(--r-ctrl)] border border-[var(--line2)] p-0.5">
            {(['auto', 'none'] as const).map(m => (
              <button key={m} type="button" onClick={() => setCfMode(m)}
                className={`h-7 rounded-[calc(var(--r-ctrl)-2px)] px-2.5 text-[12px] transition-colors ${cfMode === m ? 'bg-[var(--sel)] font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}
                style={{ borderRadius: rCtrl - 2 }} data-testid={`cf-mode-${m}`}>
                {m === 'auto' ? '自动' : '关闭'}
              </button>
            ))}
          </div>
        </div>
        <div className="border-t border-[var(--line)] pt-2 text-[11.5px] leading-relaxed text-[var(--muted)]">
          只有「自有订阅 + VLESS + TLS + WS/gRPC + 域名服务端」的线路能换 IP：优选换的是域名解析出来的那个
          Cloudflare 边缘地址，服务端写死 IP、或者用 REALITY / Hysteria2 的线路没有这个可换的地址。
          {measured.length > 0 && <> 这次测了 {measured.length} 条：{faster} 条变快{slower ? `，${slower} 条变慢` : ''}。</>}
        </div>
      </Panel>

      <div className="px-0.5 text-[11.5px] leading-relaxed text-[var(--muted)]">
        对比口径：同一条线路，「域名现在解析到的地址」和「第 1 个优选地址」各做一次直连 :443 握手，取较快的一次。
        两个数字走的是同一段路，所以差值就是优选真正带来的变化；线路不是 443 端口时不做对比（那一段会经过隧道，数字没有可比性）。
      </div>
    </div>
  );
}
