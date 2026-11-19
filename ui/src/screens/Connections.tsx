// 连接 page: what the core is carrying right now (sing-box clash_api /connections).
// Read-only view — closing a row only drops that socket, it never changes the tunnel.
import { useMemo } from 'react';
import { useApp } from '../store';
import type { UiConn } from '../backend';
import { Tip } from '../ui/shared';
import { Panel } from '../ui/Win';

const KB = 1024;
/** 1.2 MB · 812 KB · 940 B — one decimal from MB up, none below. */
function fmtBytes(n: number): string {
  if (!n) return '0 B';
  if (n >= KB * KB * KB) return `${(n / (KB * KB * KB)).toFixed(1)} GB`;
  if (n >= KB * KB) return `${(n / (KB * KB)).toFixed(1)} MB`;
  if (n >= KB) return `${Math.round(n / KB)} KB`;
  return `${n} B`;
}
function fmtAge(s: number): string {
  if (s < 60) return `${s} 秒`;
  if (s < 3600) return `${Math.floor(s / 60)} 分`;
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  return m ? `${h} 时 ${m} 分` : `${h} 时`;
}

function Row({ c, onClose }: { c: UiConn; onClose: (id: string) => void }) {
  const total = c.up + c.down;
  return (
    <div className="group grid grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_auto] items-center gap-3 border-t border-[var(--line)] py-2 first:border-t-0"
      data-testid="conn-row" data-host={c.host}>
      <div className="min-w-0">
        <div className="flex items-baseline gap-1.5">
          <span className="truncate text-[length:var(--fs-body)]" title={c.dest}>{c.host || '—'}</span>
          <span className="shrink-0 rounded-[3px] border border-[var(--line2)] px-1 text-[10.5px] uppercase text-[var(--muted)]">{c.network}</span>
        </div>
        <div className="mono mt-0.5 truncate text-[11.5px] text-[var(--muted)]" title={c.processPath || undefined}>
          {c.process ? `${c.process} · ` : ''}{c.chain || 'direct'}{c.rule ? ` · ${c.rule}` : ''}
        </div>
      </div>
      <div className="tnum text-right text-[12px] leading-tight text-[var(--muted)]">
        <div>{fmtBytes(total)}</div>
        <div className="text-[11px]">↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)} · {fmtAge(c.age)}</div>
      </div>
      <Tip content="只断开这一条连接，不影响其他连接和隧道">
        <button type="button" aria-label={`断开 ${c.host || c.dest}`} onClick={() => onClose(c.id)}
          className="btn h-7 px-2 text-[12px] opacity-60 transition-opacity group-hover:opacity-100 focus-visible:opacity-100">
          断开
        </button>
      </Tip>
    </div>
  );
}

export default function Connections() {
  const { conn, conns, connsErr, closeConn, closeAllConns, askConfirm } = useApp();
  const live = conn === 'on' || conn === 'down';
  const list = useMemo(() => conns ?? [], [conns]);
  const { up, down } = useMemo(() => list.reduce((a, c) => ({ up: a.up + c.up, down: a.down + c.down }), { up: 0, down: 0 }), [list]);
  const all = async () => {
    if (await askConfirm('会断开这台电脑上所有正在进行的连接（网页、下载、游戏都会掉线），隧道本身保持连接。', '全部断开')) {
      await closeAllConns();
    }
  };
  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center justify-between gap-3">
        <h1 className="page-title">应用连接</h1>
        {live && list.length > 0 && (
          <button type="button" onClick={() => void all()} className="btn h-7 text-[12px]" data-testid="close-all-conns">全部断开</button>
        )}
      </div>

      <p className="text-[12px] text-[var(--muted)]">查看 ofVPN 记录的应用连接，结束不需要的请求。</p>
      {!live ? (
        <Panel><div className="py-8 text-center text-[13px] text-[var(--muted)]" data-testid="conns-off">连接 ofVPN 后，这里会显示它记录的应用请求。</div></Panel>
      ) : (
        <Panel title={list.length ? `${list.length} 条连接 · 共 ${fmtBytes(up + down)}` : '连接'}
          right={list.length ? <span className="tnum text-[11.5px] text-[var(--muted)]">↑ {fmtBytes(up)} · ↓ {fmtBytes(down)}</span> : undefined}>
          {connsErr ? (
            <div className="py-6 text-center text-[12.5px] text-[var(--bad)]" data-testid="conns-error">{connsErr}</div>
          ) : list.length === 0 ? (
            <div className="py-8 text-center text-[13px] text-[var(--muted)]" data-testid="conns-empty">现在没有活动的连接。打开一个网页试试。</div>
          ) : (
            <div>{list.map(c => <Row key={c.id} c={c} onClose={id => void closeConn(id)} />)}</div>
          )}
        </Panel>
      )}
      <div className="px-0.5 text-[11.5px] leading-relaxed text-[var(--muted)]">
        每 2 秒更新。结束连接会中断对应请求，ofVPN 保持连接；应用可能自行重连。
      </div>
    </div>
  );
}
