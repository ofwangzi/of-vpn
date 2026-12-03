// 日志 page: the tail of the service log (`core-data\service.log`) and redacted client log (`ofvpn.log`).
import { useEffect, useMemo, useRef, useState } from 'react';
import { useApp } from '../store';
import { StyleSwitch } from '../ui/fluent';
import { Panel } from '../ui/Win';
import { SubPageHeader } from '../ui/shared';

/** `2026-11-15 09:12:09Z WARN  ofvpn_service::core: …` → level for colouring. */
function levelOf(line: string): 'err' | 'warn' | 'info' {
  if (/\sERROR\s/.test(line)) return 'err';
  if (/\sWARN\s/.test(line)) return 'warn';
  return 'info';
}
const TONE: Record<'err' | 'warn' | 'info', string> = {
  err: 'text-[var(--bad)]',
  warn: 'log-warn text-[var(--warn)]',
  info: 'text-[var(--text)]',
};

export default function Logs() {
  const { logs, logsErr, loadLogs, appLogs, appLogsErr, loadAppLogs, logsAuto, setLogsAuto, openSettings } = useApp();
  const [tab, setTab] = useState<'service' | 'app'>('service');
  const [q, setQ] = useState('');
  const box = useRef<HTMLDivElement | null>(null);
  // follow the tail like a terminal, but never yank the view away from someone reading history
  const follow = useRef(true);

  const cur = tab === 'service' ? logs : appLogs;
  const curErr = tab === 'service' ? logsErr : appLogsErr;
  const refresh = () => { void (tab === 'service' ? loadLogs() : loadAppLogs()); };

  const lines = useMemo(() => {
    const all = cur?.lines ?? [];
    const needle = q.trim().toLowerCase();
    return needle ? all.filter(l => l.toLowerCase().includes(needle)) : all;
  }, [cur, q]);

  useEffect(() => {
    const el = box.current;
    if (el && follow.current) el.scrollTop = el.scrollHeight;
  }, [lines, tab]);

  const onScroll = () => {
    const el = box.current;
    if (el) follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  };

  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center justify-between gap-3">
        <SubPageHeader title="运行日志" backLabel="诊断与修复" root={{ label: '设置', onClick: () => openSettings() }} onBack={() => openSettings('diagnostics')} />
        <div className="flex items-center gap-3">
          <div className="flex rounded-[var(--r-ctrl)] border border-[var(--line2)] p-0.5 text-[12px]" role="tablist" aria-label="日志来源">
            <button type="button" role="tab" aria-selected={tab === 'service'} onClick={() => setTab('service')}
              className={`rounded-[3px] px-2.5 py-0.5 transition-colors ${tab === 'service' ? 'bg-[var(--sel)] font-medium text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>服务日志</button>
            <button type="button" role="tab" aria-selected={tab === 'app'} onClick={() => setTab('app')}
              className={`rounded-[3px] px-2.5 py-0.5 transition-colors ${tab === 'app' ? 'bg-[var(--sel)] font-medium text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>客户端日志</button>
          </div>
          <label className="flex items-center gap-2 text-[12px] text-[var(--muted)]">
            <StyleSwitch checked={logsAuto} onChange={setLogsAuto} label="自动刷新" />
            自动刷新
          </label>
          <button type="button" onClick={refresh} className="btn h-7 text-[12px]" data-testid="logs-refresh">刷新</button>
        </div>
      </div>

      <Panel
        title={cur ? (cur.lines.length ? `最近 ${cur.lines.length} 行` : '日志') : '日志'}
        right={
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="过滤…" aria-label="过滤日志"
            className="fld mono h-7 w-40 px-2 text-[12px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        }>
        {curErr ? (
          <div className="py-6 text-center text-[12.5px] text-[var(--bad)]" data-testid="logs-error">{curErr}</div>
        ) : !cur ? (
          <div className="py-8 text-center text-[13px] text-[var(--muted)]">读取中…</div>
        ) : lines.length === 0 ? (
          <div className="py-8 text-center text-[13px] text-[var(--muted)]" data-testid="logs-empty">
            {q.trim() ? '没有匹配的行。' : tab === 'service' ? '还没有日志。连接一次之后再看。' : '还没有客户端异常记录。'}
          </div>
        ) : (
          <div ref={box} onScroll={onScroll} data-testid="logs-body"
            className="scroll-thin mono max-h-[min(58vh,520px)] overflow-y-auto rounded-[4px] border border-[var(--line)] bg-[var(--elevated)] px-2.5 py-2 text-[11.5px] leading-[1.6] select-text">
            {cur.truncated && (
              <div className="mb-1 text-[var(--muted)]">… 更早的日志已省略（{cur.path}）</div>
            )}
            {lines.map((l, i) => (
              <div key={i} className={`whitespace-pre-wrap break-words ${TONE[levelOf(l)]}`}>{l}</div>
            ))}
          </div>
        )}
      </Panel>

      <div className="px-0.5 text-[11.5px] leading-relaxed text-[var(--muted)]">
        {tab === 'service'
          ? '后台服务（含内核）的日志。断网保护失效、内核反复重启、节点握手失败之类的问题，原因都在这里。'
          : '客户端（UI 与控制层）记录的异常警告，已自动对订阅链接与敏感令牌脱敏。'}
        {cur?.path ? <> 文件：<span className="mono select-text">{cur.path}</span>{tab === 'service' ? '（只有管理员能直接打开）' : ''}。</> : null}
      </div>
    </div>
  );
}
