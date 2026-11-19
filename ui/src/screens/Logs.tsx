// 日志 page: the tail of the service log (`core-data\service.log`).
//
// The service runs as LocalSystem and its directory is SYSTEM + Administrators only, so the
// client cannot open the file: it asks the service over IPC and gets the last N lines back.
// The core's own output (sing-box writes to stderr, whose stdout is discarded) is forwarded into
// the same file by the service, so a rejected node or a TLS failure is visible here instead of
// dying with the process.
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
  const { logs, logsErr, loadLogs, logsAuto, setLogsAuto, openSettings } = useApp();
  const [q, setQ] = useState('');
  const box = useRef<HTMLDivElement | null>(null);
  // follow the tail like a terminal, but never yank the view away from someone reading history
  const follow = useRef(true);

  const lines = useMemo(() => {
    const all = logs?.lines ?? [];
    const needle = q.trim().toLowerCase();
    return needle ? all.filter(l => l.toLowerCase().includes(needle)) : all;
  }, [logs, q]);

  useEffect(() => {
    const el = box.current;
    if (el && follow.current) el.scrollTop = el.scrollHeight;
  }, [lines]);

  const onScroll = () => {
    const el = box.current;
    if (el) follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  };

  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center justify-between gap-3">
        <SubPageHeader title="服务日志" backLabel="诊断与修复" root={{ label: '设置', onClick: () => openSettings() }} onBack={() => openSettings('diagnostics')} />
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-[12px] text-[var(--muted)]">
            <StyleSwitch checked={logsAuto} onChange={setLogsAuto} label="自动刷新" />
            自动刷新
          </label>
          <button type="button" onClick={() => void loadLogs()} className="btn h-7 text-[12px]" data-testid="logs-refresh">刷新</button>
        </div>
      </div>

      <Panel
        title={logs ? (logs.lines.length ? `最近 ${logs.lines.length} 行` : '日志') : '日志'}
        right={
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="过滤…" aria-label="过滤日志"
            className="fld mono h-7 w-40 px-2 text-[12px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        }>
        {logsErr ? (
          <div className="py-6 text-center text-[12.5px] text-[var(--bad)]" data-testid="logs-error">{logsErr}</div>
        ) : !logs ? (
          <div className="py-8 text-center text-[13px] text-[var(--muted)]">读取中…</div>
        ) : lines.length === 0 ? (
          <div className="py-8 text-center text-[13px] text-[var(--muted)]" data-testid="logs-empty">
            {q.trim() ? '没有匹配的行。' : '还没有日志。连接一次之后再看。'}
          </div>
        ) : (
          <div ref={box} onScroll={onScroll} data-testid="logs-body"
            className="scroll-thin mono max-h-[min(58vh,520px)] overflow-y-auto rounded-[4px] border border-[var(--line)] bg-[var(--elevated)] px-2.5 py-2 text-[11.5px] leading-[1.6] select-text">
            {logs.truncated && (
              <div className="mb-1 text-[var(--muted)]">… 更早的日志已省略（{logs.path}）</div>
            )}
            {lines.map((l, i) => (
              <div key={i} className={`whitespace-pre-wrap break-words ${TONE[levelOf(l)]}`}>{l}</div>
            ))}
          </div>
        )}
      </Panel>

      <div className="px-0.5 text-[11.5px] leading-relaxed text-[var(--muted)]">
        后台服务（含内核）的日志。断网保护失效、内核反复重启、节点握手失败之类的问题，原因都在这里。
        {logs?.path ? <> 文件：<span className="mono select-text">{logs.path}</span>（只有管理员能直接打开）。</> : null}
      </div>
    </div>
  );
}
