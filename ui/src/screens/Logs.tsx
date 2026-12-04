import { useEffect, useMemo, useRef, useState } from 'react';
import { useApp } from '../store';
import { StyleSwitch } from '../ui/fluent';
import { SegmentedControl } from '../ui/kit';
import { SubPageHeader } from '../ui/shared';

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

export default function Logs({ embedded = false }: { embedded?: boolean } = {}) {
  const { logs, logsErr, loadLogs, appLogs, appLogsErr, loadAppLogs, logsAuto, setLogsAuto, openSettings, visible } = useApp();
  const [tab, setTab] = useState<'service' | 'app'>('service');
  const [q, setQ] = useState('');
  const box = useRef<HTMLDivElement | null>(null);
  const follow = useRef(true);

  // 组件挂载即拉取日志，解决嵌进「设置 → 诊断与日志」后一直卡在「读取中…」的问题
  useEffect(() => {
    if (!visible) return;
    void loadLogs();
    void loadAppLogs();
    if (!logsAuto) return;
    const h = window.setInterval(() => { void loadLogs(); void loadAppLogs(); }, 3000);
    return () => clearInterval(h);
  }, [visible, logsAuto, loadLogs, loadAppLogs]);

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

  const body = curErr ? (
    <div className="flex flex-col items-center gap-2 py-6 text-center" data-testid="logs-error">
      <span className="text-[length:var(--fs-caption)] text-[var(--bad)]">{curErr}</span>
      <button type="button" onClick={refresh} className="btn btn-sm">重试</button>
    </div>
  ) : !cur ? (
    <div className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">读取中…</div>
  ) : lines.length === 0 ? (
    <div className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="logs-empty">
      {q.trim() ? '没有匹配的行。' : tab === 'service' ? '还没有日志。连接一次之后再看。' : '还没有客户端异常记录。'}
    </div>
  ) : (
    <div ref={box} onScroll={onScroll} data-testid="logs-body" id="logs-panel" role="tabpanel"
      className="scroll-thin mono max-h-[min(46vh,360px)] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5 text-[length:var(--fs-caption)] leading-[1.6] select-text">
      {cur.truncated && (
        <div className="mb-1 text-[var(--muted)]">… 更早的日志已省略（{cur.path}）</div>
      )}
      {lines.map((l, i) => (
        <div key={i} className={`whitespace-pre-wrap break-words ${TONE[levelOf(l)]}`}>{l}</div>
      ))}
    </div>
  );

  return (
    <div className={`flex flex-col gap-[var(--sp-3)] ${embedded ? '' : 'pb-4'}`}>
      <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)]">
        {!embedded && <SubPageHeader title="运行日志" backLabel="诊断与日志" root={{ label: '设置', onClick: () => openSettings() }} onBack={() => openSettings('diagnostics')} />}
        <div className="flex flex-wrap items-center gap-[var(--sp-2)]">
          <SegmentedControl<'service' | 'app'> label="日志来源" value={tab} onChange={setTab}
            items={[{ value: 'service', label: '服务日志' }, { value: 'app', label: '客户端日志' }]} />
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="过滤关键字…" aria-label="过滤日志"
            className="fld mono h-[30px] w-40 px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" />
          <button type="button" onClick={refresh} className="btn h-[30px] px-2.5 text-[length:var(--fs-caption)]" data-testid="logs-refresh">刷新</button>
          <label className="ml-1 flex cursor-pointer items-center gap-2 text-[length:var(--fs-caption)] text-[var(--muted)]">
            <StyleSwitch checked={logsAuto} onChange={setLogsAuto} label="自动刷新" />
            自动刷新
          </label>
        </div>
      </div>

      {body}

      <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        {tab === 'service'
          ? '后台服务（含连接组件）的日志。断线保护失效、连接组件重启、节点握手失败等问题的原因都在这里。'
          : '客户端（UI 与控制层）记录的异常警告，已自动对订阅链接与敏感令牌脱敏。'}
        {cur?.path ? <> 文件：<span className="mono select-text">{cur.path}</span>{tab === 'service' ? '（仅管理员可直接打开）' : ''}。</> : null}
      </div>
    </div>
  );
}
