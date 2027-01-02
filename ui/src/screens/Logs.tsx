import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useApp } from '../store';
import { StyleSwitch } from '../ui/fluent';
import { SegmentedControl } from '../ui/kit';
import { SubPageHeader } from '../ui/shared';
import { filterLogs, getSessionLogLevelFilter, isAtLogTail, logLineLevel, setSessionLogLevelFilter, type LogLevel, type LogLevelFilter } from './logsModel';

const TONE: Record<LogLevel, string> = {
  err: 'text-[var(--bad)]',
  warn: 'log-warn text-[var(--warn)]',
  info: 'text-[var(--text)]',
};

export default function Logs({ embedded = false }: { embedded?: boolean } = {}) {
  const { logs, logsErr, loadLogs, appLogs, appLogsErr, loadAppLogs, logsAuto, setLogsAuto, openSettings, visible, tr } = useApp();
  const [tab, setTab] = useState<'service' | 'app'>('service');
  const [q, setQ] = useState('');
  const [level, setLevelState] = useState<LogLevelFilter>(getSessionLogLevelFilter);
  const setLevel = (v: LogLevelFilter) => { setSessionLogLevelFilter(v); setLevelState(v); };
  const box = useRef<HTMLDivElement | null>(null);
  // Both tabs share a scroll container. A null offset follows that source's tail.
  const pausedAt = useRef<Record<'service' | 'app', number | null>>({ service: null, app: null });
  const requestedInitialLogs = useRef(false);
  const snapshotRef = useRef({ service: logs !== null, app: appLogs !== null });
  useLayoutEffect(() => {
    if (logs !== null) snapshotRef.current.service = true;
    if (appLogs !== null) snapshotRef.current.app = true;
  }, [logs, appLogs]);
  // A manual refresh must be allowed to finish even when auto-refresh is paused.
  // Keep this separate from the per-effect polling guard so a visibility change
  // can replace an obsolete automatic read without replacing a manual one.
  const manualPending = useRef<Record<'service' | 'app', object | null>>({ service: null, app: null });

  // 组件挂载即拉取日志，解决嵌进「设置 → 高级」后一直卡在「读取中…」的问题
  useEffect(() => {
    if (!visible || (!logsAuto && requestedInitialLogs.current)) return;
    requestedInitialLogs.current = true;
    // Another request invalidates the previous response. A slow service read
    // must be able to finish without holding up the app log.
    const stop = new AbortController();
    // Only committed store values count as snapshots. A request settling after
    // its sequence was superseded must never make a source look loaded.
    const hasSnapshot = snapshotRef.current;
    const manual = manualPending.current;
    const poll = (source: 'service' | 'app', load: typeof loadLogs) => {
      let pending = false;
      return () => {
        if (pending || manual[source]) return;
        pending = true;
        // Pause freezes an existing snapshot, but must let the first read finish.
        void load(undefined, hasSnapshot[source] ? stop.signal : undefined)
          .then(committed => { if (committed) hasSnapshot[source] = true; })
          .finally(() => { pending = false; });
      };
    };
    const service = poll('service', loadLogs);
    const app = poll('app', loadAppLogs);
    service();
    app();
    if (!logsAuto) return;
    const h = window.setInterval(() => { service(); app(); }, 3000);
    return () => { stop.abort(); clearInterval(h); };
  }, [visible, logsAuto, loadLogs, loadAppLogs]);

  const cur = tab === 'service' ? logs : appLogs;
  const curErr = tab === 'service' ? logsErr : appLogsErr;
  const refresh = () => {
    const source = tab;
    if (manualPending.current[source]) return;
    const token = {};
    manualPending.current[source] = token;
    const load = source === 'service' ? loadLogs : loadAppLogs;
    void load()
      .then(committed => { if (committed) snapshotRef.current[source] = true; })
      .finally(() => {
        if (manualPending.current[source] === token) manualPending.current[source] = null;
      });
  };

  const lines = useMemo(() => {
    const all = cur?.lines ?? [];
    return filterLogs(all, q, level);
  }, [cur, q, level]);

  useLayoutEffect(() => {
    const el = box.current;
    if (el) el.scrollTop = pausedAt.current[tab] ?? el.scrollHeight;
  }, [lines, tab]);

  const onScroll = () => {
    const el = box.current;
    if (el) pausedAt.current[tab] = isAtLogTail(el.scrollHeight, el.scrollTop, el.clientHeight) ? null : el.scrollTop;
  };

  const body = curErr ? (
    <div role="alert" className="flex flex-col items-center gap-2 py-6 text-center" data-testid="logs-error">
      <span className="text-[length:var(--fs-caption)] text-[var(--bad)]">{curErr}</span>
      <button type="button" onClick={refresh} className="btn btn-sm">{tr('common.retry')}</button>
    </div>
  ) : !cur ? (
    <div role="status" className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('common.reading')}</div>
  ) : lines.length === 0 ? (
    <div className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="logs-empty">
      {q.trim() ? tr('logs.emptyMatch') : level !== 'all' && (cur?.lines.length ?? 0) > 0 ? tr('logs.emptyLevel') : tab === 'service' ? tr('logs.emptyService') : tr('logs.emptyApp')}
    </div>
  ) : (
    <div ref={box} onScroll={onScroll} data-testid="logs-body" id="logs-panel" role="region" aria-label={tab === 'service' ? tr('logs.serviceRegionAria') : tr('logs.appRegionAria')}
      aria-live="polite" aria-relevant="additions text"
      className="scroll-thin mono max-h-[min(46vh,360px)] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5 text-[length:var(--fs-caption)] leading-[1.6] select-text">
      {cur.truncated && (
        <div className="mb-1 text-[var(--muted)]">{tr('logs.truncated', { path: cur.path })}</div>
      )}
      {lines.map((l, i) => (
        <div key={i} className={`cv-row whitespace-pre-wrap break-words ${TONE[logLineLevel(l) ?? 'info']}`}>{l}</div>
      ))}
    </div>
  );

  return (
    <div className={`flex flex-col gap-[var(--sp-3)] ${embedded ? '' : 'pb-4'}`}>
      <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)]">
        {!embedded && <SubPageHeader title={tr('settings.logsTitle')} backLabel={tr('settings.catAdvanced')} root={{ label: tr('nav.settings'), onClick: () => openSettings() }} onBack={() => openSettings('advanced')} />}
        <div className="flex flex-wrap items-center gap-[var(--sp-2)]">
          <SegmentedControl<'service' | 'app'> label={tr('logs.sourceAria')} value={tab} onChange={setTab}
            items={[{ value: 'service', label: tr('logs.serviceTab') }, { value: 'app', label: tr('logs.appTab') }]} />
          <span data-testid="logs-level">
            <SegmentedControl<LogLevelFilter> label={tr('logs.levelAria')} value={level} onChange={setLevel} size="sm"
              items={[
                { value: 'all', label: tr('logs.levelAll') },
                { value: 'info', label: tr('logs.levelInfo') },
                { value: 'warn', label: tr('logs.levelWarn') },
                { value: 'err', label: tr('logs.levelError') },
              ]} />
          </span>
          <input value={q} onChange={e => setQ(e.target.value)} placeholder={tr('logs.filterPlaceholder')} aria-label={tr('logs.filterAria')}
            className="fld h-[32px] w-40 px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" />
          <button type="button" onClick={refresh} className="btn" data-testid="logs-refresh">{tr('common.refresh')}</button>
          <label className="ml-1 flex cursor-pointer items-center gap-2 text-[length:var(--fs-caption)] text-[var(--muted)]">
            <StyleSwitch checked={logsAuto} onChange={setLogsAuto} label={tr('logs.autoRefresh')} />
            {tr('logs.autoRefresh')}
          </label>
        </div>
      </div>

      {body}

      <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        {tab === 'service' ? tr('logs.serviceFooter') : tr('logs.appFooter')}
        {cur?.path ? <>{tr('logs.locationPrefix')}<span className="mono select-text">{cur.path}</span>{tab === 'service' ? tr('logs.adminOnly') : ''}.</> : null}
      </div>
    </div>
  );
}
