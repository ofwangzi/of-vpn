import { useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { validateUploadBase } from './trafficModel';
import { trCfReason, trSourceName } from '../i18n';
import { useApp } from '../store';
import type { UiCfLine } from '../backend';
import { MiniSwitch, UploadKeyField } from '../ui/Subs';
import { ConnStatus } from '../ui/shared';
import { PageHeader, SegmentedControl } from '../ui/kit';
import { LiquidActionButton } from '../ui/gl/LiquidActionButton';
import { Panel, Row as SettingRow } from '../ui/Win';

import type { DictKey } from '../i18n';

const fmtAgo = (secs: number | null, tr: (k: DictKey, v?: Record<string, string | number>) => string): string => {
  if (!secs) return tr('home.notTested');
  const s = Math.max(0, Math.floor(Date.now() / 1000) - secs);
  if (s < 60) return tr('common.justNow');
  if (s < 3600) return tr('common.minutesAgo', { n: Math.floor(s / 60) });
  if (s < 86400) return tr('common.hoursAgo', { n: Math.floor(s / 3600) });
  return tr('common.daysAgo', { n: Math.floor(s / 86400) });
};
const ms = (v: number) => (v >= 100 ? Math.round(v) : Math.round(v * 10) / 10);

function IpList() {
  const { cfIps, prevCfIps, t, tr } = useApp();
  const max = Math.max(50, ...cfIps.map(x => x.ms));
  return (
    <div className="flex flex-col gap-[8px]" data-testid="cf-ips">
      <div className="grid grid-cols-[18px_116px_1fr_60px_68px_48px] items-center gap-2 border-b border-[var(--line)] pb-1.5 text-[length:var(--fs-caption)] text-[var(--muted)]" aria-hidden="true">
        <span>#</span><span>{tr('opt.colAddr')}</span><span>{tr('opt.colRel')}</span><span className="text-right">{tr('opt.colLatency')}</span><span className="text-right">{tr('opt.colBw')}</span><span className="text-right">{tr('opt.colDelta')}</span>
      </div>
      {cfIps.map((x, i) => {
        const prev = prevCfIps.find(p => p.ip === x.ip)?.ms;
        const d = prev === undefined ? 0 : x.ms - prev;
        return (
          <div key={x.ip} className="grid grid-cols-[18px_116px_1fr_60px_68px_48px] items-center gap-2 text-[length:var(--fs-caption)] leading-none">
            <span className={`tnum ${i === 0 ? 'font-semibold text-[var(--accent)]' : 'text-[var(--muted)]'}`}>{i + 1}</span>
            <span className="tnum font-medium">{x.ip}</span>
            <span className="h-[6px] overflow-hidden rounded-full bg-[var(--sel)]">
              <span className="block h-full rounded-full" style={{ width: `${Math.min(100, (x.ms / max) * 100)}%`, background: i === 0 ? t.ok : 'var(--muted)' }} />
            </span>
            <span className={`tnum text-right ${i === 0 ? 'font-semibold text-[var(--ok)]' : ''}`}>{ms(x.ms)} ms</span>
            <span className="tnum text-right text-[var(--muted)]">{x.mbps ? `${ms(x.mbps)} Mbps` : '—'}</span>
            <span className={`tnum text-right ${d < 0 ? 'text-[var(--ok)]' : d > 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {prev === undefined ? '' : d === 0 ? tr('common.flat') : `${d > 0 ? '+' : ''}${ms(d)}`}
            </span>
          </div>
        );
      })}
    </div>
  );
}

/** 双向真实对比条：变快显示翡翠绿缩短段，变慢显示珊瑚红溢出段，绝不把变慢的线路画成全绿。 */
function Row({ r, max }: { r: UiCfLine; max: number }) {
  const { tr, locale } = useApp();
  const gain = r.baseMs !== null && r.bestMs !== null ? r.baseMs - r.bestMs : null;
  const pct = gain !== null && r.baseMs ? Math.round((gain / r.baseMs) * 100) : null;
  const slower = gain !== null && gain < 0;
  const baseW = r.baseMs !== null ? Math.min(100, (r.baseMs / max) * 100) : 0;
  const bestW = r.bestMs !== null ? Math.min(100, (r.bestMs / max) * 100) : 0;

  return (
    <div className="grid grid-cols-[minmax(0,1.4fr)_104px_minmax(0,1fr)] items-center gap-3 border-t border-[var(--line)] py-2.5 first:border-t-0"
      data-testid="cf-line" data-node={r.node} data-active={r.active || undefined}>
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <span className={`truncate text-[length:var(--fs-body)] font-medium ${r.capable ? '' : 'text-[var(--muted)]'}`}>{r.node}</span>
          {r.sourceName && <span className="shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">{trSourceName(r.sourceName, locale)}</span>}
          {r.active && <span className="tag shrink-0 border-0 bg-[var(--ok-bg)] text-[var(--ok)]">{tr('opt.tagOptimized')}</span>}
        </div>
        <div className="tnum mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={r.server}>{r.reason ? trCfReason(r.reason, locale) : r.server}</div>
      </div>

      {r.active && r.baseMs !== null && r.bestMs !== null ? (
        <>
          <div className="tnum text-right text-[length:var(--fs-caption)] leading-tight">
            <div>{ms(r.baseMs)} → <span className="font-semibold text-[var(--text)]">{ms(r.bestMs)}</span> ms</div>
            <div className={`mt-0.5 font-medium ${gain! > 0 ? 'text-[var(--ok)]' : gain! < 0 ? 'text-[var(--warn)]' : 'text-[var(--muted)]'}`}>
              {gain! === 0 ? tr('common.flat') : gain! > 0 ? tr('common.faster', { ms: ms(Math.abs(gain!)) }) : tr('common.slower', { ms: ms(Math.abs(gain!)) })}
              {pct !== null && gain !== 0 ? ` · ${Math.abs(pct)}%` : ''}
            </div>
          </div>
          <span className="relative block h-[6px] overflow-hidden rounded-full bg-[var(--sel)]" title={`${r.bestIp ?? ''}`}>
            {slower ? (
              <>
                {/* 原延迟基线用与加速行同源的中性灰，仅在右端独立用温和琥珀色标出退步增量（不叠色不发脏） */}
                <span className="absolute inset-y-0 left-0 rounded-l-full bg-[var(--muted)] opacity-40" style={{ width: `${baseW}%` }} />
                <span
                  className="absolute inset-y-0 rounded-r-full bg-[var(--warn)]"
                  style={{ left: `${baseW}%`, width: `${Math.max(2, bestW - baseW)}%` }}
                />
              </>
            ) : (
              <>
                <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--muted)] opacity-40" style={{ width: `${baseW}%` }} />
                <span className="absolute inset-y-0 left-0 rounded-full bg-[var(--ok)]" style={{ width: `${bestW}%` }} />
              </>
            )}
          </span>
        </>
      ) : (
        <>
          <div className="tnum text-right text-[length:var(--fs-caption)] text-[var(--muted)]">{r.baseMs !== null ? `${ms(r.baseMs)} ms` : '—'}</div>
          <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">
            {r.capable ? tr('opt.notCompared') : tr('opt.notSupported')}
          </div>
        </>
      )}
    </div>
  );
}

export default function Optimize() {
  const { cfLines, cfTestedAt, cfIps, cfMode, setCfMode, runTest, cancelTest, test, testProgress, nodeTest, conn, appliedMode, traffic, rCtrl, t, schedule, setSchedule, syncSub, setSyncSub, hasUploadKey, toast, uploadBase, saveUploadBase, tr, locale } = useApp();
  const usingTun = conn !== 'off' && (appliedMode ? appliedMode !== 'proxy' : traffic.mode !== 'proxy');
  const [upDraft, setUpDraft] = useState<string | null>(null);
  const [upErr, setUpErr] = useState<string | null>(null);
  const [upSaving, setUpSaving] = useState(false);
  const upValue = upDraft ?? uploadBase;
  const upUnchanged = upValue.trim() === uploadBase.trim();
  const saveUpBase = async () => {
    if (upSaving || upUnchanged) return;
    const submitted = upValue;
    const v = validateUploadBase(submitted);
    if ('error' in v) { setUpErr(v.error); return; }
    setUpErr(null);
    setUpSaving(true);
    try {
      if (await saveUploadBase(v.url)) {
        setUpDraft(cur => (cur === submitted ? null : cur));
        toast({ title: tr('opt.syncBaseSaved'), description: v.url ? tr('opt.syncBaseSavedOn') : tr('opt.syncBaseSavedOff'), tone: 'ok' });
      }
    } finally {
      setUpSaving(false);
    }
  };
  const active = cfLines.filter(l => l.active);
  const unsupportedGroups = (() => {
    const m = new Map<string, string[]>();
    for (const r of cfLines) {
      if (r.capable) continue;
      const k = r.reason ? trCfReason(r.reason, locale) : tr('opt.unsupportedDefault');
      const arr = m.get(k) ?? [];
      arr.push(r.node);
      m.set(k, arr);
    }
    return [...m.entries()];
  })();
  const max = Math.max(1, ...cfLines.map(l => Math.max(l.baseMs ?? 0, l.bestMs ?? 0)));
  const measured = active.filter(l => l.bestMs !== null && l.baseMs !== null && l.baseMs > 0);
  const faster = measured.filter(l => l.bestMs! < l.baseMs!).length;
  const slower = measured.filter(l => l.bestMs! > l.baseMs!).length;
  const avgPct = measured.length
    ? Math.round(measured.reduce((a, l) => a + (l.baseMs ? (1 - (l.bestMs ?? 0) / l.baseMs) : 0), 0) / measured.length * 100)
    : null;
  const schedLabel = schedule === 'daily' ? tr('opt.schedDaily') : schedule === 'weekly' ? tr('opt.schedWeekly') : tr('opt.schedOff');

  return (
    <div className="page-grid">
      <ConnStatus />
      <PageHeader
        title={tr('opt.title')}
        subtitle={tr('opt.subtitle', { ago: fmtAgo(cfTestedAt, tr) })}
        actions={
          <>
            {test === 'running' && testProgress && (
              <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-progress">
                {testProgress.stage === 'nodes' ? tr('opt.stageNodes', { done: testProgress.done, total: testProgress.total })
                  : testProgress.stage === 'latency' ? tr('opt.stageLatency', { done: testProgress.done, total: testProgress.total })
                  : tr('opt.stageDownload', { done: testProgress.done, total: testProgress.total })}
              </span>
            )}
            <LiquidActionButton
              state={test === 'running' ? 'pending' : 'idle'}
              onAction={test === 'running' ? cancelTest : runTest}
              disabled={nodeTest !== null}
              pendingLabel={tr('opt.cancelSpeed')}
              data-testid="cf-run"
            >
              {nodeTest ? tr('opt.nodeTesting') : tr('opt.runSpeed')}
            </LiquidActionButton>
          </>
        }
      />

      <Panel title={tr('opt.selectedTitle', { count: Math.max(cfIps.length, 5) })} right={
        <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">
          {cfMode === 'none' ? tr('opt.offNote') : tr('opt.sortedNote')}
        </span>
      }>
        {cfIps.length ? <IpList /> : (
          <div className="py-6 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-empty">
            {tr('opt.emptyIps')}
          </div>
        )}
        <div className="mt-3 border-t border-[var(--line)] pt-2.5 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
          {tr('opt.localCopyNote')}
          {usingTun && (
            <div className="mt-1 text-[var(--warn)]" data-testid="cf-tun-hint">
              {tr('opt.tunWarn')}
            </div>
          )}
        </div>
      </Panel>

      <Panel title={tr('opt.gainTitle')} right={
        <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-summary">
          {tr('opt.activeSummary', { count: active.length })}
          {avgPct !== null ? avgPct === 0 ? tr('opt.avgFlat') : avgPct > 0 ? tr('opt.avgReduced', { pct: Math.abs(avgPct) }) : tr('opt.avgIncreased', { pct: Math.abs(avgPct) }) : ''}
        </span>
      }>
        {cfLines.length ? (
          <div>
            {cfLines.filter(r => r.capable).map((r, i) => <Row key={`${r.node}-${i}`} r={r} max={max} />)}
            {unsupportedGroups.length > 0 && (
              <details className="group mt-1 border-t border-[var(--line)] pt-2" data-testid="cf-unsupported">
                <summary className="flex min-h-[28px] cursor-pointer items-center gap-1.5 text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">
                  <svg aria-hidden="true" className="shrink-0 transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
                    <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                  {tr('opt.unsupportedMore', { count: cfLines.filter(r => !r.capable).length })}
                </summary>
                <div className="mt-1.5 flex flex-col gap-2 pb-1">
                  {unsupportedGroups.map(([reason, names]) => (
                    <div key={reason} className="flex flex-col gap-0.5 text-[length:var(--fs-caption)] leading-snug">
                      <span className="text-[var(--muted)]">{reason}</span>
                      <span className="text-[var(--text)] opacity-85">{names.join(', ')}</span>
                    </div>
                  ))}
                </div>
              </details>
            )}
          </div>
        ) : (
          <div className="py-6 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="cf-nolines">
            {tr('opt.noLines')}
          </div>
        )}
      </Panel>

      <Panel title={tr('opt.scopeTitle')}>
        <SettingRow label={tr('opt.scopeLabel')} hint={measured.length > 0 ? tr('opt.scopeMeasuredHint', { total: measured.length, faster, slower }) : tr('opt.scopeOffHint')}>
          <SegmentedControl<'auto' | 'none'> label={tr('opt.scopeAria')} value={cfMode === 'none' ? 'none' : 'auto'} onChange={setCfMode}
            items={[{ value: 'auto', label: tr('opt.modeAuto') }, { value: 'none', label: tr('opt.modeOff') }]} />
        </SettingRow>
      </Panel>

      {/* 低频的定时测速与结果同步单独成卡，保持页面紧凑 */}
      <div className="card">
        <div className="flex items-center justify-between gap-3 px-[var(--sp-4)] py-[var(--sp-3)]">
          <span className="flex items-center gap-2 text-[length:var(--fs-body)] font-medium">
            {tr('opt.syncTitle')}
          </span>
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{schedLabel} · {syncSub ? tr('opt.syncOn') : tr('opt.syncOff')}</span>
        </div>
        <div className="border-t border-[var(--line)] px-[var(--sp-4)] pb-[var(--sp-4)]">
          <SettingRow label={tr('opt.schedLabel')} hint={tr('opt.schedHint')}>
            <GlideSelect value={schedule} onChange={setSchedule} size="sm" radius={rCtrl} glideDuration={180} popDuration={160} rememberPosition align="right" menuWidth={140}
              options={[{ value: 'off', label: tr('opt.optOff') }, { value: 'daily', label: tr('opt.optDaily') }, { value: 'weekly', label: tr('opt.optWeekly') }]}
              accentColor={t.accent} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel={tr('opt.schedLabel')} />
          </SettingRow>
          <SettingRow label={tr('opt.syncSwitchLabel')} hint={tr('opt.syncSwitchHint')}>
            <MiniSwitch checked={syncSub} label={tr('opt.syncSwitchLabel')} onChange={v => {
              if (v && !uploadBase.trim()) { toast({ title: tr('opt.noSyncBaseTitle'), description: tr('opt.noSyncBaseDesc'), tone: 'warn' }); return; }
              if (v && !hasUploadKey) { toast({ title: tr('opt.noSyncKeyTitle'), description: tr('opt.noSyncKeyDesc'), tone: 'warn' }); return; }
              setSyncSub(v);
            }} />
          </SettingRow>
          <div className="border-t border-[var(--line)] py-2.5">
            <span className="mb-1.5 block text-[length:var(--fs-body)] font-medium">{tr('opt.syncBaseLabel')}</span>
            <div className="flex items-center gap-2">
              <input data-testid="upload-base" aria-label={tr('opt.syncBaseLabel')} inputMode="url" autoComplete="off" spellCheck={false} value={upValue} onChange={e => { setUpDraft(e.target.value); setUpErr(null); }}
                onKeyDown={e => { if (e.key === 'Enter') void saveUpBase(); }}
                placeholder="https://sub.example.com"
                className="fld mono h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] outline-none placeholder:text-[var(--muted)]" />
              <button type="button" data-testid="upload-base-save" onClick={() => void saveUpBase()}
                disabled={upSaving || upUnchanged} className="btn shrink-0 disabled:opacity-50">{upSaving ? tr('common.saving') : tr('common.save')}</button>
            </div>
            {upErr
              ? <p role="alert" className="mt-1 text-[length:var(--fs-caption)] text-[var(--bad)]">{upErr}</p>
              : <p className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('opt.syncBaseNotePrefix')}<span className="mono">{upValue ? `${upValue.replace(/\/$/, '')}/upload` : `${tr('opt.syncBasePlaceholderToken')}/upload`}</span>{tr('opt.syncBaseNoteSuffix')}</p>}
          </div>
          <div className="border-t border-[var(--line)] pt-2.5">
            <span className="mb-1.5 block text-[length:var(--fs-body)] font-medium">{tr('opt.syncKeyLabel')}</span>
            <UploadKeyField />
          </div>
        </div>
      </div>
    </div>
  );
}
