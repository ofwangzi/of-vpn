import { useCallback, useMemo, useState } from 'react';
import {
  api,
  type Cage,
  type CageTelemetryReport,
  type TrafficConfidence,
  type TrafficPurpose,
  type UiCage,
} from '../backend';
import type { DictKey } from '../i18n';
import { useApp } from '../store';
import { Copyable, StyleSwitch } from '../ui/fluent';
import { GlassBtn } from '../ui/gl/NativeGlass';
import { DetailRow, Dialog, NavigationRow, Tabs } from '../ui/kit';
import { DetailPage } from '../ui/DetailPage';
import { Entry } from './SettingsEntry';
import { Panel, Row } from '../ui/Win';

const PRESETS = ['claude', 'openai', 'gemini', 'cursor', 'grok', 'custom'] as const;
const MAX_CAGES = 8;
/** 预设对应的首页：custom 不带地址，由用户自己导航。 */
const PRESET_URL: Record<string, string> = {
  claude: 'https://claude.ai',
  openai: 'https://chatgpt.com',
  gemini: 'https://gemini.google.com',
  cursor: 'https://www.cursor.com',
  grok: 'https://grok.com',
};

type Egress = Cage['egress'];
type HostFilter = 'all' | 'core' | 'telemetry' | 'infrastructure' | 'unknown';

const egressLabel = (e: Egress) => (e === 'ispExit' ? 'ispExit' : e.node);

const STATE_KEYS: Record<string, DictKey> = {
  blocked: 'cages.state.blocked',
  open: 'cages.state.open',
  tripped: 'cages.state.tripped',
  unavailable: 'cages.state.unavailable',
};

const REASON_KEYS: Record<string, DictKey> = {
  noCoreCage: 'cages.reason.noCoreCage',
  noEgress: 'cages.reason.noEgress',
  probeUnavailable: 'cages.reason.probeUnavailable',
  openFailed: 'cages.reason.openFailed',
  unreachable: 'cages.reason.unreachable',
  drift: 'cages.reason.drift',
};

const DIAG_STATUS_KEYS: Record<string, DictKey> = {
  ok: 'cages.diag.status.ok',
  warn: 'cages.diag.status.warn',
  unverified: 'cages.diag.status.unverified',
  unknown: 'cages.diag.status.unknown',
};

const DIAG_CHECK_KEYS: Record<string, DictKey> = {
  exitPin: 'cages.diag.check.exitPin',
  processBinding: 'cages.diag.check.processBinding',
  leakGuard: 'cages.diag.check.leakGuard',
  unknownTraffic: 'cages.diag.check.unknownTraffic',
  clientFingerprint: 'cages.diag.check.clientFingerprint',
};

const PURPOSE_KEYS: Record<TrafficPurpose, DictKey> = {
  core: 'intel.purpose.core',
  telemetry: 'intel.purpose.telemetry',
  errorReporting: 'intel.purpose.errorReporting',
  infrastructure: 'intel.purpose.infrastructure',
  unknown: 'intel.purpose.unknown',
};

const CONFIDENCE_KEYS: Record<TrafficConfidence, DictKey> = {
  confirmed: 'intel.confidence.confirmed',
  likely: 'intel.confidence.likely',
  unknown: 'intel.confidence.unknown',
};

function stateTone(state: string): string {
  return state === 'open' ? 'var(--ok)' : state === 'tripped' ? 'var(--bad)' : 'var(--muted)';
}

function diagTone(status: string): string {
  if (status === 'ok') return 'var(--ok)';
  if (status === 'warn') return 'var(--bad)';
  return 'var(--muted)';
}

function purposeTone(p: TrafficPurpose): string {
  if (p === 'core') return 'var(--ok)';
  if (p === 'telemetry' || p === 'errorReporting') return 'var(--warn, var(--bad))';
  if (p === 'unknown') return 'var(--bad)';
  return 'var(--muted)';
}

const KB = 1024;
function fmtBytes(n: number): string {
  if (!n) return '0 B';
  if (n >= KB * KB * KB) return `${(n / (KB * KB * KB)).toFixed(1)} GB`;
  if (n >= KB * KB) return `${(n / (KB * KB)).toFixed(1)} MB`;
  if (n >= KB) return `${Math.round(n / KB)} KB`;
  return `${n} B`;
}

function basisKey(code: string): DictKey {
  const key = `intel.basis.${code}` as DictKey;
  return key;
}

function CageIntel({
  cageId,
  report,
  loading,
  onRefresh,
  onAck,
  onClear,
}: {
  cageId: string;
  report: CageTelemetryReport | undefined;
  loading: boolean;
  onRefresh: () => void;
  onAck: (host: string) => void;
  onClear: () => void;
}) {
  const { tr, toast } = useApp();
  const [tab, setTab] = useState<'diagnostics' | 'hosts' | 'privacy'>('diagnostics');
  const [filter, setFilter] = useState<HostFilter>('all');

  const hosts = useMemo(() => {
    const all = report?.hosts ?? [];
    if (filter === 'all') return all;
    if (filter === 'telemetry') {
      return all.filter(h => h.intel.purpose === 'telemetry' || h.intel.purpose === 'errorReporting');
    }
    return all.filter(h => h.intel.purpose === filter);
  }, [report, filter]);

  const copyReport = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(report.redactedReport, null, 2));
      toast({ title: tr('cages.intelReportCopied'), description: tr('cages.intelReportHint'), tone: 'ok' });
    } catch {
      toast({ title: tr('cages.intelLoadFailed'), tone: 'bad' });
    }
  };

  if (loading && !report) {
    return (
      <div className="mt-3 border-t border-[var(--line)] pt-3 text-[length:var(--fs-caption)] text-[var(--muted)]">
        {tr('common.loading')}
      </div>
    );
  }
  if (!report) return (
    <div role="alert" className="flex items-center justify-between gap-2">
      {tr('cages.intelLoadFailed')}
      <GlassBtn size="xs" onClick={onRefresh}>{tr('common.retry')}</GlassBtn>
    </div>
  );

  const s = report.summary;
  const telemetryCount = s.telemetry + s.errorReporting;
  const active = tab === 'privacy' && !report.privacyGuide.length ? 'diagnostics' : tab;

  return (
    <div className="flex flex-col gap-3" data-testid={`cage-intel-${cageId}`}>
      <Tabs label={tr('cages.intelToggle')} value={active} onChange={setTab} items={[
        { value: 'diagnostics', label: tr('cages.tabDiagnostics') },
        { value: 'hosts', label: tr('cages.tabHosts') },
        ...(report.privacyGuide.length ? [{ value: 'privacy' as const, label: tr('cages.tabPrivacy') }] : []),
      ]} />
      <div className="flex flex-wrap items-center gap-2">
        <GlassBtn size="xs" disabled={loading} onClick={onRefresh}>{tr('cages.intelRefresh')}</GlassBtn>
        <GlassBtn size="xs" onClick={() => void copyReport()}>{tr('cages.intelCopyReport')}</GlassBtn>
        {s.total > 0 && (
          <GlassBtn size="xs" disabled={loading} variant="clear" onClick={onClear}>{tr('cages.intelClear')}</GlassBtn>
        )}
      </div>
      {active === 'diagnostics' && (
        <div className="flex flex-col gap-2">
          <span className="row-label">{tr('cages.diagTitle')}</span>
          <div className="flex flex-col gap-1.5 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] p-2.5">
            {report.diagnostics.map(d => (
              <div key={d.check} className="cage-check grid items-baseline gap-2 text-[length:var(--fs-caption)]">
                <span className="truncate font-medium text-[var(--text)]">
                  {tr(DIAG_CHECK_KEYS[d.check] ?? 'cages.diag.check.exitPin')}
                </span>
                <span className="tag shrink-0" style={{ color: diagTone(d.status) }}>
                  {tr(DIAG_STATUS_KEYS[d.status] ?? 'cages.diag.status.unverified')}
                </span>
                <span className="min-w-0 leading-relaxed text-[var(--muted)]">
                  {tr(d.detailCode as DictKey, d.params)}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
      {active === 'hosts' && (
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('cages.hostsTitle')}</span>
            <div className="flex flex-wrap items-center gap-1">
              {([
                ['all', tr('cages.filter.all', { n: s.total })],
                ['core', tr('cages.filter.core', { n: s.core })],
                ['telemetry', tr('cages.filter.telemetry', { n: telemetryCount })],
                ['infrastructure', tr('cages.filter.infrastructure', { n: s.infrastructure })],
                ['unknown', tr('cages.filter.unknown', { n: s.unknown })],
              ] as const).map(([key, label]) => (
                <GlassBtn
                  key={key}
                  size="xs"
                  variant={filter === key ? 'accent' : 'clear'}
                  aria-pressed={filter === key}
                  onClick={() => setFilter(key)}
                >
                  {label}
                </GlassBtn>
              ))}
            </div>
          </div>

          {s.total === 0 ? (
            <p className="rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5 text-[length:var(--fs-caption)] text-[var(--muted)]">
              {tr('cages.hostsEmpty')}
            </p>
          ) : hosts.length === 0 ? (
            <p className="rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5 text-[length:var(--fs-caption)] text-[var(--muted)]">
              {tr('cages.hostsEmptyFiltered')}
            </p>
          ) : (
            <div className="scroll-thin flex max-h-[42vh] flex-col divide-y divide-[var(--line)] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
              {hosts.map(h => {
                const isUnackedUnknown = h.intel.purpose === 'unknown' && !h.acknowledged;
                return (
                  <div key={h.host} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="mono truncate text-[length:var(--fs-caption)] font-medium text-[var(--text)]" title={h.host}>
                          {h.host}
                        </span>
                        <span className="tag" style={{ color: purposeTone(h.intel.purpose) }}>
                          {tr(PURPOSE_KEYS[h.intel.purpose])}
                        </span>
                        <span className="tag text-[var(--muted)]">
                          {tr(CONFIDENCE_KEYS[h.intel.confidence])}
                        </span>
                        {h.intel.mixedUse && <span className="tag text-[var(--muted)]">{tr('intel.mixedUse')}</span>}
                        {h.intel.vendor && <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{h.intel.vendor}</span>}
                      </div>
                      <p className="mt-0.5 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">
                        {tr(basisKey(h.intel.basisCode))}
                        {h.processes.length > 0 ? ` · ${h.processes.join(', ')}` : ''}
                        {` · ${tr('cages.hits', { n: h.hits })} · ↑ ${fmtBytes(h.upload)} ↓ ${fmtBytes(h.download)}`}
                      </p>
                    </div>
                    {isUnackedUnknown ? (
                      <GlassBtn size="xs" onClick={() => onAck(h.host)}>{tr('cages.ackBtn')}</GlassBtn>
                    ) : h.intel.purpose === 'unknown' && h.acknowledged ? (
                      <span className="tag text-[var(--muted)]">{tr('cages.acked')}</span>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
      {active === 'privacy' && (
        <div className="flex flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('cages.privacyTitle')}</span>
          <div className="scroll-thin flex max-h-[42vh] flex-col divide-y divide-[var(--line)] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
            {report.privacyGuide.map(item => (
              <div key={item.id} className="flex flex-col gap-1 py-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mono text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{item.setting}</span>
                  <span className="tag" style={{ color: purposeTone(item.purpose) }}>
                    {tr(PURPOSE_KEYS[item.purpose])}
                  </span>
                </div>
                <p className="text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">
                  {tr(item.descCode as DictKey)} {tr('cages.privacyImpact', { impact: tr(item.impactCode as DictKey) })}
                </p>
                {item.envSnippet && (
                  <Copyable
                    text={item.envSnippet}
                    label={item.setting}
                    className="mono block min-w-0 break-all text-[length:var(--fs-caption)] text-[var(--muted)]"
                  >
                    {item.envSnippet}
                  </Copyable>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function Cages() {
  const { raw, tr, toast, askConfirm } = useApp();
  const savedCages = raw?.settings.cages;
  const cages: Cage[] = useMemo(() => savedCages ?? [], [savedCages]);
  const runtime: UiCage[] = raw?.cages ?? [];
  const nodes = (raw?.nodes ?? []).filter(n => !n.optimizedIndex && !n.skipped);
  const ispOn = raw?.isp.enabled ?? false;
  const connected = raw?.conn === 'on' || raw?.conn === 'down';
  const canEgress = ispOn || nodes.length > 0;
  const [preset, setPreset] = useState<string>('claude');
  const [cli, setCli] = useState('claude');
  const [busy, setBusy] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [saving, setSaving] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [openIntel, setOpenIntel] = useState(false);
  const [reports, setReports] = useState<Record<string, CageTelemetryReport>>({});
  const [intelBusy, setIntelBusy] = useState<Record<string, boolean>>({});

  const usedIds = useMemo(() => new Set(cages.map(c => c.id)), [cages]);
  const nextId = useMemo(() => {
    const base = preset === 'custom' ? 'cage' : preset;
    if (!usedIds.has(base)) return base;
    for (let i = 2; i <= MAX_CAGES; i++) {
      const id = `${base}-${i}`;
      if (!usedIds.has(id)) return id;
    }
    return '';
  }, [preset, usedIds]);

  const loadTelemetry = useCallback(async (id: string) => {
    setIntelBusy(prev => ({ ...prev, [id]: true }));
    try {
      const r = await api.getCageTelemetry(id);
      setReports(prev => ({ ...prev, [id]: r }));
    } catch (e) {
      toast({ title: tr('cages.intelLoadFailed'), description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
    } finally {
      setIntelBusy(prev => ({ ...prev, [id]: false }));
    }
  }, [toast, tr]);

  const ackHost = async (id: string, host: string) => {
    try {
      await api.ackCageHost(id, host);
      await loadTelemetry(id);
    } catch (e) {
      toast({ title: tr('cages.intelLoadFailed'), description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
    }
  };

  const clearTelemetry = async (id: string) => {
    try {
      await api.clearCageTelemetry(id);
      await loadTelemetry(id);
    } catch (e) {
      toast({ title: tr('cages.intelLoadFailed'), description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
    }
  };

  const save = async (next: Cage[]) => {
    if (saving) return false;
    setSaving(true);
    try {
      await api.setSettings({ cages: next });
      return true;
    } catch (e) {
      toast({ title: tr('cages.saveFailed'), description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
      return false;
    } finally {
      setSaving(false);
    }
  };

  const add = async () => {
    if (!nextId || !canEgress || cages.length >= MAX_CAGES) return;
    if (await save([...cages, {
      id: nextId, preset, enabled: true, egress: ispOn ? 'ispExit' : { node: nodes[0]?.name ?? '' },
      pinnedIp: null, processBound: true,
    }])) setAdding(false);
  };

  const remove = async (id: string) => {
    if (!(await askConfirm(tr('cages.removeConfirm', { id }), tr('cages.remove'), { danger: true }))) return;
    if (await save(cages.filter(c => c.id !== id))) {
      setSelected(null);
      setReports(prev => { const next = { ...prev }; delete next[id]; return next; });
    }
  };

  const launch = async (id: string, browser: 'chrome' | 'edge', url?: string) => {
    setBusy(id);
    try {
      const done = await api.launchCaged(id, { kind: 'browser', browser, ...(url ? { url } : {}) });
      toast({ title: tr('cages.launched'), description: `${done.program} · 127.0.0.1:${done.port}`, tone: 'ok' });
    } catch (e) {
      toast({ title: tr('cages.launchFailed'), description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
    } finally {
      setBusy(null);
    }
  };

  const reasonText = (rt: UiCage | undefined) => {
    const key = rt?.reasonCode ? REASON_KEYS[rt.reasonCode] : undefined;
    return key ? tr(key, { pinned: rt?.pinnedIp ?? '—', ip: rt?.exitIp ?? '—' }) : undefined;
  };

  /** 命令行应用由用户自己粘贴执行：这里只生成代理环境变量命令，不替用户启动任何程序。 */
  const cliCommands = (port: number | null | undefined) => {
    const proxy = `http://127.0.0.1:${port ?? '—'}`;
    const program = cli.trim() || 'claude';
    return {
      ps: `$env:HTTP_PROXY='${proxy}'; $env:HTTPS_PROXY='${proxy}'; $env:NO_PROXY='localhost,127.0.0.1,::1'; Remove-Item Env:ALL_PROXY -ErrorAction SilentlyContinue; ${program}`,
      cmd: `set HTTP_PROXY=${proxy}&& set HTTPS_PROXY=${proxy}&& set NO_PROXY=localhost,127.0.0.1,::1&& set ALL_PROXY=&& ${program}`,
    };
  };

  return (
    <>
      <Panel title={tr('cages.title')} right={
        <GlassBtn size="sm" variant="accent" data-testid="cage-add" aria-haspopup="dialog"
          disabled={cages.length >= MAX_CAGES} onClick={() => setAdding(true)}>
          {tr('cages.add')}
        </GlassBtn>
      }>
        <p className="row-hint pb-2">{tr('cages.intro')}</p>
        {cages.length >= MAX_CAGES && <p className="row-hint">{tr('cages.limit', { count: MAX_CAGES })}</p>}
        <Entry panel="scope" title={tr('cages.scope')} testid="cage-scope">
          <ul className="row-hint list-disc space-y-2 pl-4">
            <li>{tr('cages.honestPort')}</li>
            <li>{tr('cages.honestWsl')}</li>
            <li>{tr('cages.honestNoLoopback')}</li>
          </ul>
        </Entry>
      </Panel>

      {adding && (
        <Dialog title={tr('cages.addTitle')} testid="cage-add-dialog" onClose={() => { if (!saving) setAdding(false); }}
          footer={<GlassBtn variant="accent" disabled={!nextId || !canEgress || saving} onClick={() => void add()} data-testid="cage-create">
            {tr('cages.add')}
          </GlassBtn>}>
          <div className="flex flex-wrap items-center gap-2">
            {PRESETS.map(p => (
              <GlassBtn key={p} size="xs" disabled={saving} variant={preset === p ? 'accent' : 'clear'}
                aria-pressed={preset === p} onClick={() => setPreset(p)}>{p === 'custom' ? tr('cages.custom') : p}</GlassBtn>
            ))}
          </div>
          <p className="row-hint mt-3">{tr('cages.idHint', { id: nextId || '—' })}</p>
          {!canEgress && <p className="mt-1 text-[length:var(--fs-caption)] text-[var(--bad)]">{tr('cages.noEgressHint')}</p>}
        </Dialog>
      )}

      {cages.length === 0 ? (
        <Panel title={tr('cages.emptyTitle')}>
          <p className="row-hint">{tr('cages.emptyHint')}</p>
        </Panel>
      ) : (
        <Panel>
          <div className="scroll-thin max-h-64 overflow-y-auto" data-testid="cage-list">
            {cages.map(cage => {
              const rt = runtime.find(r => r.id === cage.id);
              const state = rt?.state ?? 'blocked';
              const observed = rt?.observedHosts ?? 0;
              const unknownCount = rt?.unknownHosts ?? 0;
              return (
                <NavigationRow key={cage.id} testid="cage-manage" title={cage.id} onOpen={() => {
                  setOpenIntel(false);
                  setSelected(cage.id);
                }} hint={
                  <span className="flex flex-wrap gap-x-2">
                    {cage.preset && <span>{cage.preset === 'custom' ? tr('cages.custom') : cage.preset}</span>}
                    {observed > 0 && <span>{tr('cages.intelBadge', { total: observed })}</span>}
                    {unknownCount > 0 && <span className="text-[var(--bad)]">{tr('cages.intelUnknownBadge', { n: unknownCount })}</span>}
                    {cage.enabled && rt?.reasonCode && (state === 'tripped' || state === 'unavailable') && (
                      <span className="basis-full text-[var(--bad)]">{reasonText(rt)}</span>
                    )}
                  </span>
                } value={
                  <span style={{ color: cage.enabled ? stateTone(state) : 'var(--muted)' }}>
                    {cage.enabled ? tr(STATE_KEYS[state] ?? 'cages.state.blocked') : tr('common.disabled')}
                  </span>
                } />
              );
            })}
          </div>
        </Panel>
      )}

      {cages.filter(c => c.id === selected).map(cage => {
        const rt = runtime.find(r => r.id === cage.id);
        const state = rt?.state ?? 'blocked';
        const url = PRESET_URL[cage.preset ?? ''];
        const cmds = cliCommands(rt?.port);
        return (
          <DetailPage key={cage.id} title={`${tr('cages.manage')} · ${cage.id}`} testid="cage-page"
            onBack={() => setSelected(null)}>
            <Panel>
              <div className="flex flex-wrap justify-end gap-2 pb-2">
                <GlassBtn size="xs" disabled={saving} data-testid="cage-toggle"
                  onClick={() => void save(cages.map(c => c.id === cage.id ? { ...c, enabled: !c.enabled } : c))}>
                  {cage.enabled ? tr('cages.disable') : tr('cages.enable')}
                </GlassBtn>
                <GlassBtn size="xs" disabled={saving} variant="danger" data-testid="cage-remove" onClick={() => void remove(cage.id)}>
                  {tr('cages.remove')}
                </GlassBtn>
              </div>
              <Row label={tr('cages.state')} hint={reasonText(rt)}>
                <span style={{ color: stateTone(state) }}>{tr(STATE_KEYS[state] ?? 'cages.state.blocked')}</span>
              </Row>
              <Row label={tr('cages.port')} hint={tr('cages.portHint')}>
                <span className="tnum">{rt?.port ?? '—'}</span>
              </Row>
              <Row label={tr('cages.pinned')} hint={tr('cages.pinnedHint')}>
                <span className="tnum">{rt?.pinnedIp ?? cage.pinnedIp ?? tr('cages.notPinned')}</span>
                {cage.pinnedIp && (
                  <GlassBtn size="xs" disabled={saving} onClick={() => save(cages.map(c => c.id === cage.id ? { ...c, pinnedIp: null } : c))}>
                    {tr('cages.repin')}
                  </GlassBtn>
                )}
              </Row>
              <Row label={tr('cages.egress')}>
                <select aria-label={tr('cages.egress')} disabled={saving}
                  className="fld h-[34px] bg-[var(--surface)] px-2 text-[length:var(--fs-body)] text-[var(--text)]"
                  value={egressLabel(cage.egress)}
                  onChange={e => {
                    const v = e.target.value;
                    save(cages.map(c => c.id === cage.id ? { ...c, egress: v === 'ispExit' ? 'ispExit' : { node: v }, pinnedIp: null } : c));
                  }}
                >
                  <option value="ispExit" disabled={!ispOn}>{tr('cages.egressIsp')}</option>
                  {nodes.map(n => <option key={n.id} value={n.name}>{n.name}</option>)}
                </select>
              </Row>
              <Row label={tr('cages.bound')} hint={tr('cages.boundHint')}>
                <StyleSwitch disabled={saving}
                  checked={cage.processBound}
                  onChange={v => save(cages.map(c => c.id === cage.id ? { ...c, processBound: v } : c))}
                  label={tr('cages.bound')}
                />
              </Row>
              <Row label={tr('cages.launch')} hint={connected ? tr('cages.launchHint') : tr('cages.notConnected')}>
                <div className="flex flex-wrap items-center gap-2">
                  <GlassBtn size="xs" disabled={busy === cage.id || !cage.enabled || !connected} onClick={() => launch(cage.id, 'chrome', url)}>Chrome</GlassBtn>
                  <GlassBtn size="xs" disabled={busy === cage.id || !cage.enabled || !connected} onClick={() => launch(cage.id, 'edge', url)}>Edge</GlassBtn>
                </div>
              </Row>
              <DetailRow title={tr('cages.cli')} testid="cage-cli">
                <Panel>
                  <Row label={tr('cages.cli')} hint={tr('cages.cliHint')} />
                  {cage.processBound ? (
                    <p className="min-w-0 text-[length:var(--fs-caption)] leading-relaxed text-[var(--bad)]">{tr('cages.cliBound')}</p>
                  ) : (
                    <div className="flex min-w-0 flex-col gap-2">
                      <input
                        className="fld h-[34px] w-[140px] bg-[var(--surface)] px-2 text-[length:var(--fs-body)] text-[var(--text)]"
                        value={cli}
                        onChange={e => setCli(e.target.value)}
                        aria-label={tr('cages.cliLabel')}
                      />
                      <Copyable text={cmds.ps} label={tr('cages.cliPowerShell')} className="mono block min-w-0 break-all text-[length:var(--fs-caption)] text-[var(--muted)]">{cmds.ps}</Copyable>
                      <Copyable text={cmds.cmd} label={tr('cages.cliCmd')} className="mono block min-w-0 break-all text-[length:var(--fs-caption)] text-[var(--muted)]">{cmds.cmd}</Copyable>
                    </div>
                  )}
                </Panel>
              </DetailRow>
              <NavigationRow title={tr('cages.intelToggle')} testid="cage-intel-open" onOpen={() => {
                setOpenIntel(true);
                void loadTelemetry(cage.id);
              }} />
              {openIntel && (
                <DetailPage title={tr('cages.intelToggle')} testid="cage-intel-page" onBack={() => setOpenIntel(false)}>
                  <CageIntel
                    cageId={cage.id}
                    report={reports[cage.id]}
                    loading={!!intelBusy[cage.id]}
                    onRefresh={() => void loadTelemetry(cage.id)}
                    onAck={host => void ackHost(cage.id, host)}
                    onClear={() => void clearTelemetry(cage.id)}
                  />
                </DetailPage>
              )}
            </Panel>
          </DetailPage>
        );
      })}
    </>
  );
}
