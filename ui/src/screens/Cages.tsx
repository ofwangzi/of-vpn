import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  api,
  type Cage,
  type CageTelemetryReport,
  type TrafficConfidence,
  type TrafficPurpose,
  type UiCage,
} from '../backend';
import type { DictKey } from '../i18n';
import { useViewport } from '../hooks/useViewportTier';
import { useApp } from '../store';
import { Copyable, StyleSwitch } from '../ui/fluent';
import { GlassBtn } from '../ui/gl/NativeGlass';
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger, Section } from '../ui/kit';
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

function CageIntelDrawer({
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
  const mini = useViewport().tier === 'mini';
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
  if (!report) return null;

  const s = report.summary;
  const telemetryCount = s.telemetry + s.errorReporting;

  return (
    <div className="mt-3 flex flex-col gap-3 border-t border-[var(--line)] pt-3" data-testid={`cage-intel-${cageId}`}>
      {/* 1. 诚实保护诊断 */}
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('cages.diagTitle')}</span>
          <div className="flex flex-wrap items-center gap-1.5">
            <GlassBtn size="xs" disabled={loading} onClick={onRefresh}>{tr('cages.intelRefresh')}</GlassBtn>
            <GlassBtn size="xs" onClick={() => void copyReport()}>{tr('cages.intelCopyReport')}</GlassBtn>
            {s.total > 0 && (
              <GlassBtn size="xs" variant="clear" onClick={onClear}>{tr('cages.intelClear')}</GlassBtn>
            )}
          </div>
        </div>
        <div className="flex flex-col gap-1.5 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] p-2.5">
          {report.diagnostics.map(d => (
            <div key={d.check} className={`grid items-baseline gap-2 text-[length:var(--fs-caption)] ${mini ? 'grid-cols-[minmax(0,1fr)_auto]' : 'grid-cols-[minmax(0,140px)_auto_minmax(0,1fr)]'}`}>
              <span className="break-words font-medium text-[var(--text)]">
                {tr(DIAG_CHECK_KEYS[d.check] ?? 'cages.diag.check.exitPin')}
              </span>
              <span className="tag shrink-0" style={{ color: diagTone(d.status) }}>
                {tr(DIAG_STATUS_KEYS[d.status] ?? 'cages.diag.status.unverified')}
              </span>
              <span className={`min-w-0 break-words leading-relaxed text-[var(--muted)] ${mini ? 'col-span-full' : ''}`}>
                {tr(d.detailCode as DictKey, d.params)}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* 2. 本次会话连接观察与未知连接发现 */}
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
          <div className="flex flex-col divide-y divide-[var(--line)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
            {hosts.map(h => {
              const isUnackedUnknown = h.intel.purpose === 'unknown' && !h.acknowledged;
              return (
                <div key={h.host} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="mono min-w-0 break-all text-[length:var(--fs-caption)] font-medium text-[var(--text)]" title={h.host}>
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

      {/* 3. 官方隐私与遥测参考（只读） */}
      {report.privacyGuide.length > 0 && (
        <div className="flex flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('cages.privacyTitle')}</span>
          <div className="flex flex-col divide-y divide-[var(--line)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
            {report.privacyGuide.map(item => (
              <div key={item.id} className="flex flex-col gap-1 py-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mono min-w-0 break-all text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{item.setting}</span>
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

function CagesSection({ children }: { children: ReactNode }) {
  const { tr, cagesRequest } = useApp();
  const section = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (cagesRequest) section.current?.scrollIntoView({ block: 'start' });
  }, [cagesRequest]);

  return (
    // Match the desktop content inset so the native title-bar drag region clears the trigger.
    <div ref={section} className="scroll-mt-[46px]">
      <Accordion key={cagesRequest} defaultExpandedKeys={cagesRequest ? ['cages'] : []}>
        <AccordionItem id="cages" className="flex flex-col gap-4">
          <Panel>
            <h2 className="section-title">
              <AccordionTrigger className="min-h-[30px]">{tr('cages.title')}</AccordionTrigger>
            </h2>
            <AccordionContent className="pt-[var(--sp-2)]">
              <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('cages.intro')}</p>
              <ul className="mt-2 list-disc space-y-1 pl-4 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                <li>{tr('cages.honestPort')}</li>
                <li>{tr('cages.honestWsl')}</li>
                <li>{tr('cages.honestNoLoopback')}</li>
              </ul>
            </AccordionContent>
          </Panel>
          <AccordionContent className="flex flex-col gap-4">{children}</AccordionContent>
        </AccordionItem>
      </Accordion>
    </div>
  );
}

export default function Cages() {
  const { raw, tr, toast } = useApp();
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
  const [openIntel, setOpenIntel] = useState<Record<string, boolean>>({});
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

  const toggleIntel = (id: string) => {
    const next = !openIntel[id];
    setOpenIntel(prev => ({ ...prev, [id]: next }));
    if (next) void loadTelemetry(id);
  };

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

  const save = async (next: Cage[], why: string) => {
    try {
      await api.setSettings({ cages: next });
    } catch (e) {
      toast({ title: why, description: (e as { msg?: string })?.msg ?? String(e), tone: 'bad' });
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
    <CagesSection>
      <Panel title={tr('cages.addTitle')} right={
        <GlassBtn size="xs" disabled={!nextId || !canEgress || cages.length >= MAX_CAGES} onClick={() => save(
          [...cages, { id: nextId, preset, enabled: true, egress: ispOn ? 'ispExit' : { node: nodes[0]?.name ?? '' }, pinnedIp: null, processBound: true }],
          tr('cages.saveFailed'),
        )}>{tr('cages.add')}</GlassBtn>
      }>
        <div className="flex flex-wrap items-center gap-2">
          {PRESETS.map(p => (
            <GlassBtn key={p} size="xs" variant={preset === p ? 'accent' : 'clear'} aria-pressed={preset === p} onClick={() => setPreset(p)}>{p}</GlassBtn>
          ))}
        </div>
        <p className="mt-2 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.idHint', { id: nextId || '—' })}</p>
        {!canEgress && <p className="mt-1 text-[length:var(--fs-caption)] text-[var(--bad)]">{tr('cages.noEgressHint')}</p>}
      </Panel>

      {cages.length === 0 && (
        <Panel title={tr('cages.emptyTitle')}>
          <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.emptyHint')}</p>
        </Panel>
      )}

      {cages.map(cage => {
        const rt = runtime.find(r => r.id === cage.id);
        const state = rt?.state ?? 'blocked';
        const url = PRESET_URL[cage.preset ?? ''];
        const cmds = cliCommands(rt?.port);
        const observed = rt?.observedHosts ?? 0;
        const unknownCount = rt?.unknownHosts ?? 0;
        const expanded = !!openIntel[cage.id];
        return (
          <Section key={cage.id} bodyClassName="@container" title={`${cage.id}${cage.preset ? ` · ${cage.preset}` : ''}`} actions={
            <div className="flex flex-wrap items-center gap-1.5">
              {observed > 0 && (
                <span className="tag text-[var(--muted)]">{tr('cages.intelBadge', { total: observed })}</span>
              )}
              {unknownCount > 0 && (
                <span className="tag text-[var(--bad)]">{tr('cages.intelUnknownBadge', { n: unknownCount })}</span>
              )}
              <GlassBtn size="xs" variant={expanded ? 'accent' : 'clear'} onClick={() => toggleIntel(cage.id)}>
                {expanded ? tr('cages.intelHide') : tr('cages.intelToggle')}
              </GlassBtn>
              <GlassBtn size="xs" onClick={() => save(cages.map(c => c.id === cage.id ? { ...c, enabled: !c.enabled } : c), tr('cages.saveFailed'))}>
                {cage.enabled ? tr('cages.disable') : tr('cages.enable')}
              </GlassBtn>
              <GlassBtn size="xs" variant="danger" onClick={() => save(cages.filter(c => c.id !== cage.id), tr('cages.saveFailed'))}>
                {tr('cages.remove')}
              </GlassBtn>
            </div>
          }>
            <Row label={tr('cages.state')} hint={reasonText(rt)}>
              <span style={{ color: stateTone(state) }}>{tr(STATE_KEYS[state] ?? 'cages.state.blocked')}</span>
            </Row>
            <Row label={tr('cages.port')} hint={tr('cages.portHint')}>
              <span className="tnum">{rt?.port ?? '—'}</span>
            </Row>
            <Row label={tr('cages.pinned')} hint={tr('cages.pinnedHint')}>
              <span className="tnum">{rt?.pinnedIp ?? cage.pinnedIp ?? tr('cages.notPinned')}</span>
              {cage.pinnedIp && (
                <GlassBtn size="xs" onClick={() => save(cages.map(c => c.id === cage.id ? { ...c, pinnedIp: null } : c), tr('cages.saveFailed'))}>
                  {tr('cages.repin')}
                </GlassBtn>
              )}
            </Row>
            <Row label={tr('cages.egress')}>
              <select
                className="fld h-[34px] max-w-[min(100cqw,22rem)] bg-[var(--surface)] px-2 text-[length:var(--fs-body)] text-[var(--text)]"
                aria-label={tr('cages.egress')}
                title={cage.egress === 'ispExit' ? tr('cages.egressIsp') : cage.egress.node}
                value={egressLabel(cage.egress)}
                onChange={e => {
                  const v = e.target.value;
                  save(cages.map(c => c.id === cage.id ? { ...c, egress: v === 'ispExit' ? 'ispExit' : { node: v }, pinnedIp: null } : c), tr('cages.saveFailed'));
                }}
              >
                <option value="ispExit" disabled={!ispOn}>{tr('cages.egressIsp')}</option>
                {nodes.map(n => <option key={n.id} value={n.name}>{n.name}</option>)}
              </select>
            </Row>
            <Row label={tr('cages.bound')} hint={tr('cages.boundHint')}>
              <StyleSwitch
                checked={cage.processBound}
                onChange={v => save(cages.map(c => c.id === cage.id ? { ...c, processBound: v } : c), tr('cages.saveFailed'))}
                label={tr('cages.bound')}
              />
            </Row>
            <Row label={tr('cages.launch')} hint={connected ? tr('cages.launchHint') : tr('cages.notConnected')}>
              <div className="flex flex-wrap items-center gap-2">
                <GlassBtn size="xs" disabled={busy === cage.id || !cage.enabled || !connected} onClick={() => launch(cage.id, 'chrome', url)}>Chrome</GlassBtn>
                <GlassBtn size="xs" disabled={busy === cage.id || !cage.enabled || !connected} onClick={() => launch(cage.id, 'edge', url)}>Edge</GlassBtn>
              </div>
            </Row>
            {/* Row's trailing slot is for compact controls. Long instructions need the full panel width. */}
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
            {expanded && (
              <CageIntelDrawer
                cageId={cage.id}
                report={reports[cage.id]}
                loading={!!intelBusy[cage.id]}
                onRefresh={() => void loadTelemetry(cage.id)}
                onAck={host => void ackHost(cage.id, host)}
                onClear={() => void clearTelemetry(cage.id)}
              />
            )}
          </Section>
        );
      })}
    </CagesSection>
  );
}
