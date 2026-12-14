import { useCallback, useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  api,
  type Cage,
  type CageMode,
  type CageTelemetryReport,
  type DetectedDesktopApp,
  type EnvCheckReport,
  type TrafficConfidence,
  type TrafficPurpose,
  type UiCage,
  type UiNode,
  type UiSource,
} from '../backend';
import { userMsg } from '../copy';
import { cageOverview, cageState, mainCheckAvailable } from './connectionEvidence';
import type { DictKey } from '../i18n';
import { cageRunnerCommand, isValidCageId } from './cageCommands';
import { observedApps, sampleDesktopRoutes, type RouteDetail } from './desktopObservation';
import { useApp } from '../store';
import { Copyable, StyleSwitch } from '../ui/fluent';
import { GlassBtn } from '../ui/gl/NativeGlass';
import { Dialog, Metric, PageHeader, SegmentedControl, Tabs } from '../ui/kit';

function msColorOf(ms: number | null): string {
  if (ms == null) return 'var(--muted)';
  if (ms < 100) return 'var(--ok)';
  if (ms < 200) return 'var(--warn)';
  return 'var(--bad)';
}

const PRESETS = ['claude', 'openai', 'gemini', 'cursor', 'grok', 'custom'] as const;
const MAX_CAGES = 8;
const CAGE_META_STORAGE_KEY = 'ofvpn.cageMeta.v1';

/** 预设友好名称（自定义走 i18n）。 */
const PRESET_LABEL: Record<string, string> = {
  claude: 'Claude',
  openai: 'OpenAI',
  gemini: 'Gemini',
  cursor: 'Cursor',
  grok: 'Grok',
};
const PRESET_CLI: Record<string, string> = {
  claude: 'claude',
  openai: 'codex',
  gemini: 'gemini',
  cursor: 'cursor',
  grok: 'grok',
};
/** 预设对应的首页：custom 可由用户在前端自定义网址，留空则打开隔离空白窗口。 */
const PRESET_URL: Record<string, string> = {
  claude: 'https://claude.ai',
  openai: 'https://chatgpt.com',
  gemini: 'https://gemini.google.com',
  cursor: 'https://www.cursor.com',
  grok: 'https://grok.com',
};

type Egress = Cage['egress'];
type HostFilter = 'all' | 'core' | 'telemetry' | 'infrastructure' | 'unknown';
type IntelTab = 'diag' | 'hosts' | 'privacy';

interface CageLocalMeta {
  url?: string;
}

const loadLocalMeta = (): Record<string, CageLocalMeta> => {
  try {
    const raw = localStorage.getItem(CAGE_META_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, CageLocalMeta>) : {};
  } catch {
    return {};
  }
};

const saveLocalMeta = (meta: Record<string, CageLocalMeta>) => {
  try {
    localStorage.setItem(CAGE_META_STORAGE_KEY, JSON.stringify(meta));
  } catch {
    /* private mode */
  }
};

const isValidHttpUrl = (raw: string): boolean => {
  if (!raw.trim()) return true;
  try {
    const u = new URL(raw.trim());
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
};

const urlHostOf = (raw?: string): string => {
  if (!raw) return '';
  try {
    return new URL(raw).host;
  } catch {
    return raw;
  }
};

const egressKey = (e: Egress) => (e === 'ispExit' ? 'ispExit' : e.node);

const STATE_KEYS: Record<string, DictKey> = {
  disabled: 'cages.stateDisabled',
  offline: 'cages.state.offline',
  closing: 'cages.state.closing',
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
  sealUnconfirmed: 'cages.reason.sealUnconfirmed',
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

function stateTone(state: string, enabled: boolean): string {
  if (!enabled) return 'var(--muted)';
  if (state === 'open') return 'var(--ok)';
  if (state === 'tripped' || state === 'unavailable') return 'var(--bad)';
  return 'var(--warn)';
}

function stateBadgeBg(state: string, enabled: boolean): string {
  if (!enabled) return 'var(--sel)';
  if (state === 'open') return 'var(--ok-bg)';
  if (state === 'tripped' || state === 'unavailable') return 'var(--bad-bg)';
  return 'var(--warn-bg)';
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
  return `intel.basis.${code}` as DictKey;
}

function envTone(status: string): string {
  if (status === 'good' || status === 'ok') return 'var(--ok)';
  if (status === 'risk' || status === 'bad' || status === 'blocked') return 'var(--bad)';
  if (status === 'warn' || status === 'challenge') return 'var(--warn)';
  return 'var(--muted)';
}

const ENV_OVERALL_KEYS: Record<string, DictKey> = {
  good: 'envCheck.overall.good',
  warn: 'envCheck.overall.warn',
  risk: 'envCheck.overall.risk',
};

const ENV_IP_TYPE_KEYS: Record<string, DictKey> = {
  residential: 'envCheck.ipType.residential',
  hosting: 'envCheck.ipType.hosting',
  unknown: 'envCheck.ipType.unknown',
};

const ENV_ITEM_NAME_KEYS: Record<string, DictKey> = {
  regionSupport: 'envCheck.itemName.regionSupport',
  ipPurity: 'envCheck.itemName.ipPurity',
  dnsConsistency: 'envCheck.itemName.dnsConsistency',
  ipv6Guard: 'envCheck.itemName.ipv6Guard',
  envAlignment: 'envCheck.itemName.envAlignment',
  isolationGuard: 'envCheck.itemName.isolationGuard',
};

/** 独立对话窗口：AI 环境与出口纯净度体检（按需实测，不静默上报）。 */
function EnvCheckDialog({
  cages,
  runtime,
  connected,
  initialTarget,
  onClose,
}: {
  cages: Cage[];
  runtime: UiCage[];
  connected: boolean;
  initialTarget: string;
  onClose: () => void;
}) {
  const { tr, raw, appliedMode, proxyDrift } = useApp();
  const [target, setTarget] = useState(initialTarget);
  type Check = { scope: object; running?: boolean; error?: string; report?: EnvCheckReport };
  const [check, setCheck] = useState<Check | null>(null);
  const inFlight = useRef<object | null>(null);
  const enabledCages = cages.filter(c => c.enabled && !(c.processBound && (c.mode ?? 'browser') === 'browser'));
  const activeCage = enabledCages.find(c => 'cage:' + c.id === target);
  const activeTarget = activeCage ? target : 'main';
  const activeRuntime = runtime.find(c => 'cage:' + c.id === activeTarget);
  const state = activeCage ? cageState(activeCage, activeRuntime, connected) : null;
  const canCheck = connected && (activeCage ? state === 'open' : mainCheckAvailable(appliedMode, proxyDrift));
  const scope = JSON.stringify([activeTarget, connected, raw?.since, raw?.active, appliedMode, proxyDrift,
    activeCage, state, activeRuntime?.port, activeRuntime?.exitIp]);

  // A → B → A is a new context, even when the target name matches. Keep the
  // dialog mounted (and focus intact), but never surface a previous response.
  const [context, setContext] = useState({ scope });
  if (context.scope !== scope) setContext({ scope });
  const current = check?.scope === context ? check : null;
  const running = Boolean(current?.running);
  const report = current?.report;
  const error = current?.error;
  const runCheck = async () => {
    if (!canCheck || inFlight.current === context) return;
    inFlight.current = context;
    setCheck({ scope: context, running: true });
    try {
      const r = await api.runEnvCheck(activeTarget);
      if (inFlight.current !== context) return;
      setCheck(r.target === activeTarget ? { scope: context, report: r }
        : { scope: context, error: tr('envCheck.failed') });
    } catch (e) {
      if (inFlight.current === context) setCheck({ scope: context, error: userMsg(e, tr('envCheck.failed')) });
    } finally {
      if (inFlight.current === context) inFlight.current = null;
    }
  };

  return (
    <Dialog
      title={tr('envCheck.title')}
      description={tr('envCheck.desc')}
      width={660}
      onClose={onClose}
      testid="env-check-dialog"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <GlassBtn size="sm" variant="accent" aria-disabled={!canCheck || running} aria-describedby="env-check-status"
            className="aria-disabled:cursor-not-allowed aria-disabled:opacity-60" onClick={() => void runCheck()}>
            {running ? tr('envCheck.running') : tr('envCheck.runBtn')}
          </GlassBtn>
          <GlassBtn size="sm" onClick={onClose}>{tr('common.close')}</GlassBtn>
        </div>
      }
    >
      <div className="flex flex-col gap-3">
        <div role="group" aria-label={tr('envCheck.chooseTarget')} className="flex flex-wrap items-center gap-1.5">
          <GlassBtn size="xs" aria-pressed={activeTarget === 'main'} variant={activeTarget === 'main' ? 'accent' : 'clear'} onClick={() => setTarget('main')}>
            {tr('envCheck.targetMain')}
          </GlassBtn>
          {enabledCages.map(c => (
            <GlassBtn key={c.id} size="xs" aria-pressed={activeTarget === 'cage:' + c.id}
              variant={activeTarget === 'cage:' + c.id ? 'accent' : 'clear'} onClick={() => setTarget('cage:' + c.id)}>
              {c.id}
            </GlassBtn>
          ))}
        </div>
        <p role="status" aria-live="polite" aria-atomic="true" id="env-check-status" data-testid="env-check-status"
          className={error ? 'text-[var(--bad)]' : !canCheck ? 'text-[length:var(--fs-caption)] text-[var(--warn)]' : 'sr-only'}>
          {!connected ? tr('cages.notConnected')
            : !canCheck && !activeCage ? tr('envCheck.mainUnavailable')
            : !canCheck && activeRuntime?.reasonCode === 'drift' ? tr('cages.reason.drift', { pinned: activeRuntime.pinnedIp ?? '—', ip: activeRuntime.exitIp ?? '—' })
            : !canCheck ? tr(STATE_KEYS[state ?? 'blocked'] ?? 'cages.state.unavailable')
            : running ? tr('envCheck.running')
            : error ?? (report ? tr('envCheck.complete', {
              target: activeCage?.id ?? tr('envCheck.targetMain'),
              result: tr(ENV_OVERALL_KEYS[report.overall] ?? 'envCheck.overall.warn'),
            }) : '')}
        </p>
        {canCheck && report && report.target === activeTarget && (
          <div className="flex flex-col gap-3" data-testid="env-check-report">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="tnum text-[length:var(--fs-callout)] font-semibold" style={{ color: envTone(report.overall) }}>
                  {new Date(report.checkedAt * 1000).toLocaleString()}
                </span>
                <span className="tag" style={{ color: envTone(report.overall) }}>
                  {tr(ENV_OVERALL_KEYS[report.overall] ?? 'envCheck.overall.warn')}
                </span>
                {report.exit && (
                  <>
                    <span className="mono text-[length:var(--fs-caption)] text-[var(--text)]">{report.exit.ip}</span>
                    {report.exit.countryCode && (
                      <span className="tag text-[var(--muted)]">
                        {[report.exit.countryCode, report.exit.city].filter(Boolean).join(' · ')}
                      </span>
                    )}
                    <span className="tag text-[var(--muted)]">
                      {tr(ENV_IP_TYPE_KEYS[report.exit.ipType] ?? 'envCheck.ipType.unknown')}
                    </span>
                  </>
                )}
              </div>
              {report.exit?.source && (
                <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">
                  {tr('envCheck.source', { source: report.exit.source })}
                </span>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('envCheck.platformsTitle')}</span>
              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                {report.platforms.map(p => (
                  <div key={p.id} className="flex items-center justify-between gap-2 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-2.5 py-2 text-[length:var(--fs-caption)]">
                    <span className="truncate font-medium text-[var(--text)]">{p.name}</span>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {p.latencyMs != null && <span className="tnum text-[var(--muted)]">{p.latencyMs} ms</span>}
                      <span className="tag" style={{ color: envTone(p.status) }}>
                        {p.httpStatus != null && `HTTP ${p.httpStatus} · `}{tr(p.detailCode as DictKey)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('envCheck.itemsTitle')}</span>
              <div className="flex flex-col divide-y divide-[var(--line)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
                {report.items.map(item => (
                  <div key={item.id} className="grid grid-cols-[minmax(0,128px)_auto_minmax(0,1fr)] items-baseline gap-2.5 py-2 text-[length:var(--fs-caption)]">
                    <span className="truncate font-medium text-[var(--text)]">
                      {tr(ENV_ITEM_NAME_KEYS[item.id] ?? 'envCheck.itemName.regionSupport')}
                    </span>
                    <span className="tag shrink-0" style={{ color: envTone(item.status) }}>
                      {tr(DIAG_STATUS_KEYS[item.status] ?? 'cages.diag.status.unknown')}
                    </span>
                    <span className="min-w-0 leading-relaxed text-[var(--muted)]">
                      {tr(item.detailCode as DictKey, item.params)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </Dialog>
  );
}

/** 可搜索、按来源分组的限高出口线路选择器弹窗，替代超长原生下拉列表。 */
function EgressPickerDialog({
  value,
  ispOn,
  nodes,
  sources,
  showRepinHint = true,
  onSelect,
  onClose,
}: {
  value: Egress;
  ispOn: boolean;
  nodes: UiNode[];
  sources: UiSource[];
  showRepinHint?: boolean;
  onSelect: (next: Egress) => void;
  onClose: () => void;
}) {
  const { tr } = useApp();
  const [query, setQuery] = useState('');
  const searchRef = useRef<HTMLInputElement>(null);
  const currentKey = egressKey(value);

  const sourceNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of sources) map.set(s.id, s.name);
    return map;
  }, [sources]);

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    const bySource = new Map<string, { id: string; title: string; items: UiNode[] }>();
    for (const n of nodes) {
      const srcId = n.sourceId || n.src || 'other';
      const srcTitle = sourceNames.get(srcId) ?? (srcId === 'own' ? tr('subs.tagSelf') : srcId);
      if (q) {
        const hay = `${n.name} ${n.city} ${n.proto} ${n.group} ${srcTitle}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }
      let bucket = bySource.get(srcId);
      if (!bucket) {
        bucket = { id: srcId, title: srcTitle, items: [] };
        bySource.set(srcId, bucket);
      }
      bucket.items.push(n);
    }
    return [...bySource.values()];
  }, [nodes, query, sourceNames, tr]);

  const showIsp = (ispOn || value === 'ispExit') && (!query.trim() || tr('cages.egressIsp').toLowerCase().includes(query.trim().toLowerCase()));
  const totalMatches = groups.reduce((acc, g) => acc + g.items.length, 0) + (showIsp ? 1 : 0);

  return (
    <Dialog
      title={tr('cages.egressPickerTitle')}
      description={showRepinHint ? tr('cages.egressPickerDesc') : undefined}
      width={480}
      initialFocus={searchRef}
      onClose={onClose}
      testid="cage-egress-picker"
      footer={<GlassBtn size="sm" onClick={onClose}>{tr('common.close')}</GlassBtn>}
    >
      <div className="flex flex-col gap-3">
        <input
          ref={searchRef}
          value={query}
          onChange={e => setQuery(e.target.value)}
          placeholder={tr('cages.egressSearchPlaceholder')}
          aria-label={tr('cages.egressSearchPlaceholder')}
          className="fld h-[34px] w-full px-3 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
        />

        <div className="scroll-thin flex max-h-[340px] flex-col gap-3 overflow-y-auto pr-0.5">
          {showIsp && (
            <div className="flex flex-col gap-1">
              <button
                type="button"
                aria-pressed={currentKey === 'ispExit'}
                onClick={() => { onSelect('ispExit'); onClose(); }}
                className={`flex w-full cursor-pointer items-center justify-between gap-3 rounded-[var(--r-ctrl)] border px-3 py-2 text-left transition-colors ${
                  currentKey === 'ispExit'
                    ? 'border-[var(--accent)] bg-[var(--accent-bg)]'
                    : 'border-[var(--line)] bg-[var(--bg)] hover:bg-[var(--hover)]'
                }`}
              >
                <span className="truncate text-[length:var(--fs-body)] font-medium text-[var(--text)]">{tr('cages.egressIsp')}</span>
                {currentKey === 'ispExit' && <span className="tag text-[var(--accent)]">{tr('cages.egressSelected')}</span>}
              </button>
            </div>
          )}

          {groups.map(g => (
            <div key={g.id} className="flex flex-col gap-1">
              <div className="flex items-center justify-between px-1 text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">
                <span>{g.title}</span>
                <span className="tnum">{g.items.length}</span>
              </div>
              <div className="flex flex-col divide-y divide-[var(--line)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)]">
                {g.items.map(n => {
                  const active = currentKey === n.name;
                  const msColor = msColorOf(n.ms);
                  return (
                    <button
                      key={n.id}
                      type="button"
                      aria-pressed={active}
                      onClick={() => { onSelect({ node: n.name }); onClose(); }}
                      className={`flex w-full cursor-pointer items-center justify-between gap-2 px-3 py-2 text-left transition-colors first:rounded-t-[var(--r-ctrl)] last:rounded-b-[var(--r-ctrl)] ${
                        active ? 'bg-[var(--accent-bg)]' : 'hover:bg-[var(--hover)]'
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="truncate text-[length:var(--fs-body)] font-medium text-[var(--text)]">{n.name}</span>
                        <span className="tag shrink-0 text-[var(--muted)]">{n.proto}</span>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <span className="tnum text-[length:var(--fs-caption)] font-medium" style={{ color: msColor }}>
                          {n.ms != null ? `${n.ms} ms` : '—'}
                        </span>
                        {active && <span className="text-[var(--accent)]" aria-label={tr('cages.egressSelected')}>✓</span>}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}

          {totalMatches === 0 && (
            <div className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">
              {tr('cages.egressNoMatch')}
            </div>
          )}
        </div>
      </div>
    </Dialog>
  );
}

/** 独立对话窗口：流量情报、保护状态诊断与官方隐私参考。 */
function CageIntelDialog({
  cage,
  title,
  rt,
  report,
  loading,
  failed,
  connected,
  initialTab,
  onRefresh,
  onAck,
  onClear,
  onClose,
}: {
  cage: Cage;
  title: string;
  rt: UiCage | undefined;
  report: CageTelemetryReport | undefined;
  loading: boolean;
  failed: boolean;
  connected: boolean;
  initialTab: IntelTab;
  onRefresh: () => void;
  onAck: (host: string) => void;
  onClear: () => void;
  onClose: () => void;
}) {
  const { tr, toast } = useApp();
  const [tab, setTab] = useState<IntelTab>(initialTab);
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
    if (!report || failed || loading) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(report.redactedReport, null, 2));
      toast({ title: tr('cages.intelReportCopied'), description: tr('cages.intelReportHint'), tone: 'ok' });
    } catch {
      toast({ title: tr('cages.intelCopyFailed'), tone: 'bad' });
    }
  };

  const s = report?.summary;
  const telemetryCount = s ? s.telemetry + s.errorReporting : 0;
  const privacyCount = report?.privacyGuide.length ?? 0;
  const state = cageState(cage, rt, connected);
  const captured = report ? new Date(report.generatedAt * 1000).toLocaleString() : '';
  const notice = loading ? tr('cages.intelUpdating') : failed
    ? report ? tr('cages.intelStale', { time: captured }) : tr('cages.intelLoadFailed')
    : tr('cages.intelAsOf', { time: captured });

  const tabItems: { value: IntelTab; label: string; badge?: React.ReactNode }[] = [
    { value: 'diag', label: tr('cages.intelTabDiag'), badge: report ? report.diagnostics.length : undefined },
    { value: 'hosts', label: tr('cages.intelTabHosts'), badge: s ? s.total : undefined },
    ...(privacyCount > 0 ? [{ value: 'privacy' as const, label: tr('cages.intelTabPrivacy'), badge: privacyCount }] : []),
  ];
  const activeTab: IntelTab = tab === 'privacy' && privacyCount === 0 ? 'diag' : tab;

  return (
    <Dialog
      title={tr('cages.intelDialogTitle', { name: title })}
      description={<>
        <span>{tr(STATE_KEYS[state] ?? 'cages.state.unavailable')} · {cage.pinnedIp ?? tr('cages.notPinned')}
          {rt?.port && cage.mode !== 'desktopApp' ? ' · 127.0.0.1:' + rt.port : ''}
        </span>
        <span role="status" aria-live="polite" aria-atomic="true" data-testid="cage-intel-freshness"
          className={failed ? 'mt-1 block font-semibold text-[var(--bad)]' : 'block'}>{notice}</span>
      </>}
      width={660}
      onClose={onClose}
      testid={`cage-intel-dialog-${cage.id}`}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <GlassBtn size="xs" aria-disabled={loading} onClick={() => { if (!loading) onRefresh(); }}>{tr('cages.intelRefresh')}</GlassBtn>
            <GlassBtn size="xs" disabled={!report || failed || loading} onClick={() => void copyReport()}>{tr('cages.intelCopyReport')}</GlassBtn>
            {s && s.total > 0 && (
              <GlassBtn size="xs" variant="clear" disabled={failed || loading} onClick={onClear}>{tr('cages.intelClear')}</GlassBtn>
            )}
          </div>
          <GlassBtn size="sm" onClick={onClose}>{tr('common.close')}</GlassBtn>
        </div>
      }
    >
      {loading && !report ? (
        <div className="py-10 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('common.loading')}</div>
      ) : !report ? (
        <div className="py-10 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.intelLoadFailed')}</div>
      ) : (
        <div className="flex flex-col gap-3" data-testid={`cage-intel-${cage.id}`}>
          <Tabs label={tr('cages.intelToggle')} items={tabItems} value={activeTab} onChange={setTab} />

          {activeTab === 'diag' && (
            <div className="flex flex-col divide-y divide-[var(--line)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
              {report.diagnostics.map(d => (
                <div key={d.check} className="grid grid-cols-[minmax(0,132px)_auto_minmax(0,1fr)] items-baseline gap-2.5 py-2.5 text-[length:var(--fs-caption)]">
                  <span className="truncate font-medium text-[var(--text)]">
                    {tr(DIAG_CHECK_KEYS[d.check] ?? 'cages.diag.check.exitPin')}
                  </span>
                  <span className="tag shrink-0" style={{ color: failed || loading ? 'var(--muted)' : diagTone(d.status) }}>
                    {tr(DIAG_STATUS_KEYS[d.status] ?? 'cages.diag.status.unverified')}
                  </span>
                  <span className="min-w-0 leading-relaxed text-[var(--muted)]">
                    {tr(d.detailCode as DictKey, d.params)}
                  </span>
                </div>
              ))}
            </div>
          )}

          {activeTab === 'hosts' && s && (
            <div className="flex flex-col gap-2.5">
              <div className="flex flex-wrap items-center gap-1">
                {([
                  ['all', tr('cages.filter.all', { n: s.total })],
                  ['core', tr('cages.filter.core', { n: s.core })],
                  ['telemetry', tr('cages.filter.telemetry', { n: telemetryCount })],
                  ['infrastructure', tr('cages.filter.infrastructure', { n: s.infrastructure })],
                  ['unknown', tr('cages.filter.unknown', { n: s.unknown })],
                ] as const).map(([key, label]) => (
                  <GlassBtn key={key} size="xs" aria-pressed={filter === key} variant={filter === key ? 'accent' : 'clear'} onClick={() => setFilter(key)}>
                    {label}
                  </GlassBtn>
                ))}
              </div>

              {s.total === 0 ? (
                <p className="rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-4 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">
                  {tr('cages.hostsEmpty')}
                </p>
              ) : hosts.length === 0 ? (
                <p className="rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-4 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">
                  {tr('cages.hostsEmptyFiltered')}
                </p>
              ) : (
                <div className="flex flex-col divide-y divide-[var(--line)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
                  {hosts.map(h => {
                    const isUnackedUnknown = h.intel.purpose === 'unknown' && !h.acknowledged;
                    return (
                      <div key={h.host} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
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
                          <GlassBtn size="xs" disabled={failed || loading} onClick={() => onAck(h.host)}>{tr('cages.ackBtn')}</GlassBtn>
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

          {activeTab === 'privacy' && privacyCount > 0 && (
            <div className="flex flex-col divide-y divide-[var(--line)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3">
              {report.privacyGuide.map(item => (
                <div key={item.id} className="flex flex-col gap-1 py-2.5">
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
          )}
        </div>
      )}
    </Dialog>
  );
}

/** 新建隔离环境向导弹窗：支持预设模板、自定义标识、可选启动网址、绑定出口与隔离模式。 */
function CreateCageDialog({
  initialPreset,
  usedIds,
  ispOn,
  nodes,
  sources,
  onCreate,
  onClose,
}: {
  initialPreset: string;
  usedIds: Set<string>;
  ispOn: boolean;
  nodes: UiNode[];
  sources: UiSource[];
  onCreate: (cage: Cage, customUrl?: string) => Promise<void>;
  onClose: () => void;
}) {
  const { tr, raw } = useApp();
  const tun = raw?.settings.traffic.mode === 'tun' || raw?.settings.traffic.mode === 'both';
  const suggestId = useCallback((p: string) => {
    const base = p === 'custom' ? 'work-ai' : p;
    if (!usedIds.has(base)) return base;
    for (let i = 2; i <= MAX_CAGES + 2; i++) {
      const candidate = `${base}-${i}`;
      if (!usedIds.has(candidate)) return candidate;
    }
    return '';
  }, [usedIds]);

  const [preset, setPreset] = useState<string>(initialPreset);
  const [idInput, setIdInput] = useState<string>(() => suggestId(initialPreset));
  const [idTouched, setIdTouched] = useState(false);
  const [customUrl, setCustomUrl] = useState('');
  const [egress, setEgress] = useState<Egress>(() => (ispOn ? 'ispExit' : { node: nodes[0]?.name ?? '' }));
  const [mode, setMode] = useState<CageMode>(tun ? 'desktopApp' : 'browser');
  const [desktopPath, setDesktopPath] = useState('');
  const [detectedApps, setDetectedApps] = useState<DetectedDesktopApp[]>([]);
  const [scanningApps, setScanningApps] = useState(false);
  const [pickingEgress, setPickingEgress] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const scanApps = useCallback(async () => {
    setScanningApps(true);
    try {
      setDetectedApps(await api.detectDesktopAgents());
    } catch {
      setDetectedApps([]);
    } finally {
      setScanningApps(false);
    }
  }, []);

  useEffect(() => {
    if (mode !== 'desktopApp') return;
    let cancelled = false;
    void api.detectDesktopAgents().then(
      list => { if (!cancelled) setDetectedApps(list); },
      () => {},
    );
    return () => { cancelled = true; };
  }, [mode]);

  const selectPreset = (p: string) => {
    setPreset(p);
    if (!idTouched) {
      setIdInput(suggestId(p));
      setIdTouched(false);
    }
  };

  const normalizedId = idInput.trim().toLowerCase();
  const idError = !normalizedId
    ? tr('cages.idInvalid')
    : !isValidCageId(normalizedId)
      ? tr('cages.idInvalid')
      : usedIds.has(normalizedId)
        ? tr('cages.idDuplicate')
        : null;
  const urlError = mode === 'browser' && preset === 'custom' && !isValidHttpUrl(customUrl) ? tr('cages.customUrlInvalid') : null;
  const desktopError = mode !== 'desktopApp' ? null : !tun ? tr('cages.tunRequired')
    : !desktopPath.trim() ? tr('cages.desktopPathMissing') : null;
  const hasEgress = egress === 'ispExit' ? ispOn : Boolean(egress.node);
  const canSubmit = !saving && !idError && !urlError && !desktopError && hasEgress;

  const selectedNode = egress === 'ispExit' ? null : nodes.find(n => n.name === egress.node);
  const egressDisplay = egress === 'ispExit' ? tr('cages.egressIsp') : egress.node || '—';

  const submit = async () => {
    if (!canSubmit) return;
    setSaveError(null);
    setSaving(true);
    try {
      await onCreate(
        {
          id: normalizedId,
          preset,
          enabled: true,
          egress,
          pinnedIp: null,
          processBound: mode !== 'cli',
          mode,
          appPath: mode === 'desktopApp' ? desktopPath.trim() : null,
          alignEnv: false,
        },
        mode === 'browser' && preset === 'custom' ? customUrl.trim() : undefined,
      );
      onClose();
    } catch (e) {
      setSaveError(userMsg(e, tr('cages.saveFailed')));
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <Dialog
        title={tr('cages.addTitle')}
        description={tr('cages.createDesc')}
        width={600}
        onClose={() => { if (!saving) onClose(); }}
        scrimClose={false}
        testid="create-cage-dialog"
        footer={
          <>
            {saveError && (
              <div role="alert" data-testid="cage-create-error" className="mr-auto min-w-0 break-words text-[length:var(--fs-caption)] text-[var(--bad)]">
                {saveError} {tr('cages.saveRetry')}
              </div>
            )}
            <GlassBtn size="sm" disabled={saving} onClick={onClose}>{tr('common.cancel')}</GlassBtn>
            <GlassBtn size="sm" variant="accent" aria-disabled={!canSubmit} className="aria-disabled:opacity-50" onClick={() => void submit()}>
              {saving ? tr('common.saving') : tr('cages.createConfirm')}
            </GlassBtn>
          </>
        }
      >
        <div className="flex flex-col gap-3" inert={saving}>
          <div className="flex flex-col gap-1.5">
            <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('cages.modeLabel')}</span>
            <div>
              <SegmentedControl<CageMode>
                label={tr('cages.modeLabel')}
                value={mode}
                onChange={setMode}
                items={[
                  { value: 'browser', label: tr('cages.modeBrowser') },
                  { value: 'desktopApp', label: tr('cages.modeDesktop') },
                  { value: 'cli', label: tr('cages.modeCli') },
                ]}
              />
            </div>
            <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
              {mode === 'desktopApp' ? tr('cages.modeDesktopHint') : mode === 'cli' ? tr('cages.modeCliHint') : tr('cages.modeBrowserHint')}
            </p>
            {mode === 'desktopApp' && (
              <div className="mt-1 flex flex-col gap-2 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('cages.desktopAppsTitle')}</span>
                  <GlassBtn size="xs" disabled={scanningApps} onClick={() => void scanApps()}>{tr('cages.desktopAppsScan')}</GlassBtn>
                </div>
                {detectedApps.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {detectedApps.map(app => (
                      <GlassBtn
                        key={app.id}
                        size="xs"
                        aria-pressed={desktopPath === app.path}
                        variant={desktopPath === app.path ? 'accent' : 'clear'}
                        onClick={() => {
                          setDesktopPath(app.path);
                          if (PRESETS.includes(app.preset as (typeof PRESETS)[number])) {
                            selectPreset(app.preset);
                          }
                        }}
                      >
                        {app.name}
                      </GlassBtn>
                    ))}
                  </div>
                ) : (
                  <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.desktopAppsEmpty')}</p>
                )}
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.desktopPathLabel')}</span>
                  <input
                    value={desktopPath}
                    aria-describedby={desktopError ? 'cage-path-error' : undefined}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder={tr('cages.desktopPathPlaceholder')}
                    onChange={e => setDesktopPath(e.target.value)}
                    className="fld mono h-[32px] w-full bg-[var(--surface)] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                <DesktopSource onPick={setDesktopPath} />
                {desktopError && <span id="cage-path-error" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{desktopError}</span>}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('cages.egress')}</span>
            <div className="flex items-center justify-between gap-2 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2">
              <div className="flex min-w-0 items-center gap-2">
                <span className="truncate text-[length:var(--fs-body)] font-medium text-[var(--text)]">{egressDisplay}</span>
                {selectedNode?.ms != null && (
                  <span className="tnum shrink-0 text-[length:var(--fs-caption)] text-[var(--ok)]">{selectedNode.ms} ms</span>
                )}
              </div>
              <GlassBtn size="xs" onClick={() => setPickingEgress(true)}>{tr('cages.changeEgress')}</GlassBtn>
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('cages.templateLabel')}</span>
            <div role="group" aria-label={tr('cages.templateLabel')} className="flex flex-wrap gap-1.5">
              {PRESETS.map(p => (
                <GlassBtn key={p} size="xs" aria-pressed={preset === p} variant={preset === p ? 'accent' : 'clear'} onClick={() => selectPreset(p)}>
                  {PRESET_LABEL[p] ?? tr('cages.presetCustom')}
                </GlassBtn>
              ))}
            </div>
          </div>

          {mode === 'browser' && preset === 'custom' && (
            <label className="flex flex-col gap-1.5">
              <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('cages.customUrlLabel')}</span>
              <input
                value={customUrl}
                autoComplete="off"
                spellCheck={false}
                placeholder={tr('cages.customUrlPlaceholder')}
                onChange={e => setCustomUrl(e.target.value)}
                className="fld mono h-[34px] w-full px-3 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
              />
              <span className={`text-[length:var(--fs-caption)] ${urlError ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
                {urlError ?? tr('cages.customUrlHint')}
              </span>
            </label>
          )}

          <label className="flex flex-col gap-1.5">
            <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('cages.idLabel')}</span>
            <input
              value={idInput}
              maxLength={16}
              autoComplete="off"
              spellCheck={false}
              placeholder={tr('cages.idPlaceholder')}
              onChange={e => { setIdInput(e.target.value); setIdTouched(true); }}
              className="fld mono h-[34px] w-full px-3 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
            />
            <span className={`text-[length:var(--fs-caption)] ${idError ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`}>
              {idError ?? tr('cages.idRuleHint')}
            </span>
          </label>
        </div>
      </Dialog>

      {pickingEgress && (
        <EgressPickerDialog
          value={egress}
          ispOn={ispOn}
          nodes={nodes}
          sources={sources}
          showRepinHint={false}
          onSelect={setEgress}
          onClose={() => setPickingEgress(false)}
        />
      )}
    </>
  );
}

function CliProxyDialog({
  cage,
  title,
  runner,
  cliProgram,
  onCliProgramChange,
  onClose,
}: {
  cage: Cage;
  title: string;
  runner?: string | null;
  cliProgram: string;
  onCliProgramChange: (v: string) => void;
  onClose: () => void;
}) {
  const { tr } = useApp();
  const cmd = cageRunnerCommand(runner, cage.id, cliProgram);

  return (
    <Dialog
      title={tr('cages.cliDialogTitle', { name: title })}
      description={tr('cages.cliHint')}
      width={560}
      onClose={onClose}
      footer={<GlassBtn size="sm" onClick={onClose}>{tr('common.close')}</GlassBtn>}
    >
        <div className="flex flex-col gap-3">
          <label className="flex items-center gap-2.5">
            <span className="shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.cliLabel')}</span>
            <input
              value={cliProgram}
              onChange={e => onCliProgramChange(e.target.value)}
              aria-label={tr('cages.cliLabel')}
              className="fld mono h-[32px] w-[180px] bg-[var(--surface)] px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none"
            />
          </label>
          {cmd ? <div className="flex flex-col gap-1">
            <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('cages.cliShortLabel')}</span>
            <Copyable
              text={cmd}
              label={tr('cages.cliShortLabel')}
              className="mono block min-w-0 break-all rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--text)]"
            >
              {cmd}
            </Copyable>
          </div> : <p>{tr(runner ? 'cages.cliInvalid' : 'cages.cliUnavailable')}</p>}
        </div>
    </Dialog>
  );
}

/** 编辑自定义启动网址弹窗。 */
function EditUrlDialog({
  title,
  initialUrl,
  onSave,
  onClose,
}: {
  title: string;
  initialUrl: string;
  onSave: (url: string) => void;
  onClose: () => void;
}) {
  const { tr } = useApp();
  const [url, setUrl] = useState(initialUrl);
  const inputRef = useRef<HTMLInputElement>(null);
  const invalid = !isValidHttpUrl(url);

  return (
    <Dialog
      title={`${tr('cages.editUrlBtn')} · ${title}`}
      description={tr('cages.customUrlHint')}
      width={460}
      initialFocus={inputRef}
      onClose={onClose}
      footer={
        <>
          <GlassBtn size="sm" onClick={onClose}>{tr('common.cancel')}</GlassBtn>
          <GlassBtn size="sm" variant="accent" disabled={invalid} onClick={() => { onSave(url.trim()); onClose(); }}>
            {tr('common.save')}
          </GlassBtn>
        </>
      }
    >
      <div className="flex flex-col gap-1.5">
        <input
          ref={inputRef}
          value={url}
          autoComplete="off"
          spellCheck={false}
          placeholder={tr('cages.customUrlPlaceholder')}
          onChange={e => setUrl(e.target.value)}
          className="fld mono h-[34px] w-full px-3 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
        />
        {invalid && <span className="text-[length:var(--fs-caption)] text-[var(--bad)]">{tr('cages.customUrlInvalid')}</span>}
      </div>
    </Dialog>
  );
}

function DesktopSource({ onPick }: { onPick: (path: string) => void }) {
  const { raw, tr } = useApp();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [choices, setChoices] = useState<{ since: number | null; paths: string[] } | null>(null);
  const live = raw?.conn === 'on' && !raw.protectionLost;
  const paths = live && choices?.since === raw.since ? choices.paths : null;
  const select = async (fromConnections: boolean) => {
    setBusy(true);
    setFailed(false);
    setChoices(null);
    try {
      if (fromConnections && live) {
        setChoices({ since: raw.since, paths: observedApps(await api.getConnections()) });
      } else if (!fromConnections) {
        const file = await api.pickDesktopApp();
        if (file) onPick(file);
      }
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <GlassBtn size="xs" disabled={busy} onClick={() => void select(false)}>{tr('cages.browseExe')}</GlassBtn>
      <GlassBtn size="xs" disabled={busy || !live} onClick={() => void select(true)}>{tr('cages.connectedApps')}</GlassBtn>
      {paths && (paths.length ? (
        <select className="fld mono w-full min-w-0 px-2" aria-label={tr('cages.connectedApps')} value=""
          onChange={e => { if (e.target.value) onPick(e.target.value); setChoices(null); }}>
          <option value="" disabled>{tr('cages.chooseProcess')}</option>
          {paths.map(path => <option key={path} value={path}>{path}</option>)}
        </select>
      ) : <span className="text-[var(--muted)]">{tr('cages.noProcessPaths')}</span>)}
      {failed && <span className="text-[var(--bad)]">{tr('cages.pickFailed')}</span>}
    </div>
  );
}

interface RouteSnapshot {
  name: string; path: string; at: string; details: RouteDetail[];
}

function RouteDetails({ snapshot, onClose }: { snapshot: RouteSnapshot; onClose: () => void }) {
  const { tr } = useApp();
  return (
    <Dialog title={tr('cages.sampleTitle', { name: snapshot.name })} width={620} onClose={onClose}
      testid="cage-route-details" description={tr('cages.sampleHint', { time: snapshot.at })}
      footer={<GlassBtn size="sm" onClick={onClose}>{tr('common.close')}</GlassBtn>}>
      <p className="mono mb-2 break-all text-[length:var(--fs-caption)] text-[var(--muted)]">{snapshot.path}</p>
      <ul className="divide-y divide-[var(--line)] text-[length:var(--fs-caption)]">
        {snapshot.details.map(({ host, chain, outcome, network }, i) => (
          <li key={i} className="flex items-start gap-3 py-2">
            <span className={outcome === 'elsewhere' ? 'font-medium text-[var(--bad)]' : 'text-[var(--muted)]'}>
              {tr(outcome === 'matched' ? 'cages.routeThis' : outcome === 'elsewhere' ? 'cages.routeOther' : 'cages.routeUnknown')}
            </span>
            <div className="min-w-0 flex-1 break-all">
              <div className="font-medium">{host || '—'} · {network}</div>
              <div className="text-[var(--muted)]">{chain || '—'}</div>
            </div>
          </li>
        ))}
      </ul>
    </Dialog>
  );
}

// Never present results from a previous session or a different binding.
function useDesktopSamples(cages: Cage[], live: boolean, since: number | null) {
  const bindings = cages.filter(c => c.enabled && c.mode === 'desktopApp' && c.appPath);
  const key = live && bindings.length ? JSON.stringify([since, bindings.map(c => [c.id, c.appPath, c.egress])]) : '';
  const [snapshot, setSnapshot] = useState<{ key: string; results: ReturnType<typeof sampleDesktopRoutes> | null; at: string } | null>(null);
  const getTargets = useEffectEvent(() => bindings);
  useEffect(() => {
    if (!key) return;
    const targets = getTargets();
    let stopped = false;
    let timer: number | undefined;
    const refresh = async () => {
      let results = null;
      try { results = sampleDesktopRoutes(targets, await api.getConnections()); }
      catch { /* Drop any previous success when the controller cannot be queried. */ }
      if (stopped) return;
      setSnapshot({ key, results, at: new Date().toLocaleTimeString() });
      timer = window.setTimeout(refresh, 5000);
    };
    void refresh();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [key]);
  return key && snapshot?.key === key ? snapshot : null;
}

export default function Cages() {
  const { raw, tr, toast, visible, askConfirm } = useApp();
  const savedCages = raw?.settings.cages;
  const cages: Cage[] = useMemo(() => savedCages ?? [], [savedCages]);
  const latestCages = useRef(cages);
  useLayoutEffect(() => { latestCages.current = cages; }, [cages]);
  const rawCages = raw?.cages;
  const runtime: UiCage[] = useMemo(() => rawCages ?? [], [rawCages]);
  const nodes = useMemo(() => (raw?.nodes ?? []).filter(n => !n.optimizedIndex && !n.skipped), [raw?.nodes]);
  const sources = useMemo(() => raw?.sources ?? [], [raw?.sources]);
  const ispOn = raw?.isp.enabled ?? false;
  const connected = raw?.conn === 'on' && !raw.protectionLost;
  const desktopSamples = useDesktopSamples(cages, visible && connected, raw?.since ?? null);
  const canEgress = ispOn || nodes.length > 0;

  const [localMeta, setLocalMeta] = useState<Record<string, CageLocalMeta>>(() => loadLocalMeta());
  const [desktopPaths, setDesktopPaths] = useState<Record<string, string>>({});
  const [cliMap, setCliMap] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [intelRead, setIntelRead] = useState<{
    signature: string; failed: boolean; report?: CageTelemetryReport;
  } | null>(null);
  const [refreshId, setRefreshId] = useState(0);
  const refreshIntel = () => setRefreshId(n => n + 1);

  // 各类独立对话窗口状态
  const [routeSnapshot, setRouteSnapshot] = useState<RouteSnapshot | null>(null);
  const [boundaryOpen, setBoundaryOpen] = useState(false);
  const [envCheckTarget, setEnvCheckTarget] = useState<string | null>(null);
  const [createPreset, setCreatePreset] = useState<string | null>(null);
  const [egressTargetId, setEgressTargetId] = useState<string | null>(null);
  const [intelModal, setIntelModal] = useState<{ id: string; tab: IntelTab } | null>(null);
  const [cliTargetId, setCliTargetId] = useState<string | null>(null);
  const [editUrlId, setEditUrlId] = useState<string | null>(null);

  const presetName = (p: string) => PRESET_LABEL[p] ?? tr('cages.presetCustom');
  const cageTitle = (c: Cage) => {
    const label = c.preset ? presetName(c.preset) : '';
    if (!label || c.preset === 'custom') return c.id;
    return c.id === c.preset ? label : `${label} · ${c.id}`;
  };
  const cliOf = (c: Cage) => cliMap[c.id] ?? PRESET_CLI[c.preset ?? ''] ?? c.id;
  const urlOf = (c: Cage) => (c.preset && PRESET_URL[c.preset]) || localMeta[c.id]?.url || '';
  const usedIds = useMemo(() => new Set(cages.map(c => c.id)), [cages]);

  const updateMeta = (id: string, patch: CageLocalMeta | null) => {
    setLocalMeta(prev => {
      const next = { ...prev };
      if (!patch || !patch.url) delete next[id];
      else next[id] = patch;
      saveLocalMeta(next);
      return next;
    });
  };

  // One request owner for initial, manual and automatic refresh. An old reply
  // must not overwrite a failed newer attempt or another environment's result.
  const activeIntelId = intelModal?.id ?? null;
  const intelTarget = activeIntelId ? cages.find(c => c.id === activeIntelId) : undefined;
  const intelRt = intelTarget ? runtime.find(r => r.id === intelTarget.id) : undefined;
  const intelSyncSig = intelTarget ? JSON.stringify([refreshId, raw?.since, raw?.conn, raw?.service,
    raw?.protectionLost, raw?.appliedMode, intelTarget, intelRt]) : '';
  useEffect(() => {
    if (!activeIntelId || !intelSyncSig) return;
    let cancelled = false;
    void api.getCageTelemetry(activeIntelId).then(report => {
      if (cancelled) return;
      if (report.cageId !== activeIntelId) throw new Error('Unexpected cage');
      setIntelRead({ signature: intelSyncSig, report, failed: false });
    }).catch(() => {
      if (!cancelled) setIntelRead(previous => ({
        signature: intelSyncSig, failed: true,
        report: previous?.report?.cageId === activeIntelId ? previous.report : undefined,
      }));
    });
    return () => { cancelled = true; };
  }, [activeIntelId, intelSyncSig]);

  const openIntelDialog = (id: string, tab: IntelTab = 'diag') => {
    setIntelRead(null);
    setIntelModal({ id, tab });
  };

  const ackHost = async (id: string, host: string) => {
    try {
      await api.ackCageHost(id, host);
      refreshIntel();
    } catch (e) {
      toast({ title: tr('cages.intelLoadFailed'), description: userMsg(e), tone: 'bad' });
    }
  };

  const clearTelemetry = async (id: string) => {
    try {
      await api.clearCageTelemetry(id);
      setIntelRead(null);
      refreshIntel();
    } catch (e) {
      toast({ title: tr('cages.intelLoadFailed'), description: userMsg(e), tone: 'bad' });
    }
  };

  const save = async (next: Cage[], why: string): Promise<boolean> => {
    try {
      await api.setSettings({ cages: next });
      return true;
    } catch (e) {
      toast({ title: why, description: userMsg(e, tr('err.saveSettings')), tone: 'bad' });
      return false;
    }
  };

  // While the confirmation is open an automatic probe may change the pin. Never
  // apply an old snapshot over an unseen change, including other environments.
  const confirmEdit = async (message: string, action: string, title: string) => {
    if (!await askConfirm(message, action, { title, danger: true })) return false;
    if (JSON.stringify(latestCages.current) === JSON.stringify(cages)) return true;
    toast({ title: tr('cages.changeDuringConfirm'), tone: 'warn' });
    return false;
  };

  const repinCage = async (cage: Cage, egress?: Egress) => {
    const name = cageTitle(cage);
    const ip = cage.pinnedIp ?? tr('cages.notPinned');
    const message = egress ? tr('cages.changeConfirm', {
      name, ip, line: egress === 'ispExit' ? tr('cages.egressIsp') : egress.node,
    }) : tr('cages.repinConfirm', { ip });
    if (!await confirmEdit(message, tr(egress ? 'cages.changeEgress' : 'cages.repin'), tr('cages.actionRepin', { name }))) return;
    const ok = await save(cages.map(c => c.id === cage.id
      ? { ...c, egress: egress ?? c.egress, pinnedIp: null, pinnedRegion: null } : c), tr('cages.saveFailed'));
    if (ok) toast({ title: tr('cages.repinToast'), tone: 'ok' });
  };

  const removeCage = async (cage: Cage) => {
    const id = cage.id;
    if (!await confirmEdit(tr('cages.removeConfirm'), tr('cages.remove'), tr('cages.actionRemove', { name: cageTitle(cage) }))) return;
    const ok = await save(cages.filter(c => c.id !== id), tr('cages.saveFailed'));
    if (ok) {
      updateMeta(id, null);
      if (intelModal?.id === id) setIntelModal(null);
      if (cliTargetId === id) setCliTargetId(null);
      if (egressTargetId === id) setEgressTargetId(null);
    }
  };

  const launch = async (id: string, browser: 'chrome' | 'edge', url?: string) => {
    setBusy(id);
    try {
      const done = await api.launchCaged(id, { kind: 'browser', browser, ...(url ? { url } : {}) });
      toast({ title: tr('cages.launched'), description: `${done.program} · 127.0.0.1:${done.port}`, tone: 'ok' });
    } catch (e) {
      toast({ title: tr('cages.launchFailed'), description: userMsg(e), tone: 'bad' });
    } finally {
      setBusy(null);
    }
  };

  const reasonText = (rt: UiCage | undefined) => {
    const key = rt?.reasonCode ? REASON_KEYS[rt.reasonCode] : undefined;
    return key ? tr(key, { pinned: rt?.pinnedIp ?? '—', ip: rt?.exitIp ?? '—' }) : undefined;
  };

  const summaryStats = cageOverview(cages, runtime, connected, desktopSamples?.results?.counts);
  const exitSummary = summaryStats.tripped > 0 ? tr('cages.kpiLockedTripped', { n: summaryStats.tripped })
    : !summaryStats.enabled ? tr('cages.kpiLockedIdle')
    : !connected ? tr('cages.state.offline')
    : summaryStats.pending ? tr('cages.kpiLockedPending', { n: summaryStats.pending })
    : tr('cages.kpiLockedOk');
  const observedSummary = summaryStats.unknown ? tr('cages.kpiObservedUnknown', { n: summaryStats.unknown })
    : summaryStats.observed ? tr('cages.kpiObservedClean') : tr('cages.kpiObservedEmpty');

  const egressTarget = egressTargetId ? cages.find(c => c.id === egressTargetId) : null;
  const cliTarget = cliTargetId ? cages.find(c => c.id === cliTargetId) : null;
  const cliRt = cliTarget ? runtime.find(r => r.id === cliTarget.id) : undefined;
  const editUrlTarget = editUrlId ? cages.find(c => c.id === editUrlId) : null;

  return (
    <div className="flex flex-col gap-[var(--grid-gutter)]">
      {/* 1. 与全站统一的 PageHeader */}
      <PageHeader
        title={tr('cages.title')}
        subtitle={tr('cages.subtitle')}
        actions={
          <>
            <GlassBtn size="sm" variant="clear" onClick={() => setBoundaryOpen(true)}>
              {tr('cages.boundaryBtn')}
            </GlassBtn>
            <GlassBtn size="sm" onClick={() => setEnvCheckTarget('main')}>
              {tr('envCheck.title')}
            </GlassBtn>
            <GlassBtn
              size="sm"
              variant="accent"
              disabled={!canEgress || cages.length >= MAX_CAGES}
              onClick={() => setCreatePreset('claude')}
            >
              + {tr('cages.newBtn')}
            </GlassBtn>
          </>
        }
      />

      {!canEgress && (
        <div role="alert" className="rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] px-4 py-2.5 text-[length:var(--fs-caption)] text-[var(--bad)]">
          {tr('cages.noEgressHint')}
        </div>
      )}

      {/* 2. 空态：三步上手引导 + 模板快捷创建 */}
      {cages.length === 0 ? (
        <section className="card flex flex-col gap-4 p-[var(--card-pad-x)]">
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
            {[
              [tr('cages.step1Title'), tr('cages.step1Desc')],
              [tr('cages.step2Title'), tr('cages.step2Desc')],
              [tr('cages.step3Title'), tr('cages.step3Desc')],
            ].map(([heading, desc]) => (
              <div key={heading} className="rounded-[var(--r-card-inner)] border border-[var(--line)] bg-[var(--bg)] p-3">
                <div className="text-[length:var(--fs-body)] font-semibold text-[var(--text)]">{heading}</div>
                <p className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{desc}</p>
              </div>
            ))}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--line)] pt-3">
            <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('cages.quickCreate')}</span>
            <div className="flex flex-wrap items-center gap-1.5">
              {PRESETS.map(p => (
                <GlassBtn key={p} size="xs" disabled={!canEgress} onClick={() => setCreatePreset(p)}>
                  + {presetName(p)}
                </GlassBtn>
              ))}
            </div>
          </div>
        </section>
      ) : (
        <>
          {/* 3. 高信息密度概览 KPI 条 */}
          <div className="card grid grid-cols-1 divide-y divide-[var(--line)] sm:grid-cols-3 sm:divide-x sm:divide-y-0">
            <Metric label={tr('cages.kpiEnvs')}>
              <span className="tnum">{cages.length}</span>
              <span className="ml-1.5 text-[length:var(--fs-caption)] font-normal text-[var(--muted)]">
                {tr('cages.kpiEnvsSub', { enabled: summaryStats.enabled, max: MAX_CAGES })}
              </span>
            </Metric>
            <Metric label={tr('cages.kpiLocked')}>
              <span className="tnum">{summaryStats.open}</span>
              <span className="ml-1.5 text-[length:var(--fs-caption)] font-normal" style={{ color: summaryStats.tripped > 0 ? 'var(--bad)' : 'var(--muted)' }}>
                {exitSummary}
              </span>
            </Metric>
            <Metric label={tr('cages.kpiObserved')}>
              <span className="tnum">{summaryStats.observed}</span>
              <span className="ml-1.5 text-[length:var(--fs-caption)] font-normal" style={{ color: summaryStats.unknown ? 'var(--bad)' : 'var(--muted)' }}>
                {observedSummary}
              </span>
            </Metric>
          </div>

          {summaryStats.otherRoutes > 0 && (
            <p role="alert" className="rounded-[var(--r-card)] bg-[var(--bad-bg)] px-4 py-2 text-[length:var(--fs-body)] font-medium text-[var(--bad)]">
              {tr('cages.kpiOtherRoutes', { n: summaryStats.otherRoutes })} · {tr('cages.elsewhere')}
            </p>
          )}

          {/* 4. 高信息密度隔离环境卡片列表 */}
          <div className="flex flex-col gap-3">
            {cages.map(cage => {
              const rt = runtime.find(r => r.id === cage.id);
              const state = cageState(cage, rt, connected);
              const title = cageTitle(cage);
              const url = urlOf(cage);
              const urlHost = urlHostOf(url);
              const observed = connected && cage.enabled ? rt?.observedHosts ?? 0 : 0;
              const unknownCount = rt?.unknownHosts ?? 0;
              const nodeEgress = cage.egress === 'ispExit' ? null : cage.egress.node;
              const matchedNode = nodeEgress ? nodes.find(n => n.name === nodeEgress) : null;
              const missingNode = nodeEgress && !matchedNode ? nodeEgress : null;
              const reason = cage.enabled ? reasonText(rt) : undefined;
              const pinnedIp = cage.pinnedIp;
              const waitingPin = connected && !pinnedIp && state === 'blocked';
              const msColor = msColorOf(matchedNode?.ms ?? null);
              const statusLabel = tr(STATE_KEYS[state] ?? 'cages.state.unavailable');
              const cageMode: CageMode = cage.mode ?? 'browser';
              const ready = connected && cage.enabled && state === 'open';
              const sample = desktopSamples?.results?.counts.get(cage.id);
              const details = desktopSamples?.results?.details.get(cage.id);
              const otherRoutes = Boolean(sample?.elsewhere);
              const routeInfo = sample && desktopSamples
                ? sample.matched + sample.elsewhere + sample.unknown > 0
                  ? tr('cages.routeCounts', { ...sample, time: desktopSamples.at })
                  : tr('cages.noProcessTraffic', { time: desktopSamples.at })
                : tr('cages.routeUnavailable');

              return (
                <section key={cage.id} data-testid={`cage-card-${cage.id}`} className="card flex flex-col gap-3 p-[var(--card-pad-x)]">
                  {/* 卡片顶栏：名称 + 端口 + 状态 + 观测徽章 + 核心管理 */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span
                        aria-hidden="true"
                        className="inline-block size-2 shrink-0 rounded-full"
                        style={{ background: otherRoutes ? 'var(--bad)' : stateTone(state, cage.enabled) }}
                      />
                      <h2 className="truncate text-[length:var(--fs-callout)] font-semibold text-[var(--text)]">{title}</h2>
                      {cageMode === 'desktopApp' && (
                        <span className="tag text-[var(--muted)]">{tr('cages.desktopBadge')}</span>
                      )}
                      {connected && cage.enabled && rt?.checkedAt != null && (
                        <span className="tag text-[var(--muted)]">{tr('cages.checked')} {new Date(rt.checkedAt * 1000).toLocaleTimeString()}</span>
                      )}
                      {cageMode !== 'desktopApp' && rt?.port && (
                        <span className="mono tag text-[var(--muted)]">{tr('cages.portShort', { port: rt.port })}</span>
                      )}
                      <span
                        className="inline-flex h-[22px] items-center rounded-full px-2 text-[length:var(--fs-caption)] font-medium"
                        style={state === 'open' && cageMode === 'desktopApp'
                          ? { color: 'var(--text)', background: 'var(--sel)' }
                          : { color: stateTone(state, cage.enabled), background: stateBadgeBg(state, cage.enabled) }}
                      >
                        {statusLabel}
                      </span>
                      {observed > 0 && (
                        <button
                          type="button"
                          onClick={() => openIntelDialog(cage.id, 'hosts')}
                          className="inline-flex h-[22px] cursor-pointer items-center gap-1 rounded-full border border-[var(--line)] bg-[var(--bg)] px-2 text-[length:var(--fs-caption)] transition-colors hover:border-[var(--line2)]"
                        >
                          <span className="text-[var(--muted)]">{tr('cages.intelBadge', { total: observed })}</span>
                          {unknownCount > 0 && (
                            <span className="font-semibold text-[var(--bad)]">· {tr('cages.intelUnknownBadge', { n: unknownCount })}</span>
                          )}
                        </button>
                      )}
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <GlassBtn size="xs" onClick={() => openIntelDialog(cage.id, 'diag')}>
                        {tr('cages.intelToggle')}
                      </GlassBtn>
                      <StyleSwitch
                        checked={cage.enabled}
                        onChange={v => void save(cages.map(c => (c.id === cage.id ? { ...c, enabled: v } : c)), tr('cages.saveFailed'))}
                        label={tr('cages.enableNamed', { name: title })}
                      />
                      <GlassBtn size="xs" variant="danger" onClick={() => void removeCage(cage)}>
                        {tr('cages.remove')}
                      </GlassBtn>
                    </div>
                  </div>

                  {/* 按需熔断 / 故障提示条 */}
                  {(reason || missingNode) && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--r-card-inner)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--bad)]">
                      <span className="min-w-0 leading-snug">
                        {missingNode ? tr('cages.egressMissing', { name: missingNode }) : reason}
                      </span>
                      {rt?.reasonCode === 'drift' && (
                        <GlassBtn size="xs" onClick={() => void repinCage(cage)}>
                          {tr('cages.repinDriftBtn')}
                        </GlassBtn>
                      )}
                    </div>
                  )}

                  {cageMode === 'desktopApp' && cage.enabled && (
                    <div className="flex items-center justify-between gap-2 rounded-[var(--r-card-inner)] px-3 py-2 text-[length:var(--fs-caption)]"
                      data-testid="cage-route-observation"
                      style={{ background: otherRoutes ? 'var(--bad-bg)' : 'var(--bg)', color: otherRoutes ? 'var(--bad)' : sample?.unknown ? 'var(--warn)' : 'var(--text)' }}>
                      <div>
                        <p className="font-semibold">{tr('cages.pathCheck')}{otherRoutes ? ' · ' + tr('cages.routeOther') : ''}</p>
                        <p className="tnum">{routeInfo}</p>
                      </div>
                      {details && desktopSamples && (
                        <GlassBtn size="xs" onClick={() => setRouteSnapshot({
                          name: title, path: cage.appPath ?? '', at: desktopSamples.at, details,
                        })}>{tr('cages.inspectRoutes')}</GlassBtn>
                      )}
                    </div>
                  )}

                  {/* 主体三列高密度工作区：出口线路 | 锁定出口 IP | 一键启动 */}
                  <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
                    {/* 列 1：出口线路 */}
                    <div className="flex flex-col justify-between gap-1.5 rounded-[var(--r-card-inner)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5">
                      <div className="flex items-center justify-between gap-2 text-[length:var(--fs-caption)]">
                        <span className="text-[var(--muted)]">{tr('cages.egress')}</span>
                        {matchedNode?.ms != null && (
                          <span className="tnum font-medium" style={{ color: msColor }}>{matchedNode.ms} ms</span>
                        )}
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className={`min-w-0 truncate text-[length:var(--fs-body)] font-medium ${missingNode ? 'text-[var(--bad)]' : 'text-[var(--text)]'}`}>
                          {cage.egress === 'ispExit' ? tr('cages.egressIsp') : cage.egress.node}
                        </span>
                        <GlassBtn size="xs" onClick={() => setEgressTargetId(cage.id)}>
                          {tr('cages.changeEgress')}
                        </GlassBtn>
                      </div>
                    </div>

                    {/* 列 2：锁定出口 IP */}
                    <div className="flex flex-col justify-between gap-1.5 rounded-[var(--r-card-inner)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5">
                      <div className="flex items-center justify-between gap-2 text-[length:var(--fs-caption)]">
                        <span className="text-[var(--muted)]">{tr('cages.pinned')}</span>
                      </div>
                      <div className="flex min-h-[26px] items-center justify-between gap-2">
                        {waitingPin ? (
                          <span className="truncate text-[length:var(--fs-caption)] font-medium text-[var(--warn)]">{tr('cages.repinPending')}</span>
                        ) : pinnedIp ? (
                          <span className="mono tnum truncate text-[length:var(--fs-body)] font-medium text-[var(--text)]">{pinnedIp}</span>
                        ) : (
                          <span className="truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.notPinned')}</span>
                        )}
                        {(pinnedIp || rt?.reasonCode === 'drift') && (
                          <GlassBtn size="xs" onClick={() => void repinCage(cage)}>
                            {tr('cages.repin')}
                          </GlassBtn>
                        )}
                      </div>
                    </div>

                    {/* 列 3：桌面应用透明隔离状态 或 一键启动隔离浏览器 */}
                    {cageMode === 'cli' ? (
                      <div className="flex flex-col gap-2 rounded-[var(--r-card-inner)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5">
                        <span>{tr('cages.modeCli')}</span>
                        <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('cages.modeCliHint')}</p>
                        <GlassBtn size="xs" disabled={!ready} onClick={() => setCliTargetId(cage.id)}>{tr('cages.cliBtn')}</GlassBtn>
                      </div>
                    ) : cageMode === 'desktopApp' ? (
                      <div className="flex flex-col justify-between gap-1.5 rounded-[var(--r-card-inner)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5">
                        <div className="flex items-center justify-between gap-2 text-[length:var(--fs-caption)]">
                          <span className="truncate text-[var(--muted)]">{tr('cages.desktopBadge')}</span>
                        </div>
                        {cage.enabled ? (
                          <span className="mono truncate text-[length:var(--fs-caption)]" title={cage.appPath ?? undefined}>{cage.appPath?.split(/[\\/]/).pop() || '—'}</span>
                        ) : (
                          <div className="flex items-center gap-2">
                            <input className="fld mono min-w-0 flex-1 px-2" aria-label={tr('cages.desktopPathLabel')}
                              placeholder={tr('cages.desktopPathPlaceholder')} value={desktopPaths[cage.id] ?? cage.appPath ?? ''}
                              onChange={e => setDesktopPaths({ ...desktopPaths, [cage.id]: e.target.value })} />
                            <GlassBtn size="xs" disabled={!desktopPaths[cage.id]?.trim()}
                              onClick={() => void save(cages.map(c => c.id === cage.id ?
                                { ...c, enabled: true, processBound: true, appPath: desktopPaths[cage.id].trim() } : c), tr('cages.saveFailed'))}>
                              {tr('cages.rebind')}
                            </GlassBtn>
                          </div>
                        )}
                        {!cage.enabled && <DesktopSource onPick={path => setDesktopPaths(prev => ({ ...prev, [cage.id]: path }))} />}
                      </div>
                    ) : (
                      <div className="flex flex-col justify-between gap-1.5 rounded-[var(--r-card-inner)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5">
                        <div className="flex items-center justify-between gap-2 text-[length:var(--fs-caption)]">
                          <span className="truncate text-[var(--muted)]">
                            {urlHost ? tr('cages.launchOpenUrl', { host: urlHost }) : tr('cages.launchBlank')}
                          </span>
                          {cage.preset === 'custom' && (
                            <button
                              type="button"
                              onClick={() => setEditUrlId(cage.id)}
                              className="tbtn shrink-0 cursor-pointer text-[length:var(--fs-caption)] font-medium text-[var(--accent)] hover:underline underline-offset-2"
                            >
                              {tr('cages.editUrlBtn')}
                            </button>
                          )}
                        </div>
                        <div className="flex items-center gap-1.5">
                          <GlassBtn
                            size="xs"
                            variant="accent"
                            disabled={busy === cage.id || !ready}
                            onClick={() => void launch(cage.id, 'chrome', url || undefined)}
                          >
                            Chrome
                          </GlassBtn>
                          <GlassBtn
                            size="xs"
                            disabled={busy === cage.id || !ready}
                            onClick={() => void launch(cage.id, 'edge', url || undefined)}
                          >
                            Edge
                          </GlassBtn>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--line)] pt-2.5 text-[length:var(--fs-caption)]">
                    {cageMode === 'desktopApp' && cage.enabled && connected && (
                      <span className="min-w-0 flex-1 text-[var(--muted)]">{tr('cages.desktopActiveHint')}</span>
                    )}
                    {cageMode === 'browser' && (
                      <label className="flex cursor-pointer items-center gap-2 text-[var(--muted)]">
                        <StyleSwitch
                          checked={cage.processBound}
                          onChange={v => void save(cages.map(c => (c.id === cage.id ? { ...c, processBound: v } : c)), tr('cages.saveFailed'))}
                          label={tr('cages.boundNamed', { name: title })}
                        />
                        <span>{tr('cages.bound')}</span>
                      </label>
                    )}
                    {cageMode === 'browser' && cage.processBound ? (
                      <span className="text-[var(--muted)]">{tr('cages.autoOnly')}</span>
                    ) : (
                      <GlassBtn size="xs" variant="clear" disabled={!ready} onClick={() => setEnvCheckTarget('cage:' + cage.id)}>
                        {tr('envCheck.runBtn')}
                      </GlassBtn>
                    )}
                  </div>
                </section>
              );
            })}
          </div>
        </>
      )}

      {routeSnapshot && (
        <RouteDetails snapshot={routeSnapshot} onClose={() => setRouteSnapshot(null)} />
      )}

      {/* 弹窗 1：隔离机制与安全边界说明 */}
      {boundaryOpen && (
        <Dialog
          title={tr('cages.boundaryTitle')}
          description={tr('cages.boundaryDesc')}
          width={540}
          onClose={() => setBoundaryOpen(false)}
          footer={<GlassBtn size="sm" onClick={() => setBoundaryOpen(false)}>{tr('common.close')}</GlassBtn>}
        >
          <div className="flex flex-col gap-3 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
            <p className="text-[var(--text)]">{tr('cages.intro')}</p>
            <ul className="list-disc space-y-2 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] py-3 pr-3.5 pl-7">
              <li>{tr('cages.honestPort')}</li>
              <li>{tr('cages.honestWsl')}</li>
              <li>{tr('cages.honestNoLoopback')}</li>
            </ul>
          </div>
        </Dialog>
      )}

      {/* 弹窗 2：新建隔离环境向导 */}
      {createPreset && (
        <CreateCageDialog
          initialPreset={createPreset}
          usedIds={usedIds}
          ispOn={ispOn}
          nodes={nodes}
          sources={sources}
          onCreate={async (nextCage, customUrl) => {
            // Let the dialog catch failures and keep its draft. Other card edits use a toast.
            await api.setSettings({ cages: [...cages, nextCage] });
            if (customUrl) updateMeta(nextCage.id, { url: customUrl });
          }}
          onClose={() => setCreatePreset(null)}
        />
      )}

      {/* 弹窗 3：可搜索分组选线弹窗 */}
      {egressTarget && (
        <EgressPickerDialog
          value={egressTarget.egress}
          ispOn={ispOn}
          nodes={nodes}
          sources={sources}
          onSelect={nextEgress => {
            if (egressKey(nextEgress) === egressKey(egressTarget.egress)) return;
            void repinCage(egressTarget, nextEgress);
          }}
          onClose={() => setEgressTargetId(null)}
        />
      )}

      {/* 弹窗 4：流量情报与保护诊断对话窗口 */}
      {intelTarget && intelModal && (
        <CageIntelDialog
          cage={intelTarget}
          title={cageTitle(intelTarget)}
          rt={intelRt}
          report={intelRead?.report}
          loading={intelRead?.signature !== intelSyncSig}
          failed={Boolean(intelRead?.failed)}
          connected={connected}
          initialTab={intelModal.tab}
          onRefresh={refreshIntel}
          onAck={host => void ackHost(intelTarget.id, host)}
          onClear={() => void clearTelemetry(intelTarget.id)}
          onClose={() => { setIntelModal(null); setIntelRead(null); }}
        />
      )}

      {/* 弹窗 5：命令行代理配置弹窗 */}
      {cliTarget && (
        <CliProxyDialog
          cage={cliTarget}
          title={cageTitle(cliTarget)}
          runner={cageState(cliTarget, cliRt, connected) === 'open' ? cliRt?.runnerPath : null}
          cliProgram={cliOf(cliTarget)}
          onCliProgramChange={v => setCliMap(prev => ({ ...prev, [cliTarget.id]: v }))}
          onClose={() => setCliTargetId(null)}
        />
      )}

      {/* 弹窗 6：自定义启动网址弹窗 */}
      {editUrlTarget && (
        <EditUrlDialog
          title={cageTitle(editUrlTarget)}
          initialUrl={localMeta[editUrlTarget.id]?.url ?? ''}
          onSave={url => {
            updateMeta(editUrlTarget.id, url ? { url } : null);
            toast({ title: tr('cages.editUrlSaved'), tone: 'ok' });
          }}
          onClose={() => setEditUrlId(null)}
        />
      )}
      {/* 弹窗 7：AI 环境与出口纯净度体检 */}
      {envCheckTarget && (
        <EnvCheckDialog
          cages={cages}
          runtime={runtime}
          connected={connected}
          initialTarget={envCheckTarget}
          onClose={() => setEnvCheckTarget(null)}
        />
      )}
    </div>
  );
}
