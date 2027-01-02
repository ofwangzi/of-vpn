import { useEffect, useMemo, useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { useApp } from '../store';
import type { RuleAction, TrafficPurpose, UiConn } from '../backend';
import type { DictKey } from '../i18n';
import { Dialog, Empty, Section } from '../ui/kit';
import { GlassBtn, GlassSearchPill } from '../ui/gl/NativeGlass';
import { ACTIONS, connectionRuleTargets, localizedActionLabel, localizedKindLabel, routingForConnection, type ConnectionRuleTarget } from './rulesModel';

const KB = 1024;
function fmtBytes(n: number): string {
  if (!n) return '0 B';
  if (n >= KB * KB * KB) return `${(n / (KB * KB * KB)).toFixed(1)} GB`;
  if (n >= KB * KB) return `${(n / (KB * KB)).toFixed(1)} MB`;
  if (n >= KB) return `${Math.round(n / KB)} KB`;
  return `${n} B`;
}
function fmtAge(s: number, tr: ReturnType<typeof useApp>['tr']): string {
  if (s < 60) return tr('conns.ageSec', { n: s });
  if (s < 3600) return tr('conns.ageMin', { n: Math.floor(s / 60) });
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  return m ? tr('conns.ageHourMin', { h, m }) : tr('conns.ageHour', { h });
}

/** 统一使用 kit.Dialog + GlideSelect，淘汰原生 <dialog> 与 <select>。 */
function ConnectionRuleDialog({ targets, onClose }: { targets: ConnectionRuleTarget[]; onClose: () => void }) {
  const { routing, saveRouting, toast, isp, t, rCtrl, locale, tr } = useApp();
  const kindLabel = localizedKindLabel(locale);
  const actionLabel = localizedActionLabel(locale);
  const groups = routing.groups ?? [];
  const [index, setIndex] = useState(0);
  const [action, setAction] = useState<string>('proxy');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const target = targets[index];
  const save = async () => {
    if (!action || saving) return;
    const group = action.startsWith('group:') ? action.slice(6) : null;
    const ruleAction = (group ? 'proxy' : action) as RuleAction;
    const result = routingForConnection(routing, target, ruleAction, group);
    if ('error' in result) { setError(result.error); return; }
    setSaving(true);
    if (await saveRouting(result.routing)) {
      toast({ title: tr('conns.ruleSaved'), tone: 'ok' });
      onClose();
    } else {
      setSaving(false);
    }
  };
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 180, popDuration: 160, accentColor: t.accent, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };

  return (
    <Dialog title={tr('conns.ruleDialogTitle')} description={tr('conns.ruleDialogDesc')} onClose={() => { if (!saving) onClose(); }} width={460} scroll={false}
      footer={<>
        <button type="button" onClick={onClose} disabled={saving} className="btn">{tr('common.cancel')}</button>
        <button type="button" onClick={() => void save()} disabled={!action || saving} className="btn-accent disabled:opacity-50">{saving ? tr('common.saving') : tr('conns.saveRule')}</button>
      </>}>
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-3">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('conns.matchScope')}</span>
          <GlideSelect {...sel} value={String(index)} onChange={v => { setIndex(Number(v)); setError(null); }} menuWidth={180} align="right" ariaLabel={tr('conns.matchScope')}
            options={targets.map((item, i) => ({ value: String(i), label: kindLabel[item.kind] }))} />
        </div>
        <div className="mono break-all rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2 text-[length:var(--fs-caption)]" title={target.value}>{target.value}</div>
        <div className="flex items-center justify-between gap-3">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('rules.actionLabel')}</span>
          <GlideSelect {...sel} value={action} onChange={v => { setAction(v); setError(null); }} menuWidth={200} align="right" ariaLabel={tr('rules.actionLabel')}
            options={[
              ...ACTIONS.map(a => ({ value: a, label: a === 'proxy' && isp ? tr('conns.viaFixedExit') : actionLabel[a] })),
              ...groups.map(g => ({ value: `group:${g.id}`, label: tr('conns.groupSuffix', { name: g.name }) })),
            ]} />
        </div>
        {error && <p role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{error}</p>}
      </div>
    </Dialog>
  );
}

const PURPOSE_KEYS: Record<TrafficPurpose, DictKey> = {
  core: 'intel.purpose.core',
  telemetry: 'intel.purpose.telemetry',
  errorReporting: 'intel.purpose.errorReporting',
  infrastructure: 'intel.purpose.infrastructure',
  unknown: 'intel.purpose.unknown',
};

function purposeTone(p: TrafficPurpose): string {
  if (p === 'core') return 'var(--ok)';
  if (p === 'telemetry' || p === 'errorReporting') return 'var(--warn, var(--bad))';
  if (p === 'unknown') return 'var(--muted)';
  return 'var(--muted)';
}

type ConnScopeFilter = 'all' | 'cage' | 'telemetry' | 'unknown';

function Row({ c, onClose, onRule }: { c: UiConn; onClose: (id: string) => void; onRule: (targets: ConnectionRuleTarget[]) => void }) {
  const { tr } = useApp();
  const total = c.up + c.down;
  const targets = connectionRuleTargets(c);
  const intel = c.intel;
  const intelTip = intel
    ? [intel.vendor, tr(`intel.basis.${intel.basisCode}` as DictKey), intel.mixedUse ? tr('intel.mixedUse') : ''].filter(Boolean).join(' · ')
    : undefined;
  return (
    <div className="cv-row group grid grid-cols-1 items-center gap-3 border-t border-[var(--line)] py-2.5 first:border-t-0 min-[680px]:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_auto]"
      data-testid="conn-row" data-host={c.host}>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="truncate text-[length:var(--fs-body)] font-medium" title={c.dest}>{c.host || '—'}</span>
          <span className="tag uppercase">{c.network}</span>
          {c.cageId && <span className="tag text-[var(--accent)]">{tr('conns.cageTag', { id: c.cageId })}</span>}
          {intel && (intel.purpose !== 'unknown' || c.cageId) && (
            <span className="tag" style={{ color: purposeTone(intel.purpose) }} title={intelTip}>
              {tr(PURPOSE_KEYS[intel.purpose])}
            </span>
          )}
        </div>
        <div className="tnum mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={c.processPath || undefined}>
          {c.process ? `${c.process} · ` : ''}{c.chain || 'direct'}{c.rule ? ` · ${c.rule}` : ''}
        </div>
      </div>
      <div className="tnum text-right text-[length:var(--fs-caption)] leading-tight text-[var(--muted)]">
        <div className="font-medium text-[var(--text)]">{fmtBytes(total)}</div>
        <div className="mt-0.5">↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)} · {fmtAge(c.age, tr)}</div>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        <button type="button" data-testid="connection-rule" aria-label={tr('conns.ruleAria', { target: c.host || c.process })}
          onClick={() => onRule(targets)} disabled={!targets.length} className="btn btn-sm disabled:opacity-40">
          {tr('conns.ruleBtn')}
        </button>
        <button type="button" aria-label={tr('conns.closeAria', { target: c.host || c.dest })} onClick={() => onClose(c.id)}
          className="btn btn-sm opacity-70 transition-opacity group-hover:opacity-100 focus-visible:opacity-100">
          {tr('conn.disconnect')}
        </button>
      </div>
    </div>
  );
}

export default function Connections({ embedded = false }: { embedded?: boolean } = {}) {
  const { conn, since, conns, connsErr, loadConns, closeConn, closeAllConns, askConfirm, visible, tr } = useApp();
  const [ruleTargets, setRuleTargets] = useState<ConnectionRuleTarget[] | null>(null);
  const [q, setQ] = useState('');
  const [scope, setScope] = useState<ConnScopeFilter>('all');
  // 冻结快照绑定当前连接会话 since：断网/断开或重连后自动失效，不残留旧会话且避免 effect 内同步 setState
  const [frozenSnap, setFrozenSnap] = useState<{ session: number | null; list: UiConn[] } | null>(null);
  const live = conn === 'on' || conn === 'down';
  const paused = live && frozenSnap !== null && frozenSnap.session === since;
  const frozen = paused ? frozenSnap.list : null;

  // 组件挂载即拉取与轮询，无论独立打开还是嵌在「分流 → 应用连接」页签内都能实时更新
  useEffect(() => {
    if (!visible || !live || paused) return;
    // Starting another read invalidates the last one, even when it is still pending.
    let pending = false;
    const tick = () => {
      if (pending) return;
      pending = true;
      void loadConns().finally(() => { pending = false; });
    };
    tick();
    const h = window.setInterval(tick, 2000);
    return () => clearInterval(h);
  }, [visible, live, paused, loadConns]);

  const list = useMemo(() => (paused && frozen ? frozen : (conns ?? [])), [paused, frozen, conns]);
  // Before the first poll of this session answers, `conns` is null: show "reading" instead of
  // claiming there are no active connections.
  const loading = !paused && conns === null && !connsErr;
  const filtered = useMemo(() => {
    const scoped = list.filter(c => {
      if (scope === 'cage') return !!c.cageId;
      if (scope === 'telemetry') return c.intel?.purpose === 'telemetry' || c.intel?.purpose === 'errorReporting';
      if (scope === 'unknown') return (c.intel?.purpose ?? 'unknown') === 'unknown';
      return true;
    });
    const needle = q.trim().toLowerCase();
    if (!needle) return scoped;
    return scoped.filter(c =>
      c.host.toLowerCase().includes(needle)
      || c.dest.toLowerCase().includes(needle)
      || c.process.toLowerCase().includes(needle)
      || c.chain.toLowerCase().includes(needle)
      || c.rule.toLowerCase().includes(needle)
      || (c.cageId ?? '').toLowerCase().includes(needle)
      || (c.intel?.vendor ?? '').toLowerCase().includes(needle));
  }, [list, q, scope]);
  const { up, down } = useMemo(() => filtered.reduce((a, c) => ({ up: a.up + c.up, down: a.down + c.down }), { up: 0, down: 0 }), [filtered]);

  const togglePause = () => {
    if (!paused) {
      setFrozenSnap({ session: since, list: conns ?? [] });
    } else {
      setFrozenSnap(null);
    }
  };
  const closeOne = async (id: string) => {
    const ok = await closeConn(id);
    if (ok && paused) setFrozenSnap(prev => (prev ? { ...prev, list: prev.list.filter(c => c.id !== id) } : prev));
  };
  const all = async () => {
    if (await askConfirm(tr('conns.closeAllConfirm'), tr('conns.closeAll'), { danger: true })) {
      const ok = await closeAllConns();
      if (ok && paused) setFrozenSnap(prev => (prev ? { ...prev, list: [] } : prev));
    }
  };

  return (
    <div className="flex flex-col gap-[var(--grid-gutter)]">
      {!embedded && <h1 className="page-title">{tr('conns.title')}</h1>}
      {!live ? (
        <Section>
          <Empty title={tr('conns.notConnectedTitle')} text={tr('conns.notConnectedText')} />
        </Section>
      ) : (
        <Section
          title={filtered.length ? tr('conns.activeCount', { shown: filtered.length, ofTotal: filtered.length !== list.length ? `/${list.length}` : '', bytes: fmtBytes(up + down) }) : tr('conns.activeTitle')}
          hint={filtered.length ? `${paused ? tr('conns.pausedPrefix') : tr('conns.autoRefreshPrefix')}↑ ${fmtBytes(up)} · ↓ ${fmtBytes(down)}` : tr('conns.emptyHint')}
          actions={
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <GlassSearchPill
                value={q}
                onChange={setQ}
                placeholder={tr('conns.searchPlaceholder')}
                ariaLabel={tr('conns.searchAria')}
                clearLabel={tr('common.clear')}
                elevation="inset"
                className="w-48"
              />
              <GlassBtn variant="clear" size="sm" elevation="inset" disabled={loading || (!paused && !!connsErr)} onClick={togglePause} data-testid="conns-pause">
                {paused ? tr('conns.resume') : tr('conns.pause')}
              </GlassBtn>
              {list.length > 0 && (
                <GlassBtn variant="clear" size="sm" elevation="inset" onClick={() => void all()} data-testid="close-all-conns">
                  {tr('conns.closeAll')}
                </GlassBtn>
              )}
            </div>
          }>
          {list.length > 0 && (
            <div className="mb-2 flex flex-wrap items-center gap-1.5" data-testid="conns-scope-filter">
              {([
                ['all', 'conns.filterAll'],
                ['cage', 'conns.filterCage'],
                ['telemetry', 'conns.filterTelemetry'],
                ['unknown', 'conns.filterUnknown'],
              ] as const).map(([key, labelKey]) => (
                <GlassBtn key={key} variant={scope === key ? 'accent' : 'clear'} size="xs" elevation="inset" aria-pressed={scope === key} onClick={() => setScope(key)}>
                  {tr(labelKey)}
                </GlassBtn>
              ))}
            </div>
          )}
          {!paused && connsErr ? (
            <div className="py-6 text-center text-[length:var(--fs-caption)] text-[var(--bad)]" data-testid="conns-error">{connsErr}</div>
          ) : loading ? (
            <div className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" role="status" data-testid="conns-loading">
              {tr('common.reading')}
            </div>
          ) : filtered.length === 0 ? (
            <div className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="conns-empty">
              {q.trim() ? tr('conns.emptyFiltered') : tr('conns.emptyIdle')}
            </div>
          ) : (
            <div className="bounded-list scroll-thin max-h-[min(48vh,430px)]" data-testid="connection-list">
              {filtered.map(c => <Row key={c.id} c={c} onClose={id => void closeOne(id)} onRule={setRuleTargets} />)}
            </div>
          )}
        </Section>
      )}
      {ruleTargets && <ConnectionRuleDialog targets={ruleTargets} onClose={() => setRuleTargets(null)} />}
      {paused && (
        <div className="px-0.5 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
          {tr('conns.pausedNote')}
        </div>
      )}
    </div>
  );
}
