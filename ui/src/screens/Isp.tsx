import { useEffect, useMemo, useRef, useState, type HTMLAttributes } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { IS_MOCK } from '../backend';
import type { IspExitKind, IspScope } from '../backend/types';
import { StyleSwitch } from '../ui/fluent';
import { useApp } from '../store';
import { ILock } from '../ui/icons';
import { DownBanner, SubPageHeader } from '../ui/shared';
import { DetailRow, SegmentedControl } from '../ui/kit';
import { LiquidActionButton } from '../ui/gl/LiquidActionButton';
import { Panel, Row } from '../ui/Win';
import { decideIspToggle, ispFormValid, ispFromForm, type IspForm } from './ispForm';

function Field({
  label, value, onChange, placeholder, type = 'text', tnum = false, w = '', inputMode,
}: {
  label: string; value: string; onChange: (v: string) => void; placeholder?: string; type?: string; tnum?: boolean; w?: string; inputMode?: HTMLAttributes<HTMLInputElement>['inputMode'];
}) {
  return (
    <label className={`flex min-w-0 flex-col gap-1.5 ${w}`}>
      <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{label}</span>
      <input
        type={type}
        inputMode={inputMode}
        value={value}
        onChange={e => onChange(e.target.value)}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
        className={`fld h-[34px] px-3 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70 ${tnum ? 'tnum' : ''}`}
      />
    </label>
  );
}

export default function Isp({ embedded = false }: { embedded?: boolean } = {}) {
  const { t, rCtrl, isp, ispFail, conn, ispCfg, ispHasPassword, saveIsp, toast, sources, extNodes, routing, setPage, tr } = useApp();
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 180, popDuration: 160, accentColor: t.accent, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };
  const enabledSources = useMemo(() => sources.filter(s => s.enabled), [sources]);
  const hasOwn = enabledSources.some(s => s.own);
  const policyGroups = useMemo(() => routing.groups ?? [], [routing.groups]);

  // 可作为链式出口的节点：仅排除跳过项，包含原始线路与优选副本
  const usableNodes = useMemo(() => extNodes.filter(n => !n.skipped), [extNodes]);
  const sourceNameById = useMemo(
    () => new Map(sources.map(s => [s.id, s.name])),
    [sources],
  );

  const [exitKind, setExitKind] = useState<IspExitKind>(ispCfg?.exitKind === 'node' ? 'node' : 'server');
  const [exitNode, setExitNode] = useState<string>(ispCfg?.exitNode ?? '');
  const [exitSrcFilter, setExitSrcFilter] = useState<string>('all');
  const [scope, setScope] = useState<IspScope>(
    ispCfg?.scope === 'sources' || ispCfg?.scope === 'all' ? ispCfg.scope : (hasOwn ? 'own' : 'all'),
  );
  const [entrySources, setEntrySources] = useState<string[]>(ispCfg?.entrySources ?? []);
  const [entryGroup, setEntryGroup] = useState<string>(ispCfg?.entryGroup ?? '');
  const [proto, setProto] = useState<'SOCKS5' | 'HTTP'>(ispCfg?.protocol === 'http' ? 'HTTP' : 'SOCKS5');
  const [server, setServer] = useState(ispCfg?.server ?? '');
  const [port, setPort] = useState(String(ispCfg?.port ?? 1080));
  const [user, setUser] = useState(ispCfg?.username ?? '');
  const [pw, setPw] = useState('');
  const [saving, setSaving] = useState(false);

  const loaded = useRef(false);
  useEffect(() => {
    if (!ispCfg || loaded.current) return;
    loaded.current = true;
    setExitKind(ispCfg.exitKind === 'node' ? 'node' : 'server');
    setExitNode(ispCfg.exitNode ?? '');
    setScope(ispCfg.scope === 'sources' || ispCfg.scope === 'all' ? ispCfg.scope : (hasOwn ? 'own' : 'all'));
    setEntrySources(ispCfg.entrySources ?? []);
    setEntryGroup(ispCfg.entryGroup ?? '');
    setProto(ispCfg.protocol === 'http' ? 'HTTP' : 'SOCKS5');
    setServer(ispCfg.server);
    setPort(String(ispCfg.port));
    setUser(ispCfg.username);
  }, [ispCfg, hasOwn]);

  // 切换到「指定订阅」且尚未选过任何来源时，自动预选第一个已启用来源，减少一次点击
  const handleScopeChange = (next: IspScope) => {
    setScope(next);
    if (next === 'sources' && entrySources.length === 0 && enabledSources.length > 0) {
      setEntrySources([enabledSources[0].id]);
    }
  };

  const toggleEntrySource = (id: string) => {
    setEntrySources(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]));
  };

  const filteredExitNodes = useMemo(
    () => usableNodes.filter(n => exitSrcFilter === 'all' || (n.sourceId ?? n.src) === exitSrcFilter),
    [usableNodes, exitSrcFilter],
  );

  const form: IspForm = {
    exitKind, exitNode, scope, entrySources, entryGroup, proto, server, port, user,
  };
  const checkCtx = {
    enabledSourceIds: enabledSources.map(s => s.id),
    hasOwn,
    availableNodeNames: usableNodes.map(n => n.id),
  };
  const valid = ispFormValid(form);

  const toggle = async (v: boolean) => {
    if (saving) return;
    const d = decideIspToggle(v, form, checkCtx, ispCfg);
    if (d.kind === 'none') return;
    if (d.kind === 'warn') {
      toast({ title: d.title, description: d.description, tone: 'warn' });
      return;
    }
    setSaving(true);
    try {
      if (!v) {
        await saveIsp(d.isp, null);
        return;
      }
      if (await saveIsp(d.isp, pw ? pw : null)) setPw('');
    } finally {
      setSaving(false);
    }
  };

  const save = async () => {
    if (saving) return;
    if (isp) {
      const d = decideIspToggle(true, form, checkCtx, ispCfg);
      if (d.kind === 'warn') {
        toast({ title: d.title, description: d.description, tone: 'warn' });
        return;
      }
    }
    setSaving(true);
    try {
      const ok = await saveIsp(ispFromForm(form, isp), pw ? pw : null);
      if (ok) {
        setPw('');
        toast({
          title: tr('isp.savedToast'),
          description: isp && conn === 'on' ? tr('isp.savedLiveDesc') : tr('isp.savedNextDesc'),
          tone: 'ok',
        });
      }
    } finally {
      setSaving(false);
    }
  };

  // 链路预览文案
  const entryLabel = useMemo(() => {
    const grp = entryGroup ? policyGroups.find(g => g.id === entryGroup)?.name : null;
    if (grp) return tr('isp.entryGroupNamed', { name: grp });
    if (scope === 'own') return tr('isp.scopeOwnFull');
    if (scope === 'all') return tr('isp.scopeAllFull');
    const names = entrySources.map(id => sourceNameById.get(id) ?? id);
    return names.length > 0 ? names.join(', ') : tr('isp.noSelectedSource');
  }, [entryGroup, policyGroups, scope, entrySources, sourceNameById, tr]);

  const exitLabel = useMemo(() => {
    if (exitKind === 'node') {
      if (!exitNode) return tr('isp.noExitLine');
      const n = usableNodes.find(x => x.id === exitNode);
      const srcName = n ? sourceNameById.get(n.sourceId ?? n.src) : null;
      return srcName ? `${exitNode} (${srcName})` : exitNode;
    }
    return server.trim() ? `${proto} ${server.trim()}:${port || '1080'}` : tr('isp.noExitServer');
  }, [exitKind, exitNode, usableNodes, sourceNameById, server, proto, port, tr]);

  return (
    <div className="flex flex-col gap-[var(--sp-4)] pb-4">
      {!embedded && <SubPageHeader title={tr('isp.title')} backLabel={tr('nav.network')} onBack={() => setPage('network')} />}
      {conn === 'down' && <DownBanner />}

      <Panel>
        <Row
          label={tr('isp.enableLabel')}
          hint={isp ? tr('isp.enableOnHint') : tr('isp.enableOffHint')}
        >
          <StyleSwitch checked={isp} onChange={toggle} label={tr('isp.enableLabel')} />
        </Row>

        <DetailRow title={tr('isp.entryTitle')} testid="isp-entry" value={entryLabel} width={560}>
          <Row
            label={tr('isp.scopeLabel')}
            hint={
              scope === 'own'
                ? tr('isp.scopeOwnHint')
                : scope === 'sources'
                  ? tr('isp.scopeSourcesHint')
                  : tr('isp.scopeAllHint')
            }
          >
            <SegmentedControl<IspScope>
              label={tr('isp.scopeAria')}
              value={scope}
              onChange={handleScopeChange}
              items={[
                { value: 'own', label: tr('isp.scopeOwn') },
                { value: 'sources', label: tr('isp.scopeSources') },
                { value: 'all', label: tr('isp.scopeAll') },
              ]}
            />
          </Row>

          {scope === 'sources' && (
            <div className="flex flex-wrap items-center gap-1.5 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2.5">
              <span className="mr-1 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('isp.entrySourcesLabel')}</span>
              {enabledSources.length === 0 ? (
                <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('isp.noEnabledSources')}</span>
              ) : (
                enabledSources.map(s => {
                  const active = entrySources.includes(s.id);
                  return (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => toggleEntrySource(s.id)}
                      aria-pressed={active}
                      data-on={active || undefined}
                      className="chip"
                    >
                      <span data-cap-label>{s.name}{s.own ? ` · ${tr('subs.tagSelf')}` : ''}</span>
                    </button>
                  );
                })
              )}
            </div>
          )}

          {policyGroups.length > 0 && (
            <Row label={tr('isp.entryGroupLabel')} hint={tr('isp.entryGroupHint')}>
              <GlideSelect
                {...sel}
                value={entryGroup || '__default__'}
                onChange={v => setEntryGroup(v === '__default__' ? '' : v)}
                align="right"
                menuWidth={220}
                ariaLabel={tr('isp.entryGroupAria')}
                options={[
                  { value: '__default__', label: tr('isp.entryGroupDefault') },
                  ...policyGroups.map(g => ({ value: g.id, label: g.name })),
                ]}
              />
            </Row>
          )}
        </DetailRow>

        <form className="border-t border-[var(--line)] pt-[var(--sp-3)]" onSubmit={e => { e.preventDefault(); if (valid && !saving) void save(); }}>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <span className="text-[length:var(--fs-body)] font-medium">{tr('isp.exitKindLabel')}</span>
            <SegmentedControl<IspExitKind>
              label={tr('isp.exitKindAria')}
              value={exitKind}
              onChange={setExitKind}
              items={[
                { value: 'server', label: tr('isp.exitServer') },
                { value: 'node', label: tr('isp.exitNode') },
              ]}
            />
          </div>

          {exitKind === 'server' ? (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="text-[length:var(--fs-body)] font-medium">{tr('isp.protoLabel')}</span>
                <SegmentedControl<'SOCKS5' | 'HTTP'>
                  label={tr('isp.protoAria')}
                  value={proto}
                  onChange={setProto}
                  items={[{ value: 'SOCKS5', label: 'SOCKS5' }, { value: 'HTTP', label: 'HTTP' }]}
                />
              </div>
              <div className="grid grid-cols-[minmax(0,1fr)_90px] gap-3">
                <Field label={tr('isp.serverLabel')} value={server} onChange={setServer} placeholder={tr('isp.serverPlaceholder')} tnum />
                <Field label={tr('isp.portLabel')} value={port} onChange={v => setPort(v.replace(/\D/g, '').slice(0, 5))} inputMode="numeric" tnum />
              </div>
              <div className="isp-fields grid grid-cols-2 gap-3">
                <Field label={tr('isp.userLabel')} value={user} onChange={setUser} />
                <Field label={tr('isp.pwLabel')} type="password" value={pw} onChange={setPw} placeholder={ispHasPassword ? tr('isp.pwSavedPlaceholder') : ''} />
              </div>
              <div className="flex items-center gap-2 rounded-[var(--r-ctrl)] bg-[var(--bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--muted)]">
                <ILock />
                <span>{tr('isp.pwSecurityNote')}</span>
              </div>
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              <div className="isp-fields grid grid-cols-2 gap-3">
                <div className="flex flex-col gap-1.5">
                  <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('isp.filterBySource')}</span>
                  <GlideSelect
                    {...sel}
                    size="md"
                    value={exitSrcFilter}
                    onChange={nextFilter => {
                      setExitSrcFilter(nextFilter);
                      if (exitNode && nextFilter !== 'all') {
                        const stillVisible = usableNodes.some(n => n.id === exitNode && (n.sourceId ?? n.src) === nextFilter);
                        if (!stillVisible) setExitNode('');
                      }
                    }}
                    menuWidth={240}
                    ariaLabel={tr('isp.filterBySourceAria')}
                    options={[
                      { value: 'all', label: tr('isp.allSubs') },
                      ...enabledSources.map(s => ({ value: s.id, label: s.name })),
                    ]}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('isp.targetExitLine')}</span>
                  <GlideSelect
                    {...sel}
                    size="md"
                    value={exitNode}
                    onChange={setExitNode}
                    placeholder={tr('isp.pickLinePlaceholder')}
                    align="right" menuWidth={280}
                    ariaLabel={tr('isp.targetExitLine')}
                    options={filteredExitNodes.map(n => ({
                      value: n.id,
                      label: n.name,
                      tag: `${sourceNameById.get(n.sourceId ?? n.src) ?? n.src} · ${n.proto}`,
                    }))}
                  />
                </div>
              </div>
              <div className="rounded-[var(--r-ctrl)] bg-[var(--bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--muted)]">
                {tr('isp.loopNote')}
              </div>
            </div>
          )}

          <div className="mt-3 flex flex-wrap items-center gap-2 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2 text-[length:var(--fs-caption)]">
            <span className="text-[var(--muted)]">{tr('isp.pathLabel')}</span>
            <span className="font-medium text-[var(--text)]">{tr('isp.pathEntry', { label: entryLabel })}</span>
            <span className="text-[var(--muted)]">→</span>
            <span className="font-medium text-[var(--accent)]">{tr('isp.pathExit', { label: exitLabel })}</span>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2.5 pt-1">
            <LiquidActionButton
              state={saving ? 'pending' : 'idle'}
              onAction={() => save()}
              disabled={!valid || saving}
              pendingLabel={tr('common.saving')}
            >
              {tr('isp.saveAndApply')}
            </LiquidActionButton>
            <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('isp.retestHint')}</span>
            {IS_MOCK && (
              <button type="button" onClick={ispFail} className="btn ml-auto text-[var(--muted)]">
                {tr('isp.simulateFail')}
              </button>
            )}
          </div>
        </form>
      </Panel>
    </div>
  );
}
