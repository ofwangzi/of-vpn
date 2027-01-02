import { useRef, useState, type ReactNode, type RefObject } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import type { CuratedId, CuratedRuleSet, RuleAction, RuleKind, Routing, UserRule } from '../backend';
import type { DictKey } from '../i18n/zh-CN';
import { useApp } from '../store';
import { isMasterDetailTier, useViewport } from '../hooks/useViewportTier';
import { StyleSwitch } from '../ui/fluent';
import { IDown, ILock, IUp } from '../ui/icons';
import { Check, Dialog } from '../ui/kit';
import { GlassBtn } from '../ui/gl/NativeGlass';
import { SubPageHeader } from '../ui/shared';
import { Panel, Row } from '../ui/Win';
import { fixedExitLabel } from './fixedExitEntry';
import { ACTIONS, KINDS, MAX_RULES, localizedActionLabel, localizedKindHint, localizedKindLabel, move, newId, normalizeValue, remove, upsert, validateRouting } from './rulesModel';

const ACTION_TONE: Record<RuleAction, string> = { direct: 'var(--ok)', proxy: 'var(--accent)', reject: 'var(--bad)' };

function Locked({ label, hint, value }: { label: string; hint: string; value: string }) {
  return (
    <Row label={<span className="flex items-center gap-1.5"><span className="text-[var(--muted)]"><ILock /></span>{label}</span>} hint={hint}>
      <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{value}</span>
    </Row>
  );
}

interface Draft { id: string | null; kind: RuleKind; value: string; action: RuleAction; group: string | null; note: string }
const EMPTY: Draft = { id: null, kind: 'domainSuffix', value: '', action: 'direct', group: null, note: '' };

function RuleFormFields({
  draft,
  setDraft,
  error,
  onSave,
  valueRef,
}: {
  draft: Draft;
  setDraft: (d: Draft) => void;
  error: string | null;
  onSave: () => void;
  valueRef: RefObject<HTMLInputElement | null>;
}) {
  const { t, rCtrl, routing, locale, tr } = useApp();
  const kindLabel = localizedKindLabel(locale);
  const kindHint = localizedKindHint(locale);
  const actionLabel = localizedActionLabel(locale);
  const groups = routing.groups ?? [];
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 180, popDuration: 160, accentColor: t.accent, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };
  return (
    <form id="rule-dialog-form" data-testid="rule-form" className="flex flex-col gap-3"
      onSubmit={e => { e.preventDefault(); onSave(); }}>
      <div className="flex flex-wrap items-end gap-2.5">
        <label className="flex flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('rules.kindLabel')}</span>
          <GlideSelect {...sel} value={draft.kind} onChange={v => setDraft({ ...draft, kind: v as RuleKind })} menuWidth={160} ariaLabel={tr('rules.kindAria')}
            options={KINDS.map(k => ({ value: k, label: kindLabel[k] }))} />
        </label>
        <label className="flex min-w-[200px] flex-1 flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('rules.valueLabel')}</span>
          <input ref={valueRef} type="text" data-testid="rule-value" value={draft.value} onChange={e => setDraft({ ...draft, value: e.target.value })} placeholder={kindHint[draft.kind]}
            autoComplete="off" spellCheck={false} aria-invalid={!!error}
            className="fld tnum h-[34px] bg-[var(--surface)] px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        </label>
      </div>
      <div className="flex flex-wrap items-end gap-2.5">
        <label className="flex flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('rules.actionLabel')}</span>
          <GlideSelect {...sel} value={draft.group ? `group:${draft.group}` : draft.action}
            onChange={v => { const group = v.startsWith('group:') ? v.slice(6) : null; setDraft({ ...draft, group, action: group ? 'proxy' : v as RuleAction }); }}
            menuWidth={180} ariaLabel={tr('rules.actionLabel')}
            options={[...ACTIONS.map(a => ({ value: a, label: actionLabel[a] })), ...groups.map(g => ({ value: `group:${g.id}`, label: g.name }))]} />
        </label>
        <label className="flex min-w-[180px] flex-1 flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('rules.noteLabel')}</span>
          <input type="text" data-testid="rule-note" value={draft.note} maxLength={100} onChange={e => setDraft({ ...draft, note: e.target.value })} autoComplete="off"
            className="fld h-[34px] bg-[var(--surface)] px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none" />
        </label>
      </div>
      <div className="text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">{kindHint[draft.kind]}</div>
      {error && <div role="alert" data-testid="rule-error" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{error}</div>}
    </form>
  );
}

function IconBtn({ label, onClick, disabled, children, testid }: { label: string; onClick: () => void; disabled?: boolean; children: ReactNode; testid?: string }) {
  return (
    <button type="button" aria-label={label} title={label} data-testid={testid} onClick={onClick} disabled={disabled}
      className="flex h-[28px] min-w-[28px] cursor-pointer items-center justify-center rounded-[var(--r-ctrl-inner)] px-1.5 text-[length:var(--fs-caption)] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-30">
      {children}
    </button>
  );
}

function FixedExitEntry({ enabled, exit, onOpen }: { enabled: boolean; exit: string; onOpen: () => void }) {
  const { tr } = useApp();
  const state = enabled ? tr('rules.fixedExitOn') : tr('rules.fixedExitOff');
  return (
    <button type="button" data-testid="rules-fixed-exit" data-enabled={enabled} onClick={onOpen} aria-haspopup="dialog"
      aria-label={tr('rules.fixedExitAria', { state })}
      className="card flex w-full min-w-0 cursor-pointer items-center gap-3 px-[var(--sp-4)] py-[var(--sp-3)] text-left transition-colors hover:bg-[var(--hover)]">
      <span aria-hidden="true" className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full ${enabled ? 'bg-[var(--sel)] text-[var(--accent)]' : 'bg-[var(--hover)] text-[var(--muted)]'}`}><ILock /></span>
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="flex flex-wrap items-center gap-2 text-[length:var(--fs-body)] font-medium">
          {tr('rules.fixedExitTitle')}
          <span data-testid="rules-fixed-exit-state" className={`pill ${enabled ? 'pill-info' : 'pill-mute'}`}><span data-cap-label>{state}</span></span>
        </span>
        <span className="truncate text-[length:var(--fs-caption)] text-[var(--muted)]">
          {enabled ? tr('rules.fixedExitOnHint', { exit }) : tr('rules.fixedExitOffHint')}
        </span>
      </span>
      <span aria-hidden="true" className="flex shrink-0 items-center gap-1 text-[length:var(--fs-caption)] text-[var(--accent)]">
        {tr('rules.fixedExitManage')}
        <svg width="12" height="12" viewBox="0 0 12 12" fill="none"><path d="m4.5 2.5 3.5 3.5-3.5 3.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" /></svg>
      </span>
    </button>
  );
}


const CURATED: { id: CuratedId; label: DictKey; hint?: DictKey; action: RuleAction }[] = [
  { id: 'ads', label: 'rules.curated.ads', hint: 'rules.curated.adsHint', action: 'reject' },
  { id: 'netflix', label: 'rules.curated.netflix', action: 'proxy' },
  { id: 'youtube', label: 'rules.curated.youtube', action: 'proxy' },
  { id: 'disney', label: 'rules.curated.disney', action: 'proxy' },
  { id: 'ai', label: 'rules.curated.ai', hint: 'rules.curated.aiHint', action: 'proxy' },
  { id: 'telegram', label: 'rules.curated.telegram', action: 'proxy' },
  { id: 'apple', label: 'rules.curated.apple', action: 'proxy' },
  { id: 'microsoft', label: 'rules.curated.microsoft', action: 'proxy' },
  { id: 'games', label: 'rules.curated.games', action: 'proxy' },
];

function CuratedPanel({ routing, commit, saving }: { routing: Routing; commit: (next: Routing) => Promise<boolean>; saving: boolean }) {
  const { tr, locale, t, rCtrl } = useApp();
  const groups = routing.groups ?? [];
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 180, popDuration: 160, accentColor: t.accent, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };
  const stored = routing.ruleSets ?? [];
  const actionLabel = localizedActionLabel(locale);
  const update = (id: CuratedId, patch: Partial<CuratedRuleSet>) => {
    const def = CURATED.find(c => c.id === id)!;
    const prev = stored.find(c => c.id === id) ?? { id, enabled: false, action: def.action, group: null };
    const next = { ...prev, ...patch };
    const ruleSets = stored.some(c => c.id === id) ? stored.map(c => (c.id === id ? next : c)) : [...stored, next];
    return commit({ ...routing, ruleSets });
  };
  return (
    <Panel title={tr('rules.curatedTitle')}>
      <div className="bounded-list scroll-thin max-h-[min(36vh,320px)]" data-testid="curated-rules">
        <p className="pb-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('rules.curatedHint')}</p>
        {CURATED.map(def => {
          const cur = stored.find(c => c.id === def.id);
          const enabled = cur?.enabled ?? false;
          const action = cur?.action ?? def.action;
          const group = cur?.group ?? null;
          const name = tr(def.label);
          return (
            <div key={def.id} data-testid={'curated-' + def.id} className="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-2 border-t border-[var(--line)] py-2">
              <span className="flex min-w-0 flex-col">
                <span className={'text-[length:var(--fs-body)] ' + (enabled ? '' : 'text-[var(--muted)]')}>{name}</span>
                {def.hint && <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr(def.hint)}</span>}
              </span>
              <GlideSelect {...sel} value={group ? 'group:' + group : action} disabled={saving}
                onChange={v => {
                  const g = v.startsWith('group:') ? v.slice(6) : null;
                  void update(def.id, { group: g, action: g ? 'proxy' : (v as RuleAction) });
                }}
                menuWidth={180} ariaLabel={tr('rules.curatedAction', { name })}
                options={[...ACTIONS.map(a => ({ value: a, label: actionLabel[a] })), ...groups.map(g => ({ value: 'group:' + g.id, label: g.name }))]} />
              <StyleSwitch checked={enabled} onChange={v => void update(def.id, { enabled: v })} label={tr('rules.curatedEnable', { name })} />
            </div>
          );
        })}
        <p className="pt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('rules.curatedBundled')}</p>
      </div>
    </Panel>
  );
}

export default function Rules({ embedded = false }: { embedded?: boolean } = {}) {
  const { routing, saveRouting, setPage, openSettings, isp, ispCfg, askConfirm, toast, locale, tr } = useApp();
  const { tier } = useViewport();
  const masterDetail = isMasterDetailTier(tier);
  const kindLabel = localizedKindLabel(locale);
  const actionLabel = localizedActionLabel(locale);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const valueInputRef = useRef<HTMLInputElement | null>(null);
  const rules = routing.rules;
  const enabledCount = rules.filter(r => r.enabled).length;
  const out = isp ? tr('isp.title') : tr('rules.proxyOut');

  const commit = async (next: Routing, inDialog = false) => {
    if (saving) return false;
    const e = validateRouting(next);
    if (e) {
      if (inDialog) setError(e);
      else toast({ title: e, tone: 'bad' });
      return false;
    }
    setSaving(true);
    try {
      return await saveRouting(next);
    } finally {
      setSaving(false);
    }
  };
  const save = async () => {
    if (!draft || saving) return;
    const n = normalizeValue(draft.kind, draft.action, draft.value);
    if ('error' in n) { setError(n.error); return; }
    const old = rules.find(r => r.id === draft.id);
    const rule: UserRule = { id: draft.id ?? newId(), kind: draft.kind, value: n.value, action: draft.action, group: draft.group, enabled: old?.enabled ?? true, note: draft.note.trim() };
    const dup = rules.find(r => r.id !== rule.id && r.kind === rule.kind && r.value.toLowerCase() === rule.value.toLowerCase());
    if (dup) { setError(tr('rules.dupError')); return; }
    if (await commit({ ...routing, rules: upsert(rules, rule) }, true)) { setDraft(null); setError(null); }
  };
  const edit = (r: UserRule) => { setDraft({ id: r.id, kind: r.kind, value: r.value, action: r.action, group: r.group ?? null, note: r.note }); setError(null); };

  return (
    <div className="flex flex-col gap-[var(--sp-3)] pb-4" data-testid="rules-page">
      {!embedded && <SubPageHeader title={tr('rules.title')} backLabel={tr('nav.network')} onBack={() => setPage('network')} />}

      {/* P1-6：全局固定出口的显眼入口；只展示状态并打开既有的固定出口页面，不复制其设置逻辑 */}
      <FixedExitEntry enabled={isp} exit={fixedExitLabel(ispCfg, tr('rules.fixedExitNoTarget'))} onOpen={() => openSettings('isp')} />

      {/* 用户规则前置到首屏，宽屏右侧内联编辑/检视，窄屏使用 Dialog */}
      <div inert={saving} className={masterDetail ? 'grid items-start gap-[var(--sp-4)] grid-cols-[minmax(0,1.25fr)_minmax(300px,0.9fr)]' : 'flex flex-col gap-[var(--sp-3)]'}>
        <div className="flex min-w-0 flex-col gap-[var(--sp-3)]">
          <Panel title={tr('rules.panelTitle', { enabled: enabledCount, total: rules.length })} right={
            <GlassBtn variant="accent" size="sm" data-testid="rule-add" disabled={rules.length >= MAX_RULES} onClick={() => { setDraft({ ...EMPTY }); setError(null); }}>
              {tr('rules.addBtn')}
            </GlassBtn>
          }>
            <div className="flex flex-col gap-2">
              <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                {tr('rules.intro')}
              </p>
              {rules.length === 0 && <div className="py-4 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('rules.empty')}</div>}
              <ol className="bounded-list scroll-thin max-h-[min(42vh,380px)]" data-testid="rule-list">
                {rules.map((r, i) => (
                  <li key={r.id} data-testid="rule-row" data-rule-value={r.value} className={`border-t border-[var(--line)] py-2 first:border-t-0 ${masterDetail && draft?.id === r.id ? 'rounded-[var(--r-ctrl)] bg-[var(--sel)] px-2' : ''}`}>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="tnum w-5 shrink-0 text-right text-[length:var(--fs-caption)] text-[var(--muted)]">{i + 1}</span>
                      <span title={r.enabled ? tr('common.enabled') : tr('common.disabled')}><Check label="" ariaLabel={tr('rules.enableAria', { value: r.value })} checked={r.enabled} onChange={v => commit({ ...routing, rules: upsert(rules, { ...r, enabled: v }) })} /></span>
                      <span className="tag shrink-0">{kindLabel[r.kind]}</span>
                      <span className={`tnum min-w-0 flex-[1_1_8rem] truncate text-[length:var(--fs-body)] ${r.enabled ? '' : 'text-[var(--muted)] line-through'}`} title={r.value}>{r.value}</span>
                      {!r.enabled && <span className="tag shrink-0">{tr('common.disabled')}</span>}
                      {r.note && <span className="max-w-[140px] shrink truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={r.note}>{r.note}</span>}
                      <span className="shrink-0 text-[length:var(--fs-caption)] font-semibold" style={{ color: r.enabled ? ACTION_TONE[r.action] : 'var(--muted)' }}>{r.group ? (routing.groups ?? []).find(g => g.id === r.group)?.name ?? tr('rules.groupFallback') : r.action === 'proxy' ? tr('rules.viaOut', { out }) : actionLabel[r.action]}</span>
                      <span className="ml-auto flex shrink-0 items-center">
                        <IconBtn label={tr('common.moveUp')} testid="rule-up" disabled={i === 0} onClick={() => commit({ ...routing, rules: move(rules, i, -1) })}><IUp /></IconBtn>
                        <IconBtn label={tr('common.moveDown')} testid="rule-down" disabled={i === rules.length - 1} onClick={() => commit({ ...routing, rules: move(rules, i, 1) })}><IDown /></IconBtn>
                        <IconBtn label={tr('common.edit')} testid="rule-edit" onClick={() => edit(r)}>{tr('common.edit')}</IconBtn>
                        <IconBtn label={tr('common.delete')} testid="rule-delete" disabled={saving} onClick={() => void (async () => {
                          if (saving) return;
                          if (await askConfirm(tr('rules.deleteConfirm'), tr('common.delete'), { danger: true })) {
                            if (await commit({ ...routing, rules: remove(rules, r.id) }) && draft?.id === r.id) {
                              setDraft(null);
                              setError(null);
                            }
                          }
                        })()}>{tr('common.delete')}</IconBtn>
                      </span>
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          </Panel>

          <CuratedPanel routing={routing} commit={commit} saving={saving} />

          <Panel title={tr('rules.defaultTitle')}>
            <Row label={tr('rules.cnDirect')} hint={routing.cnDirect ? tr('rules.cnDirectOn') : tr('rules.cnDirectOff', { out })}>
              <span data-testid="cn-direct"><StyleSwitch checked={routing.cnDirect} onChange={v => commit({ ...routing, cnDirect: v })} label={tr('rules.cnDirect')} /></span>
            </Row>
            <Locked label={tr('rules.restTraffic')} hint={tr('rules.restTrafficHint')} value={tr('rules.viaOut', { out })} />
          </Panel>

          <div className="card">
            <div className="flex flex-wrap items-center justify-between gap-2 px-[var(--sp-4)] py-[var(--sp-3)]">
              <span className="flex items-center gap-2 text-[length:var(--fs-body)] font-medium">
                {tr('rules.sysTitle')}
              </span>
              <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('rules.sysSub')}</span>
            </div>
            <div className="border-t border-[var(--line)] px-[var(--sp-4)] pb-[var(--sp-2)]">
              <Locked label={tr('rules.sysDns')} hint={tr('rules.sysDnsHint')} value={tr('rules.sysDnsVal')} />
              <Locked label={tr('rules.sysLan')} hint={tr('rules.sysLanHint')} value={tr('rules.sysLanVal')} />
              <Locked label={tr('rules.sysSpeed')} hint={tr('rules.sysSpeedHint')} value={tr('rules.sysLanVal')} />
              <Locked label={tr('rules.sysDoh')} hint={tr('rules.sysDohHint')} value={tr('rules.sysDohVal')} />
            </div>
          </div>
        </div>

        {masterDetail && (
          <div className="sticky top-0 flex min-w-0 flex-col gap-[var(--sp-3)]" data-testid="rules-inspector">
            <Panel title={draft ? (draft.id ? tr('rules.editFormTitle') : tr('rules.addFormTitle')) : tr('rules.inspectorTitle')}>
              {draft ? (
                <div className="flex flex-col gap-3">
                  <RuleFormFields
                    draft={draft}
                    setDraft={d => { setDraft(d); setError(null); }}
                    error={error}
                    onSave={() => void save()}
                    valueRef={valueInputRef}
                  />
                  <div className="flex items-center justify-end gap-2 border-t border-[var(--line)] pt-3">
                    <button type="button" disabled={saving} onClick={() => { setDraft(null); setError(null); }} className="btn">{tr('common.cancel')}</button>
                    <button type="submit" form="rule-dialog-form" data-testid="rule-save" disabled={saving} className="btn-accent disabled:opacity-50">{saving ? tr('common.saving') : tr('common.save')}</button>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col gap-3 py-1">
                  <p className="text-[length:var(--fs-footnote)] leading-relaxed text-[var(--muted)]">{tr('rules.inspectorIdle')}</p>
                  <div>
                    <GlassBtn variant="accent" size="sm" disabled={rules.length >= MAX_RULES} onClick={() => { setDraft({ ...EMPTY }); setError(null); }}>
                      {tr('rules.addBtn')}
                    </GlassBtn>
                  </div>
                </div>
              )}
            </Panel>
          </div>
        )}
      </div>

      {!masterDetail && draft && (
        <Dialog
          title={draft.id ? tr('rules.editFormTitle') : tr('rules.addFormTitle')}
          description={tr('rules.intro')}
          onClose={() => { if (!saving) { setDraft(null); setError(null); } }}
          width={520}
          scroll={false}
          initialFocus={valueInputRef}
          testid="rule-dialog"
          footer={
            <>
              <button type="button" disabled={saving} onClick={() => { setDraft(null); setError(null); }} className="btn">{tr('common.cancel')}</button>
              <button type="submit" form="rule-dialog-form" data-testid="rule-save" disabled={saving} className="btn-accent disabled:opacity-50">{saving ? tr('common.saving') : tr('common.save')}</button>
            </>
          }
        >
          <RuleFormFields
            draft={draft}
            setDraft={d => { setDraft(d); setError(null); }}
            error={error}
            onSave={() => void save()}
            valueRef={valueInputRef}
          />
        </Dialog>
      )}
    </div>
  );
}
