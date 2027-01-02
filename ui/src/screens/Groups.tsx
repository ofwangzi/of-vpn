import { Fragment, useMemo, useRef, useState, type RefObject } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import type { GroupKind, PolicyGroup } from '../backend';
import { useApp } from '../store';
import { isMasterDetailTier, useViewport } from '../hooks/useViewportTier';
import { StyleSwitch } from '../ui/fluent';
import { Check, Dialog, SegmentedControl } from '../ui/kit';
import { GlassBtn } from '../ui/gl/NativeGlass';
import { Panel, Row } from '../ui/Win';
import { normalizePolicyGroup, validateRouting } from './rulesModel';

interface Draft { name: string; kind: GroupKind; members: string[]; failClosed: boolean }

function GroupEditorFields({
  draft,
  setDraft,
  error,
  onSave,
  nameRef,
}: {
  draft: Draft;
  setDraft: (d: Draft) => void;
  error: string | null;
  onSave: () => void;
  nameRef: RefObject<HTMLInputElement | null>;
}) {
  const { raw, tr } = useApp();
  const nodes = (raw?.nodes ?? []).filter(n => !n.optimizedIndex && !n.skipped);
  const memberSet = useMemo(() => new Set(draft.members), [draft.members]);
  const toggle = (nodeName: string) => setDraft({
    ...draft,
    members: draft.members.includes(nodeName) ? draft.members.filter(x => x !== nodeName) : [...draft.members, nodeName],
  });
  const move = (i: number, d: number) => {
    const next = [...draft.members];
    const j = i + d;
    if (j < 0 || j >= next.length) return;
    [next[i], next[j]] = [next[j], next[i]];
    setDraft({ ...draft, members: next });
  };
  return (
    <form id="group-dialog-form" data-testid="group-form" onSubmit={e => { e.preventDefault(); onSave(); }}>
      <div className="flex flex-wrap items-end gap-3">
        <label className="flex min-w-[180px] flex-1 flex-col gap-1.5 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('groups.nameLabel')}
          <input ref={nameRef} data-testid="group-name" value={draft.name} maxLength={40} onChange={e => setDraft({ ...draft, name: e.target.value })}
            className="fld h-[34px] bg-[var(--surface)] px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none" />
        </label>
        <div className="flex flex-col gap-1.5 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('groups.kindLabel')}
          <SegmentedControl<GroupKind> label={tr('groups.kindLabel')} value={draft.kind} onChange={v => setDraft({ ...draft, kind: v })}
            items={[{ value: 'fallback', label: tr('groups.kindFallback') }, { value: 'auto', label: tr('groups.kindAuto') }]} />
        </div>
      </div>
      <p className="mt-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        {draft.kind === 'fallback' ? tr('groups.kindFallbackHint') : tr('groups.kindAutoHint')}
      </p>
      <Row label={tr('groups.failClosed')} hint={tr('groups.failClosedHint')}>
        <span data-testid="group-fail-closed">
          <StyleSwitch checked={draft.failClosed} label={tr('groups.failClosed')}
            onChange={failClosed => setDraft({ ...draft, failClosed })} />
        </span>
      </Row>
      <div className="mt-3 grid grid-cols-[repeat(auto-fit,minmax(min(100%,250px),1fr))] gap-3">
        <div>
          <div className="mb-1 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('groups.pickMembers')}</div>
          <div className="scroll-thin max-h-[210px] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--surface)]/75 p-1.5">
            {nodes.length ? nodes.map(n => (
              <div key={n.id} className="rounded-[var(--r-ctrl-inner)] px-2 py-1 hover:bg-[var(--hover)]">
                <Check label={`${n.city} · ${n.name}`} checked={memberSet.has(n.name)} onChange={() => toggle(n.name)} />
              </div>
            )) : <p className="p-2 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('groups.noMembers')}</p>}
          </div>
        </div>
        <div>
          <div className="mb-1 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('groups.orderLabel')}</div>
          <div className="scroll-thin max-h-[210px] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--surface)]/75 p-1.5">
            {draft.members.length ? draft.members.map((m, i) => (
              <div key={m} className="flex items-center gap-1.5 border-b border-[var(--line)] px-1 py-1 text-[length:var(--fs-caption)] last:border-b-0">
                <span className="tnum w-4 text-[var(--muted)]">{i + 1}</span>
                <span className="min-w-0 flex-1 truncate">{m}</span>
                <button type="button" className="btn btn-sm px-2" disabled={i === 0} onClick={() => move(i, -1)}>{tr('common.moveUp')}</button>
                <button type="button" className="btn btn-sm px-2" disabled={i === draft.members.length - 1} onClick={() => move(i, 1)}>{tr('common.moveDown')}</button>
                <button type="button" className="btn btn-sm px-2" onClick={() => toggle(m)}>{tr('common.remove')}</button>
              </div>
            )) : <p className="p-2 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('groups.pickFromLeft')}</p>}
          </div>
        </div>
      </div>
      {error && <p role="alert" className="mt-2 text-[length:var(--fs-caption)] text-[var(--bad)]">{error}</p>}
    </form>
  );
}

export default function GroupsPanel() {
  const { t, rCtrl, routing, sources, saveRouting, askConfirm, toast, groupStatus, selectGroupMember, resumeGroupAuto, confirmGroupSwitch, tr } = useApp();
  const { tier } = useViewport();
  const masterDetail = isMasterDetailTier(tier);
  const [editing, setEditing] = useState<PolicyGroup | null | undefined>(undefined);
  const [draft, setDraft] = useState<Draft>({ name: '', kind: 'fallback', members: [], failClosed: false });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const nameInputRef = useRef<HTMLInputElement | null>(null);
  const groups = routing.groups ?? [];
  const sourceNames = new Map(sources.map(s => [s.id, s.name]));
  const open = (g: PolicyGroup | null) => {
    setDraft({
      name: g?.name ?? tr('groups.defaultNewName'), kind: g?.type ?? 'fallback',
      members: g?.members ?? [], failClosed: g?.failClosed ?? false,
    });
    setError(null);
    setEditing(g);
  };
  const close = () => { setEditing(undefined); setError(null); };
  const save = async () => {
    if (saving) return;
    const group = normalizePolicyGroup({
      ...editing,
      id: editing?.id ?? `g${Date.now()}`,
      name: draft.name,
      type: draft.kind,
      members: draft.members,
      manualMember: editing?.manualMember ?? null,
      failClosed: draft.failClosed,
    });
    // Home controls the first group. Editing a group must preserve its position.
    const next = editing ? groups.map(g => g.id === group.id ? group : g) : [...groups, group];
    const err = validateRouting({ ...routing, groups: next });
    if (err) { setError(err); return; }
    setSaving(true);
    try {
      if (await saveRouting({ ...routing, groups: next })) {
        toast({ title: tr('groups.savedToast', { name: group.name }), tone: 'ok' });
        close();
      }
    } finally {
      setSaving(false);
    }
  };
  const remove = async (g: PolicyGroup) => {
    if (saving) return;
    if (routing.rules.some(r => r.group === g.id) || (routing.ruleSets ?? []).some(c => c.group === g.id)) {
      toast({ title: tr('groups.inUseTitle'), description: tr('groups.inUseDesc'), tone: 'warn' });
      return;
    }
    if (!(await askConfirm(tr('groups.deleteConfirm', { name: g.name }), tr('common.delete'), { danger: true }))) return;
    setSaving(true);
    try {
      if (await saveRouting({ ...routing, groups: groups.filter(x => x.id !== g.id) }) && editing?.id === g.id) {
        close();
      }
    } finally {
      setSaving(false);
    }
  };
  return (
    <>
      <div inert={saving} className={masterDetail ? 'grid items-start gap-[var(--sp-4)] grid-cols-[minmax(0,1.15fr)_minmax(320px,1fr)]' : ''}>
        <div className="min-w-0">
      <Panel title={tr('groups.panelTitle')} right={
        <GlassBtn variant="accent" size="sm" data-testid="group-add" onClick={() => open(null)}>
          {tr('groups.addBtn')}
        </GlassBtn>
      }>
        <p className="mb-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('groups.intro')}</p>
        {groups.length ? (
          <div className="bounded-list scroll-thin max-h-[min(50vh,450px)]" data-testid="group-list">
            {groups.map(g => {
              const st = groupStatus.find(x => x.id === g.id);
              const pending = st?.state === 'pending';
              return (
                <Fragment key={g.id}>
                  <div className="flex flex-wrap items-center gap-2.5 border-t border-[var(--line)] py-2.5 first:border-t-0" data-testid={`group-row-${g.id}`}>
                    <div className="min-w-0 flex-[1_1_12rem]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate text-[length:var(--fs-body)] font-semibold">{g.name}</span>
                        <span className="tag">{g.type === 'fallback' ? tr('groups.kindFallback') : tr('groups.kindAuto')}</span>
                        {g.sourceSubscription && <span className="tag" data-testid={`group-source-${g.id}`}>{tr('groups.importedFrom', { name: sourceNames.get(g.sourceSubscription) ?? g.sourceSubscription })}</span>}
                        {g.failClosed && <span className="tag text-[var(--accent)]">{tr('groups.tagStrict')}</span>}
                        {st?.state === 'manual' && <span className="tag border-0 bg-[var(--warn-bg)] text-[var(--warn)]">{tr('groups.tagPinned')}</span>}
                        {st?.state === 'dead' && <span className="tag border-0 bg-[var(--bad-bg)] text-[var(--bad)]">{tr('groups.tagDead')}</span>}
                      </div>
                      <div className="mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{g.members.join(' → ') || tr('groups.noSelectedLines')}</div>
                      <div className="mt-0.5 text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid={`group-status-${g.id}`}>
                        {pending
                          ? tr('groups.statusPending', { cur: st?.current ?? '—', to: st?.pendingTo ?? '—', fromIp: st?.fromIp ?? tr('groups.ipUnknown'), toIp: st?.toIp ?? tr('groups.ipUnknown') })
                          : st?.state === 'blocked' ? <span className="text-[var(--bad)]">{tr('groups.statusBlocked')}</span>
                          : st?.state === 'manual' ? tr('groups.statusManual', { cur: st?.current ?? g.manualMember ?? '—' })
                          : st?.state === 'dead' ? tr('groups.statusDead')
                          : g.type === 'auto' ? (st?.current ? tr('groups.statusAuto', { cur: st.current }) : tr('groups.statusAutoIdle'))
                          : tr('groups.statusCurrent', { cur: st?.current ?? g.members[0] ?? '—' })}
                      </div>
                    </div>
                    {g.type === 'fallback' && (
                      <span data-testid={`group-pin-${g.id}`}>
                        <GlideSelect
                          value={g.manualMember ?? '__auto__'}
                          placeholder={g.manualMember ? tr('groups.pinMember', { name: g.manualMember }) : tr('groups.autoFallback')}
                          onChange={v => { if (v === '__auto__') void resumeGroupAuto(g.id); else void selectGroupMember(g.id, v); }}
                          options={[{ value: '__auto__', label: tr('groups.autoFallback') }, ...g.members.map(m => ({ value: m, label: tr('groups.pinMember', { name: m }) }))]}
                          size="md" radius={rCtrl} glideDuration={180} popDuration={160} align="right" menuWidth={180}
                          accentColor={t.accent} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel={tr('groups.pinAria', { name: g.name })} />
                      </span>
                    )}
                    {pending && (
                      <>
                        <GlassBtn variant="accent" size="sm" data-testid={`group-confirm-${g.id}`} className="min-w-[80px]" onClick={() => void confirmGroupSwitch(g.id, true)}>{tr('groups.confirmSwitch')}</GlassBtn>
                        <GlassBtn variant="clear" size="sm" elevation="inset" data-testid={`group-keep-${g.id}`} className="min-w-[80px]" onClick={() => void confirmGroupSwitch(g.id, false)}>{tr('groups.keepCurrent')}</GlassBtn>
                      </>
                    )}
                    <GlassBtn variant="clear" size="sm" elevation="inset" className="min-w-[72px]" onClick={() => open(g)}>{tr('common.edit')}</GlassBtn>
                    <GlassBtn variant="clear" size="sm" elevation="inset" className="min-w-[72px]" onClick={() => void remove(g)}>{tr('common.delete')}</GlassBtn>
                  </div>
                </Fragment>
              );
            })}
          </div>
        ) : <p className="py-3 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('groups.empty')}</p>}
      </Panel>

        </div>
        {masterDetail && (
          <div className="sticky top-0 min-w-0" data-testid="groups-inspector">
            <Panel title={editing !== undefined ? (editing ? `${tr('common.edit')} · ${editing.name}` : tr('groups.addBtn').replace(/^\s*[+＋]\s*/, '')) : tr('groups.inspectorTitle')}>
              {editing !== undefined ? (
                <div className="flex flex-col gap-3">
                  <GroupEditorFields
                    draft={draft}
                    setDraft={setDraft}
                    error={error}
                    onSave={() => void save()}
                    nameRef={nameInputRef}
                  />
                  <div className="flex items-center justify-end gap-2 border-t border-[var(--line)] pt-3">
                    <button type="button" onClick={close} disabled={saving} className="btn">{tr('common.cancel')}</button>
                    <button type="submit" form="group-dialog-form" data-testid="group-save" disabled={saving} className="btn-accent disabled:opacity-50">
                      {saving ? tr('common.saving') : tr('common.save')}
                    </button>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col gap-3 py-1">
                  <p className="text-[length:var(--fs-footnote)] leading-relaxed text-[var(--muted)]">{tr('groups.inspectorIdle')}</p>
                  <div>
                    <GlassBtn variant="accent" size="sm" onClick={() => open(null)}>{tr('groups.addBtn')}</GlassBtn>
                  </div>
                </div>
              )}
            </Panel>
          </div>
        )}
      </div>

      {!masterDetail && editing !== undefined && (
        <Dialog
          title={editing ? `${tr('common.edit')} · ${editing.name}` : tr('groups.addBtn').replace(/^\s*[+＋]\s*/, '')}
          description={tr('groups.intro')}
          onClose={() => { if (!saving) close(); }}
          width={560}
          initialFocus={nameInputRef}
          testid="group-dialog"
          footer={
            <>
              <button type="button" onClick={close} disabled={saving} className="btn">{tr('common.cancel')}</button>
              <button type="submit" form="group-dialog-form" data-testid="group-save" disabled={saving} className="btn-accent disabled:opacity-50">
                {saving ? tr('common.saving') : tr('common.save')}
              </button>
            </>
          }
        >
          <GroupEditorFields
            draft={draft}
            setDraft={setDraft}
            error={error}
            onSave={() => void save()}
            nameRef={nameInputRef}
          />
        </Dialog>
      )}
    </>
  );
}
