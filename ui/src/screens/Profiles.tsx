// 配置方案 (profiles): save the whole setup under a name and switch between them.
//
// A profile covers what is actually in effect — which subscriptions are enabled, which line,
// which routing rules, which takeover mode and DNS policy. Sources stay global, so two profiles
// can share one subscription without fetching or storing it twice.
//
// "当前" is not a flag the backend stores: it is derived by comparing the profile with the live
// settings, so the moment the user edits a rule or enables a subscription the badge disappears
// instead of lying.
import { useRef, useState } from 'react';
import { useApp } from '../store';
import type { Profile } from '../backend';
import type { DictKey } from '../i18n';
import { Tip } from '../ui/shared';
import { Dialog } from '../ui/kit';
import { Panel } from '../ui/Win';

/** One line of "what this profile actually switches". */
function describe(p: Profile, sourceCount: number, tr: (k: DictKey, v?: Record<string, string | number>) => string): string {
  const modeMap: Record<string, string> = {
    tun: tr('traffic.modeTun'),
    proxy: tr('traffic.modeProxy'),
    both: tr('traffic.modeBoth'),
  };
  const rules = p.routing.rules.filter(r => r.enabled).length + (p.routing.cnDirect ? 1 : 0);
  return [
    p.sources.length ? tr('profiles.subCount', { count: p.sources.length }) : tr('profiles.noSub'),
    p.selected ?? tr('home.autoSelect'),
    modeMap[p.traffic.mode] ?? p.traffic.mode,
    tr('profiles.ruleCount', { count: rules }),
  ].join(' · ') + (sourceCount > p.sources.length ? tr('profiles.extraDisabled', { count: sourceCount - p.sources.length }) : '');
}

export function ProfilesPanel() {
  const { profiles, activeProfile, sources, conn, saveProfile, applyProfile, renameProfile, deleteProfile, askConfirm, toast, tr } = useApp();
  const [name, setName] = useState('');
  const renameField = useRef<HTMLInputElement>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [applying, setApplying] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // State updates land after the click handler returns, so a second click or Enter in the same
  // frame would otherwise pass the `locked` check and save a duplicate profile.
  const busyRef = useRef(false);
  const applyingRef = useRef(false);
  const locked = busy || applying !== null;
  const beginBusy = () => {
    if (busyRef.current || applyingRef.current) return false;
    busyRef.current = true;
    setBusy(true);
    return true;
  };
  const endBusy = () => {
    busyRef.current = false;
    setBusy(false);
  };
  const live = conn === 'on' || conn === 'down';

  const save = async () => {
    const trimmed = name.trim();
    if (!trimmed || locked) return;
    if (!beginBusy()) return;
    try {
      if (await saveProfile(trimmed)) {
        toast({ title: tr('profiles.savedToast'), description: tr('profiles.savedToastDesc', { name: trimmed }), tone: 'ok' });
        setName('');
      }
    } finally {
      endBusy();
    }
  };
  const apply = async (p: Profile) => {
    if (locked || busyRef.current) return;
    if (live && !(await askConfirm(tr('profiles.applyConfirm'), tr('profiles.switchBtn')))) return;
    if (busyRef.current || applyingRef.current) return;
    applyingRef.current = true;
    setApplying(p.id);
    try {
      // 后端同步等内核应用完成才返回：这条"已切换"现在与事实一致
      const ok = await applyProfile(p.id);
      if (ok) toast({ title: tr('profiles.switchedToast', { name: p.name }), tone: 'ok' });
    } finally {
      applyingRef.current = false;
      setApplying(null);
    }
  };
  const overwrite = async (p: Profile) => {
    if (locked || busyRef.current) return;
    if (!(await askConfirm(tr('profiles.overwriteConfirm', { name: p.name }), tr('profiles.overwriteBtn')))) return;
    if (!beginBusy()) return;
    try {
      if (await saveProfile(p.name, p.id)) toast({ title: tr('profiles.updatedToast', { name: p.name }), tone: 'ok' });
    } finally {
      endBusy();
    }
  };
  const remove = async (p: Profile) => {
    if (locked || busyRef.current) return;
    if (await askConfirm(tr('profiles.deleteConfirm', { name: p.name }), tr('common.delete'))) {
      if (!beginBusy()) return;
      try {
        if (await deleteProfile(p.id)) toast({ title: tr('profiles.deletedToast'), tone: 'warn' });
      } finally {
        endBusy();
      }
    }
  };
  const rename = async (p: Profile) => {
    if (locked || !beginBusy()) return;
    try {
      if (await renameProfile(p.id, draft)) setEditing(null);
    } finally {
      endBusy();
    }
  };

  const current = profiles.find(p => p.id === activeProfile);

  return (
    <Panel right={
      profiles.length
        ? <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="profile-current">
            {current ? tr('profiles.currentNamed', { name: current.name }) : tr('profiles.currentModified')}
          </span>
        : undefined
    }>
      {profiles.length > 0 && (
        <div className="scroll-thin mb-1 max-h-72 overflow-y-auto">
          {profiles.map(p => {
            const on = p.id === activeProfile;
            return (
              <div key={p.id} className="flex flex-wrap items-center gap-3 border-t border-[var(--line)] py-2 first:border-t-0" data-testid="profile-row" data-name={p.name}>
                <div className="min-w-0 flex-[1_1_180px]">
                  <div className="flex items-center gap-1.5">
                    <span className="truncate text-[length:var(--fs-body)]" title={p.name}>{p.name}</span>
                    {on && <span className="shrink-0 rounded-[var(--r-tag)] border border-[var(--line2)] px-1 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('common.current')}</span>}
                  </div>
                  <div className="mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{describe(p, sources.length, tr)}</div>
                </div>
                <div className="flex max-w-full flex-wrap items-center gap-2.5">
                  {!on && (
                    <Tip content={tr('profiles.applyTip')}>
                      <button type="button" onClick={() => void apply(p)} disabled={locked}
                        className="btn-accent btn-sm disabled:opacity-60">{applying === p.id ? tr('profiles.switchingBtn') : tr('profiles.switchBtn')}</button>
                    </Tip>
                  )}
                  <Tip content={tr('profiles.updateTip')}>
                    <button type="button" disabled={locked} onClick={() => void overwrite(p)} className="text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)] disabled:opacity-40">{tr('common.update')}</button>
                  </Tip>
                  <button type="button" disabled={locked} aria-haspopup="dialog" onClick={() => { setEditing(p.id); setDraft(p.name); }} className="text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)] disabled:opacity-40">{tr('common.rename')}</button>
                  <button type="button" disabled={locked} onClick={() => void remove(p)} className="text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--bad)] disabled:opacity-40">{tr('common.delete')}</button>
                </div>
                {editing === p.id && (
                  <Dialog title={tr('common.rename')} testid="profile-rename" initialFocus={renameField}
                    onClose={() => { if (!locked) setEditing(null); }}>
                    <form className="flex items-center gap-2" onSubmit={e => { e.preventDefault(); void rename(p); }}>
                      <input ref={renameField} value={draft} onChange={e => setDraft(e.target.value)} aria-label={tr('profiles.nameAria')}
                        maxLength={40} className="fld h-8 min-w-0 flex-1 px-2 text-[length:var(--fs-body)]" />
                      <button type="submit" disabled={locked} className="btn btn-sm disabled:opacity-50">{tr('common.save')}</button>
                      <button type="button" disabled={locked} onClick={() => setEditing(null)} className="btn btn-sm">{tr('common.cancel')}</button>
                    </form>
                  </Dialog>
                )}
              </div>
            );
          })}
        </div>
      )}

      <div className={`flex items-center gap-2 py-1 ${profiles.length ? 'border-t border-[var(--line)] pt-2' : ''}`}>
        <input value={name} onChange={e => setName(e.target.value)} placeholder={tr('profiles.newPlaceholder')} aria-label={tr('profiles.newAria')}
          maxLength={40} onKeyDown={e => { if (e.key === 'Enter') void save(); }}
          className="fld h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        <button type="button" onClick={() => void save()} disabled={!name.trim() || locked} data-testid="save-profile"
          className="btn shrink-0 disabled:opacity-40">{tr('profiles.saveCurrentBtn')}</button>
      </div>
      <div className="px-0.5 pt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        {tr('profiles.footer')}
      </div>
    </Panel>
  );
}
