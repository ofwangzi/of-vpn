// 配置方案 (profiles): save the whole setup under a name and switch between them.
//
// A profile covers what is actually in effect — which subscriptions are enabled, which line,
// which routing rules, which takeover mode and DNS policy. Sources stay global, so two profiles
// can share one subscription without fetching or storing it twice.
//
// "当前" is not a flag the backend stores: it is derived by comparing the profile with the live
// settings, so the moment the user edits a rule or enables a subscription the badge disappears
// instead of lying.
import { useState } from 'react';
import { useApp } from '../store';
import type { Profile } from '../backend';
import { Tip } from '../ui/shared';
import { Panel } from '../ui/Win';

const MODE: Record<string, string> = { tun: '虚拟网卡', proxy: '仅系统代理', both: '两者都开' };

/** One line of "what this profile actually switches". */
function describe(p: Profile, sourceCount: number): string {
  const rules = p.routing.rules.filter(r => r.enabled).length + (p.routing.cnDirect ? 1 : 0);
  return [
    p.sources.length ? `${p.sources.length} 个订阅` : '不用订阅',
    p.selected ?? '自动选线',
    MODE[p.traffic.mode] ?? p.traffic.mode,
    `${rules} 条规则`,
  ].join(' · ') + (sourceCount > p.sources.length ? `（另有 ${sourceCount - p.sources.length} 个订阅不启用）` : '');
}

export function ProfilesPanel() {
  const { profiles, activeProfile, sources, conn, saveProfile, applyProfile, renameProfile, deleteProfile, askConfirm, toast } = useApp();
  const [name, setName] = useState('');
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [applying, setApplying] = useState<string | null>(null);
  const live = conn === 'on' || conn === 'down';

  const save = async () => {
    if (!name.trim()) return;
    if (await saveProfile(name)) {
      toast({ title: '方案已保存', description: `「${name.trim()}」就是现在这套设置`, tone: 'ok' });
      setName('');
    }
  };
  const apply = async (p: Profile) => {
    if (live && !(await askConfirm('切换方案会重新应用连接组件，当前连接会短暂停顿一下。', '切换'))) return;
    setApplying(p.id);
    // 后端同步等内核应用完成才返回：这条"已切换"现在与事实一致
    const ok = await applyProfile(p.id);
    setApplying(null);
    if (ok) toast({ title: `已切换到「${p.name}」`, tone: 'ok' });
  };
  const overwrite = async (p: Profile) => {
    if (!(await askConfirm(`把现在的设置覆盖存回「${p.name}」？该方案里的旧快照找不回来。`, '覆盖'))) return;
    if (await saveProfile(p.name, p.id)) toast({ title: `「${p.name}」已更新`, tone: 'ok' });
  };
  const remove = async (p: Profile) => {
    if (await askConfirm(`删除「${p.name}」？删掉之后找不回来，当前设置不受影响。`, '删除')) {
      if (await deleteProfile(p.id)) toast({ title: '方案已删除', tone: 'warn' });
    }
  };
  const rename = async (p: Profile) => {
    if (await renameProfile(p.id, draft)) setEditing(null);
  };

  const current = profiles.find(p => p.id === activeProfile);

  return (
    <Panel title="配置方案" right={
      profiles.length
        ? <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="profile-current">
            {current ? `当前：${current.name}` : '当前：已修改'}
          </span>
        : undefined
    }>
      {profiles.length > 0 && (
        <div className="mb-1">
          {profiles.map(p => {
            const on = p.id === activeProfile;
            return (
              <div key={p.id} className="flex items-center gap-3 border-t border-[var(--line)] py-2 first:border-t-0" data-testid="profile-row" data-name={p.name}>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    {editing === p.id ? (
                      <input autoFocus value={draft} onChange={e => setDraft(e.target.value)} aria-label="方案名字"
                        onKeyDown={e => { if (e.key === 'Enter') void rename(p); if (e.key === 'Escape') setEditing(null); }}
                        className="fld h-7 w-40 px-2 text-[length:var(--fs-caption)] text-[var(--text)] outline-none" />
                    ) : (
                      <span className="truncate text-[length:var(--fs-body)]" title={p.name}>{p.name}</span>
                    )}
                    {on && <span className="shrink-0 rounded-[4px] border border-[var(--line2)] px-1 text-[length:var(--fs-caption)] text-[var(--muted)]">当前</span>}
                  </div>
                  <div className="mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]">{describe(p, sources.length)}</div>
                </div>
                <div className="flex shrink-0 items-center gap-2.5">
                  {editing === p.id ? (
                    <>
                      <button type="button" onClick={() => void rename(p)} className="btn btn-sm">保存</button>
                      <button type="button" onClick={() => setEditing(null)} className="text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">取消</button>
                    </>
                  ) : (
                    <>
                      {!on && (
                        <Tip content="用这个方案里的订阅、线路、规则和模式">
                          <button type="button" onClick={() => void apply(p)} disabled={applying !== null}
                            className="btn-accent btn-sm disabled:opacity-60">{applying === p.id ? '切换中…' : '切换'}</button>
                        </Tip>
                      )}
                      <Tip content="把现在的设置存回这个方案（覆盖旧快照）">
                        <button type="button" onClick={() => void overwrite(p)} className="text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">更新</button>
                      </Tip>
                      <button type="button" onClick={() => { setEditing(p.id); setDraft(p.name); }} className="text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">改名</button>
                      <button type="button" onClick={() => void remove(p)} className="text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--bad)]">删除</button>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      <div className={`flex items-center gap-2 py-1 ${profiles.length ? 'border-t border-[var(--line)] pt-2' : ''}`}>
        <input value={name} onChange={e => setName(e.target.value)} placeholder="给现在这套设置起个名字" aria-label="新方案名字"
          maxLength={40} onKeyDown={e => { if (e.key === 'Enter') void save(); }}
          className="fld h-8 min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        <button type="button" onClick={() => void save()} disabled={!name.trim()} data-testid="save-profile"
          className="btn shrink-0 text-[length:var(--fs-caption)] disabled:opacity-40">保存当前设置</button>
      </div>
      <div className="px-0.5 pt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        方案只记「启用哪些订阅 + 用哪条线路 + 分流规则 + 接管方式 + DNS」，订阅本身只存一份，几个方案可以共用。
      </div>
    </Panel>
  );
}
