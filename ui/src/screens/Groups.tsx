import { useState } from 'react';
import type { GroupKind, PolicyGroup } from '../backend';
import { useApp } from '../store';
import { Panel } from '../ui/Win';
import { validateRouting } from './rulesModel';

function GroupEditor({ initial, onClose }: { initial: PolicyGroup | null; onClose: () => void }) {
  const { routing, saveRouting, raw, toast } = useApp();
  const [name, setName] = useState(initial?.name ?? 'AI 出口');
  const [kind, setKind] = useState<GroupKind>(initial?.type ?? 'fallback');
  const [members, setMembers] = useState<string[]>(initial?.members ?? []);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const nodes = (raw?.nodes ?? []).filter(n => !n.optimizedIndex && !n.skipped);
  const toggle = (nodeName: string) => setMembers(cur => cur.includes(nodeName) ? cur.filter(x => x !== nodeName) : [...cur, nodeName]);
  const move = (i: number, d: number) => setMembers(cur => {
    const next = [...cur];
    const j = i + d;
    if (j < 0 || j >= next.length) return cur;
    [next[i], next[j]] = [next[j], next[i]];
    return next;
  });
  const save = async () => {
    const pinned = initial?.manualMember ?? null;
    const group: PolicyGroup = {
      id: initial?.id ?? `g${Date.now()}`,
      name: name.trim(),
      type: kind,
      members,
      manualMember: kind === 'fallback' && pinned && members.includes(pinned) ? pinned : null,
    };
    const groups = [...(routing.groups ?? []).filter(g => g.id !== group.id), group];
    const err = validateRouting({ ...routing, groups });
    if (err) { setError(err); return; }
    setSaving(true);
    if (await saveRouting({ ...routing, groups })) {
      toast({ title: `已保存策略组「${group.name}」`, tone: 'ok' });
      onClose();
    }
    setSaving(false);
  };
  return (
    <form data-testid="group-form" className="rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] p-3"
      onSubmit={e => { e.preventDefault(); void save(); }}>
      <div className="flex flex-wrap items-end gap-3">
        <label className="flex min-w-[180px] flex-1 flex-col gap-1.5 text-[12px] text-[var(--muted)]">组名称
          <input data-testid="group-name" value={name} maxLength={40} onChange={e => { setName(e.target.value); setError(null); }}
            className="fld h-8 px-2.5 text-[13px] text-[var(--text)] outline-none" />
        </label>
        <div className="flex flex-col gap-1.5 text-[12px] text-[var(--muted)]">选线方式
          <div className="flex gap-1">
            {(['fallback', 'auto'] as const).map(k => (
              <button key={k} type="button" aria-pressed={kind === k} onClick={() => setKind(k)}
                className={`h-8 rounded-[var(--r-ctrl)] px-2.5 ${kind === k ? 'bg-[var(--sel)] font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
                {k === 'fallback' ? '顺序回退' : '自动选最快'}
              </button>
            ))}
          </div>
        </div>
      </div>
      <p className="mt-2 text-[12px] leading-relaxed text-[var(--muted)]">
        {kind === 'fallback' ? '按下面顺序使用线路；当前线路连续两次双目标探测失败才切下一条。手动固定成员后暂停回退。' : '组内线路按延迟自动选择，适合日常网页；想要固定出口请用「顺序回退」。'}
      </p>
      <div className="mt-3 grid gap-3 md:grid-cols-2">
        <div>
          <div className="mb-1 text-[12px] text-[var(--muted)]">选择线路（可多选）</div>
          <div className="scroll-thin max-h-[220px] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] p-1">
            {nodes.length ? nodes.map(n => (
              <label key={n.id} className="flex cursor-pointer items-center gap-2 rounded-[4px] px-2 py-1.5 text-[12.5px] hover:bg-[var(--hover)]">
                <input type="checkbox" checked={members.includes(n.name)} onChange={() => toggle(n.name)} />
                <span className="min-w-0 truncate">{n.city} · {n.name}</span>
              </label>
            )) : <p className="p-2 text-[12px] text-[var(--muted)]">没有可选线路</p>}
          </div>
        </div>
        <div>
          <div className="mb-1 text-[12px] text-[var(--muted)]">使用顺序</div>
          <div className="scroll-thin max-h-[220px] overflow-y-auto rounded-[var(--r-ctrl)] border border-[var(--line)] p-1">
            {members.length ? members.map((m, i) => (
              <div key={m} className="flex items-center gap-1.5 border-b border-[var(--line)] px-1 py-1 text-[12.5px] last:border-b-0">
                <span className="tnum w-4 text-[var(--muted)]">{i + 1}</span>
                <span className="min-w-0 flex-1 truncate">{m}</span>
                <button type="button" className="btn h-6 px-1.5 text-[11px]" disabled={i === 0} onClick={() => move(i, -1)}>上移</button>
                <button type="button" className="btn h-6 px-1.5 text-[11px]" disabled={i === members.length - 1} onClick={() => move(i, 1)}>下移</button>
                <button type="button" className="btn h-6 px-1.5 text-[11px]" onClick={() => toggle(m)}>移除</button>
              </div>
            )) : <p className="p-2 text-[12px] text-[var(--muted)]">从左侧选择线路</p>}
          </div>
        </div>
      </div>
      {error && <p role="alert" className="mt-2 text-[12px] text-[var(--bad)]">{error}</p>}
      <div className="mt-3 flex gap-2">
        <button type="submit" data-testid="group-save" disabled={saving} className="btn-accent h-8 text-[12px] disabled:opacity-50">保存</button>
        <button type="button" onClick={onClose} disabled={saving} className="btn h-8 text-[12px]">取消</button>
      </div>
    </form>
  );
}

export default function GroupsPanel() {
  const { routing, saveRouting, askConfirm, toast, groupStatus, selectGroupMember, resumeGroupAuto, confirmGroupSwitch } = useApp();
  const [editing, setEditing] = useState<PolicyGroup | null | undefined>(undefined);
  const groups = routing.groups ?? [];
  const remove = async (g: PolicyGroup) => {
    if (routing.rules.some(r => r.group === g.id)) {
      toast({ title: '这个策略组正在被规则使用', description: '先修改或删除相关规则，再删除策略组', tone: 'warn' });
      return;
    }
    if (!(await askConfirm(`删除策略组「${g.name}」？使用它的规则会一起失效。`, '删除'))) return;
    await saveRouting({ ...routing, groups: groups.filter(x => x.id !== g.id) });
  };
  return (
    <Panel title="策略组" right={<button type="button" data-testid="group-add" onClick={() => setEditing(null)} className="btn-accent h-8 text-[12px]">＋ 新建策略组</button>}>
      <p className="mb-2 text-[12px] leading-relaxed text-[var(--muted)]">把一条或多条线路编成组，分流规则可以直接选择组。顺序回退组按优先级使用；自动组永远选当前延迟最低的线路。</p>
      {editing !== undefined && <div className="mb-3"><GroupEditor initial={editing} onClose={() => setEditing(undefined)} /></div>}
      {groups.length ? (
        <div className="flex flex-col">
          {groups.map(g => {
            const st = groupStatus.find(x => x.id === g.id);
            const pending = st?.state === 'pending';
            return (
            <div key={g.id} className="flex flex-wrap items-center gap-3 border-t border-[var(--line)] py-2 first:border-t-0" data-testid={`group-row-${g.id}`}>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="truncate text-[13px] font-semibold">{g.name}</span>
                  <span className="rounded-[3px] bg-[var(--sel)] px-1.5 text-[11px] text-[var(--muted)]">{g.type === 'fallback' ? '顺序回退' : '自动选最快'}</span>
                  {st?.state === 'manual' && <span className="rounded-[3px] bg-[var(--warn-bg)] px-1.5 text-[11px] text-[var(--warn)]">已固定</span>}
                  {st?.state === 'dead' && <span className="rounded-[3px] bg-[var(--bad-bg)] px-1.5 text-[11px] text-[var(--bad)]">全部不可用</span>}
                </div>
                <div className="mt-0.5 truncate text-[12px] text-[var(--muted)]">{g.members.join(' → ') || '未选择线路'}</div>
                <div className="mt-0.5 text-[11.5px] text-[var(--muted)]" data-testid={`group-status-${g.id}`}>
                  {pending
                    ? `待确认切换：${st?.current ?? '—'} → ${st?.pendingTo ?? '—'}（${st?.fromIp ?? 'IP 未知'} → ${st?.toIp ?? 'IP 未知'}）`
                    : st?.state === 'manual' ? `已固定使用 ${st?.current ?? g.manualMember ?? '—'}，自动回退暂停`
                    : st?.state === 'dead' ? '所有线路都不可用，保持最后一条'
                    : g.type === 'auto' ? (st?.current ? `当前：${st.current}（组内最快）` : '组内自动选最快')
                    : `当前：${st?.current ?? g.members[0] ?? '—'}`}
                </div>
              </div>
              {g.type === 'fallback' && (
                <select aria-label={`${g.name} 固定线路`} data-testid={`group-pin-${g.id}`}
                  value={g.manualMember ?? ''}
                  onChange={e => { const v = e.target.value; if (!v) void resumeGroupAuto(g.id); else void selectGroupMember(g.id, v); }}
                  className="fld h-8 max-w-[180px] px-1.5 text-[12px] text-[var(--text)] outline-none">
                  <option value="">自动回退</option>
                  {g.members.map(m => <option key={m} value={m}>固定 {m}</option>)}
                </select>
              )}
              {pending && (
                <>
                  <button type="button" data-testid={`group-confirm-${g.id}`} className="btn-accent btn-fixed h-8 text-[12px]" onClick={() => void confirmGroupSwitch(g.id, true)}>确认切换</button>
                  <button type="button" data-testid={`group-keep-${g.id}`} className="btn btn-fixed h-8 text-[12px]" onClick={() => void confirmGroupSwitch(g.id, false)}>保持当前</button>
                </>
              )}
              <button type="button" className="btn btn-fixed h-8 text-[12px]" onClick={() => setEditing(g)}>编辑</button>
              <button type="button" className="btn btn-fixed h-8 text-[12px]" onClick={() => void remove(g)}>删除</button>
            </div>
            );
          })}
        </div>
      ) : <p className="py-2 text-[12px] text-[var(--muted)]">还没有策略组。可先建一个「AI 出口」，把常用 AI 线路按优先级放进去。</p>}
    </Panel>
  );
}
