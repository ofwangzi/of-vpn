import { useState, type ReactNode } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import type { RuleAction, RuleKind, Routing, UserRule } from '../backend';
import { useApp } from '../store';
import { StyleSwitch } from '../ui/fluent';
import { IDown, ILock, IUp } from '../ui/icons';
import { SubPageHeader, Tip } from '../ui/shared';
import { Panel, Row } from '../ui/Win';
import { Check } from './Nodes';
import { ACTION_LABEL, ACTIONS, KIND_HINT, KIND_LABEL, KINDS, MAX_RULES, move, newId, normalizeValue, remove, upsert, validateRouting } from './rulesModel';

const ACTION_TONE: Record<RuleAction, string> = { direct: 'var(--ok)', proxy: 'var(--accent)', reject: 'var(--bad)' };

function Locked({ label, hint, value }: { label: string; hint: string; value: string }) {
  return (
    <Row label={<span className="flex items-center gap-1.5"><span className="text-[var(--muted)]"><ILock /></span>{label}</span>} hint={hint}>
      <span className="text-[12.5px] text-[var(--muted)]">{value}</span>
    </Row>
  );
}

interface Draft { id: string | null; kind: RuleKind; value: string; action: RuleAction; group: string | null; note: string }
const EMPTY: Draft = { id: null, kind: 'domainSuffix', value: '', action: 'direct', group: null, note: '' };

function RuleForm({ draft, setDraft, error, onSave, onCancel }: { draft: Draft; setDraft: (d: Draft) => void; error: string | null; onSave: () => void; onCancel: () => void }) {
  const { t, rCtrl, routing } = useApp();
  const groups = routing.groups ?? [];
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 200, popDuration: 180, accentColor: t.ok, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };
  return (
    <form data-testid="rule-form" className="flex flex-col gap-2.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] p-3"
      onSubmit={e => { e.preventDefault(); onSave(); }}>
      <div className="text-[13px] font-semibold">{draft.id ? '编辑规则' : '添加规则'}</div>
      <div className="flex flex-wrap items-end gap-2.5">
        <label className="flex flex-col gap-1.5">
          <span className="text-[12px] text-[var(--muted)]">类型</span>
          <GlideSelect {...sel} value={draft.kind} onChange={v => setDraft({ ...draft, kind: v as RuleKind })} menuWidth={150} ariaLabel="规则类型"
            options={KINDS.map(k => ({ value: k, label: KIND_LABEL[k] }))} />
        </label>
        <label className="flex min-w-[220px] flex-1 flex-col gap-1.5">
          <span className="text-[12px] text-[var(--muted)]">内容</span>
          <input type="text" data-testid="rule-value" value={draft.value} onChange={e => setDraft({ ...draft, value: e.target.value })} placeholder={KIND_HINT[draft.kind]}
            autoComplete="off" spellCheck={false} aria-invalid={!!error}
            className="fld mono h-8 px-2.5 text-[13px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        </label>
        <label className="flex flex-col gap-1.5">
          <span className="text-[12px] text-[var(--muted)]">处理方式</span>
          <GlideSelect {...sel} value={draft.group ? `group:${draft.group}` : draft.action}
            onChange={v => { const group = v.startsWith('group:') ? v.slice(6) : null; setDraft({ ...draft, group, action: group ? 'proxy' : v as RuleAction }); }}
            menuWidth={180} ariaLabel="处理方式"
            options={[...ACTIONS.map(a => ({ value: a, label: ACTION_LABEL[a] })), ...groups.map(g => ({ value: `group:${g.id}`, label: g.name }))]} />
        </label>
      </div>
      <label className="flex flex-col gap-1.5">
        <span className="text-[12px] text-[var(--muted)]">备注（可选）</span>
        <input type="text" data-testid="rule-note" value={draft.note} maxLength={100} onChange={e => setDraft({ ...draft, note: e.target.value })} autoComplete="off"
          className="fld h-8 px-2.5 text-[13px] text-[var(--text)] outline-none" />
      </label>
      <div className="text-[12px] leading-snug text-[var(--muted)]">{KIND_HINT[draft.kind]}</div>
      {error && <div role="alert" data-testid="rule-error" className="text-[12.5px] text-[var(--bad)]">{error}</div>}
      <div className="flex gap-2">
        <button type="submit" data-testid="rule-save" className="btn-accent h-8 text-[12.5px]">保存</button>
        <button type="button" onClick={onCancel} className="btn h-8 text-[12.5px]">取消</button>
      </div>
    </form>
  );
}

function IconBtn({ label, onClick, disabled, children, testid }: { label: string; onClick: () => void; disabled?: boolean; children: ReactNode; testid?: string }) {
  return (
    <button type="button" aria-label={label} title={label} data-testid={testid} onClick={onClick} disabled={disabled}
      className="flex h-7 min-w-7 items-center justify-center rounded-[var(--r-ctrl)] px-1.5 text-[12px] text-[var(--muted)] hover:bg-[var(--hover)] hover:text-[var(--text)] disabled:opacity-30">
      {children}
    </button>
  );
}

export default function Rules() {
  const { routing, saveRouting, setPage, isp, askConfirm } = useApp();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const rules = routing.rules;
  const out = isp ? '固定出口' : '代理';

  const commit = async (next: Routing) => {
    const e = validateRouting(next);
    if (e) { setError(e); return false; }
    return saveRouting(next);
  };
  const save = async () => {
    if (!draft) return;
    const n = normalizeValue(draft.kind, draft.action, draft.value);
    if ('error' in n) { setError(n.error); return; }
    const old = rules.find(r => r.id === draft.id);
    const rule: UserRule = { id: draft.id ?? newId(), kind: draft.kind, value: n.value, action: draft.action, group: draft.group, enabled: old?.enabled ?? true, note: draft.note.trim() };
    const dup = rules.find(r => r.id !== rule.id && r.kind === rule.kind && r.value.toLowerCase() === rule.value.toLowerCase());
    if (dup) { setError('已经有一条一样的规则'); return; }
    if (await commit({ ...routing, rules: upsert(rules, rule) })) { setDraft(null); setError(null); }
  };
  const edit = (r: UserRule) => { setDraft({ id: r.id, kind: r.kind, value: r.value, action: r.action, group: r.group ?? null, note: r.note }); setError(null); };

  return (
    <div className="flex flex-col gap-3 pb-4" data-testid="rules-page">
      <SubPageHeader title="分流规则" backLabel="连接与分流" onBack={() => setPage('network')} />
      <div className="text-[12.5px] leading-relaxed text-[var(--muted)]">
        从上往下匹配，先匹配到的生效。订阅里自带的规则不会导入，这里只有你自己加的。任何情况下都不会因为线路断了而改成直连。
      </div>

      <Panel title="系统规则（总是最先生效）">
        <Locked label="DNS 查询" hint="由 ofVPN 接管，防止 DNS 泄露" value="接管" />
        <Locked label="局域网和本机地址" hint="打印机、路由器、NAS 等；.lan / .local 这类局域网名字不解析，请用 IP" value="直连" />
        <Locked label="ofVPN 自己的测速" hint="只测 Cloudflare 官方地址段" value="直连" />
        <Locked label="公共加密 DNS（DoH / DoT）" hint="1.1.1.1、8.8.8.8、阿里 DNS 等，防止应用自带 DNS 绕过" value="走代理" />
      </Panel>

      <Panel title={`我的规则（${rules.length}）`} right={
        <Tip content="域名、后缀、关键词、IP / 网段、进程">
          <button type="button" data-testid="rule-add" disabled={rules.length >= MAX_RULES} onClick={() => { setDraft({ ...EMPTY }); setError(null); }} className="btn-accent h-7 text-[12px] disabled:opacity-50">＋ 添加规则</button>
        </Tip>
      }>
        <div className="flex flex-col gap-2">
          {draft && !draft.id && <RuleForm draft={draft} setDraft={d => { setDraft(d); setError(null); }} error={error} onSave={save} onCancel={() => { setDraft(null); setError(null); }} />}
          {rules.length === 0 && !draft && <div className="py-3 text-center text-[12.5px] text-[var(--muted)]">还没有自定义规则</div>}
          <ol className="flex flex-col" data-testid="rule-list">
            {rules.map((r, i) => (
              <li key={r.id} data-testid="rule-row" data-rule-value={r.value} className="border-t border-[var(--line)] py-1.5 first:border-t-0">
                {draft?.id === r.id ? (
                  <RuleForm draft={draft} setDraft={d => { setDraft(d); setError(null); }} error={error} onSave={save} onCancel={() => { setDraft(null); setError(null); }} />
                ) : (
                  <div className={`flex items-center gap-2.5 ${r.enabled ? '' : 'opacity-50'}`}>
                    <span className="tnum w-5 shrink-0 text-right text-[12px] text-[var(--muted)]">{i + 1}</span>
                    <span title={r.enabled ? '已启用' : '已停用'}><Check label="" checked={r.enabled} onChange={v => commit({ ...routing, rules: upsert(rules, { ...r, enabled: v }) })} /></span>
                    <span className="shrink-0 rounded-[4px] bg-[var(--track)] px-1.5 py-0.5 text-[11.5px] text-[var(--muted)]">{KIND_LABEL[r.kind]}</span>
                    <span className="mono min-w-0 flex-1 truncate text-[13px]" title={r.value}>{r.value}</span>
                    {r.note && <span className="max-w-[140px] shrink truncate text-[12px] text-[var(--muted)]" title={r.note}>{r.note}</span>}
                    <span className="shrink-0 text-[12.5px] font-semibold" style={{ color: ACTION_TONE[r.action] }}>{r.group ? (routing.groups ?? []).find(g => g.id === r.group)?.name ?? '策略组' : r.action === 'proxy' ? `走${out}` : ACTION_LABEL[r.action]}</span>
                    <span className="flex shrink-0 items-center">
                      <IconBtn label="上移" testid="rule-up" disabled={i === 0} onClick={() => commit({ ...routing, rules: move(rules, i, -1) })}><IUp /></IconBtn>
                      <IconBtn label="下移" testid="rule-down" disabled={i === rules.length - 1} onClick={() => commit({ ...routing, rules: move(rules, i, 1) })}><IDown /></IconBtn>
                      <IconBtn label="编辑" testid="rule-edit" onClick={() => edit(r)}>编辑</IconBtn>
                      <IconBtn label="删除" testid="rule-delete" onClick={() => void (async () => {
                        if (await askConfirm('删除这条分流规则？删除后立即生效，没有撤销。', '删除')) commit({ ...routing, rules: remove(rules, r.id) });
                      })()}>删除</IconBtn>
                    </span>
                  </div>
                )}
              </li>
            ))}
          </ol>
        </div>
      </Panel>

      <Panel title="之后">
        <Row label="国内直连" hint={routing.cnDirect ? '国内网站和国内 IP 直接访问（更快）' : '已关闭：全局模式，国内网站也走' + out}>
          <span data-testid="cn-direct"><StyleSwitch checked={routing.cnDirect} onChange={v => commit({ ...routing, cnDirect: v })} label="国内直连" /></span>
        </Row>
        <Locked label="其余所有流量" hint="线路全部断开时阻断，不会改成直连" value={`走${out}`} />
      </Panel>
    </div>
  );
}
