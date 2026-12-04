import { useState, type ReactNode } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import type { RuleAction, RuleKind, Routing, UserRule } from '../backend';
import { useApp } from '../store';
import { StyleSwitch } from '../ui/fluent';
import { IDown, ILock, IUp } from '../ui/icons';
import { SubPageHeader } from '../ui/shared';
import { Panel, Row } from '../ui/Win';
import { Check } from './Nodes';
import { ACTION_LABEL, ACTIONS, KIND_HINT, KIND_LABEL, KINDS, MAX_RULES, move, newId, normalizeValue, remove, upsert, validateRouting } from './rulesModel';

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

function RuleForm({ draft, setDraft, error, onSave, onCancel }: { draft: Draft; setDraft: (d: Draft) => void; error: string | null; onSave: () => void; onCancel: () => void }) {
  const { t, rCtrl, routing } = useApp();
  const groups = routing.groups ?? [];
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 180, popDuration: 160, accentColor: t.accent, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };
  return (
    <form data-testid="rule-form" className="flex flex-col gap-2.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] p-3"
      onSubmit={e => { e.preventDefault(); onSave(); }}>
      <div className="text-[length:var(--fs-caption)] font-semibold">{draft.id ? '编辑规则' : '添加规则'}</div>
      <div className="flex flex-wrap items-end gap-2.5">
        <label className="flex flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">类型</span>
          <GlideSelect {...sel} value={draft.kind} onChange={v => setDraft({ ...draft, kind: v as RuleKind })} menuWidth={150} ariaLabel="规则类型"
            options={KINDS.map(k => ({ value: k, label: KIND_LABEL[k] }))} />
        </label>
        <label className="flex min-w-[220px] flex-1 flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">内容</span>
          <input type="text" data-testid="rule-value" value={draft.value} onChange={e => setDraft({ ...draft, value: e.target.value })} placeholder={KIND_HINT[draft.kind]}
            autoComplete="off" spellCheck={false} aria-invalid={!!error}
            className="fld mono h-[32px] bg-[var(--surface)] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
        </label>
        <label className="flex flex-col gap-1.5">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">处理方式</span>
          <GlideSelect {...sel} value={draft.group ? `group:${draft.group}` : draft.action}
            onChange={v => { const group = v.startsWith('group:') ? v.slice(6) : null; setDraft({ ...draft, group, action: group ? 'proxy' : v as RuleAction }); }}
            menuWidth={180} ariaLabel="处理方式"
            options={[...ACTIONS.map(a => ({ value: a, label: ACTION_LABEL[a] })), ...groups.map(g => ({ value: `group:${g.id}`, label: g.name }))]} />
        </label>
      </div>
      <label className="flex flex-col gap-1.5">
        <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">备注（可选）</span>
        <input type="text" data-testid="rule-note" value={draft.note} maxLength={100} onChange={e => setDraft({ ...draft, note: e.target.value })} autoComplete="off"
          className="fld h-[32px] bg-[var(--surface)] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none" />
      </label>
      <div className="text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">{KIND_HINT[draft.kind]}</div>
      {error && <div role="alert" data-testid="rule-error" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{error}</div>}
      <div className="flex gap-2">
        <button type="submit" data-testid="rule-save" className="btn-accent">保存</button>
        <button type="button" onClick={onCancel} className="btn">取消</button>
      </div>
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

export default function Rules({ embedded = false }: { embedded?: boolean } = {}) {
  const { routing, saveRouting, setPage, isp, askConfirm } = useApp();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const rules = routing.rules;
  const enabledCount = rules.filter(r => r.enabled).length;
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
    <div className="flex flex-col gap-[var(--sp-3)] pb-4" data-testid="rules-page">
      {!embedded && <SubPageHeader title="分流规则" backLabel="分流" onBack={() => setPage('network')} />}

      {/* 用户规则前置到首屏，系统只读规则收进底部折叠卡 */}
      <Panel title={`我的规则（${enabledCount} 条启用 / 共 ${rules.length} 条）`} right={
        <button type="button" data-testid="rule-add" disabled={rules.length >= MAX_RULES} onClick={() => { setDraft({ ...EMPTY }); setError(null); }} className="btn-accent btn-sm disabled:opacity-50">＋ 添加规则</button>
      }>
        <div className="flex flex-col gap-2">
          <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
            从上往下匹配，先命中先生效。导入的订阅规则会被忽略，此处只包含你自己的规则。
          </p>
          {draft && !draft.id && <RuleForm draft={draft} setDraft={d => { setDraft(d); setError(null); }} error={error} onSave={save} onCancel={() => { setDraft(null); setError(null); }} />}
          {rules.length === 0 && !draft && <div className="py-4 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">还没有自定义规则，点击右上角「添加规则」开始配置</div>}
          <ol className="flex flex-col" data-testid="rule-list">
            {rules.map((r, i) => (
              <li key={r.id} data-testid="rule-row" data-rule-value={r.value} className="border-t border-[var(--line)] py-2 first:border-t-0">
                {draft?.id === r.id ? (
                  <RuleForm draft={draft} setDraft={d => { setDraft(d); setError(null); }} error={error} onSave={save} onCancel={() => { setDraft(null); setError(null); }} />
                ) : (
                  <div className={`flex items-center gap-2.5 ${r.enabled ? '' : 'opacity-50'}`}>
                    <span className="tnum w-5 shrink-0 text-right text-[length:var(--fs-caption)] text-[var(--muted)]">{i + 1}</span>
                    <span title={r.enabled ? '已启用' : '已停用'}><Check label="" ariaLabel={`启用规则 ${r.value}`} checked={r.enabled} onChange={v => commit({ ...routing, rules: upsert(rules, { ...r, enabled: v }) })} /></span>
                    <span className="tag shrink-0">{KIND_LABEL[r.kind]}</span>
                    <span className="mono min-w-0 flex-1 truncate text-[length:var(--fs-body)]" title={r.value}>{r.value}</span>
                    {r.note && <span className="max-w-[140px] shrink truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={r.note}>{r.note}</span>}
                    <span className="shrink-0 text-[length:var(--fs-caption)] font-semibold" style={{ color: ACTION_TONE[r.action] }}>{r.group ? (routing.groups ?? []).find(g => g.id === r.group)?.name ?? '策略组' : r.action === 'proxy' ? `走${out}` : ACTION_LABEL[r.action]}</span>
                    <span className="flex shrink-0 items-center">
                      <IconBtn label="上移" testid="rule-up" disabled={i === 0} onClick={() => commit({ ...routing, rules: move(rules, i, -1) })}><IUp /></IconBtn>
                      <IconBtn label="下移" testid="rule-down" disabled={i === rules.length - 1} onClick={() => commit({ ...routing, rules: move(rules, i, 1) })}><IDown /></IconBtn>
                      <IconBtn label="编辑" testid="rule-edit" onClick={() => edit(r)}>编辑</IconBtn>
                      <IconBtn label="删除" testid="rule-delete" onClick={() => void (async () => {
                        if (await askConfirm('删除这条分流规则？删除后立即生效，没有撤销。', '删除', { danger: true })) commit({ ...routing, rules: remove(rules, r.id) });
                      })()}>删除</IconBtn>
                    </span>
                  </div>
                )}
              </li>
            ))}
          </ol>
        </div>
      </Panel>

      <Panel title="默认兜底">
        <Row label="国内直连" hint={routing.cnDirect ? '国内网站和国内 IP 直接访问（更快）' : '已关闭：全局模式，国内网站也走' + out}>
          <span data-testid="cn-direct"><StyleSwitch checked={routing.cnDirect} onChange={v => commit({ ...routing, cnDirect: v })} label="国内直连" /></span>
        </Row>
        <Locked label="其余所有流量" hint="线路全部断开时阻断，绝不回落直连" value={`走${out}`} />
      </Panel>

      <details className="card group">
        <summary className="flex cursor-pointer items-center justify-between gap-3 px-[var(--sp-4)] py-[var(--sp-3)]">
          <span className="flex items-center gap-2 text-[length:var(--fs-body)] font-medium">
            <svg aria-hidden="true" className="shrink-0 text-[var(--muted)] transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
              <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            系统防泄漏规则
          </span>
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">4 条始终优先生效 · 不可修改</span>
        </summary>
        <div className="border-t border-[var(--line)] px-[var(--sp-4)] pb-[var(--sp-2)]">
          <Locked label="DNS 查询" hint="由 ofVPN 接管，防止 DNS 泄露" value="接管" />
          <Locked label="局域网和本机地址" hint="打印机、路由器、NAS 等；.lan / .local 这类局域网名字不解析，请用 IP" value="直连" />
          <Locked label="ofVPN 自己的测速" hint="只测 Cloudflare 官方地址段" value="直连" />
          <Locked label="公共加密 DNS（DoH / DoT）" hint="1.1.1.1、8.8.8.8、阿里 DNS 等，防止应用自带 DNS 绕过" value="走代理" />
        </div>
      </details>
    </div>
  );
}
