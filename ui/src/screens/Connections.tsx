import { useEffect, useMemo, useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { useApp } from '../store';
import type { RuleAction, UiConn } from '../backend';
import { Dialog, Empty, Section } from '../ui/kit';
import { ACTION_LABEL, ACTIONS, KIND_LABEL, connectionRuleTargets, routingForConnection, type ConnectionRuleTarget } from './rulesModel';

const KB = 1024;
function fmtBytes(n: number): string {
  if (!n) return '0 B';
  if (n >= KB * KB * KB) return `${(n / (KB * KB * KB)).toFixed(1)} GB`;
  if (n >= KB * KB) return `${(n / (KB * KB)).toFixed(1)} MB`;
  if (n >= KB) return `${Math.round(n / KB)} KB`;
  return `${n} B`;
}
function fmtAge(s: number): string {
  if (s < 60) return `${s} 秒`;
  if (s < 3600) return `${Math.floor(s / 60)} 分`;
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  return m ? `${h} 时 ${m} 分` : `${h} 时`;
}

/** 统一使用 kit.Dialog + GlideSelect，淘汰原生 <dialog> 与 <select>。 */
function ConnectionRuleDialog({ targets, onClose }: { targets: ConnectionRuleTarget[]; onClose: () => void }) {
  const { routing, saveRouting, toast, isp, t, rCtrl } = useApp();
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
      toast({ title: '分流规则已保存', tone: 'ok' });
      onClose();
    } else {
      setSaving(false);
    }
  };
  const sel = { size: 'sm' as const, radius: rCtrl, glideDuration: 180, popDuration: 160, accentColor: t.accent, surfaceColor: t.elevated, highlightColor: t.track, textColor: t.text };

  return (
    <Dialog title="设置分流规则" description="规则将添加到自定义规则首位，并立即应用到后续连接。" onClose={() => { if (!saving) onClose(); }} width={460}
      footer={<>
        <button type="button" onClick={onClose} disabled={saving} className="btn">取消</button>
        <button type="button" onClick={() => void save()} disabled={!action || saving} className="btn-accent disabled:opacity-50">{saving ? '保存中…' : '保存规则'}</button>
      </>}>
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-3">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">匹配范围</span>
          <GlideSelect {...sel} value={String(index)} onChange={v => { setIndex(Number(v)); setError(null); }} menuWidth={180} ariaLabel="匹配范围"
            options={targets.map((item, i) => ({ value: String(i), label: KIND_LABEL[item.kind] }))} />
        </div>
        <div className="mono break-all rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-3 py-2 text-[length:var(--fs-caption)]" title={target.value}>{target.value}</div>
        <div className="flex items-center justify-between gap-3">
          <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">处理方式</span>
          <GlideSelect {...sel} value={action} onChange={v => { setAction(v); setError(null); }} menuWidth={200} ariaLabel="处理方式"
            options={[
              ...ACTIONS.map(a => ({ value: a, label: a === 'proxy' && isp ? '走固定出口' : ACTION_LABEL[a] })),
              ...groups.map(g => ({ value: `group:${g.id}`, label: `${g.name}（策略组）` })),
            ]} />
        </div>
        {error && <p role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{error}</p>}
      </div>
    </Dialog>
  );
}

function Row({ c, onClose, onRule }: { c: UiConn; onClose: (id: string) => void; onRule: (targets: ConnectionRuleTarget[]) => void }) {
  const total = c.up + c.down;
  const targets = connectionRuleTargets(c);
  return (
    <div className="group grid grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_auto] items-center gap-3 border-t border-[var(--line)] py-2.5 first:border-t-0"
      data-testid="conn-row" data-host={c.host}>
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          <span className="truncate text-[length:var(--fs-body)] font-medium" title={c.dest}>{c.host || '—'}</span>
          <span className="tag uppercase">{c.network}</span>
        </div>
        <div className="mono mt-0.5 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={c.processPath || undefined}>
          {c.process ? `${c.process} · ` : ''}{c.chain || 'direct'}{c.rule ? ` · ${c.rule}` : ''}
        </div>
      </div>
      <div className="tnum text-right text-[length:var(--fs-caption)] leading-tight text-[var(--muted)]">
        <div className="font-medium text-[var(--text)]">{fmtBytes(total)}</div>
        <div className="mt-0.5">↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)} · {fmtAge(c.age)}</div>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        <button type="button" data-testid="connection-rule" aria-label={`设置 ${c.host || c.process} 的分流规则`}
          onClick={() => onRule(targets)} disabled={!targets.length} className="btn btn-sm disabled:opacity-40">
          分流
        </button>
        <button type="button" aria-label={`断开 ${c.host || c.dest}`} onClick={() => onClose(c.id)}
          className="btn btn-sm opacity-70 transition-opacity group-hover:opacity-100 focus-visible:opacity-100">
          断开
        </button>
      </div>
    </div>
  );
}

export default function Connections({ embedded = false }: { embedded?: boolean } = {}) {
  const { conn, conns, connsErr, loadConns, closeConn, closeAllConns, askConfirm, visible } = useApp();
  const [ruleTargets, setRuleTargets] = useState<ConnectionRuleTarget[] | null>(null);
  const [q, setQ] = useState('');
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<UiConn[] | null>(null);
  const live = conn === 'on' || conn === 'down';

  // 组件挂载即拉取与轮询，无论独立打开还是嵌在「分流 → 应用连接」页签内都能实时更新
  useEffect(() => {
    if (!visible || !live || paused) return;
    let stop = false;
    const tick = () => { if (!stop) void loadConns(); };
    tick();
    const h = window.setInterval(tick, 2000);
    return () => { stop = true; clearInterval(h); };
  }, [visible, live, paused, loadConns]);

  const list = useMemo(() => (paused && frozen ? frozen : (conns ?? [])), [paused, frozen, conns]);
  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return list;
    return list.filter(c =>
      c.host.toLowerCase().includes(needle)
      || c.dest.toLowerCase().includes(needle)
      || c.process.toLowerCase().includes(needle)
      || c.chain.toLowerCase().includes(needle)
      || c.rule.toLowerCase().includes(needle));
  }, [list, q]);
  const { up, down } = useMemo(() => filtered.reduce((a, c) => ({ up: a.up + c.up, down: a.down + c.down }), { up: 0, down: 0 }), [filtered]);

  const togglePause = () => {
    if (!paused) {
      setFrozen(conns ?? []);
      setPaused(true);
    } else {
      setPaused(false);
      setFrozen(null);
      void loadConns();
    }
  };
  const all = async () => {
    if (await askConfirm('会断开这台电脑上所有正在进行的连接（网页、下载、游戏都会掉线），隧道本身保持连接。', '全部断开', { danger: true })) {
      await closeAllConns();
    }
  };

  return (
    <div className="flex flex-col gap-[var(--sp-3)] pb-4">
      {!embedded && <h1 className="page-title">应用连接</h1>}
      {!live ? (
        <Section>
          <Empty title="尚未连接" text="连接 ofVPN 后，这里会实时显示各应用的网络连接，方便快速添加分流规则。" />
        </Section>
      ) : (
        <Section
          title={filtered.length ? `${filtered.length}${filtered.length !== list.length ? `/${list.length}` : ''} 条活跃连接 · 共 ${fmtBytes(up + down)}` : '活跃连接'}
          hint={filtered.length ? `${paused ? '已暂停刷新 · ' : '每 2 秒自动更新 · '}↑ ${fmtBytes(up)} · ↓ ${fmtBytes(down)}` : '查看应用连接，为其设置分流规则或断开单个请求'}
          actions={
            <div className="flex items-center gap-2">
              <input value={q} onChange={e => setQ(e.target.value)} placeholder="搜索主机 / 进程…" aria-label="过滤连接"
                className="fld h-[28px] w-44 px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" />
              <button type="button" onClick={togglePause} className="btn btn-sm" data-testid="conns-pause">
                {paused ? '继续刷新' : '暂停'}
              </button>
              {list.length > 0 && (
                <button type="button" onClick={() => void all()} className="btn btn-sm" data-testid="close-all-conns">全部断开</button>
              )}
            </div>
          }>
          {connsErr ? (
            <div className="py-6 text-center text-[length:var(--fs-caption)] text-[var(--bad)]" data-testid="conns-error">{connsErr}</div>
          ) : filtered.length === 0 ? (
            <div className="py-8 text-center text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="conns-empty">
              {q.trim() ? '没有匹配当前筛选条件的连接。' : '现在没有活动的连接。打开一个网页试试。'}
            </div>
          ) : (
            <div>{filtered.map(c => <Row key={c.id} c={c} onClose={id => void closeConn(id)} onRule={setRuleTargets} />)}</div>
          )}
        </Section>
      )}
      {ruleTargets && <ConnectionRuleDialog targets={ruleTargets} onClose={() => setRuleTargets(null)} />}
      <div className="px-0.5 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        {paused ? '列表已暂停，可从容点击「分流」或「断开」；点「继续刷新」恢复实时更新。' : '断开单条连接只中断对应请求，不会断开 ofVPN 隧道。'}
      </div>
    </div>
  );
}
