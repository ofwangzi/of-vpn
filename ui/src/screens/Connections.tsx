// 连接 page: what the core is carrying right now (sing-box clash_api /connections).
import { useEffect, useMemo, useRef, useState } from 'react';
import { useApp } from '../store';
import type { RuleAction, UiConn } from '../backend';
import { Tip } from '../ui/shared';
import { Panel } from '../ui/Win';
import { ACTION_LABEL, ACTIONS, KIND_LABEL, connectionRuleTargets, routingForConnection, type ConnectionRuleTarget } from './rulesModel';

const KB = 1024;
/** 1.2 MB · 812 KB · 940 B — one decimal from MB up, none below. */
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

function ConnectionRuleDialog({ targets, onClose }: { targets: ConnectionRuleTarget[]; onClose: () => void }) {
  const { routing, saveRouting, toast, isp } = useApp();
  const dialog = useRef<HTMLDialogElement>(null);
  const groups = routing.groups ?? [];
  const [index, setIndex] = useState(0);
  const [action, setAction] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    const modal = dialog.current;
    modal?.showModal();
    return () => modal?.close();
  }, []);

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

  return (
    <dialog ref={dialog} aria-labelledby="connection-rule-title" onCancel={e => { e.preventDefault(); if (!saving) onClose(); }}
      className="m-auto w-[calc(100%_-_2rem)] max-w-[460px] rounded-[var(--r-card)] border border-[var(--line2)] bg-[var(--surface)] p-4 text-[var(--text)] backdrop:bg-black/45">
      <form className="flex flex-col gap-3" onSubmit={e => { e.preventDefault(); void save(); }}>
        <h2 id="connection-rule-title" className="text-[14px] font-semibold">设置分流规则</h2>
        <label className="grid gap-1 text-[12px]">
          匹配范围
          <select className="fld h-8 min-w-0 px-2" value={index} disabled={saving}
            onChange={e => { setIndex(Number(e.target.value)); setError(null); }}>
            {targets.map((item, i) => <option key={`${item.kind}:${item.value}`} value={i}>{KIND_LABEL[item.kind]}</option>)}
          </select>
        </label>
        <p className="mono break-all text-[12px]" title={target.value}>{target.value}</p>
        <label className="grid gap-1 text-[12px]">
          处理方式
          <select className="fld h-8 px-2" value={action} disabled={saving}
            onChange={e => { setAction(e.target.value); setError(null); }}>
            <option value="" disabled>请选择</option>
            {ACTIONS.map(a => <option key={a} value={a}>{a === 'proxy' && isp ? '走固定出口' : ACTION_LABEL[a]}</option>)}
            {groups.map(g => <option key={g.id} value={`group:${g.id}`}>{g.name}（策略组）</option>)}
          </select>
        </label>
        <p className="text-[12px] leading-relaxed text-[var(--muted)]">
          规则适用于之后所有匹配的连接。保存后会放到自定义规则首位，并重新应用连接设置。
        </p>
        {error && <p role="alert" className="text-[12px] text-[var(--bad)]">{error}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} disabled={saving} className="btn h-8 text-[12px]">取消</button>
          <button type="submit" disabled={!action || saving} className="btn-accent h-8 text-[12px] disabled:opacity-50">{saving ? '保存中…' : '保存规则'}</button>
        </div>
      </form>
    </dialog>
  );
}

function Row({ c, onClose, onRule }: { c: UiConn; onClose: (id: string) => void; onRule: (targets: ConnectionRuleTarget[]) => void }) {
  const total = c.up + c.down;
  const targets = connectionRuleTargets(c);
  return (
    <div className="group grid grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_auto] items-center gap-3 border-t border-[var(--line)] py-2 first:border-t-0"
      data-testid="conn-row" data-host={c.host}>
      <div className="min-w-0">
        <div className="flex items-baseline gap-1.5">
          <span className="truncate text-[length:var(--fs-body)]" title={c.dest}>{c.host || '—'}</span>
          <span className="shrink-0 rounded-[3px] border border-[var(--line2)] px-1 text-[10.5px] uppercase text-[var(--muted)]">{c.network}</span>
        </div>
        <div className="mono mt-0.5 truncate text-[11.5px] text-[var(--muted)]" title={c.processPath || undefined}>
          {c.process ? `${c.process} · ` : ''}{c.chain || 'direct'}{c.rule ? ` · ${c.rule}` : ''}
        </div>
      </div>
      <div className="tnum text-right text-[12px] leading-tight text-[var(--muted)]">
        <div>{fmtBytes(total)}</div>
        <div className="text-[11px]">↑ {fmtBytes(c.up)} · ↓ {fmtBytes(c.down)} · {fmtAge(c.age)}</div>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        <button type="button" data-testid="connection-rule" aria-label={`设置 ${c.host || c.process} 的分流规则`}
          title={targets.length ? '根据该连接添加或更新分流规则' : '该连接没有可用的匹配信息'}
          onClick={() => onRule(targets)} disabled={!targets.length} className="btn h-7 px-2 text-[12px] disabled:opacity-40">
          分流
        </button>
        <Tip content="只断开这一条连接，不影响其他连接和隧道">
          <button type="button" aria-label={`断开 ${c.host || c.dest}`} onClick={() => onClose(c.id)}
            className="btn h-7 px-2 text-[12px] opacity-60 transition-opacity group-hover:opacity-100 focus-visible:opacity-100">
            断开
          </button>
        </Tip>
      </div>
    </div>
  );
}

export default function Connections() {
  const { conn, conns, connsErr, loadConns, closeConn, closeAllConns, askConfirm } = useApp();
  const [ruleTargets, setRuleTargets] = useState<ConnectionRuleTarget[] | null>(null);
  const [q, setQ] = useState('');
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<UiConn[] | null>(null);
  const live = conn === 'on' || conn === 'down';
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
    if (await askConfirm('会断开这台电脑上所有正在进行的连接（网页、下载、游戏都会掉线），隧道本身保持连接。', '全部断开')) {
      await closeAllConns();
    }
  };
  return (
    <div className="flex flex-col gap-3 pb-4">
      <div className="flex h-9 items-center justify-between gap-3">
        <h1 className="page-title">应用连接</h1>
        {live && (
          <div className="flex items-center gap-2">
            <input value={q} onChange={e => setQ(e.target.value)} placeholder="搜索主机 / 进程 / 出口…" aria-label="过滤连接"
              className="fld h-7 w-44 px-2 text-[12px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
            <button type="button" onClick={togglePause} className="btn h-7 text-[12px]" data-testid="conns-pause">
              {paused ? '继续刷新' : '暂停'}
            </button>
            {list.length > 0 && (
              <button type="button" onClick={() => void all()} className="btn h-7 text-[12px]" data-testid="close-all-conns">全部断开</button>
            )}
          </div>
        )}
      </div>

      <p className="text-[12px] text-[var(--muted)]">查看应用连接，为选中的连接设置分流规则，或断开不需要的请求。</p>
      {!live ? (
        <Panel><div className="py-8 text-center text-[13px] text-[var(--muted)]" data-testid="conns-off">连接 ofVPN 后，这里会显示它记录的应用请求。</div></Panel>
      ) : (
        <Panel title={filtered.length ? `${filtered.length}${filtered.length !== list.length ? `/${list.length}` : ''} 条连接 · 共 ${fmtBytes(up + down)}` : '连接'}
          right={filtered.length ? <span className="tnum text-[11.5px] text-[var(--muted)]">{paused ? '已暂停 · ' : ''}↑ {fmtBytes(up)} · ↓ {fmtBytes(down)}</span> : undefined}>
          {connsErr ? (
            <div className="py-6 text-center text-[12.5px] text-[var(--bad)]" data-testid="conns-error">{connsErr}</div>
          ) : filtered.length === 0 ? (
            <div className="py-8 text-center text-[13px] text-[var(--muted)]" data-testid="conns-empty">
              {q.trim() ? '没有匹配当前筛选条件的连接。' : '现在没有活动的连接。打开一个网页试试。'}
            </div>
          ) : (
            <div>{filtered.map(c => <Row key={c.id} c={c} onClose={id => void closeConn(id)} onRule={setRuleTargets} />)}</div>
          )}
        </Panel>
      )}
      {ruleTargets && <ConnectionRuleDialog targets={ruleTargets} onClose={() => setRuleTargets(null)} />}
      <div className="px-0.5 text-[11.5px] leading-relaxed text-[var(--muted)]">
        {paused ? '列表已暂停，可从容点击「分流」或「断开」；点「继续刷新」恢复实时更新。' : '每 2 秒更新。结束连接会中断对应请求，ofVPN 保持连接；应用可能自行重连。'}
      </div>
    </div>
  );
}
