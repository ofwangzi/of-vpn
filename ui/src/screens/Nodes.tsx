import SpringCheck from '../components/rb/SpringCheck/SpringCheck';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import { AUTO_ID } from '../copy';
import { MsPill } from '../ui/Win';
import { Fragment, useMemo, useState } from 'react';
import { useApp } from '../store';
import { ConnStatus, DownBanner } from '../ui/shared';

export function Check({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  const { t } = useApp();
  return (
    <SpringCheck label={label} checked={checked} onChange={onChange} strike="none" doneOpacity={1}
      boxSize={20} boxRadius={4} fontSize={14} bounce={0.16} color={t.text} fillColor="var(--accent)" checkColor="#fff" />
  );
}

/** 行内「测速中」小转圈（替代 Radar 背景） */
export function RowSpinner() {
  return (
    <span className="inline-flex h-[20px] min-w-[56px] items-center justify-center gap-1.5 rounded-full bg-[var(--sel)] px-2 text-[11px] text-[var(--muted)]" aria-label="测速中">
      <svg className="pg-anim animate-spin" viewBox="0 0 16 16" width="11" height="11" fill="none" aria-hidden="true">
        <circle cx="8" cy="8" r="6" stroke="currentColor" strokeOpacity="0.25" strokeWidth="2" />
        <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
      测速
    </span>
  );
}

export default function Nodes() {
  const { nodes, extNodes, nodeId, selectedId, autoMode, setNodeId, conn, test, tested, nodeTest, testNodes, cancelTest, t, rCtrl, raw } = useApp();
  const connected = conn === 'on' || conn === 'down';
  const busy = test === 'running' || nodeTest !== null;
  const [q, setQ] = useState('');
  const [src, setSrc] = useState<'all' | 'own' | 'ext'>('all');
  const [proto, setProto] = useState('all');
  const [openGroups, setOpenGroups] = useState<Set<string>>(new Set());
  const bandwidthKeys = new Map(raw?.nodes.map(n => [n.id, n.hy2BandwidthKey]));
  const lines = useMemo(() => [
    ...nodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.group, own: true, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, optimizedIndex: n.optimizedIndex ?? null, optimizedBase: n.optimizedBase ?? null, optimizedIp: n.optimizedIp ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.proto, own: false, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, optimizedIndex: n.optimizedIndex ?? null, optimizedBase: n.optimizedBase ?? null, optimizedIp: n.optimizedIp ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
  ], [nodes, extNodes]);
  const protos = useMemo(() => [...new Set(lines.map(l => l.proto))].sort(), [lines]);
  // 筛选先于搜索：来源 + 协议，再按原名/城市/协议/分组匹配
  const filtered = lines.filter(l => (src === 'all' || (src === 'own') === l.own) && (proto === 'all' || l.proto === proto));
  const key = q.trim().toLowerCase();
  const shown = key
    ? filtered.filter(l => l.city.toLowerCase().includes(key) || l.name.toLowerCase().includes(key) || l.detail.toLowerCase().includes(key) || l.proto.toLowerCase().includes(key))
    : filtered;
  const copiesByBase = useMemo(() => {
    const m = new Map<string, typeof lines>();
    for (const l of lines) {
      if (!l.optimizedBase) continue;
      const arr = m.get(l.optimizedBase) ?? [];
      arr.push(l);
      m.set(l.optimizedBase, arr);
    }
    return m;
  }, [lines]);
  const baseRows = shown.filter(l => !l.optimizedBase);
  return (
    <div className="flex flex-col gap-4">
      <div className="flex h-9 items-center"><ConnStatus /></div>
      {conn === 'down' && <DownBanner />}
      <div>
        <div className="mb-[8px] flex min-h-[32px] items-center justify-between gap-[12px]">
          <div className="flex items-baseline gap-[12px]">
            <span className="text-[14px] font-semibold">线路</span>
            <span className="text-[12px] text-[var(--muted)]">
              {key || src !== 'all' || proto !== 'all' ? `${shown.length} / ${lines.length} 条` : `${lines.length} 条 · 点击切换`}
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-[8px]">
            <span className="text-[12px] text-[var(--muted)]" role="status" data-testid="node-test-progress">
              {nodeTest ? `已测 ${nodeTest.done}/${nodeTest.total}` : test === 'running' ? '优选 IP 测速中' : ''}
            </span>
            <button type="button" onClick={() => nodeTest ? cancelTest() : testNodes(`set:${JSON.stringify(shown.filter(l => !l.optimizedBase).map(l => l.name))}`)}
              disabled={!nodeTest && (!connected || busy || !shown.some(l => !l.skipped && !l.optimizedBase))}
              className="btn h-[32px] text-[12px] disabled:cursor-not-allowed disabled:opacity-50" data-testid="nodes-test-all">
              {nodeTest ? '取消测试' : '测试全部延迟'}
            </button>
          </div>
        </div>
        <p className="mb-[8px] text-[12px] text-[var(--muted)]">
          {connected ? '延迟越低，响应通常越快；不代表下载速度。全部测试只测当前筛选结果（含其优选副本）。' : '连接 ofVPN 后可测试线路延迟，不测下载速度。'}
        </p>
        <input value={q} onChange={e => setQ(e.target.value)} placeholder="搜索线路原名、城市、协议或分组" aria-label="搜索线路"
          className="fld mb-1.5 h-8 w-full px-2.5 text-[12.5px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" data-testid="node-search" />
        <div className="mb-1.5 flex items-center gap-2">
          <RubberSegment items={[{ value: 'all', label: '全部来源' }, { value: 'own', label: '自建' }, { value: 'ext', label: '第三方' }]}
            value={src} onChange={v => setSrc(v as 'all' | 'own' | 'ext')} size="sm" radius={rCtrl} inset={2} stretch={80} squash={3} glide={75}
            trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="来源筛选" />
          <GlideSelect value={proto} onChange={setProto} ariaLabel="协议筛选"
            options={[{ value: 'all', label: '全部协议' }, ...protos.map(p => ({ value: p, label: p }))]}
            size="sm" radius={rCtrl} glideDuration={200} popDuration={180} rememberPosition align="left" menuWidth={160}
            accentColor={t.ok} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} />
        </div>
        <div className="flex flex-col gap-0.5">
          {!key && src === 'all' && proto === 'all' && <button type="button" onClick={() => setNodeId(AUTO_ID)}
            className={`flex h-9 w-full items-center gap-2 rounded-[4px] px-2.5 text-left ${autoMode ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'}`}>
            <span className="text-[14px] font-semibold">自动选择（推荐）</span>
            {autoMode && <span className="text-[11px] text-[var(--ok)]">· 当前</span>}
          </button>}
          {shown.length === 0 && (
            <div className="py-6 text-center text-[12.5px] text-[var(--muted)]">没有匹配的线路</div>
          )}
          {baseRows.map(n => {
            const on = n.id === selectedId;
            const bandwidthKey = bandwidthKeys.get(n.id);
            const copies = copiesByBase.get(n.name) ?? [];
            const open = openGroups.has(n.name);
            const toggleCopies = () => setOpenGroups(cur => {
              const next = new Set(cur);
              if (next.has(n.name)) next.delete(n.name); else next.add(n.name);
              return next;
            });
            return (
              <Fragment key={n.id}>
              <div className={`flex items-center gap-[8px] rounded-[4px] ${on ? 'bg-[var(--sel)]' : ''}`} data-testid="node-row" data-node-id={n.id}>
                  <button type="button" onClick={() => !n.skipped && setNodeId(n.id)} disabled={n.skipped}
                    className={`flex h-[36px] min-w-0 flex-1 items-center gap-[8px] rounded-[4px] px-[8px] text-left transition-colors duration-150 hover:bg-[var(--hover)] ${n.skipped ? 'cursor-not-allowed' : ''}`} data-testid="node-select">
                    <span className="shrink-0 text-[14px] font-semibold text-[var(--text)]" data-testid="node-location">{n.city}</span>
                    {n.name && <span className="min-w-0 truncate text-[11.5px] font-normal text-[var(--muted)]" data-testid="node-original-name">{n.name}</span>}
                    {n.id === nodeId && conn === 'on' && <span className="shrink-0 text-[11px] text-[var(--ok)]">· 使用中</span>}
                    <span className="ml-auto flex shrink-0 items-center gap-1.5">
                      {copies.length > 0 && <span className="rounded-[3px] bg-[var(--ok-bg)] px-1 text-[10.5px] text-[var(--ok)]" data-testid="node-optimized-tag">已优选</span>}
                      <span className="rounded-[3px] border border-[var(--line2)] px-1 text-[10.5px] text-[var(--muted)]">{n.proto}</span>
                      {n.skipped ? <span className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--sel)] px-2 text-[11.5px] text-[var(--muted)]">暂不可用</span>
                        : nodeTest?.pending.includes(n.id) || (test === 'running' && !tested.includes(n.id)) ? <RowSpinner />
                        : n.delayTestFailed ? (n.delayTestReason === 'google'
                          ? <span title={`Google 测试目标未通过；备用目标 ${n.delayFallbackMs ?? '—'} ms。自动选择仍只按 Google 目标评估`} data-testid="node-test-google" className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--warn-bg)] px-2 text-[11.5px] text-[var(--warn)]">Google 不通</span>
                          : <span title="主测试目标和复核目标都未通过；可切换到这条线路后用网页验证" data-testid="node-test-line" className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--bad-bg)] px-2 text-[11.5px] text-[var(--bad)]">线路不通</span>)
                        : <MsPill ms={n.ms} />}
                    </span>
                  </button>
                {bandwidthKey && raw?.settings.hy2Bandwidth?.[bandwidthKey] && (
                  <span title="已在 设置 → 高级设置 中设置 Brutal 带宽" data-testid="hy2-brutal-tag"
                    className="rounded-[3px] border border-[var(--line2)] px-1 text-[10.5px] text-[var(--muted)]">Brutal</span>
                )}
                {copies.length > 0 ? (
                  <button type="button" onClick={() => testNodes(`group:${n.name}`)} disabled={n.skipped || !connected || busy}
                    aria-label={`测试 ${n.name} 整组`}
                    className="btn btn-fixed mr-[4px] h-[28px] shrink-0 text-[12px] disabled:cursor-not-allowed disabled:opacity-50" data-testid="node-test-group">
                    测整组
                  </button>
                ) : (
                  <button type="button" onClick={() => testNodes(n.id)} disabled={n.skipped || !connected || busy}
                    aria-label={`测试延迟：${n.name || n.city}`}
                    className="btn btn-fixed mr-[4px] h-[28px] shrink-0 text-[12px] disabled:cursor-not-allowed disabled:opacity-50" data-testid="node-test">
                    测延迟
                  </button>
                )}
                {copies.length > 0 && (
                  <button type="button" onClick={toggleCopies} aria-expanded={open} data-testid="node-copies-toggle"
                    className="btn btn-fixed mr-[4px] h-[28px] shrink-0 text-[12px]">{open ? '收起' : `优选 ${copies.length}`}</button>
                )}
              </div>
              {open && copies.map(c => {
                const delta = c.ms !== null && n.ms !== null ? n.ms - c.ms : null;
                return (
                  <div key={c.id} className="flex items-center gap-[8px] pl-[24px]" data-testid="node-copy" data-node-id={c.id}>
                    <button type="button" onClick={() => !c.skipped && setNodeId(c.id)} disabled={c.skipped}
                      className={`flex h-[32px] min-w-0 flex-1 items-center gap-[8px] rounded-[4px] px-[8px] text-left transition-colors duration-150 hover:bg-[var(--hover)] ${c.skipped ? 'cursor-not-allowed' : ''}`}>
                      <span className="shrink-0 rounded-[3px] bg-[var(--ok-bg)] px-1 text-[10.5px] text-[var(--ok)]">优选{c.optimizedIndex}</span>
                      <span className="mono min-w-0 truncate text-[11.5px] text-[var(--muted)]" title={c.optimizedIp ?? undefined}>{c.optimizedIp}</span>
                      <span className="ml-auto flex shrink-0 items-center gap-1.5">
                        {nodeTest?.pending.includes(c.id) || (test === 'running' && !tested.includes(c.id)) ? <RowSpinner />
                          : c.delayTestFailed ? (c.delayTestReason === 'google'
                            ? <span title={`Google 测试目标未通过；备用目标 ${c.delayFallbackMs ?? '—'} ms`} className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--warn-bg)] px-2 text-[11.5px] text-[var(--warn)]">Google 不通</span>
                            : <span title="主测试目标和复核目标都未通过" className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--bad-bg)] px-2 text-[11.5px] text-[var(--bad)]">线路不通</span>)
                          : <MsPill ms={c.ms} />}
                        {delta !== null && (
                          <span className={`tnum text-[11px] ${delta > 0 ? 'text-[var(--ok)]' : delta < 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`} data-testid="node-copy-delta">
                            {delta === 0 ? '持平' : `${delta > 0 ? '快' : '慢'} ${Math.abs(Math.round(delta))} ms`}
                          </span>
                        )}
                      </span>
                    </button>
                    <button type="button" onClick={() => testNodes(c.id)} disabled={c.skipped || !connected || busy}
                      aria-label={`测试延迟：${c.name}`}
                      className="btn btn-fixed mr-[4px] h-[28px] shrink-0 text-[12px] disabled:cursor-not-allowed disabled:opacity-50" data-testid="node-copy-test">
                      测延迟
                    </button>
                  </div>
                );
              })}
              </Fragment>
            );
          })}
        </div>
      </div>
    </div>
  );
}
