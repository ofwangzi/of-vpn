import SpringCheck from '../components/rb/SpringCheck/SpringCheck';
import { AUTO_ID } from '../copy';
import { MsPill } from '../ui/Win';
import { Fragment, useMemo, useState } from 'react';
import { useApp, type NodesTab } from '../store';
import { ConnStatus, DownBanner } from '../ui/shared';
import { lineTail } from '../ui/lineTail';
import { PageHeader, Tabs, Empty } from '../ui/kit';
import { SourceCard } from '../ui/Subs';

export function Check({ label, checked, onChange, ariaLabel }: { label: string; checked: boolean; onChange: (v: boolean) => void; ariaLabel?: string }) {
  const { t, rCtrl } = useApp();
  return (
    <SpringCheck label={label} ariaLabel={ariaLabel ?? (label || undefined)} checked={checked} onChange={onChange} strike="none" doneOpacity={1}
      boxSize={18} boxRadius={Math.min(5, Math.max(4, rCtrl - 2))} fontSize={14} bounce={0.12} color={t.text} fillColor="var(--accent)" checkColor={t.accentInk} />
  );
}

/** 行内「测速中」小转圈。 */
export function RowSpinner() {
  return (
    <span className="pill pill-mute gap-[var(--sp-1)]" aria-label="测速中">
      <svg className="pg-anim animate-spin" viewBox="0 0 16 16" width="11" height="11" fill="none" aria-hidden="true">
        <circle cx="8" cy="8" r="6" stroke="currentColor" strokeOpacity="0.25" strokeWidth="2" />
        <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
      测速
    </span>
  );
}

export default function Nodes() {
  const {
    nodes, extNodes, nodeId, selectedId, autoMode, setNodeId, conn, test, tested,
    nodeTest, testNodes, cancelTest, raw, sources, setAddOpen, nodesTab, setNodesTab,
  } = useApp();
  const connected = conn === 'on' || conn === 'down';
  const busy = test === 'running' || nodeTest !== null;
  const tab = nodesTab;
  const setTab = setNodesTab;
  const [q, setQ] = useState('');
  const [src, setSrc] = useState<string>('all');
  const [proto, setProto] = useState('all');
  const [openGroups, setOpenGroups] = useState<Set<string>>(new Set());
  const bandwidthKeys = new Map(raw?.nodes.map(n => [n.id, n.hy2BandwidthKey]));
  const lines = useMemo(() => [
    ...nodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.group, src: 'own', sourceId: n.sourceId ?? 'own', ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, optimizedIndex: n.optimizedIndex ?? null, optimizedBase: n.optimizedBase ?? null, optimizedIp: n.optimizedIp ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.proto, src: n.src, sourceId: n.sourceId ?? n.src, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, optimizedIndex: n.optimizedIndex ?? null, optimizedBase: n.optimizedBase ?? null, optimizedIp: n.optimizedIp ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
  ], [nodes, extNodes]);
  const protos = useMemo(() => [...new Set(lines.map(l => l.proto))].sort(), [lines]);
  const filtered = lines.filter(l => (src === 'all' || l.sourceId === src) && (proto === 'all' || l.proto === proto));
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
  const srcOptions = [{ id: 'all', name: '全部来源' }, ...sources.map(s => ({ id: s.id, name: s.name }))];

  return (
    <div className="flex flex-col gap-[var(--sp-4)]">
      <ConnStatus />
      <DownBanner />
      <PageHeader
        title="线路"
        subtitle={tab === 'lines' ? `${baseRows.length} 条可用线路 · 点击切换，右侧可测速或展开优选副本` : `${sources.length} 个订阅来源`}
        actions={tab === 'lines' ? (
          <>
            <span className="text-[length:var(--fs-caption)] text-[var(--muted)]" role="status" data-testid="node-test-progress">
              {nodeTest ? `已测 ${nodeTest.done}/${nodeTest.total}` : test === 'running' ? '优选 IP 测速中' : ''}
            </span>
            <button type="button" onClick={() => nodeTest ? cancelTest() : testNodes(`set:${JSON.stringify(baseRows.map(l => l.name))}`)}
              disabled={!nodeTest && (!connected || busy || !baseRows.some(l => !l.skipped))}
              className="btn-accent disabled:cursor-not-allowed disabled:opacity-50" data-testid="nodes-test-all">
              {nodeTest ? '取消测试' : '测试全部延迟'}
            </button>
          </>
        ) : (
          <button type="button" onClick={() => setAddOpen('')} className="btn-accent">添加订阅</button>
        )}
      />
      <Tabs<NodesTab> label="线路与来源" value={tab} onChange={setTab}
        items={[{ value: 'lines', label: '线路', badge: lines.length }, { value: 'sources', label: '来源', badge: sources.length }]} />

      {tab === 'sources' ? (
        <div className="flex flex-col gap-[var(--sp-3)]">
          {sources.length === 0 ? (
            <Empty title="还没有订阅" text="添加订阅链接或导入线路后即可连接。" action={<button type="button" onClick={() => setAddOpen('')} className="btn-accent">添加订阅</button>} />
          ) : sources.map(s => <SourceCard key={s.id} s={s} />)}
          <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">自建 VPS 排在最前并始终参与自动选择；导入订阅只添加线路，不会覆盖你的分流规则。</p>
        </div>
      ) : (
        <>
          <div className="flex flex-col gap-[var(--sp-2)]">
            <input value={q} onChange={e => setQ(e.target.value)} placeholder="搜索城市、原名、协议或分组" aria-label="搜索线路"
              className="fld h-[34px] w-full bg-[var(--surface)] px-[var(--sp-3)] text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" data-testid="node-search" />
            <div className="flex flex-wrap items-center gap-[var(--sp-2)]">
              {srcOptions.map(o => (
                <button key={o.id} type="button" data-on={src === o.id || undefined} onClick={() => setSrc(o.id)} className="chip">{o.name}</button>
              ))}
              <span aria-hidden="true" className="mx-1 h-4 w-px bg-[var(--line2)]" />
              <button type="button" data-on={proto === 'all' || undefined} onClick={() => setProto('all')} className="chip">全部协议</button>
              {protos.map(p => (
                <button key={p} type="button" data-on={proto === p || undefined} onClick={() => setProto(p)} className="chip">{p}</button>
              ))}
            </div>
          </div>

          <div className="card flex flex-col gap-[2px] p-[var(--sp-2)]">
            {!key && src === 'all' && proto === 'all' && (
              <button type="button" onClick={() => setNodeId(AUTO_ID)} data-testid="nodes-auto"
                className={`list-row w-full text-left ${autoMode ? 'bg-[var(--sel)]' : ''}`}>
                <span className="text-[length:var(--fs-callout)] font-semibold">自动选择</span>
                <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">异常时自动切换可用线路</span>
                {autoMode && <span className="ml-auto pr-1 text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">当前</span>}
              </button>
            )}
            {shown.length === 0 && <Empty title="没有匹配的线路" text="换一个来源或协议筛选，或者清空搜索词。" />}
            {baseRows.map(n => {
              const on = n.id === selectedId;
              const bandwidthKey = bandwidthKeys.get(n.id);
              const copies = copiesByBase.get(n.name) ?? [];
              const open = openGroups.has(n.name);
              const tail = lineTail(n.city, n.name);
              const toggleCopies = () => setOpenGroups(cur => {
                const next = new Set(cur);
                if (next.has(n.name)) next.delete(n.name); else next.add(n.name);
                return next;
              });
              return (
                <Fragment key={n.id}>
                  {/* 非遮挡流式布局：延迟与协议标签常驻清晰可读，右侧保留独立操作列不覆盖指标 */}
                  <div className={`group flex min-h-[42px] items-center gap-[var(--sp-2)] rounded-[var(--r-ctrl)] pr-1.5 transition-colors duration-100 hover:bg-[var(--hover)] ${on ? 'bg-[var(--sel)]' : ''}`} data-testid="node-row" data-node-id={n.id}>
                    <button type="button" onClick={() => !n.skipped && setNodeId(n.id)} disabled={n.skipped}
                      className={`flex h-[42px] min-w-0 flex-1 cursor-pointer items-center gap-[var(--sp-2)] rounded-[var(--r-ctrl)] px-[var(--sp-2)] text-left ${n.skipped ? 'cursor-not-allowed opacity-60' : ''}`} data-testid="node-select">
                      <span className="shrink-0 text-[length:var(--fs-callout)] font-semibold" data-testid="node-location">{n.city}</span>
                      {tail && <span className="min-w-0 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" data-testid="node-original-name">{tail}</span>}
                      {n.id === nodeId && conn === 'on' && <span className="shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--ok)]">使用中</span>}
                      <span className="ml-auto flex shrink-0 items-center gap-[var(--sp-2)]">
                        {bandwidthKey && raw?.settings.hy2Bandwidth?.[bandwidthKey] && (
                          <span title="已在 设置 → 高级与重置 中设置 Brutal 带宽" data-testid="hy2-brutal-tag" className="tag">Brutal</span>
                        )}
                        <span className="tag">{n.proto}</span>
                        {n.skipped ? <span className="pill pill-mute">暂不可用</span>
                          : nodeTest?.pending.includes(n.id) || (test === 'running' && !tested.includes(n.id)) ? <RowSpinner />
                          : n.delayTestFailed ? (n.delayTestReason === 'google'
                            ? <span title={`Google 测试目标未通过；备用目标 ${n.delayFallbackMs ?? '—'} ms。自动选择仍只按 Google 目标评估`} data-testid="node-test-google" className="pill pill-warn">Google 不通</span>
                            : <span title="主测试目标和复核目标都未通过；可切换到这条线路后用网页验证" data-testid="node-test-line" className="pill pill-bad">线路不通</span>)
                          : <MsPill ms={n.ms} />}
                      </span>
                    </button>
                    <div className="flex shrink-0 items-center gap-1.5 border-l border-[var(--line)] pl-2">
                      {copies.length > 0 && (
                        <button type="button" onClick={toggleCopies} aria-expanded={open} data-testid="node-copies-toggle"
                          className={`inline-flex h-[26px] shrink-0 cursor-pointer items-center gap-1 rounded-[var(--r-ctrl)] border px-2 text-[length:var(--fs-caption)] font-medium transition-colors ${open ? 'border-[color-mix(in_srgb,var(--ok)_45%,transparent)] bg-[var(--ok-bg)] text-[var(--ok)]' : 'border-transparent bg-[var(--ok-bg)] text-[var(--ok)] hover:border-[color-mix(in_srgb,var(--ok)_35%,transparent)]'}`}>
                          <span>{open ? '收起' : `优选 ${copies.length}`}</span>
                        </button>
                      )}
                      {copies.length > 0 ? (
                        <button type="button" onClick={() => testNodes(`group:${n.name}`)} disabled={n.skipped || !connected || busy}
                          aria-label={`测试 ${n.name} 整组`}
                          className="btn btn-sm h-[26px] shrink-0 px-2 text-[length:var(--fs-caption)] opacity-75 transition-opacity hover:opacity-100 focus-visible:opacity-100 disabled:cursor-not-allowed disabled:opacity-40" data-testid="node-test-group">
                          测整组
                        </button>
                      ) : (
                        <button type="button" onClick={() => testNodes(n.id)} disabled={n.skipped || !connected || busy}
                          aria-label={`测试延迟：${n.name || n.city}`}
                          className="btn btn-sm h-[26px] shrink-0 px-2 text-[length:var(--fs-caption)] opacity-75 transition-opacity hover:opacity-100 focus-visible:opacity-100 disabled:cursor-not-allowed disabled:opacity-40" data-testid="node-test">
                          测延迟
                        </button>
                      )}
                    </div>
                  </div>
                  {open && copies.map(c => {
                    const delta = c.ms !== null && n.ms !== null ? n.ms - c.ms : null;
                    return (
                      <div key={c.id} className="group flex items-center gap-[var(--sp-2)] rounded-[var(--r-ctrl)] pr-1.5 pl-[var(--sp-6)] transition-colors duration-100 hover:bg-[var(--hover)]" data-testid="node-copy" data-node-id={c.id}>
                        <button type="button" onClick={() => !c.skipped && setNodeId(c.id)} disabled={c.skipped}
                          className={`flex h-[36px] min-w-0 flex-1 cursor-pointer items-center gap-[var(--sp-2)] rounded-[var(--r-ctrl)] px-[var(--sp-2)] text-left ${c.skipped ? 'cursor-not-allowed opacity-60' : ''}`}>
                          <span className="tag border-0 bg-[var(--ok-bg)] text-[var(--ok)]">优选{c.optimizedIndex}</span>
                          <span className="mono min-w-0 truncate text-[length:var(--fs-caption)] text-[var(--muted)]" title={c.optimizedIp ?? undefined}>{c.optimizedIp}</span>
                          <span className="ml-auto flex shrink-0 items-center gap-[var(--sp-2)]">
                            {delta !== null && (
                              <span className={`tnum text-[length:var(--fs-caption)] ${delta > 0 ? 'text-[var(--ok)]' : delta < 0 ? 'text-[var(--bad)]' : 'text-[var(--muted)]'}`} data-testid="node-copy-delta">
                                {delta === 0 ? '持平' : `${delta > 0 ? '快' : '慢'} ${Math.abs(Math.round(delta))} ms`}
                              </span>
                            )}
                            {nodeTest?.pending.includes(c.id) || (test === 'running' && !tested.includes(c.id)) ? <RowSpinner />
                              : c.delayTestFailed ? <span className="pill pill-bad">线路不通</span>
                              : <MsPill ms={c.ms} />}
                          </span>
                        </button>
                        <div className="flex shrink-0 items-center border-l border-[var(--line)] pl-2">
                          <button type="button" onClick={() => testNodes(c.id)} disabled={c.skipped || !connected || busy}
                            aria-label={`测试延迟：${c.name}`}
                            className="btn btn-sm h-[24px] shrink-0 px-2 text-[length:var(--fs-caption)] opacity-75 transition-opacity hover:opacity-100 focus-visible:opacity-100 disabled:cursor-not-allowed disabled:opacity-40" data-testid="node-copy-test">
                            测延迟
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </Fragment>
              );
            })}
          </div>
          <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">
            {connected ? '延迟越低，响应通常越快；不代表下载速度。' : '连接 ofVPN 后可测试线路延迟。'}
          </p>
        </>
      )}
    </div>
  );
}
