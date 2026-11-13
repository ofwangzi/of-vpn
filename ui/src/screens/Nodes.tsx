import { useEffect, useState } from 'react';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import CallChip from '../components/rb/CallChip/CallChip';
import SpringCheck from '../components/rb/SpringCheck/SpringCheck';
import Counter from '../components/rb/Counter/Counter';
import { CF_PREFERRED, GROUPS, type Group } from '../data';
import { useApp } from '../store';
import { ConnStatus, DownBanner } from '../ui/shared';
import { Panel } from '../ui/Win';
import { SourceGroupedList } from '../ui/Subs';

export function Check({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  const { t } = useApp();
  return (
    <SpringCheck label={label} checked={checked} onChange={onChange} strike="none" doneOpacity={1}
      boxSize={20} boxRadius={6} fontSize={13.5} bounce={0.16} color={t.text} fillColor={t.text} checkColor={t.bg} />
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
  const { t, nodes, test, runTest, tested, syncSub, setSyncSub, weekly, setWeekly, nodeId, setNodeId, conn } = useApp();
  const [group, setGroup] = useState<Group | '来源'>(new URLSearchParams(location.search).get('group') === 'src' ? '来源' : 'CF WS');
  const list = nodes.filter(n => n.group === group);
  const cf = group === 'CF WS' || group === 'CF gRPC';
  const prefMs = [31, 34, 36, 39, 42].map((b, i) => b + ((nodes[i].ms * 7) % 9));

  return (
    <div className="flex flex-col gap-4">
      <div className="flex h-9 items-center"><ConnStatus /></div>
      {conn === 'down' && <DownBanner />}

      <div className="flex flex-wrap items-center gap-3">
        <RubberSegment items={[...GROUPS, '来源']} value={group} onChange={v => setGroup(v as Group | '来源')} equalSlots={false} size="sm" radius={9} inset={3}
          stretch={80} squash={3} glide={75} draggable trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text}
          aria-label="节点分组" />
        <CallChip name="测速" argument="更新优选 IP" icon="search" status={test} expectedMs={5800} size={32} radius={10} showTimer shake={5}
          onRetry={runTest} surfaceColor={t.surface} color={t.text} doneColor={t.ok} errorColor={t.bad} progressColor={t.text} progressOpacity={0.08} />
        {test !== 'running' && <button onClick={runTest}
          className="h-8 rounded-[10px] border border-[var(--line2)] bg-[var(--surface)] px-3 text-[12.5px] font-medium hover:bg-[var(--elevated)] disabled:opacity-50">
          {test === 'done' ? '重新测速' : '测速并更新优选 IP'}
        </button>}
        <div className="ml-auto"><Check label="同步到订阅" checked={syncSub} onChange={setSyncSub} /></div>
      </div>

      <div className="grid grid-cols-[1fr_260px] gap-4">
        {group === '来源' ? <SourceGroupedList /> : <div>
          <div className="mb-1.5 flex items-baseline justify-between">
            <span className="text-[13px] font-semibold">{group}</span>
            <span className="text-[12px] text-[var(--muted)]">{list.length} 个节点 · 点击切换</span>
          </div>
          <div className="flex flex-col gap-0.5">
            {list.map(n => {
              const on = n.id === nodeId;
              return (
                <button key={n.id} onClick={() => setNodeId(n.id)}
                  className={`flex h-9 items-center gap-2 rounded-[9px] px-2.5 text-left transition-colors duration-150 ${on ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'}`}>
                  <span className="text-[13.5px] font-medium">{n.city}</span>
                  <span className="text-[11px] text-[var(--muted)]">{n.group}</span>
                  {on && conn === 'on' && <span className="text-[11px] text-[var(--ok)]">· 使用中</span>}
                  {test === 'running' && !tested.includes(n.id) ? <span className="ml-auto"><RowSpinner /></span> :
                  <span className="tnum ml-auto inline-flex h-[20px] min-w-[56px] items-center justify-center rounded-full bg-[var(--ok-bg)] px-2 text-[11.5px] font-medium text-[var(--ok)]">
                    <Counter value={n.ms} decimals={0} minDigits={2} suffix=" ms" tabular duration={0.45} bounce={0.12} stagger={0.03} motionBlur={false} intro={false} fontSize={11.5} fontWeight={500} />
                  </span>}
                </button>
              );
            })}
          </div>
        </div>}

        <div className="flex flex-col gap-3">
          <Panel title="优选 IP · 前 5" right={<span className="text-[11px] text-[var(--muted)]">示例</span>}>
            <div className="flex flex-col">
              {CF_PREFERRED.map((ip, i) => (
                <div key={ip} className="flex h-7 items-center gap-2 text-[12.5px]">
                  <span className="tnum w-3 text-[var(--muted)]">{i + 1}</span>
                  <span className="tnum mono text-[12px]">{ip}</span>
                  <span className="tnum ml-auto text-[var(--ok)]">
                    {test === 'idle' ? '—' : <Counter value={prefMs[i]} decimals={0} minDigits={2} suffix=" ms" tabular duration={0.45} bounce={0.12} motionBlur={false} intro={false} fontSize={12.5} />}
                  </span>
                </div>
              ))}
            </div>
            <div className="mt-2 border-t border-[var(--line)] pt-2 text-[11.5px] leading-relaxed text-[var(--muted)]">
              只测 Cloudflare 官方 IP 段，保留前 5 个。{group === '来源' ? '第三方订阅不参与优选 IP。' : cf ? '' : `${group} 不走 CF，不受影响。`}
            </div>
          </Panel>
          <Panel title="计划">
            <div className="flex flex-col gap-2.5">
              <Check label="每周自动重测" checked={weekly} onChange={setWeekly} />
              <div className="text-[11.5px] leading-relaxed text-[var(--muted)]">
                {syncSub ? '测速结果会写回订阅。' : '同步到订阅默认关闭：结果只保存在本机。'}
              </div>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
