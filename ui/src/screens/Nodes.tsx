import SpringCheck from '../components/rb/SpringCheck/SpringCheck';
import { AUTO_ID } from '../copy';
import { MsPill } from '../ui/Win';
import { useApp } from '../store';
import { ConnStatus, DownBanner, Tip } from '../ui/shared';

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
  const { nodes, extNodes, nodeId, selectedId, autoMode, setNodeId, conn, test, tested } = useApp();
  const lines = [
    ...nodes.map(n => ({ id: n.id, city: n.city, detail: n.group, ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.map(n => ({ id: n.id, city: n.city, detail: n.proto, ms: n.ms, skipped: !!n.skipped, skipReason: n.skipReason })),
  ];
  return (
    <div className="flex flex-col gap-4">
      <div className="flex h-9 items-center"><ConnStatus /></div>
      {conn === 'down' && <DownBanner />}
      <div>
        <div className="mb-1.5 flex items-baseline justify-between">
          <Tip content="按名字选一条线路，或用自动选择"><span className="text-[14px] font-semibold">线路</span></Tip>
          <span className="text-[12px] text-[var(--muted)]">{lines.length} 条 · 点击切换</span>
        </div>
        <div className="flex flex-col gap-0.5">
          <Tip content="自己挑一条能用的，坏了会自动换">
            <button type="button" onClick={() => setNodeId(AUTO_ID)}
              className={`flex h-9 w-full items-center gap-2 rounded-[4px] px-2.5 text-left ${autoMode ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'}`}>
              <span className="text-[14px] font-medium">自动选择（推荐）</span>
              {autoMode && <span className="text-[11px] text-[var(--ok)]">· 当前</span>}
            </button>
          </Tip>
          {lines.map(n => {
            const on = n.id === selectedId;
            return (
              <Tip key={n.id} content={n.skipped ? (n.skipReason ?? '这条线路这次用不了') : `详情：${n.detail}。延迟数字越小越快`}>
                <button type="button" onClick={() => !n.skipped && setNodeId(n.id)} disabled={n.skipped}
                  className={`flex h-9 w-full items-center gap-2 rounded-[4px] px-2.5 text-left transition-colors duration-150 ${on ? 'bg-[var(--sel)]' : 'hover:bg-[var(--hover)]'} ${n.skipped ? 'cursor-not-allowed' : ''}`}>
                  <span className="text-[14px] font-medium">{n.city}</span>
                  {n.id === nodeId && conn === 'on' && <span className="text-[11px] text-[var(--ok)]">· 使用中</span>}
                  <span className="ml-auto">
                    {n.skipped ? <span className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--sel)] px-2 text-[11.5px] text-[var(--muted)]">已略过</span>
                      : test === 'running' && !tested.includes(n.id) ? <RowSpinner />
                      : <MsPill ms={conn === 'down' ? null : n.ms} />}
                  </span>
                </button>
              </Tip>
            );
          })}
        </div>
      </div>
    </div>
  );
}
