import SpringCheck from '../components/rb/SpringCheck/SpringCheck';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import { AUTO_ID, userMsg } from '../copy';
import { api } from '../backend';
import type { Hy2Bandwidth } from '../backend/types';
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

function Hy2BandwidthEditor({ nodeKey, name, bandwidth, close }: {
  nodeKey: string; name: string; bandwidth: Hy2Bandwidth | null | undefined; close: () => void;
}) {
  const { toast } = useApp();
  const [upload, setUpload] = useState(bandwidth?.upMbps.toString() ?? '');
  const [download, setDownload] = useState(bandwidth?.downMbps.toString() ?? '');
  const [saving, setSaving] = useState(false);
  const valid = (v: string) => /^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535;
  const save = async (value: Hy2Bandwidth | null) => {
    setSaving(true);
    try {
      await api.setSettings({ hy2Bandwidth: { [nodeKey]: value } });
      toast({ title: value ? '已保存 Hy2 带宽' : 'Hy2 已恢复自动带宽', tone: 'ok' });
      close();
    } catch (e) {
      toast({ title: userMsg(e, 'Hy2 带宽未保存'), tone: 'bad' });
    } finally {
      setSaving(false);
    }
  };
  return (
    <form onSubmit={e => { e.preventDefault(); if (valid(upload) && valid(download) && !saving) void save({ upMbps: Number(upload), downMbps: Number(download) }); }}
      className="mb-3 rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--surface)] p-3" aria-label="Hy2 带宽设置">
      <p className="text-[13px] font-medium">Hy2 带宽 · {name}</p>
      <p className="my-2 text-[12px] text-[var(--muted)]">Brutal 模式适合连接正常但下载很慢的线路。填当前网络能稳定达到的速度（填写整数）。连接中保存会重新应用连接。</p>
      <div className="flex flex-wrap items-end gap-2">
        <label className="text-[12px]">上传 (Mbps)
          <input className="mt-1 block w-28 rounded border border-[var(--line2)] bg-[var(--bg)] px-2 py-1" inputMode="numeric" value={upload}
            disabled={saving} onChange={e => setUpload(e.target.value)} />
        </label>
        <label className="text-[12px]">下载 (Mbps)
          <input className="mt-1 block w-28 rounded border border-[var(--line2)] bg-[var(--bg)] px-2 py-1" inputMode="numeric" value={download}
            disabled={saving} onChange={e => setDownload(e.target.value)} />
        </label>
        <button type="submit" className="btn-accent h-8" disabled={saving || !valid(upload) || !valid(download)}>保存</button>
        <button type="button" className="btn h-8" disabled={saving || !bandwidth} onClick={() => void save(null)}>恢复自动</button>
        <button type="button" className="btn h-8" disabled={saving} onClick={close}>取消</button>
      </div>
    </form>
  );
}

export default function Nodes() {
  const { nodes, extNodes, nodeId, selectedId, autoMode, setNodeId, conn, test, tested, nodeTest, testNodes, cancelTest, t, rCtrl, raw } = useApp();
  const connected = conn === 'on' || conn === 'down';
  const busy = test === 'running' || nodeTest !== null;
  const [q, setQ] = useState('');
  const [src, setSrc] = useState<'all' | 'own' | 'ext'>('all');
  const [proto, setProto] = useState('all');
  const [editingHy2, setEditingHy2] = useState<string | null>(null);
  const bandwidthKeys = new Map(raw?.nodes.map(n => [n.id, n.hy2BandwidthKey]));
  const lines = [
    ...nodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.group, own: true, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
    ...extNodes.map(n => ({ id: n.id, name: n.name, city: n.city, proto: n.proto, detail: n.proto, own: false, ms: n.ms, delayTestFailed: n.delayTestFailed, delayTestReason: n.delayTestReason ?? null, delayFallbackMs: n.delayFallbackMs ?? null, skipped: !!n.skipped, skipReason: n.skipReason })),
  ];
  const protos = useMemo(() => [...new Set(lines.map(l => l.proto))].sort(), [lines]);
  // 筛选先于搜索：来源 + 协议，再按原名/城市/协议/分组匹配
  const filtered = lines.filter(l => (src === 'all' || (src === 'own') === l.own) && (proto === 'all' || l.proto === proto));
  const key = q.trim().toLowerCase();
  const shown = key
    ? filtered.filter(l => l.city.toLowerCase().includes(key) || l.name.toLowerCase().includes(key) || l.detail.toLowerCase().includes(key) || l.proto.toLowerCase().includes(key))
    : filtered;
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
            <button type="button" onClick={() => nodeTest ? cancelTest() : testNodes()}
              disabled={!nodeTest && (!connected || busy || !lines.some(n => !n.skipped))}
              className="btn h-[32px] text-[12px] disabled:cursor-not-allowed disabled:opacity-50" data-testid="nodes-test-all">
              {nodeTest ? '取消测试' : '测试全部延迟'}
            </button>
          </div>
        </div>
        <p className="mb-[8px] text-[12px] text-[var(--muted)]">
          {connected ? '延迟越低，响应通常越快；不代表下载速度。全部测试包含筛选外的可用线路。' : '连接 ofVPN 后可测试线路延迟，不测下载速度。'}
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
          {shown.map(n => {
            const on = n.id === selectedId;
            const bandwidthKey = bandwidthKeys.get(n.id);
            return (
              <Fragment key={n.id}>
              <div className={`flex items-center gap-[8px] rounded-[4px] ${on ? 'bg-[var(--sel)]' : ''}`} data-testid="node-row" data-node-id={n.id}>
                  <button type="button" onClick={() => !n.skipped && setNodeId(n.id)} disabled={n.skipped}
                    className={`flex h-[36px] min-w-0 flex-1 items-center gap-[8px] rounded-[4px] px-[8px] text-left transition-colors duration-150 hover:bg-[var(--hover)] ${n.skipped ? 'cursor-not-allowed' : ''}`} data-testid="node-select">
                    <span className="shrink-0 text-[14px] font-semibold text-[var(--text)]" data-testid="node-location">{n.city}</span>
                    {n.name && <span className="min-w-0 truncate text-[11.5px] font-normal text-[var(--muted)]" data-testid="node-original-name">{n.name}</span>}
                    {n.id === nodeId && conn === 'on' && <span className="shrink-0 text-[11px] text-[var(--ok)]">· 使用中</span>}
                    <span className="ml-auto flex shrink-0 items-center gap-1.5">
                      <span className="rounded-[3px] border border-[var(--line2)] px-1 text-[10.5px] text-[var(--muted)]">{n.proto}</span>
                      {n.skipped ? <span className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--sel)] px-2 text-[11.5px] text-[var(--muted)]">暂不可用</span>
                        : nodeTest?.pending.includes(n.id) || (test === 'running' && !tested.includes(n.id)) ? <RowSpinner />
                        : n.delayTestFailed ? (n.delayTestReason === 'google'
                          ? <span title={`Google 测试目标未通过；备用目标 ${n.delayFallbackMs ?? '—'} ms。自动选择仍只按 Google 目标评估`} data-testid="node-test-google" className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--warn-bg)] px-2 text-[11.5px] text-[var(--warn)]">Google 不通</span>
                          : <span title="主测试目标和复核目标都未通过；可切换到这条线路后用网页验证" data-testid="node-test-line" className="inline-flex h-[20px] min-w-[52px] items-center justify-center rounded-full bg-[var(--bad-bg)] px-2 text-[11.5px] text-[var(--bad)]">线路不通</span>)
                        : <MsPill ms={n.ms} />}
                    </span>
                  </button>
                {bandwidthKey && <button type="button" className="btn h-[28px] shrink-0 text-[12px]" aria-label={`设置 ${n.name} 的 Hy2 带宽`}
                  onClick={() => setEditingHy2(bandwidthKey)}>{raw?.settings.hy2Bandwidth?.[bandwidthKey] ? 'Brutal' : '带宽'}</button>}
                <button type="button" onClick={() => testNodes(n.id)} disabled={n.skipped || !connected || busy}
                  aria-label={`测试延迟：${n.name || n.city}`}
                  className="btn mr-[4px] h-[28px] shrink-0 text-[12px] disabled:cursor-not-allowed disabled:opacity-50" data-testid="node-test">
                  测延迟
                </button>
              </div>
              {bandwidthKey && bandwidthKey === editingHy2 &&
                <Hy2BandwidthEditor nodeKey={bandwidthKey} name={n.name}
                  bandwidth={raw?.settings.hy2Bandwidth?.[bandwidthKey]} close={() => setEditingHy2(current => current === bandwidthKey ? null : current)} />}
              </Fragment>
            );
          })}
        </div>
      </div>
    </div>
  );
}
