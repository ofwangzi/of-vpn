import { useState } from 'react';
import { api, type Hy2Bandwidth } from '../backend';
import { useApp } from '../store';
import { userMsg } from '../copy';
import { Panel } from '../ui/Win';

function valid(v: string) {
  return /^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535;
}

function BandwidthForm({ nodeKey, initial, onDone }: { nodeKey: string; initial?: Hy2Bandwidth | null; onDone: () => void }) {
  const { toast } = useApp();
  const [upload, setUpload] = useState(initial ? String(initial.upMbps) : '');
  const [download, setDownload] = useState(initial ? String(initial.downMbps) : '');
  const [saving, setSaving] = useState(false);
  const save = async (value: Hy2Bandwidth | null) => {
    setSaving(true);
    try {
      await api.setSettings({ hy2Bandwidth: { [nodeKey]: value } });
      toast({ title: value ? '已保存 Brutal 带宽' : '已恢复自动带宽', description: value ? '连接中会重新应用连接' : undefined, tone: 'ok' });
      onDone();
    } catch (e) {
      toast({ title: userMsg(e, '带宽设置没有保存'), tone: 'bad' });
    } finally {
      setSaving(false);
    }
  };
  return (
    <form className="mt-[8px] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] p-[12px]"
      onSubmit={e => { e.preventDefault(); if (valid(upload) && valid(download) && !saving) void save({ upMbps: Number(upload), downMbps: Number(download) }); }}>
      <div className="flex flex-wrap items-end gap-[12px]">
        <label className="text-[length:var(--fs-caption)] text-[var(--muted)]">上传 (Mbps)
          <input data-testid="hy2-upload" className="mono mt-[4px] block h-8 w-[110px] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--surface)] px-2 text-[length:var(--fs-caption)] text-[var(--text)] outline-none focus:border-[var(--accent)]"
            inputMode="numeric" value={upload} disabled={saving} onChange={e => setUpload(e.target.value)} />
        </label>
        <label className="text-[length:var(--fs-caption)] text-[var(--muted)]">下载 (Mbps)
          <input data-testid="hy2-download" className="mono mt-[4px] block h-8 w-[110px] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--surface)] px-2 text-[length:var(--fs-caption)] text-[var(--text)] outline-none focus:border-[var(--accent)]"
            inputMode="numeric" value={download} disabled={saving} onChange={e => setDownload(e.target.value)} />
        </label>
        <button type="submit" className="btn-accent" disabled={saving || !valid(upload) || !valid(download)}>保存</button>
        <button type="button" className="btn" disabled={saving || !initial} onClick={() => void save(null)}>恢复自动</button>
        <button type="button" className="btn" disabled={saving} onClick={onDone}>取消</button>
      </div>
      {(!valid(upload) || !valid(download)) && (upload !== '' || download !== '') && (
        <p className="mt-[8px] text-[length:var(--fs-caption)] text-[var(--warn)]">上传和下载都要填 1–65535 的整数；留空表示不设置。</p>
      )}
    </form>
  );
}

export default function AdvancedPanel() {
  const { raw } = useApp();
  const [editing, setEditing] = useState<string | null>(null);
  const hy2 = (raw?.nodes ?? []).filter(n => n.hy2BandwidthKey);
  const overrides = raw?.settings.hy2Bandwidth ?? {};
  const set = hy2.filter(n => n.hy2BandwidthKey && overrides[n.hy2BandwidthKey]).length;
  return (
    <div className="flex flex-col gap-[12px]" data-testid="advanced-page">
      <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        这里放不常改、但影响连接表现的选项。普通使用不需要打开。
      </p>
      <Panel title="Hysteria2 Brutal 带宽" right={<span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{hy2.length ? `${set} / ${hy2.length} 条已设置` : '没有 Hysteria2 线路'}</span>}>
        {hy2.length ? (
          <div className="flex flex-col">
            {hy2.map((n, i) => {
              const key = n.hy2BandwidthKey!;
              const bw = overrides[key];
              const open = editing === key;
              return (
                <div key={n.id} className={i ? 'border-t border-[var(--line)]' : undefined} data-testid={`hy2-row-${n.id}`}>
                  <div className="flex min-h-[44px] items-center justify-between gap-[12px] py-[6px]">
                    <div className="min-w-0">
                      <div className="truncate text-[length:var(--fs-caption)] font-medium">{n.name}</div>
                      <div className="mt-[2px] text-[length:var(--fs-caption)] text-[var(--muted)]">
                        {bw ? `Brutal · 上传 ${bw.upMbps} / 下载 ${bw.downMbps} Mbps` : '自动（未设置，使用订阅或服务端默认）'}
                      </div>
                    </div>
                    <button type="button" className="btn btn-sm shrink-0 text-[length:var(--fs-caption)]" onClick={() => setEditing(open ? null : key)}
                      aria-expanded={open} data-testid={`hy2-edit-${n.id}`}>{open ? '收起' : bw ? '修改' : '设置'}</button>
                  </div>
                  {open && <BandwidthForm nodeKey={key} initial={bw} onDone={() => setEditing(null)} />}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="py-[12px] text-[length:var(--fs-caption)] text-[var(--muted)]">当前订阅里没有 Hysteria2 线路。Brutal 是 Hysteria2 专属的带宽协商选项。</p>
        )}
        <details className="mt-[10px] border-t border-[var(--line)] pt-[10px] text-[length:var(--fs-caption)]" data-testid="hy2-help">
          <summary className="cursor-pointer text-[var(--muted)]">什么时候用，应该填多少？</summary>
          <div className="mt-[8px] space-y-[8px] leading-relaxed text-[var(--muted)]">
            <p><b className="font-medium text-[var(--text)]">什么时候值得设：</b>线路能连上、延迟也正常，但下载或上传明显偏慢，且服务端支持 Hysteria2 Brutal。连接本身不稳定时先别设，它救不了丢包严重的链路。</p>
            <p><b className="font-medium text-[var(--text)]">填多少：</b>填你这条线路<strong className="font-semibold text-[var(--text)]">实际稳定能达到</strong>的速度，单位 Mbps，整数。拿测速结果乘 0.8 左右起步，再微调。填得比实际高会让服务端发得更快、队列更堵，反而更慢；宁小勿大。</p>
            <p><b className="font-medium text-[var(--text)]">生效方式：</b>每条线路单独设置；保存后如果正在连接，会自动重新应用。点“恢复自动”会删掉本地覆盖，回到订阅或服务端的默认值。</p>
            <p><b className="font-medium text-[var(--text)]">作用范围：</b>只改本机协商参数，不修改订阅内容，也不会上传；第三方订阅的线路同样只在本机生效。它不会超过你宽带或 VPS 的真实带宽上限。</p>
          </div>
        </details>
      </Panel>
    </div>
  );
}
