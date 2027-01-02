import { useState, type ReactNode } from 'react';
import { api, type Hy2Bandwidth } from '../backend';
import { useApp } from '../store';
import { userMsg } from '../copy';
import { DetailRow, Dialog } from '../ui/kit';
import { Panel } from '../ui/Win';

function valid(v: string) {
  return /^\d+$/.test(v) && Number(v) >= 1 && Number(v) <= 65535;
}

function BandwidthForm({ nodeKey, initial, onDone }: { nodeKey: string; initial?: Hy2Bandwidth | null; onDone: () => void }) {
  const { toast, tr } = useApp();
  const [upload, setUpload] = useState(initial ? String(initial.upMbps) : '');
  const [download, setDownload] = useState(initial ? String(initial.downMbps) : '');
  const [saving, setSaving] = useState(false);
  const save = async (value: Hy2Bandwidth | null) => {
    setSaving(true);
    try {
      await api.setSettings({ hy2Bandwidth: { [nodeKey]: value } });
      toast({ title: value ? tr('adv.savedToast') : tr('adv.resetToast'), description: value ? tr('adv.savedDesc') : undefined, tone: 'ok' });
      onDone();
    } catch (e) {
      toast({ title: userMsg(e, tr('adv.saveFail')), tone: 'bad' });
    } finally {
      setSaving(false);
    }
  };
  return (
    <form className="mt-[8px] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] p-[12px]"
      onSubmit={e => { e.preventDefault(); if (valid(upload) && valid(download) && !saving) void save({ upMbps: Number(upload), downMbps: Number(download) }); }}>
      <div className="flex flex-wrap items-end gap-[12px]">
        <label className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('adv.uploadMbps')}
          <input data-testid="hy2-upload" autoComplete="off" spellCheck={false} className="fld tnum mt-[4px] block h-8 w-[110px] bg-[var(--surface)] px-2 text-[length:var(--fs-caption)]"
            inputMode="numeric" value={upload} disabled={saving} onChange={e => setUpload(e.target.value)} />
        </label>
        <label className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('adv.downloadMbps')}
          <input data-testid="hy2-download" autoComplete="off" spellCheck={false} className="fld tnum mt-[4px] block h-8 w-[110px] bg-[var(--surface)] px-2 text-[length:var(--fs-caption)]"
            inputMode="numeric" value={download} disabled={saving} onChange={e => setDownload(e.target.value)} />
        </label>
        <button type="submit" className="btn-accent" disabled={saving || !valid(upload) || !valid(download)}>{tr('common.save')}</button>
        <button type="button" className="btn" disabled={saving || !initial} onClick={() => void save(null)}>{tr('home.restoreAuto')}</button>
        <button type="button" className="btn" disabled={saving} onClick={onDone}>{tr('common.cancel')}</button>
      </div>
      {(!valid(upload) || !valid(download)) && (upload !== '' || download !== '') && (
        <p className="mt-[8px] text-[length:var(--fs-caption)] text-[var(--warn)]">{tr('adv.invalidRange')}</p>
      )}
    </form>
  );
}

export default function AdvancedPanel({ children }: { children?: ReactNode } = {}) {
  const { raw, tr } = useApp();
  const [editing, setEditing] = useState<string | null>(null);
  const hy2 = (raw?.nodes ?? []).filter(n => n.hy2BandwidthKey && !n.optimizedIndex);
  const overrides = raw?.settings.hy2Bandwidth ?? {};
  const set = hy2.filter(n => n.hy2BandwidthKey && overrides[n.hy2BandwidthKey]).length;
  return (
    <div className="flex flex-col gap-[var(--grid-gutter)]" data-testid="advanced-page">
      <Panel right={<span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{hy2.length ? tr('adv.setCount', { set, total: hy2.length }) : tr('adv.noHy2')}</span>}>
        {children}
        {hy2.length ? (
          <div className="scroll-thin flex max-h-60 flex-col overflow-y-auto">
            {hy2.map((n, i) => {
              const key = n.hy2BandwidthKey!;
              const bw = overrides[key];
              const open = editing === n.id;
              return (
                <div key={n.id} className={i ? 'border-t border-[var(--line)]' : undefined} data-testid={`hy2-row-${n.id}`}>
                  <div className="flex min-h-[44px] items-center justify-between gap-[12px] py-[6px]">
                    <div className="min-w-0">
                      <div className="truncate text-[length:var(--fs-caption)] font-medium">{n.name}</div>
                      <div className="mt-[2px] text-[length:var(--fs-caption)] text-[var(--muted)]">
                        {bw ? tr('adv.customVal', { up: bw.upMbps, down: bw.downMbps }) : tr('adv.autoVal')}
                      </div>
                    </div>
                    <button type="button" className="btn btn-sm shrink-0 text-[length:var(--fs-caption)]" onClick={() => setEditing(n.id)}
                      aria-haspopup="dialog" data-testid={`hy2-edit-${n.id}`}>{bw ? tr('common.modify') : tr('common.configure')}</button>
                  </div>
                  {open && (
                    <Dialog title={n.name} description={tr('adv.title')} onClose={() => setEditing(null)} testid="hy2-bandwidth-dialog">
                      <BandwidthForm nodeKey={key} initial={bw} onDone={() => setEditing(null)} />
                    </Dialog>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="py-[12px] text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('adv.noHy2Note')}</p>
        )}
        <DetailRow title={tr('adv.helpSummary')} testid="hy2-help">
          <div className="mt-[8px] space-y-[8px] leading-relaxed text-[var(--muted)]">
            <p><b className="font-medium text-[var(--text)]">{tr('adv.help1Head')}</b>{tr('adv.help1Body')}</p>
            <p><b className="font-medium text-[var(--text)]">{tr('adv.help2Head')}</b>{tr('adv.help2BodyPre')}<strong className="font-semibold text-[var(--text)]">{tr('adv.help2BodyStrong')}</strong>{tr('adv.help2BodyPost')}</p>
            <p><b className="font-medium text-[var(--text)]">{tr('adv.help3Head')}</b>{tr('adv.help3Body')}</p>
            <p><b className="font-medium text-[var(--text)]">{tr('adv.help4Head')}</b>{tr('adv.help4Body')}</p>
          </div>
        </DetailRow>
      </Panel>
    </div>
  );
}
