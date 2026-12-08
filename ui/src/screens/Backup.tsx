// 备份 / 恢复: one file that carries the whole setup, so a reinstall or a second machine does not
// start from zero.
//
// Two decisions the copy has to make visible, because they are not obvious:
//   * the file contains **no** secrets unless the box is ticked — a backup without them is safe to
//     drop in a synced folder, and a source that comes back without its link is restored *disabled*
//     with the reason on it instead of failing on every refresh;
//   * a restore replaces the setup, it does not merge it. A half-merged state is a third thing
//     neither file describes, so the confirm dialog says so before anything changes.
//
// The backend writes the file itself (no file-dialog plugin, by design) and returns the path, which
// is shown here with a right-click → 复制.
import { useRef, useState } from 'react';
import { useApp } from '../store';
import type { ImportReport } from '../backend';
import { Copyable } from '../ui/fluent';
import { Panel } from '../ui/Win';
import { Check } from './Nodes';

const size = (n: number) => (n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);

export function BackupPanel({ importOnly = false, onDone }: { importOnly?: boolean; onDone?: () => void } = {}) {
  const { exportBackup, importBackup, askConfirm, toast, tr } = useApp();
  const [withSecrets, setWithSecrets] = useState(false);
  const [busy, setBusy] = useState<'export' | 'import' | null>(null);
  const [saved, setSaved] = useState<{ path: string; bytes: number; withSecrets: boolean } | null>(null);
  const [restored, setRestored] = useState<ImportReport | null>(null);
  const file = useRef<HTMLInputElement>(null);

  const doExport = async () => {
    if (busy !== null) return;
    setBusy('export');
    try {
      const r = await exportBackup(withSecrets);
      if (!r) return;
      setSaved(r);
      toast({ title: tr('backup.exportedToast'), description: r.withSecrets ? tr('backup.exportedSecretDesc') : tr('backup.exportedCleanDesc'), tone: 'ok' });
    } finally {
      setBusy(null);
    }
  };

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = ''; // picking the same file twice must still fire
    if (!f || busy !== null) return;
    if (f.size > 8 * 1024 * 1024) {
      toast({ title: tr('backup.tooLargeTitle'), description: tr('backup.tooLargeDesc'), tone: 'bad' });
      return;
    }
    if (!(await askConfirm(tr('backup.restoreConfirm'), tr('backup.restoreConfirmBtn'), { danger: true }))) return;
    setBusy('import');
    try {
      const text = await f.text();
      const r = await importBackup(text);
      if (!r) return;
      setRestored(r);
      toast({
        title: tr('backup.restoredToast'),
        description: r.missingUrls
          ? tr('backup.restoredMissingDesc', { count: r.missingUrls })
          : tr('backup.restoredAllDesc'),
        tone: r.missingUrls ? 'warn' : 'ok',
      });
      onDone?.();
    } catch {
      toast({ title: tr('err.importBackup'), tone: 'bad' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Panel title={importOnly ? tr('backup.restoreTitle') : tr('backup.title')}>
      {/* ── 导出 ── */}
      {!importOnly && (<>
      <div className="flex items-start justify-between gap-4 py-1">
        <div className="min-w-0">
          <div className="text-[length:var(--fs-body)]">{tr('backup.exportHeading')}</div>
          <div className="mt-0.5 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">
            {tr('backup.exportDesc')}
          </div>
        </div>
        <button type="button" onClick={() => void doExport()} disabled={busy !== null} data-testid="backup-export"
          className="btn shrink-0 disabled:opacity-50">
          {busy === 'export' ? tr('backup.exportingBtn') : tr('backup.exportBtn')}
        </button>
      </div>

      <div className="border-t border-[var(--line)] pt-2">
        <Check label={tr('backup.withSecretsLabel')} checked={withSecrets} onChange={setWithSecrets} />
        <div className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
          {withSecrets ? tr('backup.withSecretsOn') : tr('backup.withSecretsOff')}
        </div>
        {saved && (
          <div className="mt-2 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-2.5 py-1.5" data-testid="backup-saved">
            <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('backup.savedMeta', { size: size(saved.bytes) })}</div>
            <Copyable text={saved.path} label={tr('backup.copyPath')} className="mono block truncate text-[length:var(--fs-caption)]">{saved.path}</Copyable>
          </div>
        )}
      </div>
      </>)}

      {/* ── 恢复 ── */}
      <div className={`flex items-start justify-between gap-4 border-t border-[var(--line)] pt-2 ${importOnly ? '' : 'mt-3'}`}>
        <div className="min-w-0">
          <div className="text-[length:var(--fs-body)]">{tr('backup.restoreHeading')}</div>
          <div className="mt-0.5 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">
            {tr('backup.restoreDesc')}
          </div>
        </div>
        <input ref={file} type="file" accept=".json,application/json" className="hidden" onChange={e => void onFile(e)} data-testid="backup-file" />
        <button type="button" onClick={() => file.current?.click()} disabled={busy !== null} data-testid="backup-import"
          className="btn shrink-0 disabled:opacity-50">
          {busy === 'import' ? tr('backup.restoring') : tr('backup.pickFile')}
        </button>
      </div>
      {restored && (
        <div className="mt-2 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-2.5 py-1.5 text-[length:var(--fs-caption)] leading-relaxed" data-testid="backup-restored">
          {tr('backup.restoredSummary', {
            sources: restored.sources,
            profiles: restored.profiles,
            secrets: restored.restoredSecrets ? tr('backup.restoredSecretsPart', { count: restored.restoredSecrets }) : '',
          })}
          {restored.missingUrls > 0 && (
            <span className="text-[var(--warn)]">{tr('backup.restoredMissingNote', { count: restored.missingUrls })}</span>
          )}
        </div>
      )}
      <div className="px-0.5 pt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        {tr('backup.locationNote')}
      </div>
    </Panel>
  );
}
