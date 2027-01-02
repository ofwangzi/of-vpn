// 备份 / 恢复: one file that carries the whole setup, so a reinstall or a second machine does not
// start from zero.
//
// Two decisions the copy has to make visible, because they are not obvious:
//   * the file contains **no** secrets unless the box is ticked — a backup without them is safe to
//     drop in a synced folder, and a source that comes back without its link is restored *disabled*
//     with the reason on it instead of failing on every refresh;
//   * when secrets are included, the file is encrypted with a user-chosen passphrase (Argon2id +
//     XChaCha20-Poly1305) inside a versioned envelope, and restoring it prompts for that passphrase.
//   * a restore replaces the setup, it does not merge it. A half-merged state is a third thing
//     neither file describes, so the confirm / decrypt dialog says so before anything changes.
//
// The backend writes the file itself (no file-dialog plugin, by design) and returns the path, which
// is shown here with a right-click → 复制.
import { useLayoutEffect, useRef, useState } from 'react';
import { useApp } from '../store';
import type { ImportReport } from '../backend';
import { userMsg } from '../copy';
import { Copyable } from '../ui/fluent';
import { Dialog } from '../ui/kit';
import { Panel } from '../ui/Win';
import { Check } from './Nodes';
import {
  isEncryptedBackupText,
  MAX_BACKUP_FILE_BYTES,
  validateExportPassphrase,
} from './backupModel';

const size = (n: number) => (n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);

type BackupPanelProps = {
  importOnly?: boolean;
  onDone?: () => void;
  disabled?: boolean;
  onRestoringChange?: (restoring: boolean) => void;
};

export function BackupPanel({ importOnly = false, onDone, disabled = false, onRestoringChange }: BackupPanelProps = {}) {
  const { exportBackup, importBackup, askConfirm, toast, tr } = useApp();
  const [withSecrets, setWithSecrets] = useState(false);
  const [busy, setBusy] = useState<'export' | 'import' | null>(null);
  const [saved, setSaved] = useState<{ path: string; bytes: number; withSecrets: boolean; encrypted?: boolean } | null>(null);
  const [restored, setRestored] = useState<ImportReport | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const restoreBlocked = disabled || busy !== null;
  const selection = useRef(0);
  // Invalidate pending reads and confirmations if another import takes over,
  // even if it finishes before the file or dialog resolves.
  useLayoutEffect(() => () => { selection.current++; }, [restoreBlocked]);
  const setRestoring = (restoring: boolean) => {
    setBusy(restoring ? 'import' : null);
    onRestoringChange?.(restoring);
  };

  // Export passphrase dialog state (only when exporting with secrets)
  const [exportDialogOpen, setExportDialogOpen] = useState(false);
  const [exportPass, setExportPass] = useState('');
  const [exportConfirm, setExportConfirm] = useState('');
  const [exportShowPass, setExportShowPass] = useState(false);
  const [exportTouched, setExportTouched] = useState(false);
  const exportInputRef = useRef<HTMLInputElement>(null);

  // Import decrypt dialog state (only when restoring an encrypted backup)
  const [pendingEncryptedText, setPendingEncryptedText] = useState<string | null>(null);
  const [importPass, setImportPass] = useState('');
  const [importShowPass, setImportShowPass] = useState(false);
  const [importErr, setImportErr] = useState<string | null>(null);
  const importInputRef = useRef<HTMLInputElement>(null);

  const closeExportDialog = () => {
    if (busy === 'export') return;
    setExportDialogOpen(false);
    setExportPass('');
    setExportConfirm('');
    setExportShowPass(false);
    setExportTouched(false);
  };

  const closeImportDialog = () => {
    if (busy === 'import') return;
    setPendingEncryptedText(null);
    setImportPass('');
    setImportShowPass(false);
    setImportErr(null);
  };

  const runExport = async (secrets: boolean, passphrase?: string) => {
    if (busy !== null) return;
    setBusy('export');
    try {
      const r = await exportBackup(secrets, passphrase ?? null);
      if (!r) return;
      setSaved(r);
      setExportDialogOpen(false);
      setExportPass('');
      setExportConfirm('');
      setExportShowPass(false);
      setExportTouched(false);
      toast({
        title: tr('backup.exportedToast'),
        description: (r.encrypted || r.withSecrets) ? tr('backup.exportedSecretDesc') : tr('backup.exportedCleanDesc'),
        tone: 'ok',
      });
    } finally {
      setBusy(null);
    }
  };

  const onExportClick = () => {
    if (busy !== null) return;
    if (withSecrets) {
      setExportPass('');
      setExportConfirm('');
      setExportShowPass(false);
      setExportTouched(false);
      setExportDialogOpen(true);
      return;
    }
    void runExport(false);
  };

  const exportPassErr = validateExportPassphrase(exportPass, exportConfirm);
  const exportPassErrText = !exportTouched || !exportPassErr
    ? null
    : exportPassErr === 'empty'
      ? tr('backup.passphraseErrEmpty')
      : exportPassErr === 'too_short'
        ? tr('backup.passphraseErrShort')
        : tr('backup.passphraseErrMismatch');

  const submitExportPassphrase = () => {
    setExportTouched(true);
    if (exportPassErr !== null || busy !== null) return;
    void runExport(true, exportPass);
  };

  const finishRestore = (r: ImportReport) => {
    setRestored(r);
    toast({
      title: tr('backup.restoredToast'),
      description: r.missingUrls
        ? tr('backup.restoredMissingDesc', { count: r.missingUrls })
        : tr('backup.restoredAllDesc'),
      tone: r.missingUrls ? 'warn' : 'ok',
    });
    onDone?.();
  };

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = ''; // picking the same file twice must still fire
    if (!f || restoreBlocked) return;
    if (f.size > MAX_BACKUP_FILE_BYTES) {
      toast({ title: tr('backup.tooLargeTitle'), description: tr('backup.tooLargeDesc'), tone: 'bad' });
      return;
    }
    const request = ++selection.current;
    let text: string;
    try {
      text = await f.text();
    } catch {
      if (request !== selection.current) return;
      toast({ title: tr('err.importBackup'), tone: 'bad' });
      return;
    }
    if (request !== selection.current) return;
    if (isEncryptedBackupText(text)) {
      setPendingEncryptedText(text);
      setImportPass('');
      setImportShowPass(false);
      setImportErr(null);
      return;
    }
    if (!(await askConfirm(tr('backup.restoreConfirm'), tr('backup.restoreConfirmBtn'), { danger: true }))) return;
    if (request !== selection.current) return;
    setRestoring(true);
    try {
      const r = await importBackup(text);
      if (!r) return;
      finishRestore(r);
    } catch {
      toast({ title: tr('err.importBackup'), tone: 'bad' });
    } finally {
      setRestoring(false);
    }
  };

  const submitDecryptImport = async () => {
    if (!pendingEncryptedText || restoreBlocked) return;
    if (!importPass) {
      setImportErr(tr('backup.passphraseErrEmpty'));
      return;
    }
    setRestoring(true);
    setImportErr(null);
    try {
      const r = await importBackup(pendingEncryptedText, importPass, { throwOnError: true });
      if (!r) return;
      setPendingEncryptedText(null);
      setImportPass('');
      setImportShowPass(false);
      setImportErr(null);
      finishRestore(r);
    } catch (err) {
      setImportErr(userMsg(err, tr('err.importBackup')));
    } finally {
      setRestoring(false);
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
        <button type="button" onClick={onExportClick} disabled={busy !== null} data-testid="backup-export"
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
        <input ref={file} disabled={restoreBlocked} type="file" accept=".json,application/json" className="hidden" onChange={e => void onFile(e)} data-testid="backup-file" />
        <button type="button" onClick={() => file.current?.click()} disabled={restoreBlocked} data-testid="backup-import"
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

      {/* ── 导出加密口令弹窗 ── */}
      {exportDialogOpen && (
        <Dialog
          title={tr('backup.passphraseExportTitle')}
          description={tr('backup.passphraseExportDesc')}
          onClose={closeExportDialog}
          width={420}
          initialFocus={exportInputRef}
          testid="backup-export-passphrase-dialog"
          scrimClose={busy !== 'export'}
          footer={(
            <>
              <button type="button" className="btn" onClick={closeExportDialog} disabled={busy === 'export'}>
                {tr('common.cancel')}
              </button>
              <button
                type="button"
                className="btn-primary disabled:opacity-50"
                disabled={busy === 'export' || exportPassErr !== null}
                onClick={submitExportPassphrase}
                data-testid="backup-export-passphrase-submit"
              >
                {busy === 'export' ? tr('backup.exportingBtn') : tr('backup.passphraseExportBtn')}
              </button>
            </>
          )}
        >
          <div className="flex flex-col gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('backup.passphraseLabel')}</span>
              <div className="flex items-center gap-2">
                <input
                  ref={exportInputRef}
                  type={exportShowPass ? 'text' : 'password'}
                  value={exportPass}
                  onChange={e => { setExportPass(e.target.value); setExportTouched(true); }}
                  onKeyDown={e => { if (e.key === 'Enter') submitExportPassphrase(); }}
                  placeholder={tr('backup.passphrasePlaceholder')}
                  aria-label={tr('backup.passphraseLabel')}
                  autoComplete="new-password"
                  spellCheck={false}
                  data-testid="backup-export-passphrase-input"
                  className="fld h-[34px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                />
                <button
                  type="button"
                  className="btn h-[34px] shrink-0 px-2.5 text-[length:var(--fs-caption)]"
                  onClick={() => setExportShowPass(v => !v)}
                  aria-label={exportShowPass ? tr('backup.passphraseHide') : tr('backup.passphraseShow')}
                >
                  {exportShowPass ? tr('backup.passphraseHide') : tr('backup.passphraseShow')}
                </button>
              </div>
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('backup.passphraseConfirmLabel')}</span>
              <input
                type={exportShowPass ? 'text' : 'password'}
                value={exportConfirm}
                onChange={e => { setExportConfirm(e.target.value); setExportTouched(true); }}
                onKeyDown={e => { if (e.key === 'Enter') submitExportPassphrase(); }}
                placeholder={tr('backup.passphraseConfirmPlaceholder')}
                aria-label={tr('backup.passphraseConfirmLabel')}
                autoComplete="new-password"
                spellCheck={false}
                data-testid="backup-export-passphrase-confirm"
                className="fld h-[34px] w-full px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
              />
            </label>
            {exportPassErrText && (
              <div role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]" data-testid="backup-export-passphrase-error">
                {exportPassErrText}
              </div>
            )}
          </div>
        </Dialog>
      )}

      {/* ── 导入解密口令弹窗 ── */}
      {pendingEncryptedText !== null && (
        <Dialog
          title={tr('backup.passphraseImportTitle')}
          description={tr('backup.passphraseImportDesc')}
          onClose={closeImportDialog}
          width={420}
          initialFocus={importInputRef}
          testid="backup-import-passphrase-dialog"
          scrimClose={busy !== 'import'}
          footer={(
            <>
              <button type="button" className="btn" onClick={closeImportDialog} disabled={busy === 'import'}>
                {tr('common.cancel')}
              </button>
              <button
                type="button"
                className="btn-primary disabled:opacity-50"
                disabled={restoreBlocked || !importPass}
                onClick={() => void submitDecryptImport()}
                data-testid="backup-import-passphrase-submit"
              >
                {busy === 'import' ? tr('backup.restoring') : tr('backup.passphraseImportBtn')}
              </button>
            </>
          )}
        >
          <div className="flex flex-col gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('backup.passphraseLabel')}</span>
              <div className="flex items-center gap-2">
                <input
                  ref={importInputRef}
                  type={importShowPass ? 'text' : 'password'}
                  value={importPass}
                  onChange={e => { setImportPass(e.target.value); if (importErr) setImportErr(null); }}
                  onKeyDown={e => { if (e.key === 'Enter') void submitDecryptImport(); }}
                  placeholder={tr('backup.passphraseImportPlaceholder')}
                  aria-label={tr('backup.passphraseLabel')}
                  autoComplete="current-password"
                  spellCheck={false}
                  data-testid="backup-import-passphrase-input"
                  className="fld h-[34px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                />
                <button
                  type="button"
                  className="btn h-[34px] shrink-0 px-2.5 text-[length:var(--fs-caption)]"
                  onClick={() => setImportShowPass(v => !v)}
                  aria-label={importShowPass ? tr('backup.passphraseHide') : tr('backup.passphraseShow')}
                >
                  {importShowPass ? tr('backup.passphraseHide') : tr('backup.passphraseShow')}
                </button>
              </div>
            </label>
            {importErr && (
              <div role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]" data-testid="backup-import-passphrase-error">
                {importErr}
              </div>
            )}
          </div>
        </Dialog>
      )}
    </Panel>
  );
}
