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
  const { exportBackup, importBackup, askConfirm, toast } = useApp();
  const [withSecrets, setWithSecrets] = useState(false);
  const [busy, setBusy] = useState<'export' | 'import' | null>(null);
  const [saved, setSaved] = useState<{ path: string; bytes: number; withSecrets: boolean } | null>(null);
  const [restored, setRestored] = useState<ImportReport | null>(null);
  const file = useRef<HTMLInputElement>(null);

  const doExport = async () => {
    setBusy('export');
    const r = await exportBackup(withSecrets);
    setBusy(null);
    if (!r) return;
    setSaved(r);
    toast({ title: '备份已导出', description: r.withSecrets ? '文件里有订阅链接和密码，注意保存' : '文件里没有任何密钥', tone: 'ok' });
  };

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = ''; // picking the same file twice must still fire
    if (!f) return;
    if (f.size > 8 * 1024 * 1024) {
      toast({ title: '这个文件太大了', description: '备份文件一般只有几十 KB', tone: 'bad' });
      return;
    }
    if (!(await askConfirm('恢复备份会用文件里的内容覆盖现在的订阅、线路、分流规则、DNS 和配置方案。现在的设置不会自动留一份。', '覆盖并恢复', { danger: true }))) return;
    setBusy('import');
    const text = await f.text();
    const r = await importBackup(text);
    setBusy(null);
    if (!r) return;
    setRestored(r);
    toast({
      title: '备份已恢复',
      description: r.missingUrls
        ? `${r.missingUrls} 个订阅没有链接，已停用，重新填写后再打开`
        : '订阅、规则和配置方案都回来了',
      tone: r.missingUrls ? 'warn' : 'ok',
    });
    onDone?.();
  };

  return (
    <Panel title={importOnly ? '恢复备份' : '备份'}>
      {/* ── 导出 ── */}
      {!importOnly && (<>
      <div className="flex items-start justify-between gap-4 py-1">
        <div className="min-w-0">
          <div className="text-[length:var(--fs-body)]">导出</div>
          <div className="mt-0.5 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">
            订阅、线路、分流规则、DNS、接管方式和配置方案，存成一个 JSON 文件。
          </div>
        </div>
        <button type="button" onClick={() => void doExport()} disabled={busy !== null} data-testid="backup-export"
          className="btn btn-sm shrink-0 text-[length:var(--fs-caption)] disabled:opacity-50">
          {busy === 'export' ? '导出中…' : '导出备份'}
        </button>
      </div>

      <div className="border-t border-[var(--line)] pt-2">
        <Check label="包含订阅链接和密码（明文）" checked={withSecrets} onChange={setWithSecrets} />
        <div className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
          {withSecrets
            ? '文件里会有订阅链接、上传密钥和 ISP 密码的明文。恢复时不需要重新填写，但别随手发给别人。'
            : '文件里没有任何密钥：恢复后订阅要重新填链接，规则和配置方案照旧。'}
        </div>
        {saved && (
          <div className="mt-2 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-2.5 py-1.5" data-testid="backup-saved">
            <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">已保存 · {size(saved.bytes)} · 右键可复制路径</div>
            <Copyable text={saved.path} label="复制路径" className="mono block truncate text-[length:var(--fs-caption)]">{saved.path}</Copyable>
          </div>
        )}
      </div>
      </>)}

      {/* ── 恢复 ── */}
      <div className={`flex items-start justify-between gap-4 border-t border-[var(--line)] pt-2 ${importOnly ? '' : 'mt-3'}`}>
        <div className="min-w-0">
          <div className="text-[length:var(--fs-body)]">恢复</div>
          <div className="mt-0.5 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">
            选一个备份文件，用它覆盖现在的设置。连接中恢复会重新应用连接组件，短暂停顿一下。
          </div>
        </div>
        <input ref={file} type="file" accept=".json,application/json" className="hidden" onChange={e => void onFile(e)} data-testid="backup-file" />
        <button type="button" onClick={() => file.current?.click()} disabled={busy !== null} data-testid="backup-import"
          className="btn btn-sm shrink-0 text-[length:var(--fs-caption)] disabled:opacity-50">
          {busy === 'import' ? '恢复中…' : '选择备份文件…'}
        </button>
      </div>
      {restored && (
        <div className="mt-2 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-2.5 py-1.5 text-[length:var(--fs-caption)] leading-relaxed" data-testid="backup-restored">
          恢复了 {restored.sources} 个订阅、{restored.profiles} 个配置方案
          {restored.restoredSecrets ? `、${restored.restoredSecrets} 项密钥` : ''}。
          {restored.missingUrls > 0 && (
            <span className="text-[var(--warn)]"> 其中 {restored.missingUrls} 个订阅在文件里没有链接，已停用——在「线路 → 来源」里重新填一次链接就能打开。</span>
          )}
        </div>
      )}
      <div className="px-0.5 pt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        文件在 <span className="mono">%APPDATA%\ofVPN\backups\</span>，可以复制到另一台电脑上恢复。
      </div>
    </Panel>
  );
}
