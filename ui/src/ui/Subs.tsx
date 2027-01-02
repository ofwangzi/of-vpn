import { DetailHost, DetailPage } from './DetailPage';
import { useEffect, useReducer, useRef, useState, type ReactNode } from 'react';
import { StyleSwitch } from './fluent';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import type { Source } from '../data';
import { demo, type Preview } from '../backend';
import { downCopy, userMsg } from '../copy';
import { trBackendText, trClipHint, trErrorCode, trIgnoredPart, trPreviewFormat, trSkippedLabel } from '../i18n';
import { useApp } from '../store';
import { Check, Dialog } from './kit';
import { SettingsLink } from './SettingsButton';
import { ILock } from './icons';
import {
  createImportFileReader,
  fileDragDepth,
  formatSkippedBreakdown,
  importPreviewKey,
  isSingleHttpUrl,
  reduceImportInput,
  resolveImportPreview,
  suggestedNameFromFile,
  trimImportInput,
  type CachedPreview,
  type ImportFileErrorCode,
} from './subsModel';

/** 小标签：自建 VPS / 第三方 / 格式 / 风险提示 */
export function Tag({ tone = 'muted', children }: { tone?: 'ok' | 'bad' | 'muted' | 'text'; children: ReactNode }) {
  const c = tone === 'ok' ? 'bg-[var(--ok-bg)] text-[var(--ok)]' : tone === 'bad' ? 'bg-[var(--bad-bg)] text-[var(--bad)]' : tone === 'text' ? 'bg-[var(--text)] text-[var(--bg)]' : 'bg-[var(--sel)] text-[var(--muted)]';
  return <span className={`inline-flex h-[20px] shrink-0 items-center rounded-[var(--r-ctrl-inner)] px-1.5 text-[length:var(--fs-caption)] font-medium whitespace-nowrap ${c}`}>{children}</span>;
}

export function MiniSwitch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return <StyleSwitch checked={checked} onChange={onChange} label={label} />;
}

const Btn = ({ children, onClick, primary, disabled }: { children: ReactNode; onClick?: () => void; primary?: boolean; disabled?: boolean }) => (
  <button type="button" onClick={onClick} disabled={disabled}
    className={`shrink-0 disabled:opacity-50 ${primary ? 'btn-accent' : 'btn'}`}>{children}</button>
);

/** 合并后的单行订阅地址/凭据栏：避免自建/第三方卡片里出现双份掩码框与重复复制按钮。 */
function SourceCredentialRow({ s }: { s: Source }) {
  const { revealSource, copySource, toast, tr } = useApp();
  const [plain, setPlain] = useState<string | null>(null);
  const shown = plain !== null;
  const toggleReveal = async () => {
    if (shown) { setPlain(null); return; }
    try { setPlain(await revealSource(s.id)); }
    catch (e) { toast({ title: userMsg(e, tr('subs.readUrlErr')), tone: 'bad' }); }
  };
  useEffect(() => {
    if (!s.own || new URLSearchParams(location.search).get('reveal') !== '1') return;
    let dead = false;
    revealSource(s.id).then(v => { if (!dead) setPlain(v); }, () => {});
    return () => { dead = true; };
  }, [s.id, s.own, revealSource]);

  if (!s.url) {
    return <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('subs.pastedNoUrl')}</div>;
  }

  return (
    <div className="flex h-[36px] items-center gap-2.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-3"
      data-copy={shown && plain ? plain : undefined} data-copy-label={tr('subs.copyUrl')} data-selectable>
      <span className="shrink-0 text-[var(--muted)]"><ILock /></span>
      <span className="mono min-w-0 flex-1 truncate text-[length:var(--fs-caption)]">
        {shown ? plain : <>{s.url.replace(/•+$/, '')}<span className="text-[var(--muted)]">••••••••</span></>}
      </span>
      {!s.own && <span className="hidden shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)] sm:inline">{tr('subs.encryptedSaved')}</span>}
      {s.own && (
        <button type="button" onClick={() => void toggleReveal()}
          className="tbtn shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--muted)] hover:text-[var(--text)]">
          {shown ? tr('common.hide') : tr('common.show')}
        </button>
      )}
      <button type="button" onClick={async () => {
        if (await copySource(s.id)) {
          toast({ title: tr('subs.urlCopied'), description: tr('subs.urlCopiedDesc'), tone: 'ok' });
        }
      }} className="tbtn shrink-0 text-[length:var(--fs-caption)] font-medium text-[var(--accent)] hover:underline underline-offset-2">
        {tr('common.copy')}
      </button>
    </div>
  );
}

function Traffic({ s }: { s: Source }) {
  const { tr } = useApp();
  if (!s.traffic) return null;
  const pct = s.traffic.total > 0 ? Math.max(0, Math.min(100, (s.traffic.used / s.traffic.total) * 100)) : 0;
  return (
    <div className="flex items-center gap-2.5">
      <div className="h-[5px] w-[120px] overflow-hidden rounded-full bg-[var(--track)]">
        <div className="h-full rounded-full bg-[var(--accent)]" style={{ width: `${pct}%` }} />
      </div>
      <span className="tnum text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('subs.trafficUsed', { used: s.traffic.used, total: s.traffic.total })}</span>
    </div>
  );
}

/** 同步密钥：只写不读，在优选 IP 页的「定时测速与结果同步」中管理。 */
export function UploadKeyField() {
  const { hasUploadKey, saveUploadKey, toast, askConfirm, tr } = useApp();
  const [v, setV] = useState('');
  const [saving, setSaving] = useState(false);
  const submit = async () => {
    const trimmed = v.trim();
    if (saving || !trimmed) return;
    setSaving(true);
    try {
      if (await saveUploadKey(trimmed)) {
        setV('');
        toast({ title: tr('subs.syncKeySaved'), tone: 'ok' });
      }
    } finally {
      setSaving(false);
    }
  };
  const del = async () => {
    if (saving) return;
    if (!(await askConfirm(tr('subs.syncKeyDelConfirm'), tr('common.delete'), { danger: true }))) return;
    setSaving(true);
    try {
      if (await saveUploadKey(null)) toast({ title: tr('subs.syncKeyDeleted'), tone: 'warn' });
    } finally {
      setSaving(false);
    }
  };
  return (
    <div className="flex w-full items-center gap-2">
      <input type="password" aria-label={tr('subs.syncKeyAria')} value={v} onChange={e => setV(e.target.value)}
        onKeyDown={e => { if (e.key === 'Enter') void submit(); }}
        placeholder={hasUploadKey ? tr('subs.syncKeySavedPlaceholder') : tr('subs.syncKeyPlaceholder')} autoComplete="off" spellCheck={false}
        className="fld mono h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]" />
      <Btn disabled={saving || !v.trim()} onClick={() => void submit()}>{saving ? tr('common.saving') : tr('common.save')}</Btn>
      {hasUploadKey && (
        <Btn disabled={saving} onClick={() => void del()}>{tr('common.delete')}</Btn>
      )}
    </div>
  );
}

function EditSourceDialog({ s, onClose }: { s: Source; onClose: () => void }) {
  const { editSource, toast, tr } = useApp();
  const isUrl = s.origin === 'url';
  const [text, setText] = useState('');
  const trimmed = trimImportInput(text);
  const [busy, setBusy] = useState(false);
  const field = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  const save = async () => {
    if (busy || !trimmed) return;
    setBusy(true);
    try {
      const ok = await editSource(s.id, isUrl ? { url: trimmed } : { body: text });
      if (ok) {
        toast({ title: tr('subs.updatedToast', { name: s.name }), description: tr('subs.updatedToastDesc'), tone: 'ok' });
        onClose();
      }
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog testid="source-edit" title={tr('subs.editTitle', { name: s.name })} onClose={() => { if (!busy) onClose(); }} width={540} initialFocus={field}
      description={isUrl ? tr('subs.editUrlDesc') : tr('subs.editBodyDesc')}
      footer={<>
        <Btn disabled={busy} onClick={onClose}>{tr('common.cancel')}</Btn>
        <Btn primary disabled={!trimmed || busy} onClick={() => void save()}>{busy ? tr('common.saving') : tr('subs.saveAndUpdate')}</Btn>
      </>}>
      {isUrl ? (
        <input ref={field} value={text} onChange={e => setText(e.target.value)} placeholder="https://…"
          aria-label={tr('subs.newUrlAria')} spellCheck={false}
          onKeyDown={e => { if (e.key === 'Enter') void save(); }}
          className="fld mono h-[34px] w-full px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
      ) : (
        <textarea ref={field} value={text} onChange={e => setText(e.target.value)} rows={9}
          placeholder={tr('subs.newBodyPlaceholder')} aria-label={tr('subs.newBodyAria')} spellCheck={false}
          className="fld mono w-full resize-y px-2.5 py-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70" />
      )}
      <p className="mt-[var(--sp-2)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('subs.editPrivacyNote')}</p>
    </Dialog>
  );
}

export function SourceCard({ s }: { s: Source }) {
  const { t, rCtrl, win11, patchSource, removeSource, refreshSource, toast, askConfirm, locale, tr } = useApp();
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [editing, setEditing] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const hb = {
    holdTime: 1400, releaseTime: 180, pressScale: 0.98, wave: false, glow: false,
    size: 'sm' as const, radius: win11 ? rCtrl : 9999, fillDirection: 'right' as const, resetAfter: 1200,
    backgroundColor: t.bg, className: '',
    fillColor: t.bad, textColor: t.text, fillTextColor: t.bg,
  };
  return (
    <div className="card" data-testid="source-card" data-source-id={s.id}>
      <div className="flex items-center gap-3 px-4">
        <button type="button" data-testid="source-toggle" data-source-id={s.id}
          onClick={() => setDetailsOpen(true)}
          className="flex min-h-[64px] min-w-0 flex-1 cursor-pointer items-center gap-[12px] rounded-[var(--r-ctrl)] py-[12px] text-left focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[var(--accent)]">
          <svg aria-hidden="true" className="shrink-0 text-[var(--muted)]" width="16" height="16" viewBox="0 0 16 16" fill="none">
            <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="flex min-w-0 flex-1 flex-col gap-1">
            <span className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="min-w-0 truncate text-[length:var(--fs-body)] font-semibold leading-5">{s.name}</span>
              {s.id === 'manual' ? <Tag tone="ok">{tr('subs.tagManual')}</Tag> : s.kind === 'self' ? <Tag tone="ok">{tr('subs.tagSelf')}</Tag> : <Tag>{tr('subs.tagThird')}</Tag>}
              <Tag>{s.origin === 'url' ? tr('subs.tagUrl') : trPreviewFormat(s.format, locale)}</Tag>
              {!s.enabled && <Tag>{tr('common.disabled')}</Tag>}
            </span>
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[length:var(--fs-caption)] leading-4 text-[var(--muted)]">
              <span className="tnum">{tr('subs.lineCount', { count: s.count })}</span><span>·</span><span>{tr('subs.updatedAt', { time: s.updated })}</span>
            </span>
          </span>
        </button>
        <div className="shrink-0">
          <MiniSwitch checked={s.enabled} onChange={v => patchSource(s.id, { enabled: v })} label={tr('subs.enableAria', { name: s.name })} />
        </div>
      </div>
      {s.lastError && (
        <div className="px-4 pb-2 text-[length:var(--fs-caption)]">
          <span className="break-all text-[var(--bad)]">{tr('subs.lastError', { err: trBackendText(s.lastError, locale) })}</span>
          <SettingsLink section="data" />
        </div>
      )}
      {detailsOpen && (
        <DetailPage title={tr('subs.detailsTitle', { name: s.name })} testid="source-details"
          onBack={() => setDetailsOpen(false)}>
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[length:var(--fs-caption)] text-[var(--muted)]">
                {s.expire && <span className="tnum">{tr('subs.expireAt', { date: s.expire })}</span>}
                {s.skipped && <span>{s.skipped}</span>}
                {s.traffic && <Traffic s={s} />}
              </div>
              <div className="ml-auto flex items-center gap-2">
                {s.origin === 'url' && (
                  <button type="button" disabled={busy} className="btn btn-sm"
                    onClick={async () => { if (busyRef.current) return; busyRef.current = true; setBusy(true); try { const ok = await refreshSource(s.id); if (ok) toast({ title: tr('subs.updatedToast', { name: s.name }), tone: 'ok' }); } finally { busyRef.current = false; setBusy(false); } }}>
                    {busy ? tr('subs.updating') : tr('subs.updateNow')}
                  </button>
                )}
                {s.id !== 'manual' && <button type="button" className="btn btn-sm" aria-haspopup="dialog" onClick={() => setEditing(true)}>{tr('common.edit')}</button>}
              </div>
            </div>

            {/* Drop revealed text and pending reads across edits, even for identical URL masks. */}
            <SourceCredentialRow key={editing ? 'editing' : s.url} s={s} />

            {editing && <EditSourceDialog s={s} onClose={() => setEditing(false)} />}
            <div className="flex flex-col gap-3 border-t border-[var(--line)] pt-3">
              {s.own ? (
                <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('subs.selfNote')}</p>
              ) : (
                <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
                  <Check label={tr('subs.joinAuto')} checked={s.auto} onChange={v => patchSource(s.id, { auto: v })} />
                  <Check label={tr('subs.allowInsecure')} checked={s.allowInsecure} onChange={async v => {
                    if (!v) { patchSource(s.id, { allowInsecure: false }); return; }
                    const ok = await askConfirm(tr('subs.allowInsecureConfirm', { count: s.insecureCount }), tr('subs.stillEnable'), { danger: true });
                    if (ok) patchSource(s.id, { allowInsecure: true });
                  }} />
                </div>
              )}
              {s.id === 'manual' ? (
                <p className="border-t border-[var(--line)] pt-3 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                  {tr('subs.manualNote')}
                </p>
              ) : (
                <div className="flex items-center justify-between gap-3 border-t border-[var(--line)] pt-3">
                  <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                    {tr('subs.deleteHint', { name: s.name })}
                  </div>
                  <span className="shrink-0">
                    <HoldButton {...hb} doneLabel={tr('common.deleted')} ariaLabel={tr('subs.deleteAria', { name: s.name })} holdHint={tr('subs.deleteHoldHint')} onHold={async () => {
                      if (await removeSource(s.id)) toast({ title: tr('subs.deletedToast', { name: s.name }), description: tr('subs.deletedToastDesc'), tone: 'warn' });
                    }}>{tr('subs.deleteBtn')}</HoldButton>
                  </span>
                </div>
              )}
            </div>
          </div>
        </DetailPage>
      )}
    </div>
  );
}

const EMPTY_PV: Preview = { format: '无法识别', ok: 0, protos: [], skipped: [], insecure: 0, ignored: [], error: null, suggestedName: null };

interface ImportOptions {
  initialOwn?: boolean;
  onImported?: (result: Preview) => void;
}

/** A clipboard action can start inside another detail. Keep that entire branch mounted. */
export function ImportHost({ title, children, ...options }: ImportOptions & {
  title: string; children: ReactNode;
}) {
  const { addOpen } = useApp();
  return (
    <DetailHost title={title}>
      <DetailHost title={title}>{children}</DetailHost>
      {addOpen !== null && <AddSubPage initial={addOpen} {...options} />}
    </DetailHost>
  );
}

function AddSubPage({ initial, initialOwn, onImported }: ImportOptions & { initial: string }) {
  const { setAddOpen, toast, previewImport, importSource, importPending: importing, locale, tr } = useApp();
  const [{ text, fileName, inlineOnly }, dispatchInput] = useReducer(reduceImportInput, {
    text: initial, fileName: null, inlineOnly: false,
  });
  const [name, setName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [pvState, setPvState] = useState<CachedPreview | null>(null);
  const [previewAttempt, retryPreview] = useReducer(n => n + 1, 0);
  const importingRef = useRef(false);
  const [readError, setReadError] = useState<ImportFileErrorCode | null>(null);
  const [fileReader] = useState(createImportFileReader);
  const [readingFile, setReadingFile] = useState(false);
  const [dragDepth, trackDrag] = useReducer(fileDragDepth, 0);
  const dragActive = dragDepth > 0;
  useEffect(() => () => fileReader.cancel(), [fileReader]);
  const [migrateRules, setMigrateRules] = useState(false);
  const [kind, setKind] = useState<'self' | 'third'>(() => {
    if (initialOwn !== undefined) return initialOwn ? 'self' : 'third';
    try { return localStorage.getItem('ofvpn.addKind') === 'self' ? 'self' : 'third'; }
    catch { return 'third'; }
  });
  const asOwn = kind === 'self';
  const textRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const seq = useRef(0);

  const fileErrorText = (code: ImportFileErrorCode): string => {
    switch (code) {
      case 'unsupported_ext': return tr('subs.fileErrUnsupportedExt');
      case 'too_large': return tr('subs.fileErrTooLarge');
      case 'empty': return tr('subs.fileErrEmpty');
      case 'not_text': return tr('subs.fileErrNotText');
      case 'url': return tr('subs.fileErrUrl');
    }
  };

  const changeInput = (type: 'edit' | 'replace', value: string) => {
    fileReader.cancel();
    setReadingFile(false);
    setReadError(null);
    setMigrateRules(false);
    dispatchInput({ type, text: value });
  };

  const handleLocalFile = (file: File | undefined) => {
    if (!file || importingRef.current) return;
    setReadingFile(true);
    setReadError(null);
    void fileReader.read(file, decoded => {
      setReadingFile(false);
      if (!decoded.ok) {
        setReadError(decoded.code);
        return;
      }
      dispatchInput({ type: 'file', fileName: file.name, text: decoded.text });
      setMigrateRules(false);
      // The filename suggestion is derived below. Never overwrite a name
      // entered while the file was being read.
      setKind('third');
    });
  };

  // An edit can turn a valid multiline file into a single URL. Reject it just like a URL-only file.
  const blockedFileUrl = inlineOnly && isSingleHttpUrl(text);
  const fileError = readError ?? (blockedFileUrl ? 'url' : null);
  const importText = blockedFileUrl ? '' : trimImportInput(text);

  useEffect(() => {
    const my = ++seq.current;
    if (!importText) return () => { seq.current += 1; };
    const key = importPreviewKey(importText, asOwn, inlineOnly);
    const h = window.setTimeout(() => {
      previewImport(importText, asOwn, inlineOnly).then(
        p => { if (seq.current === my) setPvState({ key, pv: p }); },
        e => { if (seq.current === my) setPvState({ key, pv: { ...EMPTY_PV, error: userMsg(e) } }); },
      );
    }, !inlineOnly && /^https?:\/\//i.test(importText) ? 700 : 250);
    return () => { seq.current += 1; clearTimeout(h); };
  }, [importText, previewImport, asOwn, inlineOnly, previewAttempt]);
  const { pv: effectivePv, checking: effectiveChecking } = resolveImportPreview(importText, asOwn, pvState, EMPTY_PV, inlineOnly);
  const fileSuggestedName = fileName ? suggestedNameFromFile(fileName) : '';
  const effectiveName = nameTouched ? name : (fileSuggestedName || effectivePv.suggestedName || (effectivePv.format === '分享链接' ? tr('subs.sharedLinesDefault') : ''));
  const migratableCount = effectivePv.migratableRules ?? 0;
  const skippedRuleTypes = effectivePv.skippedRuleTypes ?? [];
  const truncatedRules = effectivePv.truncatedRules ?? 0;
  const close = () => { if (!importingRef.current) setAddOpen(null); };
  const recognised = effectivePv.format !== '无法识别' && !effectivePv.error;
  const canImport = recognised && effectivePv.ok > 0 && !effectiveChecking && !importing && !readingFile && !fileError;
  const doImport = async () => {
    if (!canImport || fileReader.pending || importingRef.current) return;
    importingRef.current = true;
    try {
      const n = effectiveName.trim();
      const shouldMigrate = migrateRules && migratableCount > 0;
      const r = await importSource(importText, asOwn, n || undefined, shouldMigrate, inlineOnly);
      if (r.error || r.ok === 0) {
        const reason = trErrorCode(r.errorCode, locale) ?? (r.error && trBackendText(r.error, locale));
        toast({ title: reason || tr('subs.importFailed'), tone: 'bad', settingsSection: 'data' });
        return;
      }
      setAddOpen(null);
      // Onboarding shows the result in its final step. A second notice covers its footer on narrow screens.
      if (onImported) onImported(r);
      else toast({ title: tr('subs.importedToast', { name: n || tr('subs.newSubDefault'), count: r.ok }), description: asOwn ? tr('subs.importedSelfDesc') : tr('subs.importedThirdDesc'), tone: 'ok' });
      if (shouldMigrate && ((r.migratedRules ?? 0) > 0 || (r.dedupedRules ?? 0) > 0)) {
        const desc = (r.dedupedRules ?? 0) > 0 ? tr('subs.migratedRulesDeduped', { deduped: r.dedupedRules ?? 0 }) : undefined;
        setTimeout(() => toast({ title: tr('subs.migratedRulesToast', { count: r.migratedRules ?? 0 }), description: desc, tone: 'ok' }), 200);
      }
      if (r.skipped.length) setTimeout(() => toast({ title: tr('subs.skippedUnsupported', { count: r.skipped.length }), tone: 'warn' }), 350);
      if (r.insecure) setTimeout(() => toast({ title: tr('subs.insecureToast', { count: r.insecure }), description: tr('subs.insecureToastDesc'), tone: 'warn' }), 700);
    } catch (e) {
      toast({ title: userMsg(e, tr('subs.importFailed')), tone: 'bad', settingsSection: 'data' });
    } finally { importingRef.current = false; }
  };
  return (
    <DetailPage title={tr('subs.addTitle')} testid="add-sub-page" onBack={close} initialFocus={textRef}
      description={tr('subs.addDesc')}
      footer={<>
        <Btn disabled={importing} onClick={close}>{tr('common.cancel')}</Btn>
        <Btn primary disabled={!canImport} onClick={doImport}>{importing ? tr('common.importing') : tr('common.import')}</Btn>
      </>}>
      {demo && (
        <div className="mb-[var(--sp-2)] flex flex-wrap gap-1.5 text-[length:var(--fs-caption)]">
          {([['url', tr('subs.sampleUrl')], ['yaml', tr('subs.sampleYaml')], ['links', tr('subs.sampleLinks')]] as const).map(([k, l]) => (
            <button key={k} type="button" disabled={importing} onClick={() => changeInput('replace', demo!.samples[k])} className="h-[26px] cursor-pointer rounded-[var(--r-ctrl-inner)] bg-[var(--sel)] px-2.5 text-[var(--muted)] hover:text-[var(--text)]">{l}</button>
          ))}
        </div>
      )}
      <div
        data-testid="sub-dropzone"
        onDragEnter={e => {
          if (!e.dataTransfer.types.includes('Files')) return;
          e.preventDefault();
          trackDrag('enter');
        }}
        onDragOver={e => { if (e.dataTransfer.types.includes('Files')) e.preventDefault(); }}
        onDragLeave={() => trackDrag('leave')}
        onDrop={e => {
          trackDrag('drop');
          if (!e.dataTransfer.files.length) return;
          e.preventDefault();
          e.stopPropagation();
          handleLocalFile(e.dataTransfer.files[0]);
        }}
        className={`rounded-[var(--r-card)] border border-dashed p-2 transition-colors ${dragActive ? 'border-[var(--accent)] bg-[var(--sel)]' : 'border-[var(--line2)] bg-[var(--bg)]'}`}
      >
        <textarea ref={textRef} disabled={importing} aria-label={tr('subs.inputAria')} value={text} onChange={e => changeInput('edit', e.target.value)} spellCheck={false} placeholder={tr('subs.inputPlaceholder')}
          className="fld mono scroll-thin h-[120px] w-full resize-none px-3 py-2 text-[length:var(--fs-caption)] leading-[1.55] text-[var(--text)] outline-none" />
        <div className="mt-2 flex flex-wrap items-center gap-2 text-[length:var(--fs-caption)]">
          <input
            ref={fileInputRef}
            type="file"
            accept=".yaml,.yml,.txt,text/plain,application/x-yaml,text/yaml"
            className="hidden"
            data-testid="sub-file-input"
            onChange={e => {
              const f = e.target.files?.[0];
              e.target.value = '';
              handleLocalFile(f);
            }}
          />
          <button
            type="button"
            data-testid="sub-file-pick"
            disabled={importing}
            onClick={() => fileInputRef.current?.click()}
            className="h-[28px] shrink-0 cursor-pointer rounded-[var(--r-ctrl-inner)] border border-[var(--line2)] bg-[var(--sel)] px-2.5 font-medium text-[var(--text)] hover:border-[var(--accent)] disabled:opacity-50"
          >
            {tr('subs.filePickBtn')}
          </button>
          {fileName ? (
            <span data-testid="sub-file-chip" className="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-[var(--r-ctrl-inner)] bg-[var(--sel)] px-2 py-0.5 text-[var(--accent)]">
              <span className="truncate">{tr('subs.fileLoadedTag', { name: fileName })}</span>
              <button
                type="button"
                disabled={importing} aria-label={tr('subs.fileClearAria')}
                onClick={() => changeInput('replace', '')}
                className="shrink-0 cursor-pointer font-semibold hover:opacity-75"
              >×</button>
            </span>
          ) : (
            <span className="min-w-[180px] flex-1 text-[var(--muted)]">
              {dragActive ? tr('subs.fileDropActive') : tr('subs.fileDropHint')}
            </span>
          )}
        </div>
        {fileName && (
          <div className="mt-1 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('subs.fileLocalNoRefresh')}</div>
        )}
        {fileError && (
          <div role="alert" data-testid="sub-file-error" className="mt-1.5 text-[length:var(--fs-caption)] font-medium text-[var(--bad)]">
            {fileErrorText(fileError)}
            {readError && (
              <button type="button" className="btn btn-sm ml-2" onClick={() => setReadError(null)}>{tr('common.close')}</button>
            )}
            <SettingsLink section="data" />
          </div>
        )}
      </div>

      <div className="mt-[var(--sp-3)] rounded-[var(--r-card)] border border-[var(--line)] bg-[var(--bg)] px-3.5 py-3">
        <div role="status" className="flex flex-wrap items-center gap-2 text-[length:var(--fs-caption)]">
          <span className="text-[var(--muted)]">{tr('subs.detectedAs')}</span>
          <Tag tone={recognised ? 'text' : 'muted'}>{effectiveChecking ? tr('subs.detecting') : effectivePv.error ? tr('subs.cannotImport') : trPreviewFormat(effectivePv.format, locale)}</Tag>
          {effectivePv.format === '订阅地址' && !effectiveChecking && !effectivePv.error && <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('subs.verifiedFetch')}</span>}
          {recognised && <span className="tnum ml-auto text-[length:var(--fs-caption)] font-semibold">{tr('subs.willImport', { count: effectivePv.ok })}</span>}
        </div>
        {effectivePv.error && !effectiveChecking && (
          <p role="alert" className="mt-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--bad)]">
            {trErrorCode(effectivePv.errorCode, locale) ?? trBackendText(effectivePv.error, locale)}
            <button type="button" className="btn btn-sm ml-2" onClick={() => { setPvState(null); retryPreview(); }}>
              {tr('common.retry')}
            </button>
            <SettingsLink section="data" />
          </p>
        )}
        {recognised && (
          <div className="bounded-list scroll-thin max-h-[min(25vh,180px)]" data-testid="sub-preview-list">
            <div className="mt-2 flex flex-wrap gap-1.5">
              {effectivePv.protos.map(([p, n]) => <Tag key={p}>{p} {n}</Tag>)}
              {effectivePv.insecure > 0 && <Tag tone="bad">{tr('subs.insecureSkippedTag', { count: effectivePv.insecure })}</Tag>}
            </div>
            {(effectivePv.skipped.length > 0 || effectivePv.ignored.length > 0) && (
              <div className="mt-2 flex flex-col gap-0.5 text-[length:var(--fs-caption)] text-[var(--muted)]">
                {effectivePv.skipped.length > 0 && (
                  <span className="text-[var(--warn)]">
                    {tr('subs.skippedDetail', {
                      count: effectivePv.skipped.length,
                      items: formatSkippedBreakdown(effectivePv.skipped, l => trSkippedLabel(l, locale), locale === 'zh-CN' ? '、' : ', '),
                    })}
                  </span>
                )}
                {effectivePv.ignored.length > 0 && <span>{tr('subs.ignoredParts', { items: effectivePv.ignored.map(item => trIgnoredPart(item, locale)).join(', ') })}</span>}
              </div>
            )}
            {(migratableCount > 0 || skippedRuleTypes.length > 0) && (
              <div data-testid="sub-rule-migration" className="mt-2.5 border-t border-[var(--line)] pt-2.5 text-[length:var(--fs-caption)]">
                {migratableCount > 0 && (
                  <label className="flex cursor-pointer items-start gap-2 select-none">
                    <input
                      type="checkbox"
                      data-testid="migrate-rules-checkbox"
                      disabled={importing}
                      checked={migrateRules}
                      onChange={e => setMigrateRules(e.target.checked)}
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[var(--accent)]"
                    />
                    <span className="min-w-0 flex-1">
                      <span className="block font-medium text-[var(--text)]">{tr('subs.migrateRulesCheck', { count: migratableCount })}</span>
                      <span className="block text-[var(--muted)]">{tr('subs.migrateRulesHint')}</span>
                      {truncatedRules > 0 && (
                        <span className="block text-[var(--warn)]">{tr('subs.migrateRulesTruncated', { count: truncatedRules })}</span>
                      )}
                    </span>
                  </label>
                )}
                {skippedRuleTypes.length > 0 && (
                  <div className="mt-1 text-[var(--muted)]">
                    {tr('subs.skippedRulesSummary', { items: skippedRuleTypes.map(([k, n]) => `${k} ×${n}`).join(', ') })}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="mt-[var(--sp-3)] flex flex-wrap items-center gap-2 text-[length:var(--fs-caption)]">
        <span className="text-[var(--muted)]">{tr('subs.kindLabel')}</span>
        {(['self', 'third'] as const).map(k => (
          <button key={k} type="button" disabled={importing} aria-pressed={kind === k} data-testid={`add-kind-${k}`}
            onClick={() => { setKind(k); try { localStorage.setItem('ofvpn.addKind', k); } catch { /* private mode */ } }}
            className={`h-[28px] cursor-pointer rounded-[var(--r-ctrl-inner)] px-2.5 ${kind === k ? 'bg-[var(--sel)] font-semibold text-[var(--text)]' : 'text-[var(--muted)] hover:text-[var(--text)]'}`}>
            {k === 'self' ? tr('subs.kindSelf') : tr('subs.kindThird')}
          </button>
        ))}
        <span className="min-w-0 flex-[1_1_160px] text-[length:var(--fs-caption)] text-[var(--muted)]">
          {kind === 'self' ? tr('subs.kindSelfDesc') : tr('subs.kindThirdDesc')}
        </span>
      </div>
      <label className="mt-[var(--sp-3)] flex items-center gap-3">
        <span className="shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('subs.nameLabel')}</span>
        <input disabled={importing} value={effectiveName} maxLength={40} autoComplete="off" onChange={e => { setName(e.target.value); setNameTouched(true); }} className="fld h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-body)] text-[var(--text)] outline-none" />
      </label>

      <div className="mt-[var(--sp-3)] flex items-start gap-2 rounded-[var(--r-card)] bg-[var(--sel)] px-3 py-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
        <span className="mt-[2px] shrink-0"><ILock /></span>
        <span>{tr('subs.addPrivacyNote', { downCopy: downCopy() })}</span>
      </div>
    </DetailPage>
  );
}

export function ClipPrompt() {
  const { clip, dismissClip, takeClip, tr, locale } = useApp();
  if (!clip) return null;
  return (
    <div className="import-prompt" role="status" aria-live="polite" data-testid="clip-prompt">
      <div className="font-semibold">{clip.kind === 'url' ? tr('subs.clipUrl') : clip.kind === 'clash' ? tr('subs.clipClash') : tr('subs.clipLinks')}</div>
      <div className="mt-0.5 truncate text-[var(--muted)]">{trClipHint(clip.hint, locale)}</div>
      <div className="mt-2 flex flex-wrap justify-end gap-2">
        <button type="button" className="btn btn-sm" onClick={dismissClip}>{tr('common.ignore')}</button>
        <button type="button" className="btn-accent btn-sm" onClick={takeClip}>{tr('common.import')}</button>
      </div>
    </div>
  );
}

export function LinkPrompt({ suspended }: { suspended: boolean }) {
  const { linkOffer, acceptLink, dismissLink, toast, tr } = useApp();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!linkOffer || suspended || busy) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing || e.repeat) return;
      if (document.querySelector('[role="menu"], [role="combobox"][aria-expanded="true"]')) return;
      e.preventDefault();
      void dismissLink();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [linkOffer, suspended, busy, dismissLink]);
  if (!linkOffer || suspended) return null;
  const go = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const pv = await acceptLink();
      if (pv) {
        toast({
          title: tr('subs.linkAdded', { name: linkOffer.name ? ` "${linkOffer.name}"` : '' }),
          description: pv.ok ? tr('subs.lineCount', { count: pv.ok }) : undefined,
          tone: 'ok',
        });
      }
    } finally {
      setBusy(false);
    }
  };
  const title = linkOffer.own ? tr('subs.linkOwn') : tr('subs.linkNormal');
  return (
    <div className="import-prompt" role="status" aria-live="polite" aria-label={title} data-testid="link-prompt">
      <div className="font-semibold">{title}</div>
      <div className="mono mt-0.5 truncate text-[var(--muted)]" title={linkOffer.masked}>{linkOffer.masked}</div>
      <div className="mt-0.5 truncate text-[var(--muted)]">
        {linkOffer.host}{linkOffer.name ? ` · ${linkOffer.name}` : ''}{linkOffer.own ? ` · ${tr('subs.tagSelf')}` : ''}
      </div>
      <div className="mt-2 flex flex-wrap justify-end gap-2">
        <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void dismissLink()}>{tr('common.ignore')}</button>
        <button type="button" className="btn-accent btn-sm" disabled={busy} onClick={() => void go()}>{busy ? tr('common.adding') : tr('common.add')}</button>
      </div>
    </div>
  );
}

export function DnsFallbackPrompt() {
  const { dnsFallbackOffer, answerDnsFallback, settings, tr } = useApp();
  const deny = useRef<HTMLButtonElement>(null);
  const submitting = useRef(false);
  const [busy, setBusy] = useState(false);
  if (!dnsFallbackOffer || settings) return null;
  const answer = async (allow: boolean, remember = false) => {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    try {
      await answerDnsFallback(allow, remember);
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  };
  return (
    <Dialog testid="dns-fallback-prompt" role="alertdialog" title={tr('subs.dnsFallbackTitle')}
      description={tr('subs.dnsFallbackDesc', { hosts: dnsFallbackOffer.hosts })}
      initialFocus={deny} onClose={() => void answer(false)}
      footer={
        <div className="mt-4 flex flex-wrap justify-end gap-2">
          <button type="button" ref={deny} className="btn" disabled={busy} onClick={() => void answer(false)}>{tr('subs.dnsFallbackDeny')}</button>
          <button type="button" className="btn-accent" disabled={busy} onClick={() => void answer(true)}>{tr('subs.dnsFallbackOnce')}</button>
          <button type="button" className="btn" disabled={busy} onClick={() => void answer(true, true)}>{tr('subs.dnsFallbackAlways')}</button>
        </div>
      } />
  );
}
