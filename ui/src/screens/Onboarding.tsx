import { useEffect, useRef, useState } from 'react';
import Stepper, { Step } from '../components/rb/Stepper/Stepper';
import { downCopy, userMsg } from '../copy';
import { demo, type Preview, type UiStyle } from '../backend';
import { trBackendText, trErrorCode, trPreviewFormat, trSkippedLabel } from '../i18n';
import { formatSkippedBreakdown, trimImportInput } from '../ui/subsModel';
import { useApp } from '../store';
import { OrbStatic } from '../ui/OfOrb';
import { DetailPage } from '../ui/DetailPage';
import { ImportHost } from '../ui/Subs';
import { SolidSurface } from '../ui/gl/runtime';
import { Check, SegmentedControl } from '../ui/kit';
import { WinFrame } from '../ui/Win';
import { SettingsLink } from '../ui/SettingsButton';
import { BackupPanel } from './Backup';
import { firstConnectNote } from './trafficModel';

const skip = () => { try { localStorage.setItem('ofvpn.onboard.skipped', '1'); } catch { /* private mode */ } };

/** 迷你外观预览卡片：第 3 步提供 Apple 风格 / Windows 11 实时二选一预览，不增加额外步骤。 */
function StyleChoiceCard({ value, active, title, desc, selectedLabel, onPick }: {
  value: UiStyle; active: boolean; title: string; desc: string; selectedLabel: string; onPick: () => void;
}) {
  const isApple = value === 'classic';
  return (
    <button type="button" onClick={onPick} aria-pressed={active} data-testid={`onboard-style-${isApple ? 'apple' : 'win11'}`}
      className={`flex flex-1 cursor-pointer flex-col gap-2 rounded-[var(--r-card)] border p-2.5 text-left transition-[border-color,background-color,box-shadow,transform] duration-150 ease-[var(--ease-out)] active:scale-[0.98] ${
        active
          ? 'border-[var(--accent)] bg-[color-mix(in_srgb,var(--accent)_8%,var(--surface))] shadow-[0_0_0_1px_var(--accent)]'
          : 'border-[var(--line2)] bg-[var(--bg)] hover:border-[color-mix(in_srgb,var(--text)_30%,transparent)]'}`}>
      {/* 迷你桌面窗体示意 */}
      <div className={`relative flex h-[54px] w-full overflow-hidden border border-[var(--line2)] bg-[var(--surface)] ${isApple ? 'rounded-[10px]' : 'rounded-[4px]'}`}>
        <div className="flex w-[30%] flex-col gap-1 border-r border-[var(--line)] bg-[var(--sidebar)] p-1.5">
          <span className="h-1.5 w-6 rounded-full" style={{ background: isApple ? '#2E6FA9' : '#0067C0' }} />
          <span className={`relative h-2.5 w-full ${isApple ? 'rounded-[4px] bg-[var(--surface)] shadow-xs' : 'rounded-[2px] bg-[var(--sel)]'}`}>
            {!isApple && <span className="absolute top-0.5 bottom-0.5 left-0 w-[2px] rounded-full bg-[#0067C0]" />}
          </span>
          <span className="h-1.5 w-3/4 rounded-full bg-[var(--line2)]" />
        </div>
        <div className="flex flex-1 flex-col justify-between p-1.5">
          <div className={`flex h-5 items-center justify-between border border-[var(--line)] px-1.5 ${isApple ? 'rounded-[7px] bg-[var(--bg)]' : 'rounded-[3px] bg-[var(--bg)]'}`}>
            <span className="size-2.5 rounded-full" style={{ background: isApple ? '#68A8E8' : '#4CC2FF' }} />
            <span className={`h-2.5 w-6 ${isApple ? 'rounded-full bg-[#2E6FA9]' : 'rounded-[2px] bg-[#0067C0]'}`} />
          </div>
          <div className="grid grid-cols-2 gap-1">
            <span className={`h-3 bg-[var(--bg)] ${isApple ? 'rounded-[4px]' : 'rounded-[2px]'}`} />
            <span className={`h-3 bg-[var(--bg)] ${isApple ? 'rounded-[4px]' : 'rounded-[2px]'}`} />
          </div>
        </div>
      </div>
      <div>
        <div className="flex items-center justify-between gap-1">
          <span className="text-[length:var(--fs-body)] font-semibold text-[var(--text)]">{title}</span>
          {active && <span className="text-[length:var(--fs-caption)] font-semibold text-[var(--accent)]">{selectedLabel}</span>}
        </div>
        <p className="mt-0.5 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">{desc}</p>
      </div>
    </button>
  );
}

export default function Onboarding() {
  const { raw, mode, t, setView, setPage, settings, addOpen, setAddOpen, previewImport, importSource, importPending, rModal, uiStyle, setUiStyle, win11, locale, setLanguage, tr } = useApp();
  const apple = !win11;
  const q = new URLSearchParams(location.search);
  const rawStep = Number(q.get('step'));
  const initStep = Number.isInteger(rawStep) ? Math.min(3, Math.max(1, rawStep)) : 1;
  const [step, setStep] = useState(initStep);
  const [input, setInput] = useState(demo ? 'https://sub.example.invalid/s/demo-sub' : '');
  const text = trimImportInput(input);
  const allowHttpSubs = raw?.settings.allowHttpSubscriptions === true;
  const isUrl = (allowHttpSubs ? /^https?:\/\/\S+$/i : /^https:\/\/\S+$/i).test(text);
  const [own, setOwn] = useState(false);
  const asOwn = own && isUrl;
  const inputKey = `${text}|${asOwn}`;
  const [preview, setPreview] = useState<{ key: string; value: Preview } | null>(null);
  const pv = preview?.key === inputKey ? preview.value : null;
  const [res, setRes] = useState<Preview | null>(null);
  const [importedFromPage, setImportedFromPage] = useState(false);
  const [failure, setFailure] = useState<{ reason: unknown } | null>(null);
  const err = failure ? userMsg(failure.reason, undefined, locale)
    : step === 1 && pv?.error ? trErrorCode(pv.errorCode, locale) || trBackendText(pv.error, locale) : null;
  const previewBusy = addOpen === null && step === 1 && !!text && !pv && !failure;
  const importBusy = step === 3 && !!text && !res && !failure;
  const busy = importBusy || importPending;
  const [showBackup, setShowBackup] = useState(false);
  const pendingImport = useRef<{ key: string; result: Promise<Preview> } | null>(null);
  const changeStep = (next: number) => {
    setFailure(null);
    // The separate import has already been saved. Back returns to the original draft.
    if (importedFromPage && next < 3) {
      setImportedFromPage(false);
      setRes(null);
      setStep(1);
    } else setStep(next);
  };

  useEffect(() => {
    if (!previewBusy) return;
    let active = true;
    const timer = setTimeout(() => {
      previewImport(text, asOwn).then(
        value => { if (active) setPreview({ key: inputKey, value }); },
        reason => { if (active) setFailure({ reason }); },
      );
    }, 350);
    return () => { active = false; clearTimeout(timer); };
  }, [previewBusy, inputKey, text, asOwn, previewImport]);

  useEffect(() => {
    if (!importBusy) return;
    // Reattach to the same write if React replays the effect while it is pending.
    if (pendingImport.current?.key !== inputKey) {
      pendingImport.current = { key: inputKey, result: importSource(text, asOwn) };
    }
    const request = pendingImport.current;
    let active = true;
    request.result.then(
      value => { if (active) setRes(value); },
      reason => { if (active) setFailure({ reason }); },
    ).finally(() => {
      if (pendingImport.current === request) pendingImport.current = null;
    });
    return () => { active = false; };
  }, [importBusy, inputKey, text, asOwn, importSource]);

  const masked = (() => { try { const u = new URL(text); return `${u.protocol}//${u.host}/••••••••`; } catch { return text ? tr('onboard.pastedContent') : ''; } })();
  const nextDisabled = busy || (step === 1 && (!text || previewBusy || !!err || !pv || pv.ok === 0)) || (step === 3 && !res);

  const connectNote = (
    <div data-testid="first-connect-note" className="flex flex-col gap-[var(--sp-1)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-[var(--sp-3)] py-[var(--sp-2)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
      <div className="font-semibold text-[var(--text)]">{tr('onboard.firstConnectTitle')}</div>
      {firstConnectNote(locale).map(n => <div key={n}>{n}</div>)}
    </div>
  );

  return (
    <WinFrame dragLeft={0}>
      <SolidSurface value={true}>
      <div data-detail-scroll="" className="solid-content scroll-thin relative mt-[var(--content-top)] flex h-[calc(100%-var(--content-top))] flex-col overflow-x-hidden overflow-y-auto bg-[var(--bg)] px-4 pb-[var(--sp-3)]">
        <div className="relative z-10 my-auto flex w-full flex-col items-center gap-[var(--sp-3)]">
        <div className="flex flex-col items-center gap-[var(--sp-1)]">
          <OrbStatic size={40} mode={mode} state="on" />
          <h1 className="display-title">ofVPN</h1>
          <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('onboard.tagline')}</div>
          <div className="mt-1.5">
            <SegmentedControl
              label={tr('settings.languageLabel')}
              value={locale}
              onChange={v => setLanguage(v)}
              items={[{ value: 'zh-CN', label: '中文' }, { value: 'en', label: 'EN' }]}
            />
          </div>
        </div>
        <div className="w-[480px] max-w-full">
        <ImportHost title={tr(step === 1 ? 'onboard.step1Tab' : step === 2 ? 'onboard.step2Tab' : 'onboard.step3Tab')}
          initialOwn={isUrl && input === addOpen ? asOwn : undefined}
          onImported={result => {
            setShowBackup(false);
            setFailure(null);
            setRes(result);
            setStep(3);
            setImportedFromPage(true);
          }}>
        <Stepper key={importedFromPage ? 'imported' : 'draft'} initialStep={step} resetKey={inputKey} onStepChange={changeStep} onFinalStepCompleted={() => { setPage('home'); setView('main'); }}
          theme={mode} indicator="numbers" orientation="horizontal" transition="fade" linear showFooter radius={rModal} frame
          pillButtons={apple} backButtonProps={{ disabled: busy }}
          accentColor={t.accent} width={480} className="stepper-v7" backButtonText={tr('onboard.prev')} nextButtonText={tr('onboard.next')} completeButtonText={tr('onboard.finish')}
          nextButtonProps={{ disabled: nextDisabled, style: nextDisabled ? { opacity: 0.4, pointerEvents: 'none' } : undefined }}>
          <Step title={tr('onboard.step1Tab')}>
            <div className="flex flex-col gap-[var(--sp-2)] pb-1">
              <h2 className="page-title">{tr('onboard.step1Title')}</h2>
              <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('onboard.step1Desc')}</div>
              <textarea aria-label={tr('subs.inputAria')} value={input} onChange={e => {
                const next = trimImportInput(e.target.value);
                setInput(e.target.value);
                if (next !== text) setRes(null);
                if (!next) setPreview(null);
              }} spellCheck={false} rows={2} placeholder={tr('subs.inputPlaceholder')}
                className="fld mono scroll-thin min-h-9 resize-none bg-[var(--surface)] px-[var(--sp-3)] py-[var(--sp-2)] text-[length:var(--fs-body)] text-[var(--text)] outline-none" />
              {isUrl && <Check label={tr('onboard.ownCheck')} checked={own} onChange={v => { setOwn(v); setRes(null); }} />}
              <button type="button" className="btn btn-sm self-start" data-testid="onboard-add-sub" disabled={busy}
                onClick={() => setAddOpen(input)}>{tr('onboard.moreImport')}</button>
              {previewBusy ? <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('subs.detecting')}</div>
                : err ? <div role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]">
                  {err}
                  <button type="button" className="btn btn-sm ml-2" onClick={() => { setFailure(null); setPreview(null); }}>{tr('common.retry')}</button>
                  <SettingsLink section="data" />
                </div>
                : pv ? (
                  <div className="flex items-baseline justify-between gap-[var(--sp-2)] text-[length:var(--fs-caption)]" data-testid="onboard-preview">
                    <span className="text-[var(--muted)]">{tr('subs.detectedAs')} <span className="font-medium text-[var(--text)]">{trPreviewFormat(pv.format, locale)}</span></span>
                    <span className="text-[length:var(--fs-body)] font-semibold text-[var(--ok)]">{tr('onboard.availableLines', { count: pv.ok })}</span>
                  </div>
                ) : null}
              <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('onboard.step1Note', { downCopy: downCopy() })}</div>
            </div>
          </Step>
          <Step title={tr('onboard.step2Tab')}>
            <div className="flex flex-col gap-[var(--sp-2)] pb-1">
              <h2 className="page-title">{tr('onboard.step2Title')}</h2>
              <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('onboard.step2Desc')}</div>
              <div className="flex h-[36px] items-center gap-[var(--sp-3)] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--surface)] px-[var(--sp-3)]">
                <span className="mono min-w-0 flex-1 truncate text-[length:var(--fs-caption)]">{masked}</span>
                <span className="shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">{pv ? tr('subs.lineCount', { count: pv.ok }) : ''}</span>
              </div>
              {pv && (
                <div className="bounded-list scroll-thin flex max-h-[min(25vh,180px)] flex-col gap-[var(--sp-2)] rounded-[var(--r-ctrl)] bg-[var(--bg)] px-[var(--sp-3)] py-[var(--sp-2)]">
                  <div className="flex flex-wrap gap-[var(--sp-1)]">
                    {pv.protos.map(([p, n]) => <span key={p} className="tag">{p} {n}</span>)}
                    {pv.insecure > 0 && <span className="tag border-0 bg-[var(--warn-bg)] text-[var(--warn)]">{tr('subs.insecureSkippedTag', { count: pv.insecure })}</span>}
                  </div>
                  {pv.skipped.length > 0 && <p className="text-[length:var(--fs-caption)] text-[var(--warn)]">{tr('subs.skippedDetail', { count: pv.skipped.length, items: formatSkippedBreakdown(pv.skipped, l => trSkippedLabel(l, locale), locale === 'zh-CN' ? '、' : ', ') })}</p>}
                </div>
              )}
              {connectNote}
            </div>
          </Step>
          <Step title={tr('onboard.step3Tab')}>
            <div className="flex flex-col gap-[var(--sp-3)] pb-1">
              <div>
                <h2 className="page-title">{importBusy ? tr('onboard.step3Importing') : res ? tr('onboard.step3Imported', { count: res.ok }) : tr('onboard.step3Failed')}</h2>
                {res && <div className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                  {res.skipped.length > 0 ? tr('subs.skippedDetail', { count: res.skipped.length, items: formatSkippedBreakdown(res.skipped, l => trSkippedLabel(l, locale), locale === 'zh-CN' ? '、' : ', ') }) : tr('onboard.step3Ready')}
                  {res.insecure > 0 && tr('onboard.step3Insecure', { count: res.insecure })}
                </div>}
                {err && <div role="alert" className="mt-1 text-[length:var(--fs-caption)] text-[var(--bad)]">{err} <SettingsLink section="data" /></div>}
                {err && !importBusy && !res && <button type="button" disabled={busy} className="btn btn-sm mt-2 self-start"
                  onClick={() => setFailure(null)}>{tr('onboard.retryImport')}</button>}
              </div>

              {importedFromPage && connectNote}
              {/* 零阻塞实时外观选择：默认 Apple 风格，点击即刻看到整个窗口切换 */}
              <div className="flex flex-col gap-2 border-t border-[var(--line)] pt-3">
                <div className="flex items-baseline justify-between">
                  <span className="text-[length:var(--fs-body)] font-semibold">{tr('onboard.pickStyleTitle')}</span>
                  <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('onboard.pickStyleHint')}</span>
                </div>
                <div className="flex gap-2.5">
                  <StyleChoiceCard value="classic" active={uiStyle === 'classic'} title={tr('settings.styleApple')}
                    desc={tr('onboard.styleAppleDesc')} selectedLabel={tr('common.selected')} onPick={() => setUiStyle('classic')} />
                  <StyleChoiceCard value="win11" active={uiStyle === 'win11'} title={tr('settings.styleWin11')}
                    desc={tr('onboard.styleWin11Desc')} selectedLabel={tr('common.selected')} onPick={() => setUiStyle('win11')} />
                </div>
              </div>
            </div>
          </Step>
        </Stepper>
        <div className="flex w-[480px] max-w-full flex-col items-center gap-[var(--sp-1)]">
          <button type="button" data-testid="onboard-restore" disabled={busy}
            onClick={() => setShowBackup(true)} className="tbtn text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">
            {tr('onboard.hasBackup')}
          </button>
          {showBackup && (
            <DetailPage title={tr('backup.restoreTitle')} testid="onboard-restore-page" onBack={() => setShowBackup(false)}>
              <BackupPanel importOnly disabled={importBusy || addOpen !== null || !!settings}
                onDone={() => { setPage('home'); setView('main'); }} />
            </DetailPage>
          )}
          <button type="button" onClick={() => { skip(); setPage('home'); setView('main'); }}
            disabled={busy} className="tbtn text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">
            {tr('onboard.skipBtn')}
          </button>
        </div>
        </ImportHost>
        </div>
        </div>
      </div>
      </SolidSurface>
    </WinFrame>
  );
}
