import { useState } from 'react';
import { AiGuardSettings } from './AiGuard';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import { relTime, useApp, type SettingsSection } from '../store';
import { isMasterDetailTier, useViewport } from '../hooks/useViewportTier';
import type { LanguageMode, ThemeMode } from '../backend';
import { normalizeSubRefreshInterval, SUB_REFRESH_LABEL, SUB_REFRESH_OPTIONS, type SubRefreshInterval } from './subRefreshModel';
import { trBackendText, trCityLabel } from '../i18n';
import { SUN_CITY_PRESETS } from '../themeSchedule';
import { StyleSwitch } from '../ui/fluent';
import { PageHeader, Section, Row, SegmentedControl, Tabs, Accordion, AccordionItem, AccordionTrigger, AccordionContent } from '../ui/kit';
import { VersionStatus } from '../ui/Win';
import { ReleaseNotes } from '../ui/ReleaseNotes';
import { DEFAULT_NODE_TEST_FALLBACK, validateProbeUrl } from './trafficModel';
import { ProfilesPanel } from './Profiles';
import { BackupPanel } from './Backup';
import { HotkeysPanel } from './Hotkeys';
import { DnsPanel, ServicePanel, SplitTunnelPanel, TrafficPanel } from './TrafficPanels';
import Isp from './Isp';
import AdvancedPanel from './Advanced';
import Logs from './Logs';
import { GlassBtn } from '../ui/gl/NativeGlass';

function DiagExportButton() {
  const { exportDiagnostics, toast, tr } = useApp();
  const [busy, setBusy] = useState(false);
  const run = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const p = await exportDiagnostics();
      if (p) toast({ title: tr('settings.diagExported'), description: p, tone: 'ok' });
    } finally { setBusy(false); }
  };
  return (
    <GlassBtn variant="clear" size="sm" elevation="inset" data-testid="export-diagnostics" disabled={busy} onClick={() => void run()}>
      {busy ? tr('settings.diagExporting') : tr('settings.diagLabel')}
    </GlassBtn>
  );
}

function ProbeFallbackField() {
  const { nodeTestFallback, saveNodeTestFallback, toast, tr } = useApp();
  const [draft, setDraft] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const value = draft ?? nodeTestFallback;
  const unchanged = value.trim() === nodeTestFallback.trim();
  const save = async () => {
    if (saving || unchanged) return;
    const submitted = value;
    const v = validateProbeUrl(submitted);
    if ('error' in v) { setErr(v.error); return; }
    setErr(null);
    setSaving(true);
    try {
      if (await saveNodeTestFallback(v.url)) {
        setDraft(cur => (cur === submitted ? null : cur));
        toast({ title: tr('settings.probeSaved'), description: v.url ? tr('settings.probeSavedOn') : tr('settings.probeSavedOff'), tone: 'ok' });
      }
    } finally {
      setSaving(false);
    }
  };
  return (
    <div className="flex flex-col gap-[var(--sp-2)]">
      <div className="flex items-center gap-[var(--sp-2)]">
        <input data-testid="probe-fallback" aria-label={tr('settings.probeAria')} inputMode="url" autoComplete="off" spellCheck={false}
          value={value} onChange={e => { setDraft(e.target.value); setErr(null); }}
          onKeyDown={e => { if (e.key === 'Enter') void save(); }}
          placeholder={DEFAULT_NODE_TEST_FALLBACK}
          className="fld mono h-[32px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] outline-none" />
        <button type="button" data-testid="probe-fallback-save" onClick={() => void save()} disabled={saving || unchanged} className="btn shrink-0 disabled:opacity-50">{saving ? tr('common.saving') : tr('common.save')}</button>
      </div>
      {err
        ? <p role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{err}</p>
        : <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('settings.probeHint')}</p>}
    </div>
  );
}

function fmtMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function UpdateSectionRows() {
  const {
    conn, update, autoCheckUpdate, setAutoCheckUpdate, skipUpdateVersion,
    checkUpdate, downloadUpdate, cancelUpdateDownload, installUpdate,
    openFeedbackIssue, openReleasePage, askConfirm, toast, locale, tr,
  } = useApp();
  const [checking, setChecking] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [skipping, setSkipping] = useState(false);
  const status = update?.status ?? 'idle';
  const appImage = update?.downloadedPath?.endsWith('.AppImage');
  const manual = appImage || update?.downloadedPath?.endsWith('.deb');
  const installLabel = appImage ? tr('settings.openUpdateFolder')
    : manual ? tr('settings.openUpdatePackage') : tr('settings.installAndRestart');
  const busyCheck = checking || retrying || status === 'checking';
  const pct = update && update.totalBytes > 0
    ? Math.min(100, Math.round((update.downloadedBytes / update.totalBytes) * 100))
    : 0;

  const onCheck = async () => {
    if (busyCheck) return;
    setChecking(true);
    try { await checkUpdate(); } finally { setChecking(false); }
  };

  const onInstall = async () => {
    if (installing) return;
    const ver = update?.latestVersion ?? '';
    const live = conn === 'on' || conn === 'down' || conn === 'connecting';
    const msg = manual
      ? tr(appImage ? 'settings.openAppImageConfirm' : 'settings.openDebConfirm', { ver })
      : tr(live ? 'settings.installConfirmLive' : 'settings.installConfirmIdle', { ver });
    const title = manual ? tr('settings.appUpdateLabel') : tr('settings.installConfirmTitle');
    if (!(await askConfirm(msg, installLabel, { title }))) return;
    setInstalling(true);
    try { await installUpdate(); } finally { setInstalling(false); }
  };

  const updateHint = (() => {
    if (status === 'checking' || checking) return tr('settings.updateChecking');
    if (status === 'downloading') {
      return update?.totalBytes
        ? tr('settings.updateDownloadingPct', { ver: update.latestVersion ?? '', done: fmtMb(update.downloadedBytes), total: fmtMb(update.totalBytes), pct })
        : tr('settings.updateDownloading', { ver: update?.latestVersion ?? '' });
    }
    if (status === 'ready') {
      return tr(manual ? 'settings.updateReadyManual' : 'settings.updateReady', { ver: update?.latestVersion ?? '' });
    }
    if (status === 'error') return update?.error ? trBackendText(update.error, locale) : tr('settings.updateError');
    if (update?.lastCheckedAt) return tr('settings.updateLatest', { time: relTime(update.lastCheckedAt, locale) });
    return tr('settings.updateIdle');
  })();

  return (
    <>
      <Row label={tr('settings.autoUpdateLabel')} hint={tr('settings.autoUpdateHint')}>
        <StyleSwitch checked={autoCheckUpdate} onChange={setAutoCheckUpdate} label={tr('settings.autoUpdateLabel')} />
      </Row>
      <Row label={tr('settings.appUpdateLabel')} hint={updateHint}>
        {status === 'downloading' ? (
          <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
            <span className="pill pill-info tnum"><span data-cap-label>{pct}%</span></span>
            <button type="button" data-testid="cancel-update" onClick={() => void cancelUpdateDownload()} className="btn">{tr('settings.cancelDownload')}</button>
          </div>
        ) : status === 'ready' ? (
          <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
            {update?.latestVersion && (
              <button type="button" data-testid="skip-update" disabled={skipping} onClick={() => void (async () => {
                if (skipping) return;
                const ver = update.latestVersion!;
                setSkipping(true);
                try {
                  if (await skipUpdateVersion(ver)) {
                    toast({ title: tr('settings.skippedToast', { ver }), description: tr('settings.skippedToastDesc'), tone: 'ok' });
                  }
                } finally {
                  setSkipping(false);
                }
              })()} className="btn disabled:opacity-50">{tr('settings.skipVersion')}</button>
            )}
            <button type="button" data-testid="install-update" disabled={installing} onClick={() => void onInstall()} className="btn-accent disabled:opacity-50">
              {installing ? tr(manual ? 'common.loading' : 'settings.installing') : installLabel}
            </button>
          </div>
        ) : status === 'error' ? (
          <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
            <button type="button" onClick={() => void openReleasePage()} className="btn">{tr('settings.openRelease')}</button>
            <button type="button" data-testid="check-update" disabled={busyCheck} onClick={() => void (async () => {
              if (update?.latestVersion) {
                if (retrying) return;
                setRetrying(true);
                try { await downloadUpdate(); } finally { setRetrying(false); }
              } else {
                await onCheck();
              }
            })()} className="btn-accent disabled:opacity-50">
              {busyCheck ? tr('settings.checkingBtn') : tr('common.retry')}
            </button>
          </div>
        ) : (
          <button type="button" data-testid="check-update" disabled={busyCheck} onClick={() => void onCheck()} className="btn disabled:opacity-50">
            {busyCheck ? tr('settings.checkingBtn') : tr('settings.checkUpdateBtn')}
          </button>
        )}
      </Row>
      {status === 'ready' && update?.notes && (
        <details className="group border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
          <summary className="flex min-h-[28px] cursor-pointer items-center gap-1.5 text-[var(--muted)] hover:text-[var(--text)]">
            <svg aria-hidden="true" className="shrink-0 transition-transform duration-150 group-open:rotate-90" width="12" height="12" viewBox="0 0 16 16" fill="none">
              <path d="m6 4 4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            {tr('settings.viewNotes', { ver: update.latestVersion ?? '' })}
          </summary>
          <ReleaseNotes notes={update.notes} locale={locale} />
        </details>
      )}
      <Row label={tr('settings.feedbackLabel')} hint={tr('settings.feedbackHint')}>
        <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
          <button type="button" data-testid="open-release" onClick={() => void openReleasePage()} className="btn">{tr('settings.releaseNotesBtn')}</button>
          <button type="button" data-testid="open-feedback" onClick={() => void openFeedbackIssue('bug', '')} className="btn">{tr('settings.feedbackBtn')}</button>
        </div>
      </Row>
    </>
  );
}

export default function Settings() {
  const {
    raw, setSettings,
    t, themeMode, setThemeMode, themeSchedule, setThemeSchedule, autoSunTimes,
    uiStyle, setUiStyle, win11, reducedTransparency, setReducedTransparency, langMode, setLanguage, locale, tr, rCtrl, autostart, setAutostart, autoConnectOnStart, setAutoConnectOnStart, lastConnectedLine, toast,
    resetConfig, clearLocalData, appVersion, coreVersion, service, settingsSection, openSettings,
  } = useApp();
  const subRefresh = normalizeSubRefreshInterval(raw?.settings.subRefreshInterval);
  const allowHttpSubscriptions = raw?.settings.allowHttpSubscriptions === true;
  const categories: { id: SettingsSection; label: string; hint: string }[] = [
    { id: 'general', label: tr('settings.catGeneral'), hint: tr('settings.catGeneralHint') },
    { id: 'network', label: tr('settings.catNetwork'), hint: tr('settings.catNetworkHint') },
    { id: 'advanced', label: tr('settings.catAdvanced'), hint: tr('settings.catAdvancedHint') },
  ];
  const hb = {
    holdTime: 1400, releaseTime: 180, pressScale: 0.98, wave: false, glow: false, size: 'sm' as const,
    radius: win11 ? rCtrl : 9999,
    fillDirection: 'right' as const, resetAfter: 1200,
    backgroundColor: t.bg,
    className: '',
    fillColor: t.bad, textColor: t.text, fillTextColor: t.bg,
  };
  const { tier } = useViewport();
  const masterDetail = isMasterDetailTier(tier);
  const current = categories.find(c => c.id === settingsSection) ?? categories[0];
  const themeHint = themeMode === 'auto'
    ? (themeSchedule.mode === 'sun'
      ? tr('settings.themeHintSun', { sunrise: autoSunTimes.sunrise, sunset: autoSunTimes.sunset })
      : tr('settings.themeHintCustom', { start: themeSchedule.darkStart, end: themeSchedule.darkEnd }))
    : tr('settings.themeHintDefault');

  return (
    <div className="page-grid">
      {/* 页面主标题固定为「设置」，副标题随当前分类更新，避免标题漂移 */}
      <PageHeader title={tr('settings.title')} subtitle={current.hint} />
      {!masterDetail && (
        <Tabs label={tr('settings.tabsLabel')} value={current.id} onChange={openSettings}
          items={categories.map(c => ({ value: c.id, label: c.label }))} />
      )}
      <div className={masterDetail ? 'grid items-start gap-[var(--sp-4)] grid-cols-[200px_minmax(0,1fr)]' : 'flex flex-col gap-[var(--grid-gutter)]'}>
        {masterDetail && (
          <nav aria-label={tr('settings.tabsLabel')} data-testid="settings-master-nav" className="card sticky top-0 flex flex-col gap-1 p-2">
            {categories.map(c => {
              const active = current.id === c.id;
              return (
                <button
                  key={c.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => openSettings(c.id)}
                  className={`flex w-full cursor-pointer flex-col gap-0.5 rounded-[var(--r-ctrl)] px-3 py-2 text-left transition-colors ${active ? 'bg-[var(--sel)] text-[var(--accent)]' : 'text-[var(--text)] hover:bg-[var(--hover)]'}`}
                >
                  <span className="text-[length:var(--fs-callout)] font-semibold">{c.label}</span>
                  <span className="line-clamp-2 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">{c.hint}</span>
                </button>
              );
            })}
          </nav>
        )}
        <div className="flex min-w-0 flex-col gap-[var(--grid-gutter)]">
        {settingsSection === 'general' && <>
          <ProfilesPanel />
          <Section title={tr('settings.appearance')}>
            <Row label={tr('settings.languageLabel')} hint={tr('settings.languageHint')}>
              <span data-testid="language-selector">
                <SegmentedControl<LanguageMode> label={tr('settings.languageLabel')} value={langMode} onChange={setLanguage}
                  items={[
                    { value: 'system', label: tr('settings.langSystem') },
                    { value: 'zh-CN', label: tr('settings.langZh') },
                    { value: 'en', label: tr('settings.langEn') },
                  ]} />
              </span>
            </Row>
            <Row label={tr('settings.uiStyleLabel')} hint={tr('settings.uiStyleHint')}>
              <SegmentedControl<'classic' | 'win11'> label={tr('settings.uiStyleLabel')} value={uiStyle} onChange={setUiStyle}
                items={[{ value: 'classic', label: tr('settings.styleApple') }, { value: 'win11', label: tr('settings.styleWin11') }]} />
            </Row>
            <Row label={tr('settings.themeLabel')} hint={themeHint}>
              <SegmentedControl<ThemeMode> label={tr('settings.themeLabel')} value={themeMode} onChange={setThemeMode}
                items={[
                  { value: 'light', label: tr('settings.themeLight') },
                  { value: 'dark', label: tr('settings.themeDark') },
                  { value: 'system', label: tr('settings.themeSystem') },
                  { value: 'auto', label: tr('settings.themeAuto') },
                ]} />
            </Row>
            {themeMode === 'auto' && (
              <div className="mt-[var(--sp-1)] flex flex-col gap-[var(--sp-2)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-[var(--sp-3)] py-[var(--sp-2)]" data-testid="theme-auto-panel">
                <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)]">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--text)]">{tr('settings.autoModeLabel')}</span>
                  <SegmentedControl<'custom' | 'sun'> label={tr('settings.autoModeLabel')} value={themeSchedule.mode}
                    onChange={mode => setThemeSchedule({ ...themeSchedule, mode })}
                    items={[{ value: 'custom', label: tr('settings.autoModeCustom') }, { value: 'sun', label: tr('settings.autoModeSun') }]} />
                </div>
                {themeSchedule.mode === 'custom' ? (
                  <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)] border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
                    <span className="text-[var(--muted)]">{tr('settings.darkRange')}</span>
                    <div className="flex items-center gap-[var(--sp-2)]">
                      <input type="time" aria-label={tr('settings.darkStartAria')} value={themeSchedule.darkStart}
                        onChange={e => { if (e.target.value) setThemeSchedule({ ...themeSchedule, darkStart: e.target.value }); }}
                        className="fld tnum h-[28px] px-2 text-[length:var(--fs-caption)]" />
                      <span className="text-[var(--muted)]">{tr('settings.to')}</span>
                      <input type="time" aria-label={tr('settings.darkEndAria')} value={themeSchedule.darkEnd}
                        onChange={e => { if (e.target.value) setThemeSchedule({ ...themeSchedule, darkEnd: e.target.value }); }}
                        className="fld tnum h-[28px] px-2 text-[length:var(--fs-caption)]" />
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-[var(--sp-2)] border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
                    <span className="text-[var(--muted)]">
                      {tr('settings.sunTodayPrefix')}<b className="tnum font-medium text-[var(--text)]">{autoSunTimes.sunrise}</b>{tr('settings.sunSunrise')}<b className="tnum font-medium text-[var(--text)]">{autoSunTimes.sunset}</b>{tr('settings.sunSunsetSuffix')}
                    </span>
                    <GlideSelect
                      value={themeSchedule.city ?? 'auto'}
                      onChange={v => {
                        const preset = SUN_CITY_PRESETS.find(p => p.id === v) ?? SUN_CITY_PRESETS[0];
                        setThemeSchedule({ ...themeSchedule, city: preset.id === 'auto' ? null : preset.id, lat: preset.lat, lon: preset.lon });
                      }}
                      options={SUN_CITY_PRESETS.map(p => ({ value: p.id, label: trCityLabel(p.id, locale) }))}
                      size="md" radius={rCtrl} glideDuration={180} popDuration={160} rememberPosition align="right" menuWidth={180}
                      accentColor={t.accent} surfaceColor={t.elevated} highlightColor={t.track} textColor={t.text} ariaLabel={tr('settings.sunCityAria')}
                    />
                  </div>
                )}
              </div>
            )}
            <Row label={tr('settings.reduceTransLabel')} hint={tr('settings.reduceTransHint')}>
              <span data-testid="reduce-transparency">
                <StyleSwitch checked={reducedTransparency} onChange={setReducedTransparency} label={tr('settings.reduceTransLabel')} />
              </span>
            </Row>
          </Section>

          <Section title={tr('settings.startup')}>
            <Row
              label={tr('settings.autostartLabel')}
              hint={autostart && autoConnectOnStart ? tr('settings.autostartOnAuto') : tr('settings.autostartOnOnly')}
            >
              <StyleSwitch checked={autostart} onChange={setAutostart} label={tr('settings.autostartLabel')} />
            </Row>
            <Row
              label={tr('settings.autoConnLabel')}
              hint={
                !autostart
                  ? tr('settings.autoConnNeedStart')
                  : lastConnectedLine
                    ? tr('settings.autoConnLast', { line: lastConnectedLine })
                    : tr('settings.autoConnNone')
              }
            >
              <StyleSwitch
                checked={autostart && autoConnectOnStart}
                disabled={!autostart}
                onChange={setAutoConnectOnStart}
                label={tr('settings.autoConnLabel')}
              />
            </Row>
          </Section>

          <HotkeysPanel />

          <BackupPanel />

          <Section title={tr('settings.about')}>
            <Row label={tr('settings.versionLabel')}>
              <span className="text-[length:var(--fs-body)]"><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} /></span>
            </Row>
            <UpdateSectionRows />
            <div className="border-t border-[var(--line)] pt-[var(--sp-2)] text-[length:var(--fs-caption)]">
              <div className="mb-[2px] text-[length:var(--fs-body)] font-medium">{tr('settings.faqTitle')}</div>
              <Accordion>
                <AccordionItem id="faq-connect">
                  <AccordionTrigger className="min-h-[30px] text-[length:var(--fs-body)]">{tr('settings.faq1Q')}</AccordionTrigger>
                  <AccordionContent className="pb-[var(--sp-2)] pl-4 leading-relaxed text-[var(--muted)]">
                    {tr('settings.faq1A')}
                  </AccordionContent>
                </AccordionItem>
                <AccordionItem id="faq-bypass">
                  <AccordionTrigger className="min-h-[30px] text-[length:var(--fs-body)]">{tr('settings.faq2Q')}</AccordionTrigger>
                  <AccordionContent className="pb-[var(--sp-2)] pl-4 leading-relaxed text-[var(--muted)]">
                    {tr('settings.faq2A')}
                  </AccordionContent>
                </AccordionItem>
                <AccordionItem id="faq-upload">
                  <AccordionTrigger className="min-h-[30px] text-[length:var(--fs-body)]">{tr('settings.faq3Q')}</AccordionTrigger>
                  <AccordionContent className="pb-[var(--sp-2)] pl-4 leading-relaxed text-[var(--muted)]">
                    {tr('settings.faq3A')}
                  </AccordionContent>
                </AccordionItem>
              </Accordion>
            </div>
          </Section>
        </>}

        {settingsSection === 'network' && <>
          <AiGuardSettings />
          <TrafficPanel />
          <SplitTunnelPanel />
          <Isp embedded />
          <DnsPanel />
          <Section title={tr('settings.subRefreshTitle')}>
            <Row label={tr('settings.subRefreshLabel')} hint={subRefresh === 'off' ? tr('settings.subRefreshOffHint') : tr('settings.subRefreshHint')}>
              <span data-testid="sub-refresh-interval" className="flex max-w-full flex-wrap justify-end">
                <SegmentedControl<SubRefreshInterval> label={tr('settings.subRefreshAria')} value={subRefresh} size="sm"
                  onChange={v => { if (v !== subRefresh) void setSettings({ subRefreshInterval: v }); }}
                  items={SUB_REFRESH_OPTIONS.map(v => ({ value: v, label: tr(SUB_REFRESH_LABEL[v]) }))} />
              </span>
            </Row>
          </Section>
          <AdvancedPanel>
            <div className="pb-[var(--sp-2)]">
              <div className="pb-[var(--sp-2)] text-[length:var(--fs-body)] font-medium">{tr('settings.probeTitle')}</div>
              <ProbeFallbackField />
            </div>
          </AdvancedPanel>
        </>}

        {settingsSection === 'advanced' && <>
          <ServicePanel />
          <Section title={tr('settings.subSecurityTitle')}>
            <Row label={tr('settings.allowHttpSubLabel')} hint={tr('settings.allowHttpSubHint')}>
              <span data-testid="allow-http-subscriptions">
                <StyleSwitch
                  checked={allowHttpSubscriptions}
                  onChange={v => { void setSettings({ allowHttpSubscriptions: v }); }}
                  label={tr('settings.allowHttpSubLabel')}
                />
              </span>
            </Row>
            {allowHttpSubscriptions && (
              <div
                role="note"
                data-testid="allow-http-subscriptions-risk"
                className="mt-[var(--sp-2)] rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--warn)_35%,transparent)] bg-[var(--warn-bg)] px-3 py-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--warn)]"
              >
                {tr('settings.allowHttpSubRisk')}
              </div>
            )}
          </Section>
          <Section title={tr('settings.logsTitle')} hint={tr('settings.logsHint')}>
            <Logs embedded />
          </Section>
          <Section title={tr('settings.diagTitle')}>
            <Row label={tr('settings.diagLabel')} hint={tr('settings.diagHint')}>
              <DiagExportButton />
            </Row>
          </Section>
          <Section title={tr('settings.privacyTitle')}>
            <div className="flex flex-col gap-[var(--sp-2)] py-[var(--sp-1)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
              <p><span className="font-medium text-[var(--text)]">{tr('settings.privacy1Head')}</span>{tr('settings.privacy1Body')}</p>
              <p><span className="font-medium text-[var(--text)]">{tr('settings.privacy2Head')}</span>{tr('settings.privacy2Body')}</p>
              <p><span className="font-medium text-[var(--text)]">{tr('settings.privacy3Head')}</span>{tr('settings.privacy3Body')}</p>
            </div>
          </Section>
          <Section title={tr('settings.resetTitle')} hint={tr('settings.resetHint')}>
            <Row label={tr('settings.resetConfigLabel')} hint={tr('settings.resetConfigHint')}>
              <HoldButton {...hb} doneLabel={tr('settings.resetConfigDone')} ariaLabel={tr('settings.resetConfigLabel')} holdHint={tr('settings.resetConfigHoldHint')}
                onHold={async () => { if (await resetConfig()) toast({ title: tr('settings.resetConfigToast'), description: tr('settings.resetConfigToastDesc'), tone: 'warn' }); }}>{tr('settings.resetConfigLabel')}</HoldButton>
            </Row>
            <Row label={tr('settings.clearDataLabel')} hint={<span className="text-[var(--bad)]">{tr('settings.clearDataHint')}</span>}>
              <HoldButton {...hb} doneLabel={tr('settings.clearDataDone')} ariaLabel={tr('settings.clearDataLabel')} holdHint={tr('settings.clearDataHoldHint')}
                onHold={async () => { if (await clearLocalData()) toast({ title: tr('settings.clearDataToast'), description: tr('settings.clearDataToastDesc'), tone: 'warn' }); }}>{tr('settings.clearDataBtn')}</HoldButton>
            </Row>
          </Section>
        </>}
        </div>
      </div>
    </div>
  );
}
