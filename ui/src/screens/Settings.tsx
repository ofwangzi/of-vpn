import { useState, type ReactNode } from 'react';
import { AiGuardSettings } from './AiGuard';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import HoldButton from '../components/rb/HoldButton/HoldButton';
import { relTime, useApp, type SettingsSection } from '../store';
import { SETTINGS_SECTIONS, type SettingsPanel, type SettingsRoute } from './settingsModel';
import { IAppearance, IData, IGear, IGlobe, IInfo, ILock, ISliders } from '../ui/icons';
import Cages from './Cages';
import type { LanguageMode, ThemeMode } from '../backend';
import { normalizeSubRefreshInterval, SUB_REFRESH_LABEL, SUB_REFRESH_OPTIONS, type SubRefreshInterval } from './subRefreshModel';
import { trBackendText, trCityLabel } from '../i18n';
import { SUN_CITY_PRESETS } from '../themeSchedule';
import { StyleSwitch } from '../ui/fluent';
import { DetailRow, Dialog, DialogRow, HelpList, Section, Row, SegmentedControl } from '../ui/kit';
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
    <GlassBtn variant="clear" size="sm" elevation="inset" data-testid="export-diagnostics"
      aria-label={tr(busy ? 'settings.diagExporting' : 'settings.diagLabel')} disabled={busy} onClick={() => void run()}>
      {tr(busy ? 'settings.diagExporting' : 'common.export')}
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
    const msg = conn === 'on' || conn === 'down' || conn === 'connecting'
      ? tr('settings.installConfirmLive', { ver })
      : tr('settings.installConfirmIdle', { ver });
    if (!(await askConfirm(msg, tr('settings.installAndRestart'), { title: tr('settings.installConfirmTitle') }))) return;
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
    if (status === 'ready') return tr('settings.updateReady', { ver: update?.latestVersion ?? '' });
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
              {installing ? tr('settings.installing') : tr('settings.installAndRestart')}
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
        <DetailRow title={tr('settings.viewNotes', { ver: update.latestVersion ?? '' })} testid="update-notes" width={620}>
          <ReleaseNotes notes={update.notes} locale={locale} />
        </DetailRow>
      )}
      <DetailRow title={tr('settings.feedbackLabel')} testid="help-feedback">
        <p className="row-hint mb-4">{tr('settings.feedbackHint')}</p>
        <div className="flex flex-wrap items-center justify-end gap-[var(--sp-2)]">
          <button type="button" data-testid="open-release" onClick={() => void openReleasePage()} className="btn">{tr('settings.releaseNotesBtn')}</button>
          <button type="button" data-testid="open-feedback" onClick={() => void openFeedbackIssue('bug', '')} className="btn">{tr('settings.feedbackBtn')}</button>
        </div>
      </DetailRow>
    </>
  );
}

function Entry({ panel, title, hint, value, children, width = 600 }: {
  panel: SettingsPanel; title: string; hint?: string; value?: string; children: ReactNode; width?: number;
}) {
  const { settings, openSettings } = useApp();
  return (
    <>
      <DialogRow title={title} hint={hint} value={value} testid={`settings-open-${panel}`} onOpen={() => openSettings(panel)} />
      {settings?.panel === panel && (
        <Dialog title={title} testid={`settings-panel-${panel}`} onClose={() => openSettings(settings.section)} width={width}>
          {children}
        </Dialog>
      )}
    </>
  );
}

function General() {
  const { tr, langMode, setLanguage, autostart, setAutostart, autoConnectOnStart, setAutoConnectOnStart, lastConnectedLine } = useApp();
  return (
    <>
      <Section>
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
        <Entry panel="hotkeys" title={tr('hotkeys.title')} hint={tr('settings.hotkeysHint')}>
          <HotkeysPanel />
        </Entry>
      </Section>
      <Section>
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
    </>
  );
}

function Appearance() {
  const {
    tr, t, locale, rCtrl, settings, themeMode, setThemeMode, themeSchedule, setThemeSchedule, autoSunTimes,
    uiStyle, setUiStyle, reducedTransparency, setReducedTransparency,
  } = useApp();
  const themeHint = themeMode === 'auto'
    ? (themeSchedule.mode === 'sun'
      ? tr('settings.themeHintSun', { sunrise: autoSunTimes.sunrise, sunset: autoSunTimes.sunset })
      : tr('settings.themeHintCustom', { start: themeSchedule.darkStart, end: themeSchedule.darkEnd }))
    : tr('settings.themeHintDefault');
  return (
    <Section>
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
      {(themeMode === 'auto' || settings?.panel === 'schedule') && (
        <Entry panel="schedule" title={tr('settings.autoModeLabel')} value={tr(themeSchedule.mode === 'sun' ? 'settings.autoModeSun' : 'settings.autoModeCustom')} width={520}>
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
        </Entry>
      )}
      <Row label={tr('settings.reduceTransLabel')} hint={tr('settings.reduceTransHint')}>
        <span data-testid="reduce-transparency">
          <StyleSwitch checked={reducedTransparency} onChange={setReducedTransparency} label={tr('settings.reduceTransLabel')} />
        </span>
      </Row>
    </Section>
  );
}

function Network() {
  const { tr, aiGuardConfig, isp, traffic } = useApp();
  const state = (on: boolean) => tr(on ? 'common.enabled' : 'common.disabled');
  return (
    <>
      <TrafficPanel />
      <Section>
        <Entry panel="aiGuard" title={tr('aiGuard.title')} value={state(aiGuardConfig.enabled)}>
          <AiGuardSettings />
        </Entry>
        <Entry panel="isp" title={tr('isp.title')} value={state(isp)} width={680}>
          <Isp embedded />
        </Entry>
        <Entry panel="split" title={tr('traffic.splitTitle')} value={traffic.splitTunnel?.interface}>
          <SplitTunnelPanel />
        </Entry>
        <Entry panel="dns" title={tr('dns.title')}>
          <DnsPanel />
        </Entry>
        <Entry panel="bandwidth" title={tr('adv.title')}>
          <AdvancedPanel>
            <div className="pb-[var(--sp-2)]">
              <div className="pb-[var(--sp-2)] text-[length:var(--fs-body)] font-medium">{tr('settings.probeTitle')}</div>
              <ProbeFallbackField />
            </div>
          </AdvancedPanel>
        </Entry>
      </Section>
    </>
  );
}

function DataSettings() {
  const { tr, raw, setSettings, profiles, activeProfile } = useApp();
  const subRefresh = normalizeSubRefreshInterval(raw?.settings.subRefreshInterval);
  return (
    <>
      <Section>
        <Entry panel="profiles" title={tr('profiles.title')} hint={tr('settings.profilesHint')}
          value={profiles.find(p => p.id === activeProfile)?.name} width={680}>
          <ProfilesPanel />
        </Entry>
        <Entry panel="backup" title={tr('settings.backupTitle')} hint={tr('backup.exportDesc')}>
          <BackupPanel />
        </Entry>
      </Section>
      <Section>
        <Row label={tr('settings.subRefreshLabel')} hint={subRefresh === 'off' ? tr('settings.subRefreshOffHint') : tr('settings.subRefreshHint')}>
          <span data-testid="sub-refresh-interval" className="flex max-w-full flex-wrap justify-end">
            <SegmentedControl<SubRefreshInterval> label={tr('settings.subRefreshAria')} value={subRefresh} size="sm"
              onChange={v => { if (v !== subRefresh) void setSettings({ subRefreshInterval: v }); }}
              items={SUB_REFRESH_OPTIONS.map(v => ({ value: v, label: tr(SUB_REFRESH_LABEL[v]) }))} />
          </span>
        </Row>
      </Section>
    </>
  );
}

function ResetActions() {
  const { tr, win11, rCtrl, t, resetConfig, clearLocalData, toast } = useApp();
  const hb = {
    holdTime: 1400, releaseTime: 180, pressScale: 0.98, wave: false, glow: false, size: 'sm' as const,
    radius: win11 ? rCtrl : 9999,
    fillDirection: 'right' as const, resetAfter: 1200,
    backgroundColor: t.bg,
    className: '',
    fillColor: t.bad, textColor: t.text, fillTextColor: t.bg,
  };
  return (
    <Section hint={tr('settings.resetHint')}>
      <Row label={tr('settings.resetConfigLabel')} hint={tr('settings.resetConfigHint')}>
        <HoldButton {...hb} doneLabel={tr('settings.resetConfigDone')} ariaLabel={tr('settings.resetConfigLabel')} holdHint={tr('settings.resetConfigHoldHint')}
          onHold={async () => { if (await resetConfig()) toast({ title: tr('settings.resetConfigToast'), description: tr('settings.resetConfigToastDesc'), tone: 'warn' }); }}>{tr('settings.resetConfigLabel')}</HoldButton>
      </Row>
      <Row label={tr('settings.clearDataLabel')} hint={<span className="text-[var(--bad)]">{tr('settings.clearDataHint')}</span>}>
        <HoldButton {...hb} doneLabel={tr('settings.clearDataDone')} ariaLabel={tr('settings.clearDataLabel')} holdHint={tr('settings.clearDataHoldHint')}
          onHold={async () => { if (await clearLocalData()) toast({ title: tr('settings.clearDataToast'), description: tr('settings.clearDataToastDesc'), tone: 'warn' }); }}>{tr('settings.clearDataBtn')}</HoldButton>
      </Row>
    </Section>
  );
}

function Advanced() {
  const { tr, raw, setSettings } = useApp();
  const allowHttpSubscriptions = raw?.settings.allowHttpSubscriptions === true;
  return (
    <>
      <ServicePanel />
      <Section>
        <Entry panel="logs" title={tr('settings.logsTitle')} width={780}>
          <p className="row-hint mb-2">{tr('settings.logsHint')}</p>
          <Logs embedded />
        </Entry>
        <Row label={tr('settings.diagTitle')} hint={tr('settings.diagHint')}>
          <DiagExportButton />
        </Row>
      </Section>
      <Section>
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
        <Entry panel="reset" title={tr('settings.resetTitle')}>
          <ResetActions />
        </Entry>
      </Section>
    </>
  );
}

function About() {
  const { tr, appVersion, coreVersion, service } = useApp();
  return (
    <>
      <Section>
        <Row label={tr('settings.versionLabel')}>
          <span className="text-[length:var(--fs-body)]"><VersionStatus appVersion={appVersion} coreVersion={coreVersion} service={service} /></span>
        </Row>
        <UpdateSectionRows />
      </Section>
      <Section>
        <Entry panel="faq" title={tr('settings.faqTitle')}>
          <HelpList items={[
            [tr('settings.faq1Q'), tr('settings.faq1A')],
            [tr('settings.faq2Q'), tr('settings.faq2A')],
            [tr('settings.faq3Q'), tr('settings.faq3A')],
          ]} />
        </Entry>
        <Entry panel="privacy" title={tr('settings.privacyTitle')}>
          <div className="flex flex-col gap-[var(--sp-2)] py-[var(--sp-1)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
            <p><span className="font-medium text-[var(--text)]">{tr('settings.privacy1Head')}</span>{tr('settings.privacy1Body')}</p>
            <p><span className="font-medium text-[var(--text)]">{tr('settings.privacy2Head')}</span>{tr('settings.privacy2Body')}</p>
            <p><span className="font-medium text-[var(--text)]">{tr('settings.privacy3Head')}</span>{tr('settings.privacy3Body')}</p>
          </div>
        </Entry>
      </Section>
    </>
  );
}

const sections = {
  general: { icon: IGear, content: General },
  appearance: { icon: IAppearance, content: Appearance },
  network: { icon: IGlobe, content: Network },
  cages: { icon: ILock, content: Cages },
  data: { icon: IData, content: DataSettings },
  advanced: { icon: ISliders, content: Advanced },
  about: { icon: IInfo, content: About },
} satisfies Record<SettingsSection, { icon: () => ReactNode; content: () => ReactNode }>;

export default function Settings({ route }: { route: SettingsRoute }) {
  const { tr, openSettings, update } = useApp();
  const current = route.section;
  const Content = sections[current].content;
  return (
    <div className="settings-layout">
      <nav aria-label={tr('settings.tabsLabel')} data-testid="settings-master-nav" className="settings-nav scroll-thin">
        {(Object.keys(SETTINGS_SECTIONS) as SettingsSection[]).map(id => {
          const Icon = sections[id].icon;
          const label = tr(SETTINGS_SECTIONS[id]);
          return (
            <button key={id} type="button" data-testid={`settings-category-${id}`} title={label} aria-label={label}
              aria-current={current === id ? 'page' : undefined} onClick={() => openSettings(id)}>
              <Icon />
              <span>{label}</span>
              {id === 'about' && update?.hasBadge && (
                <i aria-label={tr('nav.updateAvailable')} className="size-1.5 shrink-0 rounded-full bg-[var(--bad)]" />
              )}
            </button>
          );
        })}
      </nav>
      <section aria-labelledby="settings-heading" className="settings-detail">
        <h3 id="settings-heading" className="section-title">{tr(SETTINGS_SECTIONS[current])}</h3>
        <div key={current} className="settings-scroll scroll-thin" data-testid="settings-content">
          <Content />
        </div>
      </section>
    </div>
  );
}
