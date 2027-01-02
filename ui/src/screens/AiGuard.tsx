import { useEffect, useId, useState } from 'react';
import { IS_MOCK, type AiGuardConfig, type AiLineCandidate, type AiServiceId } from '../backend';
import { useApp } from '../store';
import { Check, DetailRow, Dialog, LinkButton, Row, Section, Tag } from '../ui/kit';
import { DetailPage } from '../ui/DetailPage';
import { StyleSwitch } from '../ui/fluent';
import { IWarn } from '../ui/icons';
import { trBackendText } from '../i18n';
import {
  AI_SERVICES,
  buildLocaleActionToast,
  formatEnabledServices,
  formatLineType,
  formatLocaleCurrentSummary,
  formatLocaleTargetSummary,
  formatPinnedOrCandidateName,
  formatProtectedHomeLine,
  formatUptime24h,
  isLocaleAlignDisabled,
  needsLinePickerOnEnable,
  pickDefaultCandidateId,
  pinnedLineLabel,
  shouldDedupeHomeConflictBanner,
  shouldKeepHomeLinePickerOpen,
  shouldShowLocaleRestoreWhenDisabled,
  withServiceToggled,
} from './aiGuardModel';

const mockAiQuery = IS_MOCK ? new URLSearchParams(location.search).get('ai') : null;

interface LinePickerProps {
  page?: boolean;
  mode: 'enable' | 'change';
  candidates: AiLineCandidate[];
  loading: boolean;
  currentPinnedId: string | null;
  busy: boolean;
  onClose: () => void;
  onConfirm: (nodeId: string) => Promise<void>;
  onAddLine: () => void;
}

function AiGuardLinePicker({
  page = false,
  mode,
  candidates,
  loading,
  currentPinnedId,
  busy,
  onClose,
  onConfirm,
  onAddLine,
}: LinePickerProps) {
  const { locale, tr } = useApp();
  const groupName = useId();
  const [selected, setSelected] = useState<string | null>(() => pickDefaultCandidateId(candidates, currentPinnedId));

  if (selected === null ? candidates.length > 0 : !candidates.some(c => c.id === selected)) {
    setSelected(pickDefaultCandidateId(candidates, currentPinnedId));
  }

  const topCandidate = candidates[0] ?? null;
  const description = topCandidate?.insufficientData
    ? tr('aiGuard.pickerDescInsufficient')
    : tr('aiGuard.pickerDesc');
  const confirmLabel = mode === 'enable' ? tr('aiGuard.pickerConfirmEnable') : tr('aiGuard.pickerConfirmChange');

  const close = () => { if (!busy) onClose(); };
  const frame = {
    title: tr('aiGuard.pickerTitle'),
    description: candidates.length > 0 ? description : undefined,
    testid: 'ai-guard-picker',
    footer: candidates.length === 0 && !loading ? (
      <>
        <button type="button" className="btn" onClick={onClose}>{tr('common.cancel')}</button>
        <button type="button" className="btn-accent" onClick={onAddLine}>{tr('aiGuard.pickerAddLine')}</button>
      </>
    ) : (
      <>
        <button type="button" className="btn" disabled={busy} onClick={onClose}>{tr('common.cancel')}</button>
        <button
          type="button"
          className="btn-accent disabled:opacity-50"
          disabled={busy || loading || !selected}
          onClick={() => { if (selected) void onConfirm(selected); }}
        >
          {busy ? tr('common.saving') : confirmLabel}
        </button>
      </>
    ),
  };
  const content = (
    <>
      {loading && candidates.length === 0 ? (
        <p className="py-4 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('common.loading')}</p>
      ) : candidates.length === 0 ? (
        <div className="py-3 text-center">
          <div className="text-[length:var(--fs-callout)] font-semibold">{tr('aiGuard.pickerEmptyTitle')}</div>
          <p className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('aiGuard.pickerEmptyText')}</p>
        </div>
      ) : (
        <>
          <div role="radiogroup" aria-label={tr('aiGuard.pickerGroupAria')} className="bounded-list scroll-thin flex max-h-[min(42vh,360px)] flex-col gap-1">
            {candidates.map(c => {
              const rate = formatUptime24h(c.uptime24hPct, c.insufficientData);
              const lineTypeLabel = formatLineType(c.lineType, locale);
              return (
                <label
                  key={c.id}
                  data-selected={selected === c.id || undefined}
                  className="list-row w-full shrink-0 gap-3 py-2"
                >
                  <input
                    type="radio"
                    name={groupName}
                    disabled={busy || loading}
                    checked={selected === c.id}
                    onChange={() => setSelected(c.id)}
                    className="size-4 shrink-0 accent-[var(--accent)]"
                  />
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-1.5 text-[length:var(--fs-callout)] font-semibold">
                      <span className="truncate">{formatPinnedOrCandidateName(c.name, locale)}</span>
                      <Tag>{lineTypeLabel}</Tag>
                    </span>
                    {c.recommended && (
                      <span className="block text-[length:var(--fs-footnote)] text-[var(--muted)]">
                        {c.insufficientData ? (
                          tr('aiGuard.pickerRecCurrent')
                        ) : (
                          <>
                            <span className="sm:hidden">{tr('aiGuard.pickerRecShort')}</span>
                            <span className="hidden sm:inline">{tr('aiGuard.pickerRec24h')}</span>
                          </>
                        )}
                      </span>
                    )}
                  </span>
                  <span className="shrink-0 pl-2 text-right text-[length:var(--fs-caption)] tnum">
                    {rate ? (
                      <>
                        {rate}
                        <span className="block text-[length:var(--fs-footnote)] text-[var(--muted)]">
                          {tr('aiGuard.pickerUptimeLabel')}
                        </span>
                      </>
                    ) : (
                      <>
                        {c.currentLatencyMs != null ? `${c.currentLatencyMs} ms` : tr('common.none')}
                        <span className="block text-[length:var(--fs-footnote)] text-[var(--muted)]">
                          <span className="sm:hidden">{tr('aiGuard.pickerInsufficientShort')}</span>
                          <span className="hidden sm:inline">{tr('aiGuard.pickerInsufficient')}</span>
                        </span>
                      </>
                    )}
                  </span>
                </label>
              );
            })}
          </div>
          <p className="mt-3 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
            {tr('aiGuard.pickerNote')}
          </p>
        </>
      )}
    </>
  );
  return page
    ? <DetailPage {...frame} onBack={close}>{content}</DetailPage>
    : <Dialog {...frame} onClose={close} width={460}>{content}</Dialog>;
}

export function AiGuardSettings() {
  const {
    aiGuardStatus,
    aiGuardConfig,
    aiGuardCandidates,
    aiGuardLocale,
    loadAiGuardCandidates,
    loadAiGuardLocalePreview,
    setAiGuardConfig,
    alignAiGuardLocale,
    restoreAiGuardLocale,
    askConfirm,
    view,
    addOpen,
    setAddOpen,
    closeSettings,
    openNodes,
    toast,
    locale,
    tr,
  } = useApp();

  const [pickerMode, setPickerMode] = useState<'enable' | 'change' | null>(() => (mockAiQuery === 'pick' ? 'enable' : null));
  const [candidatesLoading, setCandidatesLoading] = useState(false);
  const [disableDialogOpen, setDisableDialogOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [localeBusy, setLocaleBusy] = useState<'align' | 'restore' | null>(null);

  useEffect(() => {
    void loadAiGuardCandidates();
    void loadAiGuardLocalePreview();
  }, [loadAiGuardCandidates, loadAiGuardLocalePreview, aiGuardConfig.pinned_node_id, aiGuardConfig.enabled]);

  const openPicker = async (mode: 'enable' | 'change') => {
    setPickerMode(mode);
    setCandidatesLoading(true);
    try {
      await loadAiGuardCandidates();
    } finally {
      setCandidatesLoading(false);
    }
  };

  const applyConfig = async (next: AiGuardConfig) => {
    if (busy) return false;
    setBusy(true);
    try {
      const res = await setAiGuardConfig(next);
      return Boolean(res);
    } finally {
      setBusy(false);
    }
  };

  const onMasterToggle = async (nextEnabled: boolean) => {
    if (busy) return;
    if (nextEnabled) {
      if (needsLinePickerOnEnable(aiGuardConfig)) {
        await openPicker('enable');
        return;
      }
      await applyConfig({ ...aiGuardConfig, enabled: true });
      return;
    }
    void loadAiGuardLocalePreview();
    setDisableDialogOpen(true);
  };

  const onConfirmDisable = async (restoreFirst: boolean) => {
    if (busy) return;
    setBusy(true);
    try {
      if (restoreFirst) {
        const restored = await restoreAiGuardLocale();
        if (!restored) return;
        toast(buildLocaleActionToast('restore', restored, locale));
      }
      const res = await setAiGuardConfig({ ...aiGuardConfig, enabled: false });
      if (res) setDisableDialogOpen(false);
    } finally {
      setBusy(false);
    }
  };

  const onConfirmLine = async (nodeId: string) => {
    const ok = await applyConfig({
      ...aiGuardConfig,
      enabled: true,
      pinned_node_id: nodeId,
    });
    if (ok) setPickerMode(null);
  };

  const onToggleTelemetry = (checked: boolean) => {
    void applyConfig({ ...aiGuardConfig, block_telemetry: checked });
  };

  const onToggleService = async (id: AiServiceId, nextVal: boolean) => {
    if (busy) return;
    const meta = AI_SERVICES.find(s => s.id === id);
    if (!meta || !meta.availableInV1) return;
    if (!nextVal) {
      const ok = await askConfirm(
        tr('aiGuard.disableServiceMsg', { service: meta.name }),
        tr('aiGuard.disableServiceConfirm'),
        { title: tr('aiGuard.disableServiceTitle', { service: meta.name }) },
      );
      if (!ok) return;
    }
    await applyConfig(withServiceToggled(aiGuardConfig, id, nextVal));
  };

  const onAlignLocale = async () => {
    if (localeBusy) return;
    setLocaleBusy('align');
    try {
      const res = await alignAiGuardLocale();
      if (res) {
        toast(buildLocaleActionToast('align', res, locale));
      }
    } finally {
      setLocaleBusy(null);
    }
  };

  const onRestoreLocale = async () => {
    if (localeBusy) return;
    setLocaleBusy('restore');
    try {
      const res = await restoreAiGuardLocale();
      if (res) {
        toast(buildLocaleActionToast('restore', res, locale));
      }
    } finally {
      setLocaleBusy(null);
    }
  };

  const enabled = aiGuardConfig.enabled;
  const pinnedCandidate = aiGuardCandidates.find(c => c.id === aiGuardConfig.pinned_node_id) ?? null;
  const pinnedName = pinnedCandidate ? formatPinnedOrCandidateName(pinnedCandidate.name, locale) : pinnedLineLabel(aiGuardStatus, locale);
  const pinnedType = formatLineType(pinnedCandidate?.lineType ?? aiGuardStatus.pinned_line_type, locale);
  const pinnedRate = formatUptime24h(pinnedCandidate?.uptime24hPct, pinnedCandidate?.insufficientData);
  const alignDisabled = isLocaleAlignDisabled(aiGuardLocale, localeBusy !== null);
  const restoreDisabled = !aiGuardLocale?.canRestore || localeBusy !== null;

  return (
    <div data-testid="ai-guard-settings">
      <Section>
        <Row label={tr('aiGuard.enableLabel')} hint={tr('aiGuard.enableHint')}>
          <StyleSwitch
            checked={enabled}
            disabled={busy}
            label={tr('aiGuard.enableLabel')}
            onChange={v => { void onMasterToggle(v); }}
          />
        </Row>
        {enabled && (
          <>
            <Row
              label={tr('aiGuard.pinnedLine')}
              hint={
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <span>{pinnedName}</span>
                  <Tag>{pinnedType}</Tag>
                  {pinnedRate && <span className="tnum">{tr('aiGuard.rate24hInline', { rate: pinnedRate })}</span>}
                  <span>{tr('aiGuard.ipv4Only')}</span>
                </span>
              }
            >
              <LinkButton onClick={() => { void openPicker('change'); }}>{tr('aiGuard.changeLine')}</LinkButton>
            </Row>
            <Row
              label={
                <Check
                  label={tr('aiGuard.blockTelemetry')}
                  checked={aiGuardConfig.block_telemetry}
                  onChange={onToggleTelemetry}
                />
              }
              hint={tr('aiGuard.blockTelemetryHint')}
            />
            <DetailRow title={tr('aiGuard.protectedServices')} testid="ai-guard-services">
              <div className="grid grid-cols-1 gap-x-5 sm:grid-cols-2">
                {AI_SERVICES.map(svc => {
                  const on = svc.availableInV1 && !!aiGuardConfig.services?.[svc.id];
                  return (
                    <div key={svc.id} className="flex min-h-[40px] items-center justify-between gap-2 py-1">
                      <span className="inline-flex items-center gap-2 text-[length:var(--fs-body)]">
                        {svc.name}
                        {!svc.availableInV1 && <Tag>{tr('aiGuard.comingSoon')}</Tag>}
                      </span>
                      <StyleSwitch
                        checked={on}
                        disabled={!svc.availableInV1 || busy}
                        label={svc.name}
                        onChange={v => { void onToggleService(svc.id, v); }}
                      />
                    </div>
                  );
                })}
              </div>
            </DetailRow>
            <DetailRow title={tr('aiGuard.localeTitle')} testid="ai-guard-locale">
              {aiGuardLocale && (
                <div className="row-hint flex flex-col gap-0.5">
                  <span>{formatLocaleCurrentSummary(aiGuardLocale, locale)}</span>
                  <span>{formatLocaleTargetSummary(aiGuardLocale, locale)}</span>
                </div>
              )}
              <div className="row-hint mt-0.5">{tr('aiGuard.localeHint')}</div>
              {aiGuardLocale && aiGuardLocale.warnings.length > 0 && (
                <div className="mt-2 flex flex-col gap-1 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--warn)_35%,transparent)] bg-[var(--warn-bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--warn)]">
                  {aiGuardLocale.warnings.map((w, idx) => (
                    <div key={idx}>{trBackendText(w, locale)}</div>
                  ))}
                </div>
              )}
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-testid="ai-guard-align-locale"
                  className={alignDisabled ? 'btn disabled:opacity-50' : 'btn-accent'}
                  disabled={alignDisabled}
                  onClick={() => { void onAlignLocale(); }}
                >
                  {localeBusy === 'align' ? tr('aiGuard.aligningLocaleBtn') : tr('aiGuard.alignLocaleBtn')}
                </button>
                <button
                  type="button"
                  data-testid="ai-guard-restore-locale"
                  className="btn disabled:opacity-50"
                  disabled={restoreDisabled}
                  onClick={() => { void onRestoreLocale(); }}
                >
                  {localeBusy === 'restore' ? tr('aiGuard.restoringLocaleBtn') : tr('aiGuard.restoreLocaleBtn')}
                </button>
              </div>
            </DetailRow>
            <p className="mt-3 text-[length:var(--fs-footnote)] leading-relaxed text-[var(--muted)]">
              {tr('aiGuard.footnote')}
            </p>
          </>
        )}
        {shouldShowLocaleRestoreWhenDisabled(enabled, aiGuardLocale) && aiGuardLocale && (
          <div className="border-t border-[var(--line)] pt-3" data-testid="ai-guard-disabled-locale-restore">
            <div className="row-label">{tr('aiGuard.localeTitle')}</div>
            <div className="row-hint flex flex-col gap-0.5">
              <span>{formatLocaleCurrentSummary(aiGuardLocale, locale)}</span>
              <span>
                {aiGuardLocale.alignedRegion
                  ? tr('aiGuard.localeAlignedShort', { region: trBackendText(aiGuardLocale.alignedRegion, locale) })
                  : tr('aiGuard.localeAlignedUnknownRegion')}
              </span>
            </div>
            {aiGuardLocale.warnings.length > 0 && (
              <div className="mt-2 flex flex-col gap-1 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--warn)_35%,transparent)] bg-[var(--warn-bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--warn)]">
                {aiGuardLocale.warnings.map((w, idx) => (
                  <div key={idx}>{trBackendText(w, locale)}</div>
                ))}
              </div>
            )}
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button
                type="button"
                data-testid="ai-guard-restore-locale"
                className="btn disabled:opacity-50"
                disabled={restoreDisabled}
                onClick={() => { void onRestoreLocale(); }}
              >
                {localeBusy === 'restore' ? tr('aiGuard.restoringLocaleBtn') : tr('aiGuard.restoreLocaleBtn')}
              </button>
            </div>
          </div>
        )}
      </Section>

      {pickerMode && (
        <AiGuardLinePicker
          mode={pickerMode}
          candidates={aiGuardCandidates}
          loading={candidatesLoading}
          currentPinnedId={aiGuardConfig.pinned_node_id}
          busy={busy}
          onClose={() => setPickerMode(null)}
          onConfirm={onConfirmLine}
          onAddLine={() => {
            setPickerMode(null);
            // The import page owns the live draft. Navigating away would unmount it.
            if (addOpen !== null || view === 'onboard') {
              closeSettings();
              setAddOpen(current => current ?? '');
            } else {
              openNodes('sources');
            }
          }}
        />
      )}

      {disableDialogOpen && (
        <Dialog
          title={tr('aiGuard.disableTitle')}
          onClose={() => { if (!busy) setDisableDialogOpen(false); }}
          role="alertdialog"
          testid="ai-guard-disable-confirm"
          width={420}
          footer={
            <>
              <button type="button" className="btn" disabled={busy} onClick={() => setDisableDialogOpen(false)}>
                {tr('common.cancel')}
              </button>
              {aiGuardLocale?.aligned && (
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => { void onConfirmDisable(true); }}
                >
                  {tr('aiGuard.restoreAndDisable')}
                </button>
              )}
              <button
                type="button"
                className="btn-accent"
                disabled={busy}
                onClick={() => { void onConfirmDisable(false); }}
              >
                {tr('aiGuard.disableConfirm')}
              </button>
            </>
          }
        >
          <p className="text-[length:var(--fs-body)] leading-relaxed text-[var(--text)]">
            {tr('aiGuard.disableMsg')}
          </p>
          {aiGuardLocale?.aligned && (
            <p className="mt-2 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
              {tr('aiGuard.disableAlignedNote')}
            </p>
          )}
        </Dialog>
      )}
    </div>
  );
}

export function AiGuardHome({ compact = false }: { compact?: boolean }) {
  const {
    conflict,
    aiGuardStatus,
    aiGuardConfig,
    aiGuardCandidates,
    loadAiGuardCandidates,
    setAiGuardConfig,
    retryAiGuard,
    confirmAiGuardIp,
    openSettings,
    addOpen,
    setAddOpen,
    locale,
    tr,
  } = useApp();

  const [retrying, setRetrying] = useState(false);
  const [confirmingIp, setConfirmingIp] = useState(false);
  const [picking, setPicking] = useState(false);
  const [candidatesLoading, setCandidatesLoading] = useState(false);
  const [pickerBusy, setPickerBusy] = useState(false);

  // Returning from an import refreshes the empty picker without selecting or saving a line.
  useEffect(() => {
    if (!picking || addOpen !== null) return;
    let active = true;
    void loadAiGuardCandidates().finally(() => { if (active) setCandidatesLoading(false); });
    return () => { active = false; };
  }, [picking, addOpen, loadAiGuardCandidates]);

  // Close before rendering a recovered state so a later fault cannot reopen the picker.
  if (picking && !shouldKeepHomeLinePickerOpen(aiGuardStatus.state)) {
    setPicking(false);
  }

  if (aiGuardStatus.state === 'off') return null;

  const openChangePicker = () => {
    setCandidatesLoading(true);
    setPicking(true);
  };

  const onConfirmLine = async (nodeId: string) => {
    if (pickerBusy) return;
    setPickerBusy(true);
    try {
      const res = await setAiGuardConfig({ ...aiGuardConfig, enabled: true, pinned_node_id: nodeId });
      if (res) setPicking(false);
    } finally {
      setPickerBusy(false);
    }
  };

  const onRetry = async () => {
    if (retrying) return;
    setRetrying(true);
    try {
      await retryAiGuard();
    } finally {
      setRetrying(false);
    }
  };

  const onConfirmIp = async () => {
    if (confirmingIp) return;
    setConfirmingIp(true);
    try {
      await confirmAiGuardIp();
    } finally {
      setConfirmingIp(false);
    }
  };

  const lineName = pinnedLineLabel(aiGuardStatus, locale);
  const lineTypeLabel = formatLineType(aiGuardStatus.pinned_line_type, locale);
  const servicesLabel = formatEnabledServices(aiGuardStatus.enabled_services, locale);

  const pickerPage = picking ? (
    <AiGuardLinePicker page
      mode="change"
      candidates={aiGuardCandidates}
      loading={candidatesLoading}
      currentPinnedId={aiGuardConfig.pinned_node_id}
      busy={pickerBusy}
      onClose={() => setPicking(false)}
      onConfirm={onConfirmLine}
      onAddLine={() => setAddOpen('')}
    />
  ) : null;

  if (aiGuardStatus.state === 'checking') {
    return (
      <div
        data-testid="ai-guard-home"
        className={
          'flex shrink-0 items-center gap-2 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--info)_28%,transparent)] bg-[var(--info-bg)] text-[length:var(--fs-caption)] text-[var(--text)] ' +
          (compact ? 'px-2.5 py-1.5' : 'px-3 py-2')
        }
      >
        <span aria-hidden="true" className="size-[6px] shrink-0 animate-pulse rounded-full bg-[var(--info)]" />
        <span className="min-w-0 flex-1 truncate font-medium">{tr('aiGuard.home.checking')}</span>
        <LinkButton onClick={() => openSettings('aiGuard')}>{tr('aiGuard.home.settings')}</LinkButton>
      </div>
    );
  }

  if (aiGuardStatus.state === 'line_dropped') {
    return (
      <>
        <div
          data-testid="ai-guard-home"
          role="alert"
          className={
            'flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ' +
            (compact ? 'flex-wrap px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-body)]')
          }
        >
          <span className="mt-[1px] shrink-0"><IWarn /></span>
          <div className="min-w-0 flex-1 leading-snug">
            <div className="font-semibold">{tr('aiGuard.home.droppedTitle')}</div>
            <p className="mt-[4px] text-[length:var(--fs-caption)] text-[var(--text)]">
              {tr('aiGuard.home.droppedDesc', { line: lineName })}
            </p>
          </div>
          <div className={'flex shrink-0 gap-[8px] ' + (compact ? 'w-full justify-end' : 'flex-wrap')}>
            <button type="button" className="btn btn-sm disabled:opacity-50" disabled={retrying} onClick={() => { void onRetry(); }}>
              {retrying ? tr('aiGuard.home.retryingBtn') : tr('aiGuard.home.retryBtn')}
            </button>
            <button type="button" className="btn btn-sm" onClick={openChangePicker}>
              {tr('aiGuard.home.changeBtn')}
            </button>
          </div>
        </div>
        {pickerPage}
      </>
    );
  }

  if (aiGuardStatus.state === 'ip_changed') {
    const prevIp = aiGuardStatus.pinned_egress_ip ?? tr('groups.ipUnknown');
    const observedIp = aiGuardStatus.observed_egress_ip ?? tr('groups.ipUnknown');
    return (
      <>
        <div
          data-testid="ai-guard-home"
          role="alert"
          className={
            'flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--warn)_40%,transparent)] bg-[var(--warn-bg)] text-[var(--warn)] ' +
            (compact ? 'flex-wrap px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-body)]')
          }
        >
          <span className="mt-[1px] shrink-0"><IWarn /></span>
          <div className="min-w-0 flex-1 leading-snug">
            <div className="font-semibold">{tr('aiGuard.home.ipChangedTitle')}</div>
            <p className="mt-[4px] tnum text-[length:var(--fs-caption)] text-[var(--text)]">
              {tr('aiGuard.home.ipChangedDesc', { prev: prevIp, observed: observedIp })}
            </p>
          </div>
          <div className={'flex shrink-0 gap-[8px] ' + (compact ? 'w-full justify-end' : 'flex-wrap')}>
            <button type="button" className="btn-accent btn-sm disabled:opacity-50" disabled={confirmingIp} onClick={() => { void onConfirmIp(); }}>
              {confirmingIp ? tr('aiGuard.home.confirmingIpBtn') : tr('aiGuard.home.confirmIpBtn')}
            </button>
            <button type="button" className="btn btn-sm" onClick={openChangePicker}>
              {tr('aiGuard.home.changeBtn')}
            </button>
          </div>
        </div>
        {pickerPage}
      </>
    );
  }

  if (aiGuardStatus.state === 'disconnected_blocked') {
    return (
      <div
        data-testid="ai-guard-home"
        className={
          'flex shrink-0 items-center gap-2 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--info)_28%,transparent)] bg-[var(--info-bg)] text-[length:var(--fs-caption)] text-[var(--text)] ' +
          (compact ? 'px-2.5 py-1.5' : 'px-3 py-2')
        }
      >
        <span aria-hidden="true" className="size-[6px] shrink-0 rounded-full bg-[var(--muted)]" />
        <span className="min-w-0 flex-1 truncate font-medium">{tr('aiGuard.home.disconnectedBlocked')}</span>
        <LinkButton onClick={() => openSettings('aiGuard')}>{tr('aiGuard.home.settings')}</LinkButton>
      </div>
    );
  }

  if (aiGuardStatus.state === 'conflict_blocked') {
    if (shouldDedupeHomeConflictBanner(aiGuardStatus, Boolean(conflict))) {
      return (
        <div
          data-testid="ai-guard-home"
          className={
            'flex shrink-0 items-center gap-2 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--bad)_28%,transparent)] bg-[var(--bad-bg)] text-[length:var(--fs-caption)] text-[var(--text)] ' +
            (compact ? 'px-2.5 py-1.5' : 'px-3 py-2')
          }
        >
          <span aria-hidden="true" className="size-[6px] shrink-0 rounded-full bg-[var(--bad)]" />
          <span className="min-w-0 flex-1 truncate font-medium">{tr('aiGuard.home.conflictBlockedShort')}</span>
          <LinkButton onClick={() => openSettings('aiGuard')}>{tr('aiGuard.home.settings')}</LinkButton>
        </div>
      );
    }
    const rawDetail = aiGuardStatus.corp_vpn_conflict || aiGuardStatus.reason;
    const detail = rawDetail ? trBackendText(rawDetail, locale) : tr('aiGuard.home.conflictDefault');
    return (
      <div
        data-testid="ai-guard-home"
        role="alert"
        className={
          'flex shrink-0 items-start gap-2.5 rounded-[var(--r-card)] border border-[color-mix(in_srgb,var(--bad)_35%,transparent)] bg-[var(--bad-bg)] text-[var(--bad)] ' +
          (compact ? 'flex-wrap px-3 py-2 text-[length:var(--fs-caption)]' : 'px-4 py-3 text-[length:var(--fs-body)]')
        }
      >
        <span className="mt-[1px] shrink-0"><IWarn /></span>
        <div className="min-w-0 flex-1 leading-snug">
          <div className="font-semibold">{tr('aiGuard.home.conflictTitle')}</div>
          <p className="mt-[4px] text-[length:var(--fs-caption)] text-[var(--text)]">{detail}</p>
        </div>
        <LinkButton onClick={() => openSettings('aiGuard')}>{tr('aiGuard.home.settings')}</LinkButton>
      </div>
    );
  }

  // state === 'protected'
  return (
    <div data-testid="ai-guard-home" className="flex shrink-0 flex-col gap-2">
      <div
        className={
          'flex shrink-0 items-start gap-2 rounded-[var(--r-ctrl)] border border-[color-mix(in_srgb,var(--info)_28%,transparent)] bg-[var(--info-bg)] text-[length:var(--fs-caption)] text-[var(--text)] ' +
          (compact ? 'px-2.5 py-1.5' : 'px-3 py-2')
        }
      >
        <span aria-hidden="true" className="mt-[5px] size-[6px] shrink-0 rounded-full" style={{ background: 'var(--ok)' }} />
        <div className="min-w-0 flex-1 leading-snug">
          {compact ? (
            <>
              <div className="font-medium">{tr('aiGuard.home.protectedTitle')}</div>
              <div className="truncate text-[var(--muted)]">{formatProtectedHomeLine(aiGuardStatus, true, locale)}</div>
            </>
          ) : (
            <>
              <span className="font-medium">{tr('aiGuard.home.protectedTitle')}</span>
              <span className="text-[var(--muted)]">{formatProtectedHomeLine(aiGuardStatus, false, locale)}</span>
            </>
          )}
        </div>
        <LinkButton onClick={() => openSettings('aiGuard')}>{tr('aiGuard.home.settings')}</LinkButton>
      </div>

      <DetailRow title={tr('aiGuard.home.diagramTitle')} testid="ai-guard-diagram">
        <div className="flex items-center gap-3 py-1 text-[length:var(--fs-caption)]">
          <div className="min-w-0">
            <div className="font-medium">{tr('aiGuard.home.diagramLeftTitle')}</div>
            <div className="truncate text-[var(--muted)]">{servicesLabel || tr('aiGuard.home.diagramNoSvc')}</div>
          </div>
          <span aria-hidden="true" className="h-px min-w-4 flex-1 bg-[var(--accent)] opacity-60" />
          <span aria-hidden="true" className="shrink-0 text-[var(--accent)]">→</span>
          <div className="min-w-0 text-right">
            <div className="flex flex-wrap items-center justify-end gap-1.5 font-medium">
              <span className="truncate">{lineName}</span>
              <Tag>{lineTypeLabel}</Tag>
            </div>
            <div className="text-[var(--muted)]">{tr('aiGuard.home.diagramRightSub')}</div>
          </div>
        </div>
      </DetailRow>
    </div>
  );
}
