import type {
  AiGuardConfig,
  AiGuardState,
  AiGuardStatus,
  AiLineCandidate,
  AiServiceId,
  AlignResult,
  LineType,
  LocalePreview,
  RestoreResult,
} from '../backend/types.ts';
import { tr, trBackendText, type DictKey, type Locale } from '../i18n/index.ts';

export interface AiServiceMeta {
  id: AiServiceId;
  name: string;
  availableInV1: boolean;
}

/** Fixed display order matching Rust `AiServiceId::all()`. */
export const AI_SERVICES: readonly AiServiceMeta[] = [
  { id: 'gemini', name: 'Gemini', availableInV1: true },
  { id: 'chat_gpt', name: 'ChatGPT', availableInV1: true },
  { id: 'claude', name: 'Claude', availableInV1: false },
  { id: 'cursor', name: 'Cursor', availableInV1: true },
  { id: 'grok', name: 'Grok', availableInV1: true },
] as const;

export function aiServiceName(id: AiServiceId): string {
  return AI_SERVICES.find(s => s.id === id)?.name ?? id;
}

export function formatEnabledServices(ids: readonly AiServiceId[], locale?: Locale): string {
  const sep = locale === 'en' ? ', ' : '、';
  return ids.map(aiServiceName).join(sep);
}

export function lineTypeDictKey(type: LineType): DictKey {
  if (type === 'residential') return 'aiGuard.lineType.residential';
  if (type === 'datacenter') return 'aiGuard.lineType.datacenter';
  return 'aiGuard.lineType.unknown';
}

export function formatLineType(type: LineType, locale?: Locale): string {
  return tr(lineTypeDictKey(type), undefined, locale);
}

/** Format a 24h uptime percentage (e.g. `99.9%`). Returns null when unavailable or insufficient. */
export function formatUptime24h(uptime24hPct: number | null | undefined, insufficientData = false): string | null {
  if (insufficientData || uptime24hPct == null || !Number.isFinite(uptime24hPct)) return null;
  const clamped = Math.max(0, Math.min(100, uptime24hPct));
  return `${clamped.toFixed(1)}%`;
}

/** Pick default candidate ID for the line picker: current pinned line if present, else recommended, else first. */
export function pickDefaultCandidateId(
  candidates: readonly AiLineCandidate[],
  currentPinnedId: string | null | undefined,
): string | null {
  if (candidates.length === 0) return null;
  if (currentPinnedId && candidates.some(c => c.id === currentPinnedId)) {
    return currentPinnedId;
  }
  const recommended = candidates.find(c => c.recommended);
  return (recommended ?? candidates[0]).id;
}

/** Whether enabling AI Guard requires opening the line picker first (first-time enable). */
export function needsLinePickerOnEnable(config: Pick<AiGuardConfig, 'pinned_node_id'>): boolean {
  return !config.pinned_node_id || !config.pinned_node_id.trim();
}

/** Build an updated config with a service toggled (enforcing v1 Claude lock). */
export function withServiceToggled(config: AiGuardConfig, id: AiServiceId, enabled: boolean): AiGuardConfig {
  const meta = AI_SERVICES.find(s => s.id === id);
  const nextVal = meta?.availableInV1 ? enabled : false;
  return {
    ...config,
    services: {
      gemini: !!config.services?.gemini,
      chat_gpt: !!config.services?.chat_gpt,
      claude: false,
      cursor: !!config.services?.cursor,
      grok: !!config.services?.grok,
      [id]: nextVal,
    },
  };
}

/** Whether the Align button should be disabled (unknown region or already aligned to the exact same target). */
export function isLocaleAlignDisabled(preview: LocalePreview | null, busy = false): boolean {
  if (busy || !preview || !preview.canAlign || !preview.target) return true;
  return preview.aligned && preview.alignedRegion === preview.target.regionLabel;
}

/** Keep a compact Restore action visible in Settings even after AI Guard is turned off. */
export function shouldShowLocaleRestoreWhenDisabled(enabled: boolean, preview: LocalePreview | null): boolean {
  return !enabled && Boolean(preview?.canRestore);
}

/** Only keep the Home line-picker modal open while Home is in a line-change-eligible fault state. */
export function shouldKeepHomeLinePickerOpen(state: AiGuardState): boolean {
  return state === 'line_dropped' || state === 'ip_changed';
}

/** Avoid rendering a duplicate red conflict alert when Home already renders the global ConflictBanner for the same conflict. */
export function shouldDedupeHomeConflictBanner(
  status: Pick<AiGuardStatus, 'state' | 'corp_vpn_conflict'>,
  hasGlobalConflict: boolean,
): boolean {
  return status.state === 'conflict_blocked' && hasGlobalConflict && !status.corp_vpn_conflict;
}

/** Build the user-facing toast for locale align/restore, surfacing backend warnings instead of dropping them. */
export function buildLocaleActionToast(
  kind: 'align' | 'restore',
  result: Pick<AlignResult, 'alignedRegion' | 'warnings'> | Pick<RestoreResult, 'warnings'>,
  locale?: Locale,
): { title: string; description?: string; tone: 'ok' | 'warn' } {
  const title = tr(kind === 'align' ? 'aiGuard.alignedToast' : 'aiGuard.restoredToast', undefined, locale);
  const region =
    kind === 'align' && 'alignedRegion' in result && result.alignedRegion
      ? trBackendText(result.alignedRegion, locale)
      : undefined;
  const warnings = (result.warnings ?? [])
    .map(w => trBackendText(w, locale).trim())
    .filter(Boolean);
  if (warnings.length > 0) {
    const joined = warnings.join(locale === 'en' ? '; ' : '；');
    return {
      title,
      description: region ? `${region} · ${joined}` : joined,
      tone: 'warn',
    };
  }
  return {
    title,
    description: region,
    tone: 'ok',
  };
}

/** Build current system locale summary line for Settings -> 时区和地区. */
export function formatLocaleCurrentSummary(preview: LocalePreview, locale?: Locale): string {
  const tz = preview.currentTz || tr('common.none', undefined, locale);
  const loc = preview.currentLocale || tr('common.none', undefined, locale);
  const browser = preview.currentBrowserLang ? ` · ${preview.currentBrowserLang}` : '';
  return tr('aiGuard.localeCurrent', { tz, locale: loc, browser }, locale);
}

/** Build target or aligned summary line for Settings -> 时区和地区. */
export function formatLocaleTargetSummary(preview: LocalePreview, locale?: Locale): string {
  const target = preview.target;
  const alignedRegion = preview.alignedRegion ? trBackendText(preview.alignedRegion, locale) : null;
  const targetRegion = target ? trBackendText(target.regionLabel, locale) : null;
  const targetLocaleDisplay = target ? trBackendText(target.localeDisplay, locale) : null;
  if (preview.aligned && alignedRegion) {
    if (target && preview.alignedRegion === target.regionLabel) {
      return tr(
        'aiGuard.localeAlignedSummary',
        {
          region: alignedRegion,
          tz: target.tzDisplay,
          locale: targetLocaleDisplay ?? target.localeDisplay,
          browser: target.browserLangDisplay,
        },
        locale,
      );
    }
    if (target && targetRegion) {
      return `${tr('aiGuard.localeAlignedShort', { region: alignedRegion }, locale)} ${tr(
        'aiGuard.localeTarget',
        {
          region: targetRegion,
          tz: target.tzDisplay,
          locale: targetLocaleDisplay ?? target.localeDisplay,
          browser: target.browserLangDisplay,
        },
        locale,
      )}`;
    }
    return tr('aiGuard.localeAlignedShort', { region: alignedRegion }, locale);
  }
  if (!target || !targetRegion || !preview.canAlign) {
    return tr('aiGuard.localeTargetUnknown', undefined, locale);
  }
  return tr(
    'aiGuard.localeTarget',
    {
      region: targetRegion,
      tz: target.tzDisplay,
      locale: targetLocaleDisplay ?? target.localeDisplay,
      browser: target.browserLangDisplay,
    },
    locale,
  );
}

/** Translate synthetic backend fallback line labels (preserving user subscription node names verbatim). */
export function formatPinnedOrCandidateName(name: string, locale?: Locale): string {
  const trimmed = name.trim();
  if (trimmed === '固定 ISP 出口') return trBackendText(trimmed, locale);
  return trimmed;
}

/** Display label for the pinned line name on Home / Settings. */
export function pinnedLineLabel(status: Pick<AiGuardStatus, 'pinned_node_name' | 'pinned_node_id'>, locale?: Locale): string {
  const raw = status.pinned_node_name?.trim() || status.pinned_node_id?.trim();
  return raw ? formatPinnedOrCandidateName(raw, locale) : tr('home.selectedLine', undefined, locale);
}

/** Build the protected home summary string (compact or full). */
export function formatProtectedHomeLine(
  status: Pick<AiGuardStatus, 'pinned_node_name' | 'pinned_node_id' | 'pinned_line_type' | 'enabled_services'>,
  compact: boolean,
  locale?: Locale,
): string {
  const line = pinnedLineLabel(status, locale);
  const lineType = formatLineType(status.pinned_line_type, locale);
  if (compact) {
    return tr('aiGuard.home.protectedCompact', { line, lineType }, locale);
  }
  const services = formatEnabledServices(status.enabled_services, locale);
  if (!services) {
    return tr('aiGuard.home.protectedDetailNoSvc', { line, lineType }, locale);
  }
  return tr('aiGuard.home.protectedDetail', { services, line, lineType }, locale);
}
