import type {
  AiGuardConfig,
  AiGuardStatus,
  AiLineCandidate,
  AiServiceId,
  LineType,
  LocalePreview,
} from '../backend/types.ts';
import { tr, type DictKey, type Locale } from '../i18n/index.ts';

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
  if (preview.aligned && preview.alignedRegion) {
    if (target && preview.alignedRegion === target.regionLabel) {
      return tr(
        'aiGuard.localeAlignedSummary',
        {
          region: preview.alignedRegion,
          tz: target.tzDisplay,
          locale: target.localeDisplay,
          browser: target.browserLangDisplay,
        },
        locale,
      );
    }
    if (target) {
      return `${tr('aiGuard.localeAlignedShort', { region: preview.alignedRegion }, locale)} ${tr(
        'aiGuard.localeTarget',
        {
          region: target.regionLabel,
          tz: target.tzDisplay,
          locale: target.localeDisplay,
          browser: target.browserLangDisplay,
        },
        locale,
      )}`;
    }
    return tr('aiGuard.localeAlignedShort', { region: preview.alignedRegion }, locale);
  }
  if (!target || !preview.canAlign) {
    return tr('aiGuard.localeTargetUnknown', undefined, locale);
  }
  return tr(
    'aiGuard.localeTarget',
    {
      region: target.regionLabel,
      tz: target.tzDisplay,
      locale: target.localeDisplay,
      browser: target.browserLangDisplay,
    },
    locale,
  );
}

/** Display label for the pinned line name on Home / Settings. */
export function pinnedLineLabel(status: Pick<AiGuardStatus, 'pinned_node_name' | 'pinned_node_id'>, locale?: Locale): string {
  return status.pinned_node_name?.trim() || status.pinned_node_id?.trim() || tr('home.selectedLine', undefined, locale);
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
