import { en } from './en.ts';
import { zhCN, type DictKey } from './zh-CN.ts';
import type { LanguageMode, Locale } from './types.ts';

export type { DictKey, LanguageMode, Locale };
export { ERROR_CODE_EN, trBackendText, trErrorCode, trIgnoredPart, trSkippedLabel, trToast } from './backendText.ts';

const DICTS: Record<Locale, Record<DictKey, string>> = {
  'zh-CN': zhCN,
  en,
};

let currentLocale: Locale = 'zh-CN';

/** 读取当前生效语言（供无 React 上下文的模型校验函数使用，默认 zh-CN 以兼容纯单测）。 */
export function getLocale(): Locale {
  return currentLocale;
}

/** 同步当前生效语言（由 Store 在语言设置变化时调用）。 */
export function setCurrentLocale(locale: Locale): void {
  currentLocale = locale;
}

/** 根据用户语言模式与系统语言解析最终界面语言。 */
export function resolveLocale(mode: LanguageMode | string | null | undefined, systemLang?: string): Locale {
  if (mode === 'zh-CN' || mode === 'en') return mode;
  const raw = (systemLang ?? (typeof navigator !== 'undefined' ? navigator.language : 'zh-CN') ?? 'zh-CN').toLowerCase();
  return raw.startsWith('zh') ? 'zh-CN' : 'en';
}

/** 从词典读取并完成 `{var}` 占位符插值。 */
export function tr(key: DictKey, vars?: Record<string, string | number>, locale: Locale = currentLocale): string {
  const dict = DICTS[locale] ?? zhCN;
  const text = dict[key] ?? zhCN[key] ?? key;
  if (!vars) return text;
  // Substitute once so user-provided names cannot be read as further placeholders or $ patterns.
  return text.replace(/\{(\w+)\}/g, (token, name: string) =>
    Object.hasOwn(vars, name) ? String(vars[name]) : token);
}

/** 相对时间格式化（支持中英双语）。 */
export function trRelTime(s: number | null | undefined, locale: Locale = currentLocale): string {
  if (!s) return tr('common.never', undefined, locale);
  const now = Date.now();
  const d = Math.max(0, now / 1000 - s);
  if (d < 60) return tr('common.justNow', undefined, locale);
  if (d < 3600) return tr('common.minutesAgo', { n: Math.floor(d / 60) }, locale);
  if (d < 86400) return tr('common.hoursAgo', { n: Math.floor(d / 3600) }, locale);
  const t = new Date(s * 1000);
  // Elapsed hours alone cannot identify yesterday, especially across a clock change.
  const day = new Date(now);
  if (t.toDateString() === day.toDateString()) return tr('common.hoursAgo', { n: Math.floor(d / 3600) }, locale);
  day.setDate(day.getDate() - 1);
  if (t.toDateString() === day.toDateString()) {
    const hm = `${String(t.getHours()).padStart(2, '0')}:${String(t.getMinutes()).padStart(2, '0')}`;
    return tr('common.yesterdayAt', { hm }, locale);
  }
  return tr('common.monthDay', { m: t.getMonth() + 1, d: t.getDate() }, locale);
}

/** 映射后端中文连接阶段提示。 */
export function trConnStage(stage: string, locale: Locale = currentLocale): string {
  if (locale === 'zh-CN') return stage;
  if (stage === '解析节点地址') return tr('stage.resolve', undefined, locale);
  if (stage === '启动内核') return tr('stage.start', undefined, locale);
  if (stage === '接管流量') return tr('stage.takeover', undefined, locale);
  return stage;
}

/** 映射后端导入格式标识。 */
export function trPreviewFormat(format: string, locale: Locale = currentLocale): string {
  if (locale === 'zh-CN') return format;
  if (format === '订阅地址') return tr('format.url', undefined, locale);
  if (format === '分享链接') return tr('format.links', undefined, locale);
  if (format === '自建订阅') return tr('format.selfHosted', undefined, locale);
  if (format === '无法识别') return tr('format.unknown', undefined, locale);
  return format;
}

/** 映射后端剪贴板数量提示（如「3 条分享链接」）。 */
export function trClipHint(hint: string, locale: Locale = currentLocale): string {
  if (locale === 'zh-CN') return hint;
  const m = /^(\d+)\s*条分享链接$/.exec(hint.trim());
  if (m) return tr('clip.shareLinksCount', { n: Number(m[1]) }, locale);
  return hint;
}

/** 映射后端自动换线原因。 */
export function trFailoverWhy(why: string, locale: Locale = currentLocale): string {
  if (locale === 'zh-CN') return why;
  const s = why.trim();
  if (s === '自动切换（延迟 / 超时）') return tr('failover.latencyTimeout', undefined, locale);
  if (s === '策略组回退（同出口 IP）') return tr('failover.groupSameIp', undefined, locale);
  if (s === '策略组回退（已确认换出口 IP）') return tr('failover.groupCrossIp', undefined, locale);
  if (s === '握手失败') return tr('failover.handshakeFailed', undefined, locale);
  if (s === '延迟过高') return tr('failover.highLatency', undefined, locale);
  const timeoutMatch = /^(\d+)\s*次超时$/.exec(s);
  if (timeoutMatch) {
    const n = Number(timeoutMatch[1]);
    return n === 1 ? '1 timeout' : tr('failover.timeouts', { n }, locale);
  }
  const lossMatch = /^丢包\s*(\d+(?:\.\d+)?)%$/.exec(s);
  if (lossMatch) return tr('failover.packetLoss', { n: lossMatch[1] }, locale);
  return why;
}

/** 映射后端/示例数据中的优选加速不可用原因。 */
export function trCfReason(reason: string, locale: Locale = currentLocale): string {
  if (!reason || locale === 'zh-CN') return reason;
  const s = reason.trim();
  if (s === '服务端写的是 IP，没有域名可以换') return tr('cf.reasonIp', undefined, locale);
  if (s === '优选已关闭') return tr('cf.reasonOff', undefined, locale);
  if (s === '不在指定的线路里') return tr('cf.reasonNotSelected', undefined, locale);
  if (s === '该协议暂不支持优选加速') return tr('cf.reasonUnsupportedProto', undefined, locale);
  const protoMatch = /^(.+?)\s*换不了\s*IP（需要 VLESS \+ TLS \+ WS\/gRPC）$/.exec(s);
  if (protoMatch) return tr('cf.reasonProto', { proto: protoMatch[1] }, locale);
  return reason;
}

/** 映射内置自建来源默认名称。 */
export function trSourceName(name: string, locale: Locale = currentLocale): string {
  if (!name || locale === 'zh-CN') return name;
  if (name === '自建 VPS' || name === '自建订阅') return tr('format.selfHosted', undefined, locale);
  if (name === '手动节点') return tr('nodes.manualSourceName', undefined, locale);
  return name;
}

/** 映射日出日落城市预设名称。 */
export function trCityLabel(id: string, locale: Locale = currentLocale): string {
  const key = `city.${id}` as DictKey;
  if (key in zhCN) return tr(key, undefined, locale);
  return id;
}
