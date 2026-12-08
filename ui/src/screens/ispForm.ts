import type { IspExitKind, IspScope, IspSettings } from '../backend/types';
import { getLocale } from '../i18n/index.ts';

/** 固定出口 / 链式代理表单当前编辑状态（未保存前）。 */
export interface IspForm {
  exitKind: IspExitKind;
  exitNode: string;
  scope: IspScope;
  entrySources: string[];
  entryGroup: string;
  proto: 'SOCKS5' | 'HTTP' | string;
  server: string;
  port: string;
  user: string;
}

/** 校验当前环境是否满足开启条件所需的上下文。 */
export interface IspCheckContext {
  enabledSourceIds: string[];
  hasOwn: boolean;
  availableNodeNames?: string[];
}

export function ispFormValid(f: IspForm): boolean {
  if (f.scope === 'sources' && f.entrySources.length === 0) return false;
  if (f.exitKind === 'node') {
    return f.exitNode.trim() !== '';
  }
  const n = Number(f.port);
  return f.server.trim() !== '' && Number.isInteger(n) && n > 0 && n < 65536;
}

export function ispFromForm(f: IspForm, enabled: boolean): IspSettings {
  const n = Number(f.port);
  return {
    enabled,
    exitKind: f.exitKind === 'node' ? 'node' : 'server',
    exitNode: f.exitNode.trim() || null,
    scope: f.scope === 'sources' || f.scope === 'all' ? f.scope : 'own',
    entrySources: [...new Set(f.entrySources.map(s => s.trim()).filter(Boolean))],
    entryGroup: f.entryGroup.trim() || null,
    protocol: f.proto === 'HTTP' ? 'http' : 'socks',
    server: f.server.trim(),
    port: Number.isInteger(n) && n > 0 && n < 65536 ? n : 1080,
    username: f.user.trim(),
  };
}

export type IspToggle =
  | { kind: 'warn'; title: string; description?: string }
  | { kind: 'save'; isp: IspSettings }
  | { kind: 'none' };

/**
 * 决定切换「启用固定出口 / 链式代理」开关时的动作：
 * - 关闭时仅把已保存配置的 enabled 置为 false，忽略未保存的半成品表单；
 * - 开启时按所选作用范围（仅自建 / 指定订阅 / 全部线路）与出口方式（服务器 / 订阅线路）校验。
 */
export function decideIspToggle(
  on: boolean,
  f: IspForm,
  ctx: IspCheckContext,
  saved: IspSettings | null,
): IspToggle {
  const en = getLocale() === 'en';
  if (!on) return saved ? { kind: 'save', isp: { ...saved, enabled: false } } : { kind: 'none' };
  if (f.scope === 'own' && !ctx.hasOwn) {
    return {
      kind: 'warn',
      title: en ? 'No enabled self-hosted subscription' : '当前没有已启用的自建订阅',
      description: en ? 'Switch applicable lines to "Selected" or "All Lines" first' : '请先将适用线路范围切换为「指定订阅」或「全部线路」',
    };
  }
  if (f.scope === 'sources') {
    const valid = f.entrySources.some(id => ctx.enabledSourceIds.includes(id));
    if (!valid) {
      return { kind: 'warn', title: en ? 'Select at least one entry subscription' : '请至少选择一个入口订阅' };
    }
  } else if (f.scope === 'all' && ctx.enabledSourceIds.length === 0) {
    return { kind: 'warn', title: en ? 'Import and enable at least one subscription first' : '请先导入并启用至少一个订阅来源' };
  }
  if (f.exitKind === 'node') {
    const target = f.exitNode.trim();
    if (!target) {
      return { kind: 'warn', title: en ? 'Select a subscription line as your fixed exit' : '请先选择一条订阅线路作为固定出口' };
    }
    if (ctx.availableNodeNames && !ctx.availableNodeNames.includes(target)) {
      return {
        kind: 'warn',
        title: en ? 'Selected exit line is unavailable' : '所选出口线路当前不可用',
        description: en ? 'Choose another enabled line' : '请重新选择一条已启用的线路',
      };
    }
  } else {
    const n = Number(f.port);
    if (f.server.trim() === '' || !Number.isInteger(n) || n <= 0 || n >= 65536) {
      return { kind: 'warn', title: en ? 'Enter a valid server address and port first' : '请先填写有效的服务器地址和端口' };
    }
  }
  return { kind: 'save', isp: ispFromForm(f, true) };
}
