import type { TrafficMode } from '../backend/types';

export type DownState = 'protected' | 'proxy' | 'lost';

/** 连接中断时流量是否真的被阻断。只有虚拟网卡接管且断线保护未失效，才能说「已阻断」。 */
export function downState(appliedMode: TrafficMode | null, protectionLost: boolean): DownState {
  if (protectionLost) return 'lost';
  return appliedMode === 'tun' || appliedMode === 'both' ? 'protected' : 'proxy';
}
