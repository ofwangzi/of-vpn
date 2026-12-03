import type { OrbState } from './orbState';

export const MAP_GLOW: Record<OrbState, string> = {
  off: '154,166,188',
  connecting: '124,108,255',
  on: '63,224,176',
  testing: '90,168,255',
  down: '232,69,90',
};
