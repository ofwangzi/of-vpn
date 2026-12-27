import { createContext, createElement, useContext, useEffect, useState, type ReactNode, type RefObject } from 'react';

export type ViewportTier = 'mini' | 'standard' | 'wide';

export const VIEWPORT_BREAKPOINTS = {
  standard: 680,
  wide: 1040,
} as const;

export const DEFAULT_EXPANDED_SIZE = {
  width: 1100,
  height: 720,
} as const;

export const SIDEBAR_WIDTH_BY_TIER: Record<ViewportTier, number> = {
  mini: 0,
  standard: 72,
  wide: 212,
};

/** Resolve viewport tier from width in logical pixels. Non-finite/non-positive widths fall back to 'wide' for SSR/test safety. */
export function viewportTierForWidth(width: number): ViewportTier {
  if (!Number.isFinite(width) || width <= 0) return 'wide';
  if (width < VIEWPORT_BREAKPOINTS.standard) return 'mini';
  if (width < VIEWPORT_BREAKPOINTS.wide) return 'standard';
  return 'wide';
}

export function sidebarWidthForTier(tier: ViewportTier): number {
  return SIDEBAR_WIDTH_BY_TIER[tier];
}

export function isMasterDetailTier(tier: ViewportTier): boolean {
  return tier === 'wide';
}

function readWidth(target?: HTMLElement | null): number {
  if (target && target.clientWidth > 0) return target.clientWidth;
  if (typeof window !== 'undefined' && Number.isFinite(window.innerWidth) && window.innerWidth > 0) {
    return window.innerWidth;
  }
  return DEFAULT_EXPANDED_SIZE.width;
}

export function useViewportTier(targetRef?: RefObject<HTMLElement | null>): ViewportTier {
  const [tier, setTier] = useState<ViewportTier>(() => viewportTierForWidth(readWidth(null)));

  useEffect(() => {
    const update = () => {
      const next = viewportTierForWidth(readWidth(targetRef?.current));
      setTier(prev => (prev === next ? prev : next));
    };
    update();

    const el = targetRef?.current ?? null;
    let ro: ResizeObserver | null = null;
    if (el && typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(update);
      ro.observe(el);
    }
    if (typeof window !== 'undefined') {
      window.addEventListener('resize', update);
    }
    return () => {
      ro?.disconnect();
      if (typeof window !== 'undefined') {
        window.removeEventListener('resize', update);
      }
    };
  }, [targetRef]);

  return tier;
}

interface ViewportContextValue {
  tier: ViewportTier;
  expandWindow: () => void;
}

const ViewportContext = createContext<ViewportContextValue>({
  tier: 'wide',
  expandWindow: () => {},
});

export function ViewportProvider({
  tier,
  expandWindow,
  children,
}: {
  tier: ViewportTier;
  expandWindow: () => void;
  children: ReactNode;
}) {
  return createElement(ViewportContext.Provider, { value: { tier, expandWindow } }, children);
}

export function useViewport(): ViewportContextValue {
  return useContext(ViewportContext);
}
