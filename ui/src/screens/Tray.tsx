import { useApp } from '../store';
import { GlassCard } from '../components/liquid-glass/glass-card';
import type { GlassOptics } from '../components/liquid-glass/glass-layer';
import ErrorBoundary from '../ui/ErrorBoundary';
import { SolidSurface } from '../ui/gl/runtime';
import { TrayCardContent } from '../ui/TrayCardContent';

/** 托盘小窗专属液态玻璃光学参数：浅色清透折射壁纸并带细白折光边，深色中性烟熏通透不发灰。 */
const TRAY_CARD_OPTICS: GlassOptics = {
  borderColor: '#ffffff',
  borderAlpha: 0.78,
  borderWidth: 1,
  outlineColor: '#0f172a',
  outlineAlpha: 0.08,
  outlineWidth: 0.75,
  refraction: 1.05,
  saturation: 1.65,
  dark: {
    tintColor: '#1e1e24',
    tint: 0.68,
    borderColor: '#ffffff',
    borderAlpha: 0.24,
    outlineColor: '#000000',
    outlineAlpha: 0.42,
  },
};

export default function Tray() {
  const { win11, reducedTransparency } = useApp();
  const apple = !win11;
  const shellRadius = win11 ? 8 : 24;
  const content = (
    <SolidSurface value={true}>
      <div className="solid-content flex min-h-0 flex-1 flex-col bg-[var(--surface)] p-1.5"
        style={{ borderRadius: shellRadius - 6 }}>
        <TrayCardContent variant="tray" />
      </div>
    </SolidSurface>
  );

  return (
    <ErrorBoundary className="grid h-full max-h-[544px] w-full max-w-[344px] place-items-center">
      {apple && !reducedTransparency ? (
        <GlassCard
          tint={0.66}
          blur={6}
          optics={TRAY_CARD_OPTICS}
          className="tray-card relative flex h-full max-h-[544px] w-full max-w-[344px] flex-col rounded-[24px] p-1.5 text-[var(--text)]"
        >
          {content}
        </GlassCard>
      ) : (
        <div
          className={`tray-card relative flex h-full max-h-[544px] w-full max-w-[344px] flex-col overflow-hidden p-1.5 text-[var(--text)] ${win11 ? 'glass-surface-card' : 'tray-glass-bg'}`}
          style={{ borderRadius: `${shellRadius}px`, boxShadow: apple && reducedTransparency ? 'var(--glass-shadow)' : undefined }}
        >
          {content}
        </div>
      )}
    </ErrorBoundary>
  );
}
