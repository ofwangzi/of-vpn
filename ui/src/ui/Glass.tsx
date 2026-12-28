import { useRef, type CSSProperties, type ReactNode } from 'react';
import { useApp } from '../store';
import { useLiquidGlass, type GlassVariant } from './liquidGlass';

/**
 * 浮层玻璃材质容器：
 * - Apple 风格：基于 Snell 定律的真实液态玻璃折射 + 3 通道色散 + 双侧菲涅尔高光（WebView2 / Chromium）；
 * - Windows 11 风格：保持原生 Fluent Acrylic 毛玻璃；
 * - 规则：仅用于悬浮于内容之上的功能层（首页状态胶囊、浮层提示等），内容卡片永远保持实底。
 */
export function Glass({ w, h, r, children, tint = 'clear', className = '', style }: {
  w: number | string;
  h: number | string;
  r: number;
  children?: ReactNode;
  tint?: 'clear' | 'regular' | 'card';
  className?: string;
  style?: CSSProperties;
}) {
  const { uiStyle, mode, visible, reducedTransparency } = useApp();
  const ref = useRef<HTMLDivElement>(null);
  const apple = uiStyle !== 'win11';
  const variant: GlassVariant = tint === 'card' ? 'regular' : tint;

  useLiquidGlass(ref, {
    enabled: apple && visible && !reducedTransparency,
    variant,
    radius: r,
    mode,
  });

  const cls = tint === 'clear' ? 'glass-surface' : 'glass-surface-card';
  return (
    <div
      ref={ref}
      className={`${cls} relative flex items-center overflow-hidden ${className}`}
      style={{
        width: typeof w === 'number' ? `${w}px` : w,
        maxWidth: '100%',
        height: typeof h === 'number' ? `${h}px` : h,
        borderRadius: `${r}px`,
        padding: tint === 'clear' ? '0 10px' : '6px 10px',
        ...style,
      }}
    >
      {children}
    </div>
  );
}
