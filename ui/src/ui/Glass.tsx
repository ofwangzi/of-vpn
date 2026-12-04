import type { CSSProperties, ReactNode } from 'react';

/**
 * 浮层玻璃材质（Apple Liquid Glass 清晰档 / Windows 11 Fluent Acrylic）。
 * 规则：仅用于浮在内容之上的功能层（状态胶囊、托盘外壳、临时浮层提示）；
 * 内容卡片与列表永远实底，不叠玻璃。采用纯 CSS 清晰毛玻璃 + 1px 顶部高光，
 * 避免 SVG 位移滤镜在浅色模式下产生边缘脏色与文字发糊。
 */
export function Glass({ w, h, r, children, tint = 'clear', className = '', style }: {
  w: number | string; h: number | string; r: number; children?: ReactNode; tint?: 'clear' | 'regular' | 'card'; className?: string; style?: CSSProperties;
}) {
  const cls = tint === 'card' || tint === 'regular' ? 'glass-surface-card' : 'glass-surface';
  return (
    <div
      className={`${cls} relative flex items-center overflow-hidden ${className}`}
      style={{
        width: typeof w === 'number' ? `${w}px` : w,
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
