import type { CSSProperties, ReactNode } from 'react';
import GlassSurface from '../components/rb/GlassSurface/GlassSurface';
import { useApp } from '../store';

/**
 * 液态玻璃（React Bits Glass Surface，SVG 位移折射 + 边缘高光）。
 * 规则：只用于浮在内容上的功能层（状态胶囊、侧栏选中项、分段滑块、气泡、托盘卡片）；
 * 列表、数据卡片保持实底；玻璃上面不再叠玻璃。WebView2（Chromium）支持 backdrop-filter: url()。
 */
export function Glass({ w, h, r, children, tint = 'clear', className, style }: {
  w: number | string; h: number | string; r: number; children?: ReactNode; tint?: 'clear' | 'regular' | 'card'; className?: string; style?: CSSProperties;
}) {
  const { mode, uiStyle } = useApp();
  const d = mode === 'dark';
  const bg = tint === 'card' ? (d ? 0.32 : 0.34) : tint === 'regular' ? (d ? 0.24 : 0.3) : (d ? 0.1 : 0.16);
  return (
    <GlassSurface width={w} height={h} borderRadius={r} renderer="svg" brightness={d ? 50 : 60} opacity={0.93}
      blur={uiStyle === 'classic' ? (tint === 'card' ? 14 : 8) : (tint === 'card' ? 10 : 6)}
      displace={uiStyle === 'classic' ? 0.35 : 0.15} backgroundOpacity={bg}
      saturation={uiStyle === 'classic' ? 1.5 : 1.2} distortionScale={uiStyle === 'classic' ? -140 : -60}
      redOffset={0} greenOffset={uiStyle === 'classic' ? 1 : 0} blueOffset={uiStyle === 'classic' ? 2 : 0} className={className} style={style}>
      {children}
    </GlassSurface>
  );
}
