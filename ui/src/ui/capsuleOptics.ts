/**
 * 灵动岛（Dynamic Island）胶囊光学对齐与动态边距补偿计算模块。
 *
 * 设计原理（参考 Apple HIG / iPhone Dynamic Island 几何与光学规范）：
 * 1. 同心圆动态图标定位（Concentric Icon Inset）：
 *    胶囊端头是半径 R = H / 2 的半圆弧，圆形或线性图标顺应圆弧弯曲。
 *    - 满圆对象（光球、头像、实心圆点，`iconKind: 'circle'`）三边等距：p_icon = (H - I) / 2，
 *      且内圆角满足同心约束 R_inner = max(0, R_outer - p_icon)。
 *    - 线性矢量图标（SVG / SF Symbols，`iconKind: 'glyph'`）外围存在 viewBox 视觉安全留白，
 *      按回拉系数 κ = 0.08 向端头圆心方向微调，防止图标视觉重心偏内。
 * 2. 文字端圆弧边距补偿（Asymmetric Text-End Padding）：
 *    字符边界为垂直矩形，靠近半圆端头时上下角会撞击圆弧造成视觉拥挤；
 *    文字侧必须推离圆弧拐角：p_text = max(7, round_0.5(0.44 * H))，
 *    使图标侧天然比文字侧紧凑 2–5px，达成左右视觉重量均衡。
 * 3. Cap-Height 三线共轴（Optical Vertical Centering）：
 *    字体行框底部包含 descender 留白，纯几何居中会导致文字相对图标略显下沉；
 *    配合 line-height: 1 与微幅上提 textShiftY（-0.5px），让
 *    「图标视觉中心 ≡ 文字字面中心 ≡ 胶囊水平中轴」三线重合。
 *
 * 本模块零 DOM / React 依赖，可直接被 Node 单元测试与组件复用。
 */

/** 胶囊内部排布形态。 */
export type CapsuleLayout = 'text-only' | 'icon-start' | 'icon-end' | 'icon-both' | 'icon-only';

/** 端头元素视觉类型：glyph 为线性 SVG 图标，circle 为满圆光球/圆点，pill 为内嵌胶囊控件。 */
export type CapsuleElementKind = 'glyph' | 'circle' | 'pill';

export interface CapsuleMetricsInput {
  /** 胶囊总高度（px）。 */
  height: number;
  /** 排布形态，默认 'text-only'。 */
  layout?: CapsuleLayout;
  /** 外圆角半径（px），默认 H / 2（完整半圆端头胶囊）。 */
  outerRadius?: number;
  /** 首端图标/元素尺寸（px），默认 round_0.5(height * 0.5)。 */
  iconSize?: number;
  /** 首端元素类型，默认 'glyph'。 */
  iconKind?: CapsuleElementKind;
  /** 尾端图标/元素尺寸（px），缺省时复用 iconSize。 */
  trailingIconSize?: number;
  /** 尾端元素类型，缺省时复用 iconKind。 */
  trailingIconKind?: CapsuleElementKind;
  /** 文字端系数覆盖（默认 0.44，超大胶囊按钮可按需微调）。 */
  textRatio?: number;
}

export interface CapsuleMetrics {
  /** 首端（逻辑左）内边距（px）。 */
  padStart: number;
  /** 尾端（逻辑右）内边距（px）。 */
  padEnd: number;
  /** 图标与文字之间的光学间距（px）。 */
  gap: number;
  /** 文字 Cap-Height 垂直光学微调位移（px，负值表示上提）。 */
  textShiftY: number;
  /** 纯图标态固定宽度（非纯图标态为 null，随内容自适应）。 */
  fixedWidth: number | null;
  /** 首端内嵌元素的同心内圆角建议值（px）。 */
  startInnerRadius: number;
  /** 尾端内嵌元素的同心内圆角建议值（px）。 */
  endInnerRadius: number;
}

/** 线性图标 viewBox 视觉安全区的光学回拉系数。 */
export const GLYPH_OPTICAL_BLEED = 0.08;

/** 默认文字端相对胶囊高度的边距比例。 */
export const TEXT_END_RATIO = 0.44;

/** 将数值量化到 0.5px 网格，避免亚像素模糊。 */
export function roundHalf(v: number): number {
  return Math.round(v * 2) / 2;
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v));
}

/** 计算单个图标端的同心圆光学内边距。 */
export function computeIconInset(height: number, iconSize: number, kind: CapsuleElementKind): number {
  const geo = (height - iconSize) / 2;
  if (kind === 'circle') {
    // 满圆对象三边严格等距，贴合灵动岛同心圆规范
    return Math.max(2, roundHalf(geo));
  }
  if (kind === 'pill') {
    // 内嵌胶囊控件：取略小于上下几何距的协调边距，避免端头视觉过空
    return Math.max(6, roundHalf(geo * 0.84));
  }
  // 线性矢量图标：扣除安全区回拉，同时保证不贴死圆弧边缘
  const minInset = Math.max(5, roundHalf(height * 0.22));
  return Math.max(minInset, roundHalf(geo - iconSize * GLYPH_OPTICAL_BLEED));
}

/** 计算纯文字端的圆弧推离补偿边距。 */
export function computeTextInset(height: number, ratio = TEXT_END_RATIO): number {
  return Math.max(7, roundHalf(height * ratio));
}

/**
 * 计算胶囊的动态图标位置、两端边距补偿、元素间距、Cap-Height 微调与同心圆角。
 */
export function computeCapsuleMetrics(input: CapsuleMetricsInput): CapsuleMetrics {
  const height = Math.max(14, input.height);
  const layout = input.layout ?? 'text-only';
  const outerRadius = input.outerRadius ?? height / 2;
  const iconSize = input.iconSize ?? roundHalf(height * 0.5);
  const iconKind = input.iconKind ?? 'glyph';
  const trailingSize = input.trailingIconSize ?? iconSize;
  const trailingKind = input.trailingIconKind ?? iconKind;

  const textPad = computeTextInset(height, input.textRatio);
  const gap = roundHalf(clamp(height * 0.18, 4, 8));
  const textShiftY = height <= 24 ? -0.5 : -0.5;

  if (layout === 'icon-only') {
    const inset = Math.max(0, roundHalf((height - iconSize) / 2));
    const innerR = Math.max(0, roundHalf(outerRadius - inset));
    return {
      padStart: 0,
      padEnd: 0,
      gap: 0,
      textShiftY: 0,
      fixedWidth: height,
      startInnerRadius: innerR,
      endInnerRadius: innerR,
    };
  }

  let padStart = textPad;
  let padEnd = textPad;

  if (layout === 'icon-start' || layout === 'icon-both') {
    padStart = computeIconInset(height, iconSize, iconKind);
    // 同尺寸线性图标端绝不应宽于文字端，否则失去光学平衡
    if (iconKind === 'glyph') {
      padStart = Math.min(padStart, Math.max(5, roundHalf(textPad - 2)));
    }
  }

  if (layout === 'icon-end' || layout === 'icon-both') {
    padEnd = computeIconInset(height, trailingSize, trailingKind);
    if (trailingKind === 'glyph') {
      padEnd = Math.min(padEnd, Math.max(5, roundHalf(textPad - 2)));
    }
  }

  return {
    padStart,
    padEnd,
    gap,
    textShiftY,
    fixedWidth: null,
    startInnerRadius: Math.max(0, roundHalf(outerRadius - padStart)),
    endInnerRadius: Math.max(0, roundHalf(outerRadius - padEnd)),
  };
}

/**
 * 生成可直接透传给 React `style` 的 CSS 胶囊自定义变量。
 * 配合 `index.css` 中的 `.capsule` / `.pill` / `.chip` 规则实现纯 CSS 动态补偿。
 */
export function capsuleVars(height: number, iconSize?: number): Record<string, string> {
  const vars: Record<string, string> = { '--cap-h': `${height}px` };
  if (iconSize !== undefined) {
    vars['--cap-icon'] = `${iconSize}px`;
  }
  return vars;
}
