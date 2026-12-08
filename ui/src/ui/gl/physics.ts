/**
 * 闭式解析解阻尼弹簧与光学变形模型。
 * 移植自 bilalgursen/liquid-glass (MIT License)，零第三方依赖，帧率无关、无数值积分发散。
 */

export interface Spring {
  x: number;
  v: number;
}

/** 阻尼弹簧步进（omega = 固有角频率，zeta = 阻尼比；1 为临界阻尼），返回是否仍在运动。 */
export function stepSpring(s: Spring, target: number, omega: number, zeta: number, dt: number): boolean {
  const d = s.x - target;
  if (zeta > 0.9995) {
    const b = s.v + omega * d;
    const e = Math.exp(-omega * dt);
    s.x = target + (d + b * dt) * e;
    s.v = (s.v - omega * b * dt) * e;
  } else {
    const wd = omega * Math.sqrt(1 - zeta * zeta);
    const b = (s.v + zeta * omega * d) / wd;
    const e = Math.exp(-zeta * omega * dt);
    const cos = Math.cos(wd * dt);
    const sin = Math.sin(wd * dt);
    const x = (d * cos + b * sin) * e;
    s.x = target + x;
    s.v = e * wd * (b * cos - d * sin) - zeta * omega * x;
  }
  const settled = Math.abs(s.x - target) < 5e-4 * Math.max(1, Math.abs(target)) && Math.abs(s.v) < 0.005;
  if (settled) {
    s.x = target;
    s.v = 0;
  }
  return !settled;
}

/** 按压透镜展开弹簧（pressSpeed 16, bounce 0.4）。 */
export const PRESS = { omega: 16, zeta: 0.6 } as const;

/** 悬停/按压双轴异相位微果冻弹簧：宽高略微错相回弹，呈现液滴般的弹性张力。 */
export const HOVER_X = { omega: 17, zeta: 0.42 } as const;
export const HOVER_Y = { omega: 12, zeta: 0.34 } as const;

export const lerp = (a: number, b: number, t: number): number => a + (b - a) * t;
export const saturate = (v: number): number => Math.max(0, Math.min(1, v));

export interface LensState {
  x: number;
  y: number;
  hx: number;
  hy: number;
  radius: number;
  bevel: number;
  refract: number;
  mag: number;
  disp: number;
  blurCenter: number;
  blurEdge: number;
  frost: number;
  rim: number;
  caustic: number;
  inner: number;
  topRefl: number;
  shadowOpacity: number;
  shadowSoftness: number;
  shadowOffset: number;
  stretchX: number;
  stretchY: number;
  shiftX: number;
  frostCenter?: string;
  frostEdge?: string;
  surface?: string;
  pointerLight?: [number, number, number, number];
  visible?: boolean;
}

export interface GlassOptics {
  refraction: number;
  restRefraction: number;
  bevelWidth: number;
  cornerRadius: number;
  magnification: number;
  dispersion: number;
  blurCenter: number;
  blurEdge: number;
  frostBlur: number;
  rimIntensity: number;
  topReflection: number;
  innerShading: number;
  causticStrength: number;
  shadowOpacity: number;
  shadowSoftness: number;
  shadowOffset: number;
}

/** 标准 120 设计单位高度透镜的光学参数基准。 */
export const sliderOptics: GlassOptics = {
  refraction: 37,
  restRefraction: 6,
  bevelWidth: 62,
  cornerRadius: 126,
  magnification: 0,
  dispersion: 0.12,
  blurCenter: 0.35,
  blurEdge: 2.2,
  frostBlur: 4,
  rimIntensity: 0.55,
  topReflection: 0.3,
  innerShading: 0.1,
  causticStrength: 0.08,
  shadowOpacity: 0.12,
  shadowSoftness: 34,
  shadowOffset: 22,
};

/** 将标准光学空间参数按透镜高度比例缩放至目标控件尺寸。 */
export function scaleOptics<T extends Pick<GlassOptics, 'refraction' | 'restRefraction' | 'bevelWidth' | 'shadowSoftness' | 'shadowOffset'>>(
  o: T,
  k: number,
): T {
  return {
    ...o,
    refraction: o.refraction * k,
    restRefraction: o.restRefraction * k,
    bevelWidth: o.bevelWidth * k,
    shadowSoftness: o.shadowSoftness * k,
    shadowOffset: o.shadowOffset * k,
  };
}

/** 在静息雾化胶囊与按压/拖动透明折射大透镜之间做连续光学插值。 */
export function pressedLens(
  press: number,
  rest: { w: number; h: number },
  lens: { w: number; h: number },
  frostAtRest: number,
  o: GlassOptics = sliderOptics,
): Omit<LensState, 'x' | 'y' | 'stretchX' | 'stretchY' | 'shiftX'> {
  const p = Math.max(-0.12, Math.min(1.15, press));
  const pc = saturate(press);
  const hx = lerp(rest.w / 2, lens.w / 2, p);
  const hy = lerp(rest.h / 2, lens.h / 2, p);
  const frost = frostAtRest * (1 - pc);
  const clear = 1 - frost;
  return {
    hx,
    hy,
    radius: Math.min(lerp(rest.h / 2, o.cornerRadius, pc), Math.min(hx, hy) - 1),
    bevel: Math.max(lerp(rest.h * 0.42, o.bevelWidth, pc), 2),
    refract: lerp(o.restRefraction, o.refraction, pc) * lerp(0.06, 1, clear),
    mag: o.magnification * pc,
    disp: o.dispersion * clear,
    blurCenter: lerp(o.blurCenter, o.frostBlur, frost),
    blurEdge: lerp(o.blurEdge, o.frostBlur, frost),
    frost,
    rim: o.rimIntensity * lerp(0.04, 1, clear),
    caustic: o.causticStrength * clear,
    inner: o.innerShading * clear,
    topRefl: o.topReflection * clear,
    shadowOpacity: o.shadowOpacity * lerp(0.55, 1, pc) * clear,
    shadowSoftness: o.shadowSoftness * lerp(0.6, 1, pc),
    shadowOffset: o.shadowOffset * lerp(0.5, 1, pc),
  };
}
