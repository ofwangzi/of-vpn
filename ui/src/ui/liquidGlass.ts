import { useEffect, type RefObject } from 'react';
import type { Mode } from '../theme';

/** Apple 液态玻璃 SVG Snell 折射滤镜引擎（Chromium / WebView2，带 LRU 缓存）。 */
export type GlassVariant = 'regular' | 'clear' | 'lens';

interface VariantPreset { blur: number; saturate: number; ior: number; bezel: number; thickness: number; chroma: number; brightBoost: boolean }

const PRESETS: Record<GlassVariant, VariantPreset> = {
  regular: { blur: 10, saturate: 1.55, ior: 1.52, bezel: 22, thickness: 24, chroma: 0.055, brightBoost: false },
  clear: { blur: 2, saturate: 1.65, ior: 1.52, bezel: 22, thickness: 26, chroma: 0.065, brightBoost: false },
  lens: { blur: 1.2, saturate: 1.65, ior: 1.54, bezel: 13, thickness: 20, chroma: 0.08, brightBoost: true },
};

const SVG_NS = 'http://www.w3.org/2000/svg';
const SVG_HOST_ID = 'ofvpn-liquid-glass-defs';
const MAX_CACHED_FILTERS = 48;
let chromiumCached: boolean | null = null;

function supportsSvgBackdropFilter(): boolean {
  if (chromiumCached !== null) return chromiumCached;
  if (typeof window === 'undefined' || typeof navigator === 'undefined') return (chromiumCached = false);
  const hasChrome = 'chrome' in window || /Chrome|Chromium|Edg\//.test(navigator.userAgent);
  const supportsBf = typeof CSS !== 'undefined' && CSS.supports?.('backdrop-filter', 'url(#x)');
  return (chromiumCached = Boolean(hasChrome && supportsBf));
}

function getSvgDefs(): SVGDefsElement | null {
  if (typeof document === 'undefined') return null;
  let host = document.getElementById(SVG_HOST_ID) as SVGSVGElement | null;
  if (!host) {
    host = document.createElementNS(SVG_NS, 'svg');
    host.id = SVG_HOST_ID;
    host.setAttribute('width', '2048');
    host.setAttribute('height', '2048');
    host.setAttribute('aria-hidden', 'true');
    host.style.cssText = 'position:fixed;left:-9999px;top:-9999px;pointer-events:none;opacity:0;';
    host.appendChild(document.createElementNS(SVG_NS, 'defs'));
    document.body.appendChild(host);
  }
  return host.querySelector('defs');
}

const squircleHeight = (u: number) => Math.pow(1 - Math.pow(1 - Math.max(0, Math.min(1, u)), 4), 0.25);

function precomputeSnellProfile(ior: number, bezelWidth: number, thickness: number) {
  const N = 128, samples = new Float32Array(N), sinTheta = new Float32Array(N), cosTheta = new Float32Array(N);
  const bezelHeight = bezelWidth * 0.72, eps = 1e-4;
  let maxDisp = 0.001;
  for (let i = 0; i < N; i++) {
    const u = (i + 0.5) / N, h = squircleHeight(u);
    const u1 = Math.min(1, u + eps), u0 = Math.max(0, u - eps);
    const slope = Math.max(-6, Math.min(6, (bezelHeight / bezelWidth) * ((squircleHeight(u1) - squircleHeight(u0)) / (u1 - u0))));
    const absSlope = Math.abs(slope), invHyp = 1 / Math.sqrt(1 + absSlope * absSlope);
    const sin1 = absSlope * invHyp, theta1 = Math.atan(absSlope), theta2 = Math.asin(Math.min(0.999, sin1 / ior));
    const disp = (slope >= 0 ? 1 : -1) * (thickness + bezelHeight * h) * Math.tan(theta1 - theta2);
    samples[i] = disp;
    sinTheta[i] = sin1 * (slope >= 0 ? 1 : -1);
    cosTheta[i] = invHyp;
    if (Math.abs(disp) > maxDisp) maxDisp = Math.abs(disp);
  }
  return { samples, sinTheta, cosTheta, maxDisp };
}

function generateOpticsMaps(w: number, h: number, radius: number, preset: VariantPreset, mode: Mode) {
  const cw = Math.max(20, Math.round(w)), ch = Math.max(20, Math.round(h));
  const r = Math.min(radius, Math.min(cw, ch) / 2);
  const bz = Math.max(5, Math.min(preset.brightBoost ? Math.min(preset.bezel, Math.round(ch * 0.32)) : preset.bezel, r));
  const { samples, sinTheta, cosTheta, maxDisp } = precomputeSnellProfile(preset.ior, bz, preset.thickness);

  const dispCanvas = document.createElement('canvas'), specCanvas = document.createElement('canvas');
  dispCanvas.width = specCanvas.width = cw;
  dispCanvas.height = specCanvas.height = ch;
  const dCtx = dispCanvas.getContext('2d')!, sCtx = specCanvas.getContext('2d')!;
  const dImg = dCtx.createImageData(cw, ch), sImg = sCtx.createImageData(cw, ch);
  const dd = dImg.data, sd = sImg.data;

  const L1x = -0.62, L1y = -0.72, L1z = 0.31, L2x = 0.62, L2y = 0.72, L2z = 0.28;
  const specBoost = mode === 'dark' ? 0.24 : 0.82;
  const hx = cw / 2 - r, hy = ch / 2 - r, N = samples.length;

  for (let y = 0; y < ch; y++) {
    const py = y + 0.5 - ch / 2, ay = Math.abs(py) - hy, sy = py >= 0 ? 1 : -1;
    for (let x = 0; x < cw; x++) {
      const px = x + 0.5 - cw / 2, ax = Math.abs(px) - hx, sx = px >= 0 ? 1 : -1;
      const ox = Math.max(ax, 0), oy = Math.max(ay, 0), outDist = Math.hypot(ox, oy);
      const distToEdge = -(outDist + Math.min(Math.max(ax, ay), 0) - r);
      const idx = (y * cw + x) * 4;
      if (distToEdge > 0 && distToEdge < bz) {
        const u = distToEdge / bz, fi = Math.min(N - 1, Math.floor(u * N)), disp = samples[fi];
        let nx = 0, ny = 0;
        if (outDist > 1e-4) { nx = (ox / outDist) * sx; ny = (oy / outDist) * sy; }
        else if (ax > ay) nx = sx;
        else ny = sy;
        dd[idx] = Math.round(128 + ((-disp * nx) / maxDisp) * 127);
        dd[idx + 1] = Math.round(128 + ((-disp * ny) / maxDisp) * 127);
        dd[idx + 2] = 128; dd[idx + 3] = 255;

        const sinT = sinTheta[fi], cosT = cosTheta[fi], Nx = nx * sinT, Ny = ny * sinT;
        const dot1 = Math.max(0, Nx * L1x + Ny * L1y + cosT * L1z);
        const dot2 = Math.max(0, Nx * L2x + Ny * L2y + cosT * L2z);
        const rim = (Math.pow(dot1, 3.2) + Math.pow(dot2, 3.5) * 0.55) * Math.pow(1 - cosT, 1.5) * Math.pow(1 - u, 1.8) * specBoost;
        const razor = distToEdge < 1.5
          ? (mode === 'dark' ? (0.03 + 0.34 * Math.max(dot1, dot2 * 0.55)) : (0.24 + 0.48 * Math.max(dot1, dot2 * 0.7))) * specBoost
          : 0;
        sd[idx] = sd[idx + 1] = sd[idx + 2] = 255;
        sd[idx + 3] = Math.round(Math.min(1, rim * (mode === 'dark' ? 1.4 : 2.1) + razor) * 255);
      } else {
        dd[idx] = dd[idx + 1] = dd[idx + 2] = 128; dd[idx + 3] = 255; sd[idx + 3] = 0;
      }
    }
  }
  dCtx.putImageData(dImg, 0, 0);
  sCtx.putImageData(sImg, 0, 0);
  return { dispUrl: dispCanvas.toDataURL('image/png'), specUrl: specCanvas.toDataURL('image/png'), scale: maxDisp * 2 };
}

const filterPool = new Map<string, string>();

function ensureGlassFilter(w: number, h: number, radius: number, variant: GlassVariant, mode: Mode): string | null {
  const defs = getSvgDefs();
  if (!defs) return null;
  const rw = Math.max(20, Math.round(w / 2) * 2), rh = Math.max(20, Math.round(h / 2) * 2), rr = Math.round(radius);
  const key = `${rw}_${rh}_${rr}_${variant}_${mode}`;
  const existing = filterPool.get(key);
  if (existing) { filterPool.delete(key); filterPool.set(key, existing); return existing; }

  if (filterPool.size >= MAX_CACHED_FILTERS) {
    const oldestKey = filterPool.keys().next().value;
    if (oldestKey) {
      const oldestId = filterPool.get(oldestKey);
      filterPool.delete(oldestKey);
      if (oldestId) document.getElementById(oldestId)?.remove();
    }
  }

  const preset = PRESETS[variant];
  const { dispUrl, specUrl, scale } = generateOpticsMaps(rw, rh, rr, preset, mode);
  const id = `ofvpn-lg-${key}`;
  const filter = document.createElementNS(SVG_NS, 'filter');
  filter.setAttribute('id', id);
  filter.setAttribute('x', '0%'); filter.setAttribute('y', '0%');
  filter.setAttribute('width', '100%'); filter.setAttribute('height', '100%');
  filter.setAttribute('filterUnits', 'objectBoundingBox');
  filter.setAttribute('primitiveUnits', 'userSpaceOnUse');
  filter.setAttribute('color-interpolation-filters', 'sRGB');

  const sR = (scale * (1 + preset.chroma)).toFixed(2), sG = scale.toFixed(2), sB = (scale * (1 - preset.chroma)).toFixed(2);
  const satNode = preset.brightBoost
    ? '<feComponentTransfer in="refracted" result="sat"><feFuncR type="linear" slope="1.03" intercept="0.01"/><feFuncG type="linear" slope="1.03" intercept="0.01"/><feFuncB type="linear" slope="1.03" intercept="0.01"/></feComponentTransfer>'
    : '<feColorMatrix in="refracted" type="saturate" values="1" result="sat"/>';
  filter.innerHTML =
    `<feImage href="${dispUrl}" x="0" y="0" width="${rw}" height="${rh}" preserveAspectRatio="none" result="dispMap"/>` +
    `<feDisplacementMap in="SourceGraphic" in2="dispMap" scale="${sR}" xChannelSelector="R" yChannelSelector="G" result="dR"/>` +
    '<feColorMatrix in="dR" type="matrix" values="1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0" result="cR"/>' +
    `<feDisplacementMap in="SourceGraphic" in2="dispMap" scale="${sG}" xChannelSelector="R" yChannelSelector="G" result="dG"/>` +
    '<feColorMatrix in="dG" type="matrix" values="0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0" result="cG"/>' +
    `<feDisplacementMap in="SourceGraphic" in2="dispMap" scale="${sB}" xChannelSelector="R" yChannelSelector="G" result="dB"/>` +
    '<feColorMatrix in="dB" type="matrix" values="0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0" result="cB"/>' +
    '<feBlend in="cR" in2="cG" mode="screen" result="rg"/>' +
    '<feBlend in="rg" in2="cB" mode="screen" result="refracted"/>' +
    satNode +
    `<feImage href="${specUrl}" x="0" y="0" width="${rw}" height="${rh}" preserveAspectRatio="none" result="specMap"/>` +
    '<feBlend in="sat" in2="specMap" mode="screen"/>';
  defs.appendChild(filter);
  filterPool.set(key, id);
  return id;
}

/** 为目标元素挂载真实 Snell 液态玻璃滤镜并自适应尺寸变化。 */
export function useLiquidGlass(
  ref: RefObject<HTMLElement | null>,
  opts: { enabled: boolean; variant: GlassVariant; radius: number; mode: Mode },
): void {
  const { enabled, variant, radius, mode } = opts;
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const clear = () => { el.style.backdropFilter = ''; el.style.removeProperty('-webkit-backdrop-filter'); };
    const forcedMq = typeof window !== 'undefined' ? window.matchMedia?.('(forced-colors: active)') : null;

    function apply() {
      if (!el || forcedMq?.matches) return clear();
      const w = el.offsetWidth, h = el.offsetHeight;
      if (w < 20 || h < 20) return;
      const id = ensureGlassFilter(w, h, radius, variant, mode);
      const preset = PRESETS[variant];
      if (id) {
        const val = `blur(${preset.blur}px) saturate(${preset.saturate}) url(#${id})`;
        el.style.backdropFilter = val;
        el.style.setProperty('-webkit-backdrop-filter', val);
      }
    }

    if (!enabled || !supportsSvgBackdropFilter() || forcedMq?.matches) {
      clear();
      if (!enabled || !supportsSvgBackdropFilter() || !forcedMq) return;
      const onForced = () => { if (!forcedMq.matches) apply(); };
      forcedMq.addEventListener?.('change', onForced);
      return () => { forcedMq.removeEventListener?.('change', onForced); clear(); };
    }

    const onForcedChange = () => { if (forcedMq?.matches) clear(); else apply(); };
    apply();
    const ro = new ResizeObserver(apply);
    ro.observe(el);
    forcedMq?.addEventListener?.('change', onForcedChange);
    return () => { ro.disconnect(); forcedMq?.removeEventListener?.('change', onForcedChange); clear(); };
  }, [ref, enabled, variant, radius, mode]);
}
