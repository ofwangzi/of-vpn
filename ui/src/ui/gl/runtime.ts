/**
 * 单共享 WebGL2 液态玻璃渲染调度器（移植自 bilalgursen/liquid-glass，MIT License）。
 * 全局仅维护 1 个离屏 WebGL2 Context，静止时停止 rAF，离屏自动暂停，不支持或高对比度时安全降级回 CSS。
 */
import { isWindowHidden, onWindowVisibilityChange } from '../../windowVisible';
import { createContext, use, useEffect, useState } from 'react';
import type { LensState } from './physics';

type GlassThemeName = 'light' | 'dark';

interface GlassTokens {
  surface: string; track: string; accent: string; accentInk: string;
  frostCenter: string; frostEdge: string; text: string; textMuted: string;
  segTrack: string; segFrostCenter: string; segFrostEdge: string;
}

const TOKENS: Record<GlassThemeName, GlassTokens> = {
  light: {
    surface: '#FFFFFF', track: '#D6D8DF', accent: '#2E6FA9', accentInk: '#FFFFFF',
    frostCenter: '#FFFFFF', frostEdge: '#E8EBF0', text: '#1D1D1F', textMuted: '#5C5C62',
    segTrack: 'rgba(29, 29, 31, 0.082)', segFrostCenter: '#FFFFFF', segFrostEdge: '#EEF0F4',
  },
  dark: {
    surface: '#202023', track: '#34343A', accent: '#73B8F8', accentInk: '#050D17',
    frostCenter: '#2C2C32', frostEdge: '#1C1C20', text: '#F2F2F5', textMuted: '#B6B6BE',
    segTrack: 'rgba(132, 132, 142, 0.22)', segFrostCenter: '#242428', segFrostEdge: '#17171A',
  },
};

interface GlassViewSpec {
  width: number; height: number; unit: number;
  step?: (dt: number, reducedMotion: boolean) => boolean;
  draw: (bg: CanvasRenderingContext2D, fg: CanvasRenderingContext2D, tokens: GlassTokens, theme: GlassThemeName) => LensState;
  fgUnderLens?: number; cursorLight?: boolean; overlayOnly?: boolean;
}

export interface GlassViewHandle { invalidate: () => void; dispose: () => void }

export function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number): void {
  const rr = Math.max(0, Math.min(r, w / 2, h / 2));
  ctx.beginPath();
  ctx.roundRect(x, y, Math.max(w, 0), Math.max(h, 0), rr);
}

export function drawTrack(
  ctx: CanvasRenderingContext2D,
  o: { x: number; y: number; length: number; height: number; fillEnd: number; track: string; accent: string; fillOpacity?: number },
): void {
  const { x, y, length, height, fillEnd } = o;
  roundRect(ctx, x, y - height / 2, length, height, height / 2);
  ctx.fillStyle = o.track;
  ctx.fill();
  const end = Math.max(x + height, fillEnd);
  if (fillEnd <= x || (o.fillOpacity ?? 1) <= 0) return;
  ctx.save();
  ctx.globalAlpha = o.fillOpacity ?? 1;
  roundRect(ctx, x, y - height / 2, end - x, height, height / 2);
  ctx.fillStyle = o.accent;
  ctx.fill();
  ctx.restore();
}

function hexToRgb(hex: string): [number, number, number] {
  const h = hex.replace('#', '');
  const n = parseInt(h.length === 3 ? h.replace(/./g, '$&$&') : h.slice(0, 6), 16);
  return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255];
}

let cachedFont = '';
export function uiFontFamily(): string {
  if (!cachedFont && typeof document !== 'undefined') {
    cachedFont = getComputedStyle(document.documentElement).getPropertyValue('--font-ui').trim() || getComputedStyle(document.body).fontFamily;
  }
  return cachedFont || 'system-ui, sans-serif';
}

const SHADER_DPR_REF = 2.27;
const QUAD = new Float32Array([-1, 1, 0, 1, -1, -1, 0, 0, 1, 1, 1, 1, -1, -1, 0, 0, 1, -1, 1, 0, 1, 1, 1, 1]);

const VERTEX = `#version 300 es
in vec2 aPos; in vec2 aUv; out vec2 vUv;
void main() { vUv = aUv; gl_Position = vec4(aPos, 0.0, 1.0); }`;

const LENS_COMMON = `#version 300 es
precision highp float; precision highp int; precision highp sampler2D;
layout( std140 ) uniform Lens {
  vec2 uSize; float uUnit; vec2 uCenter; vec2 uStretch; vec2 uHalf;
  float uRadius; float uBevel; float uRefract; vec2 uShift; float uMag; float uDisp;
  float uBlurC; float uBlurE; float uBlurShift; vec3 uSurface; float uTopRefl;
  vec3 uFrostCenter; vec3 uFrostEdge; float uFrost; float uInner;
  vec2 uLightDir; float uLightMix; float uDevicePx; float uRim; float uCaustic;
  vec4 uLight; float uLensOn; float uFgHide; float uShSoft; float uShOff; float uShOp;
};
in vec2 vUv; out vec4 outColor;
float rrSdf(vec2 p) { vec2 q = abs(p) - uHalf + vec2(uRadius); return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - uRadius; }
float domeH(float d) { return sqrt(1.0 - pow(1.0 - pow(clamp(-d / uBevel, 0.0, 1.0), 0.7142857142857143), 2.0)); }`;

const FRAGMENT = `${LENS_COMMON}
uniform sampler2D uBack; uniform sampler2D uFront;
void main() {
  vec2 px = vec2(vUv.x, 1.0 - vUv.y) * uSize, p = px / vec2(uUnit);
  vec4 base = texture(uBack, vUv);
  vec2 local = (p - uCenter) / uStretch;
  float dist = rrSdf(local), dxDist = rrSdf(local + vec2(1.25, 0.0)), dyDist = rrSdf(local + vec2(0.0, 1.25));
  float h = domeH(dist), hxVal = domeH(dxDist), hyVal = domeH(dyDist);
  vec3 normal = normalize(vec3(-((vec2(hxVal - h, hyVal - h) / 1.25) * 42.0), 1.0));
  float depth = clamp(1.0 - h, 0.0, 1.0), edge = smoothstep(uBevel * 0.35, 0.0, -dist);
  vec2 sdfDir = normalize(vec2(dxDist - dist, dyDist - dist) + vec2(1e-6));
  vec2 refr = -(sdfDir * uRefract * pow(edge, 1.6)), origin = uCenter + uShift, mag = local / (uMag * h + 1.0);
  float disp = uDisp * 0.35, lod = max(mix(uBlurC, uBlurE, pow(edge, 1.3)) + uBlurShift, 0.0);
  vec2 atG = (origin + mag + refr) * uUnit, atR = (origin + mag + refr * (disp + 1.0)) * uUnit, atB = (origin + mag + refr * (1.0 - disp)) * uUnit;
  vec4 tR = textureLod(uBack, clamp(vec2(atR.x / uSize.x, 1.0 - atR.y / uSize.y), vec2(0.0005), vec2(0.9995)), lod);
  vec4 tG = textureLod(uBack, clamp(vec2(atG.x / uSize.x, 1.0 - atG.y / uSize.y), vec2(0.0005), vec2(0.9995)), lod);
  vec4 tB = textureLod(uBack, clamp(vec2(atB.x / uSize.x, 1.0 - atB.y / uSize.y), vec2(0.0005), vec2(0.9995)), lod);
  vec3 glass = vec3((tR.xyz + (1.0 - tR.w) * uSurface).x, (tG.xyz + (1.0 - tG.w) * uSurface).y, (tB.xyz + (1.0 - tB.w) * uSurface).z);
  float nx = local.x / uHalf.x;
  glass *= pow(clamp(vec3(1.0) - vec3(1.0, 1.0, 0.72) * (((smoothstep(0.75, -0.05, local.y / uHalf.y) * (nx * -0.12 + 1.0)) * uTopRefl * 0.6) + 0.02), vec3(0.0), vec3(1.0)), vec3(0.45454545454545453));
  glass = mix(glass, mix(uFrostCenter, uFrostEdge, pow(depth, 1.6)), uFrost);
  float up = clamp(-sdfDir.y, 0.0, 1.0), left = clamp(-sdfDir.x, 0.0, 1.0), right = clamp(sdfDir.x, 0.0, 1.0), down = clamp(sdfDir.y, 0.0, 1.0);
  glass *= pow(clamp(1.0 - smoothstep(uBevel * -0.19, uBevel * -0.024, dist) * (up + left * 0.6 + right * 0.3 + down * 0.15) * uInner * 2.2, 0.0, 1.0), 0.45454545454545453);
  glass *= pow(clamp(1.0 - smoothstep(uBevel * -0.73, uBevel * -0.13, dist) * left * uInner * 2.0, 0.0, 1.0), 0.45454545454545453);
  glass *= pow(clamp(1.0 - exp(-pow((dist + uBevel * 0.45) / (uBevel * 0.26), 2.0)) * (right * 0.9 + up * 0.5 + left * 0.4 + down * 0.3) * uInner * 1.5, 0.0, 1.0), 0.45454545454545453);
  float lightCos = dot(sdfDir, uLightDir), facing = clamp(lightCos, 0.0, 1.0), away = clamp(-lightCos, 0.0, 1.0), lean = uLightMix * 0.4;
  vec3 rimCol = mix(vec3(1.0), mix(vec3(0.82, 0.9, 1.08), vec3(1.2, 0.95, 0.78), smoothstep(0.1, -0.5, nx)), down * 0.6);
  rimCol = mix(rimCol, vec3(0.12, 0.6, 1.2), mix(left, away, lean) * 0.85);
  float rimW = max(uDevicePx * 1.1, 1.0);
  glass += rimCol * (smoothstep(rimW * 1.6, 0.0, abs(dist + rimW * 1.8)) * mix(pow(right, 2.0) * exp(-pow(local.y / 30.0, 2.0)) * 0.9 + pow(down, 2.0) * 0.2 + pow(left, 2.0) * 0.55, pow(facing, 2.0) * 0.9 + pow(away, 2.0) * 0.55, lean) * uRim + pow(clamp(1.0 - normal.z, 0.0, 1.0), 6.0) * mix(right, facing, lean) * 0.02);
  glass += vec3(1.0, 0.92, 0.86) * (smoothstep(0.72, 0.98, depth) * down * uCaustic);
  glass = mix(glass, vec3(1.0), uLight.w * max(1.0 - length((p - uCenter) - uLight.xy) / max(uLight.z, 0.001), 0.0));
  float aa = max(fwidth(dist), 0.0001), mask = smoothstep(aa, -aa, dist) * uLensOn;
  vec4 fg = texture(uFront, vUv) * vec4(1.0 - (mask * (1.0 - uFrost) * uFgHide));
  float dNear = rrSdf(local - vec2(0.0, uShOff)), dFar = rrSdf(local - vec2(0.0, uShOff * 1.6));
  float keep = pow(clamp(1.0 - clamp(((1.0 - smoothstep(-6.0, uShSoft, dNear)) * uShOp + (1.0 - smoothstep(-10.0, uShSoft * 1.5, dFar)) * uShOp) * (smoothstep(-0.1, 0.9, local.y / uHalf.y) * 0.92 + 0.08) * smoothstep(-4.0, 14.0, dist), 0.0, 0.85) * smoothstep(0.0, 14.0, min(min(px.x, px.y), min(uSize.x - px.x, uSize.y - px.y))) * uLensOn, 0.0, 1.0), 0.45454545454545453);
  outColor = max(fg + mix(vec4(base.xyz * keep, base.w + (1.0 - base.w) * (1.0 - keep)), vec4(clamp(glass, 0.0, 1.0), 1.0), mask) * (1.0 - fg.w), 0.0);
}`;

const OVERLAY_FRAGMENT = `${LENS_COMMON}
void main() {
  vec2 px = vec2(vUv.x, 1.0 - vUv.y) * uSize, local = (px / vec2(uUnit) - uCenter) / uStretch;
  float dist = rrSdf(local), dxDist = rrSdf(local + vec2(1.25, 0.0)), dyDist = rrSdf(local + vec2(0.0, 1.25));
  vec2 sdfDir = normalize(vec2(dxDist - dist, dyDist - dist) + vec2(1e-6));
  float aa = max(fwidth(dist), 0.0001), inside = smoothstep(aa, -aa, dist) * uLensOn;
  vec2 effLight = normalize(mix(normalize(vec2(-0.68, -0.73)), uLightDir, uLightMix * 0.42));
  float facing = clamp(dot(sdfDir, effLight), 0.0, 1.0), away = clamp(-dot(sdfDir, effLight), 0.0, 1.0);
  float rimW = max(uDevicePx * 1.25, 0.95);
  float razor = smoothstep(rimW * 1.75, 0.0, abs(dist + rimW * 1.05));
  float outerHair = smoothstep(rimW * 1.25, 0.0, abs(dist - rimW * 0.25)) * uLensOn;
  float bevelGlow = smoothstep(uBevel * 0.52, 0.0, -dist) * inside;
  vec3 specCol = mix(vec3(0.97, 0.99, 1.0), vec3(0.58, 0.84, 1.0), away * 0.62);
  float rimAlpha = razor * (0.24 + pow(facing, 1.65) * 0.76 + pow(away, 2.0) * 0.48) * uRim * inside;
  float topBand = smoothstep(0.42, -0.95, local.y / max(uHalf.y, 1.0)) * smoothstep(uBevel * 0.65, 0.0, -dist) * inside;
  float dispRing = smoothstep(rimW * 4.6, rimW * 0.6, abs(dist + rimW * 2.2)) * inside * uDisp;
  vec3 prismCol = mix(vec3(0.46, 0.78, 1.0), vec3(1.0, 0.86, 0.74), smoothstep(-0.6, 0.6, local.x / max(uHalf.x, 1.0)));
  float thickShadow = exp(-pow((dist + 3.2) / 2.6, 2.0)) * inside * uInner * (0.35 + clamp(sdfDir.y, 0.0, 1.0) * 0.65);
  float caustic = smoothstep(uBevel * 0.55, 0.0, -dist) * clamp(sdfDir.y, 0.0, 1.0) * inside * uCaustic;
  vec3 addLight = specCol * rimAlpha + vec3(topBand * uTopRefl * 0.24) + prismCol * (dispRing * 0.26 + bevelGlow * pow(facing, 2.4) * uRim * 0.16) + vec3(0.96, 0.94, 1.0) * (caustic * 0.45);
  float addAlpha = clamp(rimAlpha + topBand * uTopRefl * 0.24 + dispRing * 0.24 + caustic * 0.35, 0.0, 0.94);
  float dNear = rrSdf(local - vec2(0.0, uShOff)), dFar = rrSdf(local - vec2(0.0, uShOff * 1.65));
  float edgeFade = smoothstep(0.0, 14.0, min(min(px.x, px.y), min(uSize.x - px.x, uSize.y - px.y)));
  float outShadow = ((1.0 - smoothstep(-2.0, uShSoft, dNear)) * uShOp + (1.0 - smoothstep(-4.0, uShSoft * 1.55, dFar)) * uShOp * 0.72) * smoothstep(-1.0, 4.0, dist) * edgeFade * uLensOn;
  float darkAlpha = clamp(outShadow + thickShadow * 0.42 + outerHair * (0.08 + uInner * 0.12), 0.0, 0.80);
  outColor = vec4(clamp(addLight, 0.0, 1.0), clamp(addAlpha + darkAlpha * (1.0 - addAlpha), 0.0, 1.0));
}`;

const UNIFORMS = [
  'uSize', 'uUnit', 'uCenter', 'uStretch', 'uHalf', 'uRadius', 'uBevel', 'uRefract',
  'uShift', 'uMag', 'uDisp', 'uBlurC', 'uBlurE', 'uBlurShift', 'uSurface', 'uTopRefl',
  'uFrostCenter', 'uFrostEdge', 'uFrost', 'uInner', 'uLightDir', 'uLightMix', 'uDevicePx',
  'uRim', 'uCaustic', 'uLight', 'uLensOn', 'uFgHide', 'uShSoft', 'uShOff', 'uShOp',
] as const;

type UniformKey = (typeof UNIFORMS)[number];
type ViewUniforms = {
  size: [number, number]; unit: number; devicePx: number; blurShift: number;
  center: [number, number]; half: [number, number]; radius: number; bevel: number;
  refract: number; mag: number; disp: number; blurC: number; blurE: number;
  frost: number; rim: number; caustic: number; inner: number; topRefl: number;
  shOp: number; shSoft: number; shOff: number; stretch: [number, number]; shift: [number, number];
  frostCenter: [number, number, number]; frostEdge: [number, number, number]; surface: [number, number, number];
  lensOn: number; lightDir: [number, number]; lightMix: number; light: [number, number, number, number]; fgHide: number;
};

interface View {
  canvas: HTMLCanvasElement; ctx: CanvasRenderingContext2D; spec: () => GlassViewSpec;
  bgCanvas: HTMLCanvasElement; fgCanvas: HTMLCanvasElement; bgTex: WebGLTexture | null; fgTex: WebGLTexture | null;
  u: ViewUniforms; devW: number; devH: number; dpr: number; dirty: boolean; visible: boolean;
  lensX: number; lensY: number; aim: number;
}

const makeLayer = () => { const c = document.createElement('canvas'); c.width = c.height = 2; return c; };
const createUniforms = (): ViewUniforms => ({
  size: [1, 1], unit: 1, devicePx: 1, blurShift: 0, center: [0, 0], half: [1, 1],
  radius: 1, bevel: 1, refract: 0, mag: 0, disp: 0, blurC: 0.35, blurE: 2.2,
  frost: 0, rim: 0.55, caustic: 0.08, inner: 0.1, topRefl: 0.3, shOp: 0.12, shSoft: 34, shOff: 22,
  stretch: [1, 1], shift: [0, 0], frostCenter: [0.98, 0.98, 0.99], frostEdge: [0.89, 0.89, 0.91],
  surface: [0.125, 0.125, 0.137], lensOn: 1, lightDir: [0, -1], lightMix: 0, light: [0, 0, 1, 0], fgHide: 0,
});
const currentTheme = (): GlassThemeName => (typeof document !== 'undefined' && document.documentElement.classList.contains('theme-light') ? 'light' : 'dark');

interface GlassRuntime { createView: (canvas: HTMLCanvasElement, spec: () => GlassViewSpec) => GlassViewHandle | null; wake: () => void; invalidateAll: () => void }
let cachedRuntime: GlassRuntime | null | undefined;

export function getGlassRuntime(): GlassRuntime | null {
  if (typeof window === 'undefined' || typeof document === 'undefined') return null;
  if (cachedRuntime !== undefined) return cachedRuntime;
  const glCanvas = document.createElement('canvas');
  const gl = glCanvas.getContext('webgl2', { alpha: true, premultipliedAlpha: true, antialias: false, depth: false, stencil: false });
  if (!gl) return (cachedRuntime = null);

  let glW = 0, glH = 0, alive = false;
  let at = {} as Record<UniformKey, number>;
  let block = new Float32Array(0);
  let mainProg: WebGLProgram | null = null, overlayProg: WebGLProgram | null = null, activeProg: WebGLProgram | null = null;

  const setUp = (): boolean => {
    const compile = (type: number, src: string) => {
      const sh = gl.createShader(type);
      if (!sh) return null;
      gl.shaderSource(sh, src); gl.compileShader(sh);
      return sh;
    };
    const buildProg = (fragSrc: string) => {
      const vs = compile(gl.VERTEX_SHADER, VERTEX), fs = compile(gl.FRAGMENT_SHADER, fragSrc), p = gl.createProgram();
      if (!vs || !fs || !p) return null;
      gl.attachShader(p, vs); gl.attachShader(p, fs);
      gl.bindAttribLocation(p, 0, 'aPos'); gl.bindAttribLocation(p, 1, 'aUv');
      gl.linkProgram(p);
      const ok = Boolean(gl.getProgramParameter(p, gl.LINK_STATUS));
      gl.deleteShader(vs); gl.deleteShader(fs);
      if (!ok) { gl.deleteProgram(p); return null; }
      gl.uniformBlockBinding(p, gl.getUniformBlockIndex(p, 'Lens'), 0);
      return p;
    };
    const prog = buildProg(FRAGMENT), oProg = buildProg(OVERLAY_FRAGMENT);
    if (!prog || !oProg) return false;
    mainProg = activeProg = prog; overlayProg = oProg;
    gl.useProgram(prog);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, QUAD, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 16, 0);
    gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 2, gl.FLOAT, false, 16, 8);
    const lensIdx = gl.getUniformBlockIndex(prog, 'Lens');
    const indices = gl.getUniformIndices(prog, [...UNIFORMS]);
    if (!indices) return false;
    const offsets = gl.getActiveUniforms(prog, indices, gl.UNIFORM_OFFSET) as number[];
    at = Object.fromEntries(UNIFORMS.map((name, i) => [name, offsets[i] / 4])) as Record<UniformKey, number>;
    block = new Float32Array((gl.getActiveUniformBlockParameter(prog, lensIdx, gl.UNIFORM_BLOCK_DATA_SIZE) as number) / 4);
    gl.bindBufferBase(gl.UNIFORM_BUFFER, 0, gl.createBuffer());
    gl.bufferData(gl.UNIFORM_BUFFER, block.byteLength, gl.DYNAMIC_DRAW);
    gl.uniform1i(gl.getUniformLocation(prog, 'uBack'), 0);
    gl.uniform1i(gl.getUniformLocation(prog, 'uFront'), 1);
    gl.disable(gl.BLEND); gl.disable(gl.DEPTH_TEST);
    gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true);
    gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true);
    gl.pixelStorei(gl.UNPACK_COLORSPACE_CONVERSION_WEBGL, gl.NONE);
    return true;
  };

  if (!(alive = setUp())) return (cachedRuntime = null);

  const views = new Set<View>();
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  let raf = 0, last = 0;
  const wake = () => { if (!raf && views.size > 0 && !isWindowHidden()) raf = requestAnimationFrame(tick); };
  onWindowVisibilityChange(() => {
    if (isWindowHidden()) {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
      last = 0;
      return;
    }
    for (const v of views) v.dirty = true;
    wake();
  });
  const invalidateAll = () => { cachedFont = ''; for (const v of views) v.dirty = true; wake(); };

  glCanvas.addEventListener('webglcontextlost', e => { e.preventDefault(); alive = false; });
  glCanvas.addEventListener('webglcontextrestored', () => {
    for (const v of views) { v.bgTex = v.fgTex = null; v.dirty = true; }
    glW = glCanvas.width; glH = glCanvas.height; alive = setUp(); wake();
  });

  const io = new IntersectionObserver(entries => {
    for (const entry of entries) for (const v of views) if (v.canvas === entry.target) { v.visible = entry.isIntersecting; if (v.visible) v.dirty = true; }
    wake();
  });
  new MutationObserver(invalidateAll).observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'data-style', 'data-reduced-transparency', 'lang'] });

  const pointer = { x: 0, y: 0, active: false, moved: false, mix: 0 };
  window.addEventListener('pointermove', e => { if (!views.size) return; pointer.x = e.clientX; pointer.y = e.clientY; pointer.active = pointer.moved = true; wake(); }, { passive: true });
  document.documentElement.addEventListener('pointerleave', () => { if (!views.size) return; pointer.active = false; pointer.moved = true; wake(); });
  for (const ev of ['pointerdown', 'pointerup', 'pointercancel'] as const) window.addEventListener(ev, wake, { passive: true, capture: true });

  const upload = (tex: WebGLTexture | null, unit: number, layer: HTMLCanvasElement, mipmapped: boolean): WebGLTexture | null => {
    gl.activeTexture(gl.TEXTURE0 + unit);
    if (!tex) {
      tex = gl.createTexture();
      if (!tex) return null;
      gl.bindTexture(gl.TEXTURE_2D, tex);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, mipmapped ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR);
    } else gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, layer);
    if (mipmapped) gl.generateMipmap(gl.TEXTURE_2D);
    return tex;
  };

  const resizeLayers = (v: View, spec: GlassViewSpec) => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const devW = Math.max(2, Math.round(spec.width * dpr)), devH = Math.max(2, Math.round(spec.height * dpr));
    if (devW === v.devW && devH === v.devH && dpr === v.dpr) return;
    v.devW = v.canvas.width = v.bgCanvas.width = v.fgCanvas.width = devW;
    v.devH = v.canvas.height = v.bgCanvas.height = v.fgCanvas.height = devH;
    v.dpr = dpr;
  };

  const aimLight = (v: View, spec: GlassViewSpec): boolean => {
    const rect = v.canvas.getBoundingClientRect();
    const dx = pointer.x - (rect.left + v.lensX * spec.unit), dy = pointer.y - (rect.top + v.lensY * spec.unit);
    const aim = Math.hypot(dx, dy) > 0.5 ? Math.round(Math.atan2(dy, dx) * (360 / Math.PI)) : v.aim;
    const mix = spec.cursorLight ? pointer.mix : 0;
    const same = mix === v.u.lightMix && (mix === 0 || aim === v.aim);
    if (aim !== v.aim) { v.aim = aim; v.u.lightDir[0] = Math.cos((aim * Math.PI) / 360); v.u.lightDir[1] = Math.sin((aim * Math.PI) / 360); }
    v.u.lightMix = mix;
    return !same;
  };

  const present = (v: View, overlayOnly = false) => {
    if (!alive || (!overlayOnly && (!v.bgTex || !v.fgTex))) return;
    const targetProg = overlayOnly ? overlayProg : mainProg;
    if (!targetProg) return;
    if (activeProg !== targetProg) { gl.useProgram(targetProg); activeProg = targetProg; }
    if (glW < v.devW || glH < v.devH) { glW = glCanvas.width = Math.max(glW, v.devW); glH = glCanvas.height = Math.max(glH, v.devH); }
    gl.viewport(0, glH - v.devH, v.devW, v.devH);
    if (!overlayOnly && v.bgTex && v.fgTex) {
      gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, v.bgTex);
      gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, v.fgTex);
    }
    const u = v.u;
    block.set(u.size, at.uSize); block[at.uUnit] = u.unit; block[at.uDevicePx] = u.devicePx; block[at.uBlurShift] = u.blurShift;
    block.set(u.center, at.uCenter); block.set(u.half, at.uHalf); block[at.uRadius] = u.radius; block[at.uBevel] = u.bevel;
    block[at.uRefract] = u.refract; block[at.uMag] = u.mag; block[at.uDisp] = u.disp; block[at.uBlurC] = u.blurC; block[at.uBlurE] = u.blurE;
    block[at.uFrost] = u.frost; block[at.uRim] = u.rim; block[at.uCaustic] = u.caustic; block[at.uInner] = u.inner; block[at.uTopRefl] = u.topRefl;
    block[at.uShOp] = u.shOp; block[at.uShSoft] = u.shSoft; block[at.uShOff] = u.shOff;
    block.set(u.stretch, at.uStretch); block.set(u.shift, at.uShift);
    block.set(u.frostCenter, at.uFrostCenter); block.set(u.frostEdge, at.uFrostEdge); block.set(u.surface, at.uSurface);
    block[at.uLensOn] = u.lensOn; block.set(u.lightDir, at.uLightDir); block[at.uLightMix] = u.lightMix;
    block.set(u.light, at.uLight); block[at.uFgHide] = u.fgHide;
    gl.bufferSubData(gl.UNIFORM_BUFFER, 0, block);
    gl.drawArrays(gl.TRIANGLES, 0, 6);
    v.ctx.clearRect(0, 0, v.devW, v.devH);
    v.ctx.drawImage(glCanvas, 0, 0, v.devW, v.devH, 0, 0, v.devW, v.devH);
  };

  const render = (v: View) => {
    const spec = v.spec();
    resizeLayers(v, spec);
    const theme = currentTheme(), tokens = TOKENS[theme];
    const bg = v.bgCanvas.getContext('2d'), fg = v.fgCanvas.getContext('2d');
    if (!bg || !fg) return;
    for (const ctx of [bg, fg]) { ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, v.devW, v.devH); ctx.setTransform(v.dpr, 0, 0, v.dpr, 0, 0); }
    const lens = spec.draw(bg, fg, tokens, theme);
    if (alive && !spec.overlayOnly) { v.bgTex = upload(v.bgTex, 0, v.bgCanvas, true); v.fgTex = upload(v.fgTex, 1, v.fgCanvas, false); }
    const u = v.u;
    u.size[0] = v.devW; u.size[1] = v.devH; u.unit = spec.unit * v.dpr; u.devicePx = 1 / (spec.unit * v.dpr);
    u.blurShift = Math.log2(Math.max((spec.unit * v.dpr) / SHADER_DPR_REF, 1e-3));
    u.center[0] = lens.x; u.center[1] = lens.y; u.half[0] = Math.max(lens.hx, 0.5); u.half[1] = Math.max(lens.hy, 0.5);
    u.radius = Math.max(0, Math.min(lens.radius, Math.min(lens.hx, lens.hy) - 0.5)); u.bevel = Math.max(lens.bevel, 1);
    u.refract = lens.refract; u.mag = lens.mag; u.disp = lens.disp; u.blurC = lens.blurCenter; u.blurE = lens.blurEdge;
    u.frost = lens.frost; u.rim = lens.rim; u.caustic = lens.caustic; u.inner = lens.inner; u.topRefl = lens.topRefl;
    u.shOp = lens.shadowOpacity; u.shSoft = lens.shadowSoftness; u.shOff = lens.shadowOffset;
    u.stretch[0] = lens.stretchX; u.stretch[1] = lens.stretchY; u.shift[0] = lens.shiftX; u.shift[1] = 0;
    u.frostCenter = hexToRgb(lens.frostCenter ?? tokens.frostCenter);
    u.frostEdge = hexToRgb(lens.frostEdge ?? tokens.frostEdge);
    u.surface = hexToRgb(lens.surface ?? tokens.surface);
    u.lensOn = lens.visible === false ? 0 : 1; u.fgHide = spec.fgUnderLens ?? 0; u.light = lens.pointerLight ?? [0, 0, 1, 0];
    v.lensX = lens.x; v.lensY = lens.y;
    aimLight(v, spec);
    present(v, Boolean(spec.overlayOnly));
  };

  function tick(now: number) {
    raf = 0;
    // Hidden window (incl. closed to tray): stop the loop; visibility change wakes it again.
    if (isWindowHidden()) { last = 0; return; }
    const dt = last ? Math.min((now - last) / 1000, 1 / 30) : 1 / 60;
    last = now;
    const mixTarget = pointer.active ? 1 : 0, mixBefore = pointer.mix;
    pointer.mix = reducedMotion.matches ? mixTarget : pointer.mix + (mixTarget - pointer.mix) * Math.min(1, dt * 6);
    if (Math.abs(pointer.mix - mixTarget) < 0.002) pointer.mix = mixTarget;
    const relight = pointer.moved || pointer.mix !== mixBefore;
    pointer.moved = false;
    let running = pointer.mix !== mixTarget;
    for (const v of views) {
      const spec = v.spec();
      const moving = spec.step?.(dt, reducedMotion.matches) ?? false;
      if (moving) running = true;
      if (!v.visible) continue;
      if (moving || v.dirty) { v.dirty = false; render(v); }
      else if (relight && v.devW > 0 && spec.cursorLight && aimLight(v, spec)) present(v, Boolean(spec.overlayOnly));
    }
    if (running) raf = requestAnimationFrame(tick);
    else last = 0;
  }

  return (cachedRuntime = {
    createView(canvas, spec) {
      const ctx = canvas.getContext('2d', { willReadFrequently: false });
      if (!ctx) return null;
      const v: View = {
        canvas, ctx, spec, bgCanvas: makeLayer(), fgCanvas: makeLayer(), bgTex: null, fgTex: null,
        u: createUniforms(), devW: 0, devH: 0, dpr: 0, dirty: true, visible: true, lensX: 0, lensY: 0, aim: 9999,
      };
      views.add(v); io.observe(canvas); resizeLayers(v, spec()); wake();
      return {
        invalidate: () => { v.dirty = true; wake(); },
        dispose: () => {
          views.delete(v); io.unobserve(canvas);
          if (v.bgTex) gl.deleteTexture(v.bgTex);
          if (v.fgTex) gl.deleteTexture(v.fgTex);
          v.bgCanvas.width = v.bgCanvas.height = v.fgCanvas.width = v.fgCanvas.height = 0;
        },
      };
    },
    wake,
    invalidateAll,
  });
}

export function isForcedColorsActive(): boolean {
  return typeof window !== 'undefined' && Boolean(window.matchMedia?.('(forced-colors: active)').matches);
}

/** 内容层使用标准控件，避免为不可见的玻璃特效创建 WebGL 视图。 */
export const SolidSurface = createContext(false);

/** 响应式判定当前环境是否允许启用 WebGL2 液态玻璃。 */
export function useLiquidGlassEnabled(apple: boolean, reducedTransparency: boolean): boolean {
  const [forced, setForced] = useState(isForcedColorsActive);
  useEffect(() => {
    const mq = typeof window !== 'undefined' ? window.matchMedia?.('(forced-colors: active)') : null;
    if (!mq) return;
    const sync = () => setForced(mq.matches);
    sync();
    mq.addEventListener?.('change', sync);
    return () => mq.removeEventListener?.('change', sync);
  }, []);
  const solid = use(SolidSurface);
  return apple && !solid && !reducedTransparency && !forced;
}
