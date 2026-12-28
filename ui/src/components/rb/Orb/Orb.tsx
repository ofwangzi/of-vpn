'use client';
// Adapted from React Bits (https://github.com/DavidHDev/react-bits)
// Copyright (c) 2026 David Haz — MIT + Commons Clause License Condition v1.0 (see licenses/REACT-BITS-LICENSE.md)

import { useEffect, useRef, type CSSProperties } from 'react';

export interface OrbProps {
  colors?: string[];
  backgroundColor?: string;
  size?: number;
  glow?: number;
  bleed?: number;
  wobble?: number;
  highlight?: number;
  trail?: number;
  speed?: number;
  hoverIntensity?: number;
  rotateOnHover?: boolean;
  forceHoverState?: boolean;
  followCursor?: boolean;
  clickPulse?: boolean;
  intro?: boolean;
  opacity?: number;
  paused?: boolean;
  dpr?: number;
  className?: string;
  style?: CSSProperties;
}

const INTRO_SECONDS = 1.1;
const VERTEX = `#version 300 es
in vec2 aPosition;
void main() { gl_Position = vec4(aPosition, 0.0, 1.0); }`;

const FRAGMENT = `#version 300 es
precision highp float;
uniform vec2 uResolution;
uniform float uTime, uRotation, uAwake, uScale, uWobble, uGlow, uBleed, uHighlight, uSwirl, uOrbit, uReveal, uOpacity, uTrail;
uniform vec3 uBackground, uColor1, uColor2, uColor3;
out vec4 outColor;

vec3 hash33(vec3 p3) {
  p3 = fract(p3 * vec3(0.1031, 0.11369, 0.13787));
  p3 += dot(p3, p3.yxz + 19.19);
  return -1.0 + 2.0 * fract(vec3(p3.x + p3.y, p3.x + p3.z, p3.y + p3.z) * p3.zyx);
}
float snoise3(vec3 p) {
  const float K1 = 0.333333333, K2 = 0.166666667;
  vec3 i = floor(p + (p.x + p.y + p.z) * K1);
  vec3 d0 = p - (i - (i.x + i.y + i.z) * K2);
  vec3 e = step(vec3(0.0), d0 - d0.yzx);
  vec3 i1 = e * (1.0 - e.zxy);
  vec3 i2 = 1.0 - e.zxy * (1.0 - e);
  vec3 d1 = d0 - (i1 - K2), d2 = d0 - (i2 - K1), d3 = d0 - 0.5;
  vec4 h = max(0.6 - vec4(dot(d0, d0), dot(d1, d1), dot(d2, d2), dot(d3, d3)), 0.0);
  vec4 n = h * h * h * h * vec4(dot(d0, hash33(i)), dot(d1, hash33(i + i1)), dot(d2, hash33(i + i2)), dot(d3, hash33(i + 1.0)));
  return dot(vec4(31.316), n);
}
float light1(float i, float a, float d) { return i / (1.0 + d * a); }
float light2(float i, float a, float d) { return i / (1.0 + d * d * a); }

vec4 draw(vec2 uv) {
  float len = length(uv);
  vec2 dir = len > 0.0001 ? uv / len : vec2(1.0, 0.0);
  float ang = atan(dir.y, dir.x);
  float invLen = len > 0.0 ? 1.0 / len : 0.0;
  float bgLuminance = dot(uBackground, vec3(0.299, 0.587, 0.114));

  float n0 = snoise3(vec3(uv * 0.65, uTime * 0.5)) * 0.5 + 0.5;
  float r0 = mix(0.8 - 0.04 * uWobble, 0.8 + 0.04 * uWobble, n0);
  float d0 = distance(uv, (r0 * invLen) * uv);
  float v0 = light1(1.0, 10.0 / uGlow, d0) * smoothstep(r0 * 1.05, r0, len);
  float reach = max(uBleed, 0.04);
  float innerFade = smoothstep(r0 * (1.0 - 0.2 * reach), r0 * (1.0 - 0.05 * reach), len);
  v0 *= mix(innerFade, 1.0, bgLuminance * 0.7 * min(uBleed, 1.0));
  float body = smoothstep(0.8 - 0.2 * reach, 0.8, len);
  float cl = cos(ang + uSwirl) * 0.5 + 0.5;

  vec2 head = vec2(cos(uOrbit), sin(uOrbit));
  float d = distance(uv, head * r0);
  float lag = atan(head.x * dir.y - head.y * dir.x, dot(dir, head));
  float trail = uTrail > 0.0 ? smoothstep(0.0, 0.35, lag) * exp(-max(lag, 0.0) * 2.6 / uTrail) : 0.0;
  float v1 = (light2(1.5, 5.0, d) + trail * 0.6) * uHighlight * light1(1.0, 50.0, d0);
  float v2 = smoothstep(1.0, mix(0.6, 1.0, n0 * 0.5), len);
  float heat = pow(clamp((v0 * v2 * body) / 0.82, 0.0, 1.0), 3.0);
  float bloom = light2(1.0, 160.0 / uGlow, max(len - r0, 0.0)) * smoothstep(0.4, 0.0, len - r0) * step(r0, len);
  vec3 colBase = mix(uColor1, uColor2, cl);

  vec3 darkCol = mix(uColor3, colBase, v0);
  darkCol = clamp((darkCol + v1) * v2 * body * (1.0 + uAwake) + mix(colBase, vec3(1.0), 0.25) * heat * 0.28 + colBase * bloom * 0.1, 0.0, 1.0);

  vec3 lightCol = (colBase + v1) * mix(1.0, v2 * body, mix(1.0, 0.1, bgLuminance));
  lightCol = mix(uBackground, lightCol, clamp(v0, 0.0, 1.0));
  lightCol = mix(lightCol, colBase, clamp(v0, 0.0, 1.0) * clamp(uAwake, 0.0, 0.6));
  lightCol = clamp(mix(lightCol, vec3(1.0), clamp(v1 * 0.35, 0.0, 0.6)), 0.0, 1.0);

  vec3 finalCol = mix(darkCol, lightCol, bgLuminance);
  float alpha = max(max(finalCol.r, finalCol.g), finalCol.b);
  return vec4(finalCol / (alpha + 1e-5), alpha);
}

void main() {
  vec2 uv = (gl_FragCoord.xy - uResolution * 0.5) / min(uResolution.x, uResolution.y) * 2.0 * uScale;
  float s = sin(uRotation), c = cos(uRotation);
  vec4 col = draw(vec2(c * uv.x - s * uv.y, s * uv.x + c * uv.y));
  float dither = (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453) - 0.5) / 255.0;
  float alpha = clamp(col.a * uReveal * uOpacity + dither, 0.0, 1.0);
  outColor = vec4(col.rgb * alpha * alpha, alpha);
}`;

const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v));

const link = (gl: WebGL2RenderingContext) => {
  const compile = (type: number, src: string) => {
    const s = gl.createShader(type);
    if (!s) return null;
    gl.shaderSource(s, src);
    gl.compileShader(s);
    if (gl.getShaderParameter(s, gl.COMPILE_STATUS)) return s;
    gl.deleteShader(s);
    return null;
  };
  const vs = compile(gl.VERTEX_SHADER, VERTEX);
  const fs = compile(gl.FRAGMENT_SHADER, FRAGMENT);
  const program = gl.createProgram();
  if (!vs || !fs || !program) return null;
  gl.attachShader(program, vs);
  gl.attachShader(program, fs);
  gl.bindAttribLocation(program, 0, 'aPosition');
  gl.linkProgram(program);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) { gl.deleteProgram(program); return null; }
  const uniforms: Record<string, WebGLUniformLocation | null> = {};
  const count = gl.getProgramParameter(program, gl.ACTIVE_UNIFORMS);
  for (let i = 0; i < count; i++) {
    const info = gl.getActiveUniform(program, i);
    if (info) uniforms[info.name] = gl.getUniformLocation(program, info.name);
  }
  return { program, uniforms };
};

export default function Orb({
  colors = ['#9c43fe', '#4cc2e9', '#101499'],
  backgroundColor = '#000000',
  size = 1,
  glow = 1,
  bleed = 1,
  wobble = 1,
  highlight = 1,
  trail = 1,
  speed = 1,
  hoverIntensity = 1,
  rotateOnHover = true,
  forceHoverState = false,
  intro = true,
  opacity = 1,
  paused = false,
  dpr,
  className = '',
  style
}: OrbProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const wakeRef = useRef<(() => void) | null>(null);
  const palette = Array.isArray(colors) ? colors : [];
  const cfg = {
    colors: [palette[0] ?? '#9c43fe', palette[1] ?? palette[0] ?? '#4cc2e9', palette[2] ?? '#101499'].map(String),
    backgroundColor: String(backgroundColor),
    size: clamp(size, 0.1, 3),
    glow: clamp(glow, 0.1, 5),
    bleed: clamp(bleed, 0, 4),
    wobble: Math.max(0, wobble),
    highlight: Math.max(0, highlight),
    trail: Math.max(0, trail),
    speed,
    hoverIntensity: Math.max(0, hoverIntensity),
    rotateOnHover,
    forceHoverState,
    intro,
    opacity: clamp(opacity, 0, 1),
    paused,
    dpr
  };
  const cfgRef = useRef(cfg);
  useEffect(() => { cfgRef.current = cfg; });

  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    const gl = canvas?.getContext('webgl2', { alpha: true, premultipliedAlpha: true, antialias: false, depth: false, stencil: false });
    if (!container || !canvas || !gl) return;
    const prog = link(gl);
    if (!prog) return;
    const u = prog.uniforms;

    const buffer = gl.createBuffer();
    const vao = gl.createVertexArray();
    gl.bindVertexArray(vao);
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);

    const probe = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    const cache = new Map<string, number[]>();
    const parse = (value: string) => {
      const hit = cache.get(value);
      if (hit) return hit;
      let rgb = [0, 0, 0];
      if (probe) {
        probe.clearRect(0, 0, 1, 1);
        probe.fillStyle = '#000000';
        probe.fillStyle = value;
        probe.fillRect(0, 0, 1, 1);
        const [r, g, b, a] = probe.getImageData(0, 0, 1, 1).data;
        rgb = a ? [r / 255, g / 255, b / 255] : [0, 0, 0];
      }
      cache.set(value, rgb);
      return rgb;
    };

    const st = { time: 0, swirl: 0, orbit: 0, rotation: 0, hover: 0, kick: cfgRef.current.intro && !reduce ? 2.5 : 0, reveal: cfgRef.current.intro && !reduce ? 0 : 1 };
    let raf = 0;
    let last = 0;
    let visible = true;

    const render = () => {
      const s = cfgRef.current;
      const [c1, c2, c3] = s.colors.map(parse);
      const back = st.reveal - 1;
      const grow = 1 + 2.2 * back * back * back + 1.2 * back * back;
      const rv = Math.min(1, st.reveal / 0.55);
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.useProgram(prog.program);
      gl.bindVertexArray(vao);
      gl.uniform2f(u.uResolution, canvas.width, canvas.height);
      gl.uniform1f(u.uTime, st.time);
      gl.uniform1f(u.uAwake, st.hover * s.hoverIntensity * 0.18);
      gl.uniform1f(u.uRotation, st.rotation);
      gl.uniform3fv(u.uBackground, parse(s.backgroundColor));
      gl.uniform3fv(u.uColor1, c1);
      gl.uniform3fv(u.uColor2, c2);
      gl.uniform3fv(u.uColor3, c3);
      gl.uniform1f(u.uScale, 1 / (s.size * (0.62 + 0.38 * grow)));
      gl.uniform1f(u.uWobble, s.wobble);
      gl.uniform1f(u.uGlow, s.glow);
      gl.uniform1f(u.uBleed, s.bleed);
      gl.uniform1f(u.uHighlight, s.highlight);
      gl.uniform1f(u.uSwirl, st.swirl);
      gl.uniform1f(u.uOrbit, st.orbit);
      gl.uniform1f(u.uReveal, rv * rv * (3 - 2 * rv));
      gl.uniform1f(u.uOpacity, s.opacity);
      gl.uniform1f(u.uTrail, s.trail);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    };

    const frame = (now: number) => {
      raf = 0;
      if (!visible || document.hidden) return;
      const s = cfgRef.current;
      const dt = last ? clamp((now - last) / 1000, 0.0005, 0.05) : 1 / 60;
      last = now;
      if (s.paused) { st.reveal = 1; render(); last = 0; return; }
      const motion = reduce ? 0 : 1;
      st.hover += ((s.forceHoverState ? 1 : 0) - st.hover) * (1 - Math.exp(-dt / 0.16));
      const step = dt * s.speed * motion;
      st.time += step;
      st.swirl += step * 2 * (1 + st.kick);
      if (s.rotateOnHover) st.rotation += dt * 0.3 * st.hover * motion;
      st.orbit = Math.atan2(Math.sin(st.orbit - step), Math.cos(st.orbit - step));
      st.kick *= Math.exp(-dt * 2.5);
      if (!s.intro || reduce) st.reveal = 1;
      else if (st.reveal < 1) st.reveal = Math.min(1, st.reveal + dt / INTRO_SECONDS);
      render();
      raf = requestAnimationFrame(frame);
    };

    const wake = () => { if (!raf && visible && !document.hidden) raf = requestAnimationFrame(frame); };
    const resize = () => {
      const s = cfgRef.current;
      const ratio = Math.min(s.dpr || window.devicePixelRatio || 1, 2);
      canvas.width = Math.max(1, Math.round(Math.max(1, container.clientWidth) * ratio));
      canvas.height = Math.max(1, Math.round(Math.max(1, container.clientHeight) * ratio));
      render();
      wake();
    };
    const onVis = () => { last = 0; wake(); };
    const ro = new ResizeObserver(resize);
    ro.observe(container);
    const io = new IntersectionObserver(entries => {
      visible = entries.some(e => e.isIntersecting);
      if (visible) { last = 0; wake(); }
    });
    io.observe(container);
    document.addEventListener('visibilitychange', onVis);
    resize();

    let lastDpr = cfgRef.current.dpr;
    wakeRef.current = () => {
      if (cfgRef.current.dpr !== lastDpr) { lastDpr = cfgRef.current.dpr; resize(); return; }
      if (!raf) render();
      wake();
    };

    return () => {
      cancelAnimationFrame(raf);
      wakeRef.current = null;
      ro.disconnect();
      io.disconnect();
      document.removeEventListener('visibilitychange', onVis);
      gl.deleteProgram(prog.program);
      gl.deleteBuffer(buffer);
      gl.deleteVertexArray(vao);
      gl.getExtension('WEBGL_lose_context')?.loseContext();
    };
  }, []);

  useEffect(() => { wakeRef.current?.(); });

  return (
    <div ref={containerRef} className={`relative z-0 h-full w-full overflow-hidden ${className}`.trim()} style={style}>
      <canvas ref={canvasRef} className="absolute inset-0 block h-full w-full" aria-hidden="true" tabIndex={-1} />
    </div>
  );
}
