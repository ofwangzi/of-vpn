/*
 * ofVPN site: one body of white light that takes five forms.
 *   0 环  ring     — the "o" of the ofVPN mark
 *   1 分  binary   — an unprivileged UI and a system service joined by one pipe
 *   2 核  crystal  — the pinned, hash-checked official core
 *   3 守  cage     — a firewall lattice around a protected core
 *   4 路  tunnel   — traffic flowing through a route
 * Slot 5 is the ring again, so the home page ends where it began.
 * MIT License, part of ofVPN.
 */
window.makeLight = function (THREE, renderer, cfg) {
  const N = cfg.N | 0, PI = Math.PI, TAU = PI * 2;

  function rng(a) { return () => { a |= 0; a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
  // w: 0 bright surface · (0,0.6) shaded interior · [0.6,0.99) faint · >=0.99 dark ink
  function buf() {
    const a = new Float32Array(N * 4); let k = 0;
    return { a, put(x, y, z, w) { if (k < a.length) { a[k++] = x; a[k++] = y; a[k++] = z; a[k++] = w || 0; } }, left() { return N - k / 4; }, n() { return k / 4; } };
  }
  function rotX(b, ang, from, to) { const c = Math.cos(ang), s = Math.sin(ang); for (let i = from; i < to; i++) { const y = b.a[i * 4 + 1], z = b.a[i * 4 + 2]; b.a[i * 4 + 1] = y * c - z * s; b.a[i * 4 + 2] = y * s + z * c; } }
  function rotZ(b, ang, from, to) { const c = Math.cos(ang), s = Math.sin(ang); for (let i = from; i < to; i++) { const x = b.a[i * 4], y = b.a[i * 4 + 1]; b.a[i * 4] = x * c - y * s; b.a[i * 4 + 1] = x * s + y * c; } }
  function sphDir(R) { const u = R() * 2 - 1, t = R() * TAU, s = Math.sqrt(1 - u * u); return [s * Math.cos(t), u, s * Math.sin(t)]; }
  // shade a surface point from its normal as it will face the viewer after rotX(rx) then rotZ(rz)
  const LT = (() => { const l = [-0.62, 0.6, 0.5], n = Math.hypot(l[0], l[1], l[2]); return l.map(v => v / n); })();
  function shadeN(n, rx, rz) {
    let x = n[0], y = n[1], z = n[2];
    { const c = Math.cos(rx), s = Math.sin(rx), y2 = y * c - z * s; z = y * s + z * c; y = y2; }
    { const c = Math.cos(rz), s = Math.sin(rz), x2 = x * c - y * s; y = x * s + y * c; x = x2; }
    const d = x * LT[0] + y * LT[1] + z * LT[2];
    if (d > 0.72) return 0;
    const k = Math.min(1, (0.72 - d) / 1.15);
    return 0.03 + 0.52 * k * k * (3 - 2 * k);
  }
  function shuffle(b, R) { // so neighbouring indices are not neighbouring places; morphs then cross the whole body
    const a = b.a;
    for (let i = N - 1; i > 0; i--) { const j = (R() * (i + 1)) | 0; for (let c = 0; c < 4; c++) { const t = a[i * 4 + c]; a[i * 4 + c] = a[j * 4 + c]; a[j * 4 + c] = t; } }
  }

  /* 0 · ring: a thick torus, seen a little from above, with a thin orbit around it */
  function ring() {
    const b = buf(), R = rng(11);
    const RM = 1.62, rm = 0.6, RX0 = -1.02, RZ0 = 0.1;
    const nSurf = Math.floor(N * 0.86), nIn = Math.floor(N * 0.03), nOrb = Math.floor(N * 0.07);
    for (let i = 0; i < nSurf; i++) {
      // area-weighted: outer side of the tube has more surface
      let v; do { v = R() * TAU; } while (R() * (RM + rm) > RM + rm * Math.cos(v));
      const u = R() * TAU, rr = RM + rm * Math.cos(v);
      b.put(rr * Math.cos(u), rm * Math.sin(v), rr * Math.sin(u), shadeN([Math.cos(v) * Math.cos(u), Math.sin(v), Math.cos(v) * Math.sin(u)], RX0, RZ0));
    }
    for (let i = 0; i < nIn; i++) {
      const u = R() * TAU, v = R() * TAU, d = rm * Math.sqrt(R()) * 0.92, rr = RM + d * Math.cos(v);
      b.put(rr * Math.cos(u), d * Math.sin(v), rr * Math.sin(u), 0.15 + 0.4 * (1 - d / rm));
    }
    for (let i = 0; i < nOrb; i++) {
      const u = R() * TAU, rr = 2.55 + (R() - 0.5) * 0.04;
      b.put(rr * Math.cos(u), (R() - 0.5) * 0.03, rr * Math.sin(u), 0.62 + 0.25 * R());
    }
    while (b.left() > 0) { // a second, fainter orbit
      const u = R() * TAU, rr = 2.85 + (R() - 0.5) * 0.06;
      b.put(rr * Math.cos(u), (R() - 0.5) * 0.04, rr * Math.sin(u), 0.8 + 0.15 * R());
    }
    rotX(b, RX0, 0, N); rotZ(b, RZ0, 0, N);
    shuffle(b, R); return b.a;
  }

  /* 1 · binary: a small sphere (the app you click) and a large one (the service), one thin pipe between */
  function binary() {
    const b = buf(), R = rng(23);
    const cS = [-1.82, 0, 0], rS = 0.62, cB = [0.86, 0, 0], rB = 1.26;
    const nB = Math.floor(N * 0.5), nS = Math.floor(N * 0.2), nPipe = Math.floor(N * 0.07), nBand = Math.floor(N * 0.05);
    for (let i = 0; i < nB; i++) {
      const d = sphDir(R), inner = R() < 0.04, r = inner ? rB * (0.55 + 0.4 * R()) : rB;
      b.put(cB[0] + d[0] * r, d[1] * r, d[2] * r, inner ? 0.12 + 0.4 * (1 - r / rB) : shadeN(d, -0.22, 0));
    }
    for (let i = 0; i < nS; i++) {
      const d = sphDir(R), inner = R() < 0.04, r = inner ? rS * (0.5 + 0.45 * R()) : rS;
      b.put(cS[0] + d[0] * r, d[1] * r, d[2] * r, inner ? 0.2 + 0.3 * R() : shadeN(d, -0.22, 0));
    }
    const x0 = cS[0] + rS + 0.02, x1 = cB[0] - rB - 0.02;
    for (let i = 0; i < nPipe; i++) {
      const x = x0 + (x1 - x0) * R(), a = R() * TAU, r = 0.045 * Math.sqrt(R());
      b.put(x, r * Math.cos(a), r * Math.sin(a), 0);
    }
    for (let i = 0; i < nBand; i++) { // a dark equator seam on the service: the boundary it keeps
      const a = R() * TAU, r = rB * 1.004, y = (R() - 0.5) * 0.05;
      b.put(cB[0] + r * Math.cos(a), y, r * Math.sin(a), 1);
    }
    const k1 = b.n();
    while (b.left() > 0) { // a thin tilted orbit around the service
      const a = R() * TAU, r = 1.78 + (R() - .5) * 0.03, bright = R() < 0.35;
      b.put(cB[0] + r * Math.cos(a), (R() - .5) * 0.02, r * Math.sin(a), bright ? 0 : 0.64 + 0.25 * R());
    }
    { // tip the orbit about the service centre
      const c = Math.cos(1.2), sn = Math.sin(1.2), c2 = Math.cos(0.35), s2 = Math.sin(0.35);
      for (let i = k1; i < N; i++) { const o = i * 4; let x = b.a[o] - cB[0], y = b.a[o + 1], z = b.a[o + 2];
        const y1 = y * c - z * sn, z1 = y * sn + z * c; y = y1; z = z1; const x1 = x * c2 - y * s2, y2 = x * s2 + y * c2;
        b.a[o] = x1 + cB[0]; b.a[o + 1] = y2; b.a[o + 2] = z; }
    }
    rotX(b, -0.22, 0, N);
    shuffle(b, R); return b.a;
  }

  /* 2 · crystal: a hexagonal quartz point with bright edges, shaded facets and a dark core seam */
  function crystal() {
    const b = buf(), R = rng(37);
    const rad = 1.12, yP = 0.95, yA = 2.3; // prism half-height, apex height
    const ring6 = k => [rad * Math.cos(k * PI / 3 + PI / 6), rad * Math.sin(k * PI / 3 + PI / 6)];
    const faces = [];
    for (let k = 0; k < 6; k++) {
      const p = ring6(k), q = ring6(k + 1);
      const A = [p[0], -yP, p[1]], B = [q[0], -yP, q[1]], C = [q[0], yP, q[1]], D = [p[0], yP, p[1]];
      faces.push({ quad: [A, B, C, D] });
      faces.push({ tri: [D, C, [0, yA, 0]] });
      faces.push({ tri: [B, A, [0, -yA, 0]] });
    }
    const edges = [];
    for (let k = 0; k < 6; k++) {
      const p = ring6(k), q = ring6(k + 1);
      edges.push([[p[0], -yP, p[1]], [p[0], yP, p[1]]]);
      edges.push([[p[0], yP, p[1]], [q[0], yP, q[1]]]);
      edges.push([[p[0], -yP, p[1]], [q[0], -yP, q[1]]]);
      edges.push([[p[0], yP, p[1]], [0, yA, 0]]);
      edges.push([[p[0], -yP, p[1]], [0, -yA, 0]]);
    }
    function norm(a, b2, c) {
      const u = [b2[0] - a[0], b2[1] - a[1], b2[2] - a[2]], v = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
      let n = [u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0]];
      const l = Math.hypot(n[0], n[1], n[2]); n = [n[0] / l, n[1] / l, n[2] / l];
      const mid = [(a[0] + b2[0] + c[0]) / 3, (a[1] + b2[1] + c[1]) / 3, (a[2] + b2[2] + c[2]) / 3];
      if (n[0] * mid[0] + n[1] * mid[1] + n[2] * mid[2] < 0) n = [-n[0], -n[1], -n[2]];
      return n;
    }
    const nEdge = Math.floor(N * 0.5), nFace = Math.floor(N * 0.22), nCore = Math.floor(N * 0.14), nHalo = Math.floor(N * 0.08);
    for (let i = 0; i < nEdge; i++) {
      const e = edges[(R() * edges.length) | 0], t = R(), j = 0.012;
      const g = 1.012; // edges sit a hair proud of the facets so they always draw on top
      b.put((e[0][0] + (e[1][0] - e[0][0]) * t) * g + (R() - .5) * j, (e[0][1] + (e[1][1] - e[0][1]) * t) * g + (R() - .5) * j, (e[0][2] + (e[1][2] - e[0][2]) * t) * g + (R() - .5) * j, 0);
    }
    for (let i = 0; i < nFace; i++) {
      const f = faces[(R() * faces.length) | 0];
      let P, n;
      if (f.quad) {
        const [A, B, , D] = f.quad, s = R(), t = R();
        P = [A[0] + (B[0] - A[0]) * s + (D[0] - A[0]) * t, A[1] + (D[1] - A[1]) * t, A[2] + (B[2] - A[2]) * s + (D[2] - A[2]) * t];
        n = norm(A, B, D);
        if (R() < 0.3) { i--; continue; } // prism walls are taller, keep facets even
      } else {
        const [A, B, C] = f.tri; let s = R(), t = R(); if (s + t > 1) { s = 1 - s; t = 1 - t; }
        P = [A[0] + (B[0] - A[0]) * s + (C[0] - A[0]) * t, A[1] + (B[1] - A[1]) * s + (C[1] - A[1]) * t, A[2] + (B[2] - A[2]) * s + (C[2] - A[2]) * t];
        n = norm(A, B, C);
      }
      // facets stay a step darker than the edges so the cut reads; the one facing the light is palest
      const sh = shadeN(n, 0.16, -0.1);
      b.put(P[0], P[1], P[2], 0.84 + 0.13 * Math.min(1, sh / 0.5)); // glassy facets: a faint veil, lit ones a little brighter
    }
    for (let i = 0; i < nCore; i++) { // the core itself, solid, held inside the cut
      const d = sphDir(R), r = 0.44;
      b.put(d[0] * r, d[1] * r, d[2] * r, shadeN(d, 0.16, -0.1));
    }
    for (let i = 0; i < nHalo; i++) { // a thin hash ring around the waist
      const a = R() * TAU, r = 2.05 + (R() - .5) * 0.025;
      const dash = Math.floor((a / TAU) * 48) % 6 === 0; // a dashed ring: dark marks between light
      b.put(r * Math.cos(a), (R() - .5) * 0.02, r * Math.sin(a), dash ? 1 : (R() < 0.3 ? 0 : 0.64 + 0.2 * R()));
    }
    while (b.left() > 0) { const e = edges[(R() * edges.length) | 0], t = R(); b.put(e[0][0] + (e[1][0] - e[0][0]) * t, e[0][1] + (e[1][1] - e[0][1]) * t, e[0][2] + (e[1][2] - e[0][2]) * t, 0); }
    rotX(b, 0.16, 0, N); rotZ(b, -0.1, 0, N);
    shuffle(b, R); return b.a;
  }

  /* 3 · cage: a geodesic lattice around a solid core; dark nodes where the bars meet */
  function cage() {
    const b = buf(), R = rng(53);
    const t = (1 + Math.sqrt(5)) / 2;
    let V = [[-1, t, 0], [1, t, 0], [-1, -t, 0], [1, -t, 0], [0, -1, t], [0, 1, t], [0, -1, -t], [0, 1, -t], [t, 0, -1], [t, 0, 1], [-t, 0, -1], [-t, 0, 1]];
    let F = [[0, 11, 5], [0, 5, 1], [0, 1, 7], [0, 7, 10], [0, 10, 11], [1, 5, 9], [5, 11, 4], [11, 10, 2], [10, 7, 6], [7, 1, 8], [3, 9, 4], [3, 4, 2], [3, 2, 6], [3, 6, 8], [3, 8, 9], [4, 9, 5], [2, 4, 11], [6, 2, 10], [8, 6, 7], [9, 8, 1]];
    const nrm = v => { const l = Math.hypot(v[0], v[1], v[2]); return [v[0] / l, v[1] / l, v[2] / l]; };
    V = V.map(nrm);
    { // subdivide once: 42 nodes, 120 bars
      const cache = {}, mid = (a, c) => { const k = a < c ? a + '_' + c : c + '_' + a; if (cache[k] === undefined) { V.push(nrm([(V[a][0] + V[c][0]) / 2, (V[a][1] + V[c][1]) / 2, (V[a][2] + V[c][2]) / 2])); cache[k] = V.length - 1; } return cache[k]; };
      const F2 = []; for (const [a, c, d] of F) { const ab = mid(a, c), bc = mid(c, d), ca = mid(d, a); F2.push([a, ab, ca], [c, bc, ab], [d, ca, bc], [ab, bc, ca]); } F = F2;
    }
    const E = new Set(); for (const [a, c, d] of F) for (const [x, y] of [[a, c], [c, d], [d, a]]) E.add(x < y ? x + '_' + y : y + '_' + x);
    const edges = [...E].map(s => s.split('_').map(Number));
    const RS = 2.12, rc = 0.82;
    const nBar = Math.floor(N * 0.5), nNode = Math.floor(N * 0.06), nCore = Math.floor(N * 0.3);
    for (let i = 0; i < nBar; i++) {
      const [a, c] = edges[(R() * edges.length) | 0], s = R();
      // bars follow the sphere (great-circle arc) instead of cutting through it
      const p = nrm([V[a][0] + (V[c][0] - V[a][0]) * s, V[a][1] + (V[c][1] - V[a][1]) * s, V[a][2] + (V[c][2] - V[a][2]) * s]);
      const j = 0.014;
      b.put(p[0] * RS + (R() - .5) * j, p[1] * RS + (R() - .5) * j, p[2] * RS + (R() - .5) * j, 0);
    }
    for (let i = 0; i < nNode; i++) {
      const v = V[(R() * V.length) | 0], d = sphDir(R), r = 0.075 * Math.cbrt(R());
      b.put(v[0] * RS * 1.01 + d[0] * r, v[1] * RS * 1.01 + d[1] * r, v[2] * RS * 1.01 + d[2] * r, 1);
    }
    for (let i = 0; i < nCore; i++) {
      const d = sphDir(R), inner = R() < 0.04, r = inner ? rc * (0.5 + 0.45 * R()) : rc;
      b.put(d[0] * r, d[1] * r, d[2] * r, inner ? 0.15 + 0.35 * R() : shadeN(d, 0.55, 0.3));
    }
    while (b.left() > 0) { // faint glow between core and cage
      const d = sphDir(R), r = rc * 1.15 + (RS * 0.75 - rc * 1.15) * Math.pow(R(), 1.6);
      b.put(d[0] * r, d[1] * r, d[2] * r, 0.82 + 0.15 * R());
    }
    rotX(b, 0.55, 0, N); rotZ(b, 0.3, 0, N);
    shuffle(b, R); return b.a;
  }

  /* 4 · tunnel: rings of light along a route, flowing toward you (flow is done in the shader) */
  function tunnel() {
    const b = buf(), R = rng(71);
    const Z0 = -9, Z1 = 3, rT = 1.55, step = 0.42;
    const nRing = Math.floor(N * 0.62), nWall = Math.floor(N * 0.2), nStream = Math.floor(N * 0.1);
    const rings = Math.floor((Z1 - Z0) / step);
    for (let i = 0; i < nRing; i++) {
      const k = (R() * rings) | 0, a = R() * TAU, z = Z0 + k * step + (R() - .5) * 0.02;
      const r = rT + (R() - .5) * 0.03;
      b.put(r * Math.cos(a), r * Math.sin(a), z, k % 7 === 3 ? 1 : 0);
    }
    for (let i = 0; i < nWall; i++) {
      const a = R() * TAU, z = Z0 + (Z1 - Z0) * R(), r = rT * (1.0 + 0.06 * R());
      b.put(r * Math.cos(a), r * Math.sin(a), z, 0.62 + 0.3 * R());
    }
    for (let i = 0; i < nStream; i++) { // the traffic itself: a few lanes inside
      const lane = (R() * 5) | 0, a = lane / 5 * TAU + 0.3, r = 0.55 + 0.1 * (lane % 2);
      b.put(r * Math.cos(a) + (R() - .5) * 0.04, r * Math.sin(a) + (R() - .5) * 0.04, Z0 + (Z1 - Z0) * R(), 0);
    }
    while (b.left() > 0) { const a = R() * TAU, z = Z0 + (Z1 - Z0) * R(); b.put(rT * Math.cos(a), rT * Math.sin(a), z, 0.7 + 0.25 * R()); }
    shuffle(b, R); return b.a;
  }

  const makers = [ring, binary, crystal, cage, tunnel];
  const want = cfg.forms || [0, 1, 2, 3, 4];
  const built = {}; for (const k of want) built[k] = makers[k]();
  const fallback = built[want[0]];

  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(new Float32Array(N * 3), 3));
  for (let k = 0; k < 5; k++) geo.setAttribute('p' + k, new THREE.BufferAttribute(built[k] || fallback, 4));
  { const R = rng(97), s = new Float32Array(N * 4); for (let i = 0; i < N * 4; i++) s[i] = R(); geo.setAttribute('seed', new THREE.BufferAttribute(s, 4)); }

  const NOISE = `
vec3 m289(vec3 x){return x-floor(x*(1.0/289.0))*289.0;}
vec4 m289(vec4 x){return x-floor(x*(1.0/289.0))*289.0;}
vec4 perm(vec4 x){return m289(((x*34.0)+1.0)*x);}
vec4 tis(vec4 r){return 1.79284291400159-0.85373472095314*r;}
float snoise(vec3 v){
  const vec2 C=vec2(1.0/6.0,1.0/3.0); const vec4 D=vec4(0.0,0.5,1.0,2.0);
  vec3 i=floor(v+dot(v,C.yyy)); vec3 x0=v-i+dot(i,C.xxx);
  vec3 g=step(x0.yzx,x0.xyz); vec3 l=1.0-g; vec3 i1=min(g.xyz,l.zxy); vec3 i2=max(g.xyz,l.zxy);
  vec3 x1=x0-i1+C.xxx; vec3 x2=x0-i2+C.yyy; vec3 x3=x0-D.yyy;
  i=m289(i);
  vec4 p=perm(perm(perm(i.z+vec4(0.0,i1.z,i2.z,1.0))+i.y+vec4(0.0,i1.y,i2.y,1.0))+i.x+vec4(0.0,i1.x,i2.x,1.0));
  float n_=0.142857142857; vec3 ns=n_*D.wyz-D.xzx;
  vec4 j=p-49.0*floor(p*ns.z*ns.z); vec4 x_=floor(j*ns.z); vec4 y_=floor(j-7.0*x_);
  vec4 x=x_*ns.x+ns.yyyy; vec4 y=y_*ns.x+ns.yyyy; vec4 h=1.0-abs(x)-abs(y);
  vec4 b0=vec4(x.xy,y.xy); vec4 b1=vec4(x.zw,y.zw);
  vec4 s0=floor(b0)*2.0+1.0; vec4 s1=floor(b1)*2.0+1.0; vec4 sh=-step(h,vec4(0.0));
  vec4 a0=b0.xzyw+s0.xzyw*sh.xxyy; vec4 a1=b1.xzyw+s1.xzyw*sh.zzww;
  vec3 p0=vec3(a0.xy,h.x); vec3 p1=vec3(a0.zw,h.y); vec3 p2=vec3(a1.xy,h.z); vec3 p3=vec3(a1.zw,h.w);
  vec4 norm=tis(vec4(dot(p0,p0),dot(p1,p1),dot(p2,p2),dot(p3,p3))); p0*=norm.x; p1*=norm.y; p2*=norm.z; p3*=norm.w;
  vec4 m=max(0.6-vec4(dot(x0,x0),dot(x1,x1),dot(x2,x2),dot(x3,x3)),0.0); m=m*m;
  return 42.0*dot(m*m,vec4(dot(p0,x0),dot(p1,x1),dot(p2,x2),dot(p3,x3)));
}`;

  const VS = `
attribute vec4 p0; attribute vec4 p1; attribute vec4 p2; attribute vec4 p3; attribute vec4 p4; attribute vec4 seed;
uniform float uMorph, uTime, uFit, uSize, uDpr, uMotion, uPtrS, uHalo, uFade;
uniform vec2 uOff; uniform vec3 uPtr; uniform vec4 uRip;
varying float vA; varying float vInk; varying float vSpark; varying float vTw; varying float vShade;
${NOISE}
float slot(float k){ return k>4.5 ? 0.0 : k; }
vec4 pick(float k){ if(k<0.5) return p0; if(k<1.5) return p1; if(k<2.5) return p2; if(k<3.5) return p3; return p4; }
vec3 roty(vec3 p, float a){ float c=cos(a), s=sin(a); return vec3(p.x*c+p.z*s, p.y, -p.x*s+p.z*c); }
// idle life of each form; sf scales the point (used by the tunnel to fade its ends)
vec3 idle(float k, vec3 p, float t, float amp, out float sf){
  sf=1.0;
  if(k<0.5){
    p=roty(p, 0.42*sin(t*0.21)*amp);
    p*=1.0+0.014*sin(t*0.7)*amp;
    p.y+=0.06*sin(t*0.5)*amp;
  } else if(k<1.5){
    // the pipe carries small packets from the app to the service and back
    if(abs(p.y)<0.08 && abs(p.z)<0.08 && p.x>-1.19 && p.x<-0.41){
      float u=(p.x+1.19)/0.78; u=fract(u+t*0.32*amp);
      p.x=-1.19+0.78*u; sf=0.8+0.7*pow(0.5+0.5*sin(u*40.0),6.0);
    }
    float bob=0.08*sin(t*0.6)*amp;
    if(p.x<-1.19){ p.y+=bob; p.z+=0.05*cos(t*0.6)*amp; } else { p.y-=bob*0.3; }
    p=roty(p, 0.18*sin(t*0.17)*amp);
  } else if(k<2.5){
    p=roty(p, t*0.16*amp);
    p.y+=0.07*sin(t*0.55)*amp;
  } else if(k<3.5){
    float r=length(p);
    if(r>1.3) p=roty(p, t*0.12*amp); else p=roty(p, -t*0.2*amp);
    if(r<1.0) p*=1.0+0.03*sin(t*1.3)*amp;
  } else {
    float z=p.z+t*0.55*amp; z=mod(z+9.0,12.0)-9.0;
    float bend=0.35*amp;
    p.x+=bend*sin(z*0.22+t*0.13); p.y+=bend*0.6*cos(z*0.19+t*0.11);
    p.z=z;
    sf=smoothstep(-9.0,-6.5,z)*(1.0-smoothstep(1.2,3.0,z));
    p=roty(p,-0.55); p.yz=vec2(p.y*cos(0.3)-p.z*sin(0.3), p.y*sin(0.3)+p.z*cos(0.3));
    p.x-=0.9; p.y+=0.2;
  }
  return p;
}
void main(){
  float m=clamp(uMorph,0.0,5.0);
  float i0=floor(m); float f=m-i0;
  if(i0>4.5){ i0=5.0; f=0.0; }
  float i1=min(i0+1.0,5.0);
  float k0=slot(i0), k1=slot(i1);
  vec4 A=pick(k0), B=pick(k1);
  float sfa, sfb;
  vec3 a=idle(k0,A.xyz,uTime,uMotion,sfa), b=idle(k1,B.xyz,uTime,uMotion,sfb);
  float del=0.42*mix(seed.x, clamp(0.5-A.y*0.14+A.x*0.05,0.0,1.0), 0.65);
  float fs=clamp((f-del)/0.58,0.0,1.0);
  float e=fs*fs*(3.0-2.0*fs);
  vec3 p=mix(a,b,e);
  float mid=sin(3.14159265*fs);
  if(mid>0.001){
    vec3 q=p*0.45+seed.xyz*3.0+vec3(0.0,0.0,uTime*0.08);
    vec3 cn=vec3(snoise(q), snoise(q+vec3(31.4,7.1,2.3)), snoise(q+vec3(-5.2,19.7,11.9)));
    p+=cn*mid*(0.6+0.9*uMotion);
    p.y+=mid*0.5*(seed.y-0.25);
  }
  float alA = A.w>0.99 ? 1.0 : (A.w>=0.6 ? (1.0-A.w)/0.4 : 1.0); float alB = B.w>0.99 ? 1.0 : (B.w>=0.6 ? (1.0-B.w)/0.4 : 1.0);
  float shA = A.w<0.6 ? A.w/0.6 : 0.0; float shB = B.w<0.6 ? B.w/0.6 : 0.0;
  vShade=mix(shA,shB,e);
  vInk=mix(step(0.99,A.w), step(0.99,B.w), e);
  float sfx=mix(sfa,sfb,e);
  vA=mix(alA,alB,e)*(1.0-0.35*mid)*uFade*smoothstep(0.0,0.25,sfx);
  vec3 w=p*uFit+vec3(uOff,0.0);
  vec2 d=w.xy-uPtr.xy; float r2=dot(d,d);
  float push=exp(-r2/0.55)*uPtrS;
  w.xy+=d/(sqrt(r2)+0.15)*push*0.55; w.z+=push*0.5;
  if(uRip.w>0.001){
    vec2 dr=w.xy-uRip.xy; float rr=length(dr); float age=uTime-uRip.z;
    float x=(rr-age*3.2)/0.45; float wave=exp(-x*x)*exp(-age*1.4)*uRip.w;
    w.xy+=dr/(rr+0.05)*wave*0.32; w.z+=wave*0.35;
  }
  vec4 mv=modelViewMatrix*vec4(w,1.0);
  gl_Position=projectionMatrix*mv;
  float spark=step(0.9975,seed.z)*(1.0-vInk);
  vTw=pow(0.5+0.5*sin(uTime*(0.7+seed.y*1.6)+seed.x*60.0),10.0);
  float inA=(A.w>0.005&&A.w<0.6)?1.0:0.0, inB=(B.w>0.005&&B.w<0.6)?1.0:0.0;
  float sz=uSize*(0.85+0.3*seed.w)*(1.0+0.25*mix(inA,inB,e))*sfx;
  vSpark=0.0;
  if(uHalo>0.5){
    if(spark>0.5){ vSpark=1.0; sz=uSize*(3.0+11.0*vTw); }
    else { sz=uSize*5.0*(0.7+0.6*seed.y)*sfx; if(seed.w>0.22||vInk>0.5) gl_Position=vec4(2.0,2.0,2.0,1.0); }
  }
  if(vA<0.004) gl_Position=vec4(2.0,2.0,2.0,1.0);
  gl_PointSize=sz*uDpr*(12.0/max(1.0,-mv.z));
  float fog=clamp((-mv.z-9.5)/6.0,0.0,1.0);
  vShade=clamp(vShade+fog*0.3,0.0,1.0);
}`;

  const FS = `
uniform float uPass; uniform vec3 uInkC, uShadeC; uniform float uGain;
varying float vA; varying float vInk; varying float vSpark; varying float vTw; varying float vShade;
float h21(vec2 p){ return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453); }
void main(){
  vec2 c=gl_PointCoord-0.5; float r=length(c);
  if(uPass>1.5){
    if(vSpark>0.5){
      float core=exp(-r*r*90.0);
      float cross=(1.0-smoothstep(0.0,0.03,abs(c.x))+1.0-smoothstep(0.0,0.03,abs(c.y)))*(1.0-smoothstep(0.0,0.5,r));
      gl_FragColor=vec4(1.0,0.92,0.74,max(core,cross*0.85)*vTw*vA);
      return;
    }
    if(vInk>0.5) discard;
    float h=1.0-smoothstep(0.0,0.5,r);
    gl_FragColor=vec4(1.0,1.0,1.0,h*h*h*vA*0.035*uGain);
    return;
  }
  if(r>0.5) discard;
  if(vA<0.999 && h21(gl_FragCoord.xy)>vA) discard;
  vec3 col=mix(vec3(1.0), uShadeC, vShade);
  col=mix(col, uInkC, step(0.5,vInk));
  gl_FragColor=vec4(col,1.0);
}`;

  const uniforms = {
    uMorph: { value: 0 }, uTime: { value: 0 }, uFit: { value: 1 }, uSize: { value: cfg.size || 4 }, uDpr: { value: 1 },
    uMotion: { value: 1 }, uPtrS: { value: 0 }, uOff: { value: new THREE.Vector2() }, uPtr: { value: new THREE.Vector3(99, 99, 0) },
    uRip: { value: new THREE.Vector4(0, 0, -99, 0) }, uPass: { value: 1 }, uHalo: { value: 0 }, uFade: { value: 1 },
    uInkC: { value: new THREE.Color(0x07103a) }, uShadeC: { value: new THREE.Color(0xa7b9ee) }, uGain: { value: cfg.gain || 0.9 }
  };
  const lightMat = new THREE.ShaderMaterial({ uniforms, vertexShader: VS, fragmentShader: FS, transparent: false, depthWrite: true, depthTest: true, blending: THREE.NoBlending });
  const haloUniforms = Object.assign({}, uniforms, { uPass: { value: 2 }, uHalo: { value: 1 } });
  const haloMat = new THREE.ShaderMaterial({ uniforms: haloUniforms, vertexShader: VS, fragmentShader: FS, transparent: true, depthWrite: false, depthTest: false, blending: THREE.AdditiveBlending });

  const scene = new THREE.Scene();
  const group = new THREE.Group(); scene.add(group);
  const lightPts = new THREE.Points(geo, lightMat); lightPts.frustumCulled = false; lightPts.renderOrder = 2;
  const haloPts = new THREE.Points(geo, haloMat); haloPts.frustumCulled = false; haloPts.renderOrder = 3;
  group.add(lightPts, haloPts);

  const DN = cfg.dust || 400, dpos = new Float32Array(DN * 3), dseed = new Float32Array(DN);
  { const R = rng(5); for (let i = 0; i < DN; i++) { dpos[i * 3] = (R() - .5) * 16; dpos[i * 3 + 1] = (R() - .5) * 10; dpos[i * 3 + 2] = -8 + R() * 11; dseed[i] = R(); } }
  const dgeo = new THREE.BufferGeometry();
  dgeo.setAttribute('position', new THREE.BufferAttribute(dpos, 3)); dgeo.setAttribute('ds', new THREE.BufferAttribute(dseed, 1));
  const dmat = new THREE.ShaderMaterial({
    uniforms: { uTime: uniforms.uTime, uDpr: uniforms.uDpr },
    vertexShader: `attribute float ds; uniform float uTime, uDpr; varying float vA;
      void main(){ vec3 p=position; p.y=mod(p.y+uTime*(0.04+0.06*ds)+5.0,10.0)-5.0; p.x+=0.3*sin(uTime*0.1+ds*20.0);
        vec4 mv=modelViewMatrix*vec4(p,1.0); gl_Position=projectionMatrix*mv; gl_PointSize=(1.2+2.5*ds)*uDpr*(12.0/max(1.0,-mv.z)); vA=0.10+0.18*ds; }`,
    fragmentShader: `varying float vA; void main(){ float r=length(gl_PointCoord-0.5); float a=1.0-smoothstep(0.0,0.5,r); gl_FragColor=vec4(1.0,1.0,1.0,a*a*vA); }`,
    transparent: true, depthWrite: false, depthTest: false, blending: THREE.AdditiveBlending
  });
  const dust = new THREE.Points(dgeo, dmat); dust.frustumCulled = false; dust.renderOrder = 0; scene.add(dust);

  const bgU = { uTop: { value: new THREE.Color() }, uBot: { value: new THREE.Color() }, uTime: uniforms.uTime, uRes: { value: new THREE.Vector2(1, 1) }, uC: { value: new THREE.Vector2(0.5, 0.55) } };
  const bg = new THREE.Mesh(new THREE.PlaneGeometry(2, 2), new THREE.ShaderMaterial({
    uniforms: bgU, depthWrite: false, depthTest: false,
    vertexShader: `varying vec2 vUv; void main(){ vUv=uv; gl_Position=vec4(position.xy,0.0,1.0); }`,
    fragmentShader: `uniform vec3 uTop, uBot; uniform float uTime; uniform vec2 uRes, uC; varying vec2 vUv;
      float h(vec2 p){ return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453); }
      void main(){ float t=smoothstep(0.0,1.0,vUv.y); vec3 c=mix(uBot,uTop,t);
        vec2 q=(vUv-uC)*vec2(uRes.x/uRes.y,1.0); c*=1.0-0.22*smoothstep(0.35,1.25,length(q));
        c+=(h(vUv*uRes+fract(uTime))-0.5)*(3.0/255.0); gl_FragColor=vec4(c,1.0); }`
  }));
  bg.frustumCulled = false; bg.renderOrder = -1; scene.add(bg);

  // sky per slot, cobalt deepening toward the route and lifting again for the last ring
  const skies = [[0x0838d6, 0x1a62ff], [0x0632c8, 0x1556f2], [0x052cb4, 0x114ae2], [0x04239a, 0x0d3cc4], [0x031a78, 0x0a2ea6], [0x0838d6, 0x1a62ff]]
    .map(p => p.map(h => new THREE.Color(h)));

  const camera = new THREE.PerspectiveCamera(35, 1, 0.1, 100); camera.position.set(0, 0, 12);
  const halfH = 12 * Math.tan(35 / 2 * PI / 180);
  let asp = 1;

  function resize(w, h, dpr) {
    asp = w / h; camera.aspect = asp; camera.updateProjectionMatrix();
    uniforms.uDpr.value = dpr; bgU.uRes.value.set(w * dpr, h * dpr);
    const halfW = halfH * asp; let fit, off;
    if (cfg.place === 'side') { // inner pages: the form sits to the right of the page title
      if (asp >= 1.1) { fit = Math.min(halfW * 0.42, halfH * 0.86) / 2.95; off = [halfW * 0.46, -0.1]; }
      else { fit = Math.min(halfW * 0.78, halfH * 0.42) / 2.95; off = [halfW * 0.12, halfH * 0.44]; }
    } else if (asp >= 1.0) { // wide: light on the left, words on the right
      fit = Math.min(1.2, Math.min(halfW * 0.46, halfH * 0.86) / 2.95); off = [-halfW * 0.27, -0.05];
    } else if (asp >= 0.75) {
      fit = Math.min(halfW * 0.8, halfH * 0.46) / 2.95; off = [0, halfH * 0.36];
    } else { // phone portrait: light in the upper part, words below it
      fit = Math.min(halfW * 0.94 / 3.0, halfH * 0.4 / 2.9); off = [0, halfH * 0.42];
    }
    uniforms.uFit.value = fit; uniforms.uOff.value.set(off[0], off[1]);
    bgU.uC.value.set(0.5 + off[0] / halfW * 0.5, 0.5 + off[1] / halfH * 0.5);
  }
  function toWorld(nx, ny) { return [nx * halfH * asp, ny * halfH]; }

  const tmpC = new THREE.Color(), tmpC2 = new THREE.Color();
  function frame(st) {
    uniforms.uTime.value = st.t; uniforms.uMorph.value = st.morph; uniforms.uMotion.value = st.motion;
    uniforms.uPtrS.value = st.ptrS; uniforms.uFade.value = st.fade == null ? 1 : st.fade;
    if (st.ptr) { const p = toWorld(st.ptr[0], st.ptr[1]); uniforms.uPtr.value.set(p[0], p[1], 0); }
    if (st.rip) { const p = toWorld(st.rip[0], st.rip[1]); uniforms.uRip.value.set(p[0], p[1], st.rip[2], st.rip[3]); }
    const m = Math.max(0, Math.min(5, st.morph)), i = Math.min(4, Math.floor(m)), f = m - i;
    tmpC.copy(skies[i][0]).lerp(skies[i + 1][0], f); tmpC2.copy(skies[i][1]).lerp(skies[i + 1][1], f);
    bgU.uTop.value.copy(tmpC); bgU.uBot.value.copy(tmpC2);
    group.rotation.y += ((st.tilt ? st.tilt[0] : 0) * 0.22 - group.rotation.y) * 0.06;
    group.rotation.x += ((st.tilt ? -st.tilt[1] : 0) * 0.12 - group.rotation.x) * 0.06;
    renderer.render(scene, camera);
  }
  return { resize, frame, toWorld };
};

/* Drives one canvas: scroll or a fixed form, pointer, tap ripples, frame budget. */
window.runLight = function (opts) {
  const cv = opts.canvas;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const mobile = matchMedia('(pointer: coarse)').matches;
  let renderer = null, light = null;
  try {
    if (!window.THREE) throw new Error('three.js did not load');
    renderer = new THREE.WebGLRenderer({ canvas: cv, antialias: false, alpha: false, powerPreference: 'high-performance' });
    const big = opts.place !== 'side';
    const cfg = mobile ? { N: big ? 24000 : 14000, size: 5.6, gain: 1.0, dust: 240 } : { N: big ? 46000 : 26000, size: 5.0, gain: .95, dust: 460 };
    light = window.makeLight(THREE, renderer, Object.assign(cfg, { place: opts.place, forms: opts.forms }));
  } catch (e) { console.warn(e); cv.classList.add('off'); return null; }

  let ratio = Math.min(devicePixelRatio || 1, mobile ? 1.5 : 2);
  function size() {
    const w = cv.clientWidth || innerWidth, h = cv.clientHeight || innerHeight;
    renderer.setPixelRatio(ratio); renderer.setSize(w, h, false); light.resize(w, h, ratio);
  }
  let rt; addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(size, 120); });
  size();

  const P = { x: 0, y: 0, s: 0, last: -1e9 }, tilt = [0, 0];
  let rip = [0, 0, -99, 0], T = 0;
  const ndc = (cx, cy) => { const r = cv.getBoundingClientRect(); return [(cx - r.left) / r.width * 2 - 1, 1 - (cy - r.top) / r.height * 2]; };
  function move(cx, cy) { const p = ndc(cx, cy); P.x = p[0]; P.y = p[1]; P.last = performance.now(); }
  addEventListener('mousemove', e => move(e.clientX, e.clientY), { passive: true });
  addEventListener('touchstart', e => { const t = e.touches[0]; move(t.clientX, t.clientY); }, { passive: true });
  addEventListener('touchmove', e => { const t = e.touches[0]; move(t.clientX, t.clientY); }, { passive: true });
  addEventListener('click', e => { if (e.target.closest('a,button,input,summary,code,pre')) return; const p = ndc(e.clientX, e.clientY); if (Math.abs(p[1]) <= 1) rip = [p[0], p[1], T, 1]; });

  let visible = true;
  if (opts.place === 'side' && 'IntersectionObserver' in window) {
    new IntersectionObserver(es => { visible = es[0].isIntersecting; if (visible && run) { prev = performance.now(); requestAnimationFrame(loop); } }).observe(cv);
  }
  let prev = performance.now(), run = true, frames = 0, acc = 0, cur = opts.morph();
  document.addEventListener('visibilitychange', () => { run = !document.hidden; if (run) { prev = performance.now(); requestAnimationFrame(loop); } });

  function loop(now) {
    if (!run || !visible) return;
    if (!cv.getClientRects().length) { setTimeout(() => { prev = performance.now(); requestAnimationFrame(loop); }, 400); return; } // hidden view
    const raw = (now - prev) / 1000; prev = now;
    const dt = Math.min(raw, 1 / 30); T += dt;
    if (frames < 200) { frames++; acc += raw; if (frames % 100 === 0) { if (acc / 100 > 1 / 42 && ratio > .75) { ratio = Math.max(.75, ratio * .75); size(); } acc = 0; } }
    const target = opts.morph();
    cur += (target - cur) * Math.min(1, dt * (reduce ? 6 : 2.4));
    const active = now - P.last < 140;
    P.s += ((active ? 1 : 0) - P.s) * Math.min(1, dt * (active ? 8 : 1.6));
    let tx = P.x, ty = P.y;
    if (!active && now - P.last > 3000 && !reduce) { tx = .35 * Math.sin(T * .23); ty = .2 * Math.sin(T * .31); }
    tilt[0] += (tx - tilt[0]) * Math.min(1, dt * 1.5); tilt[1] += (ty - tilt[1]) * Math.min(1, dt * 1.5);
    light.frame({ t: T, morph: cur, motion: reduce ? .3 : 1, ptrS: P.s, ptr: [P.x, P.y], rip, tilt, fade: opts.fade ? opts.fade() : 1 });
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);
  return light;
};
