/*
 * ofVPN · one thread of light.
 * A single strand of warm white light on graphite, drawn at the top of the home page. It moves
 * through five shapes on its own (site.js sets the pace), each re-routed from its start to its
 * end like a thread being drawn through a needle:
 *   0 环 the "o" of the mark, wound like yarn
 *   1 分 a small loop (the app) through one narrow pipe into a large loop (the service)
 *   2 结 a trefoil knot: the pinned core, tied once and checked
 *   3 守 a ball of thread wound around a bright core: the firewall
 *   4 路 the thread drawn straight out toward the horizon: the route
 * Slot 5 is the ring again. Pulses of the icon's teal-to-blue run along it: traffic.
 */
window.makeThread = function (THREE, renderer, cfg) {
  const N = cfg.N | 0, PI = Math.PI, TAU = PI * 2;
  function rng(a) { return () => { a |= 0; a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
  const R = rng(7);

  // every particle has a place along the thread (u) and a small offset inside its tube
  const U = new Float32Array(N), OFF = new Float32Array(N * 2);
  for (let i = 0; i < N; i++) {
    U[i] = (i + R()) / N;
    const a = R() * TAU, r = Math.sqrt(R());
    OFF[i * 2] = Math.cos(a) * r; OFF[i * 2 + 1] = Math.sin(a) * r;
  }

  // a frame around a curve so the tube offset has somewhere to go
  function bake(curve, tube, spin) {
    const out = new Float32Array(N * 4), e = 1e-3;
    for (let i = 0; i < N; i++) {
      const u = U[i];
      const p = curve(u), q = curve(Math.min(1, u + e)), m = curve(Math.max(0, u - e));
      let tx = q[0] - m[0], ty = q[1] - m[1], tz = q[2] - m[2]; const tl = Math.hypot(tx, ty, tz) || 1; tx /= tl; ty /= tl; tz /= tl;
      // any vector not parallel to the tangent
      let ax = 0, ay = 1, az = 0; if (Math.abs(ty) > 0.9) { ax = 1; ay = 0; }
      let nx = ty * az - tz * ay, ny = tz * ax - tx * az, nz = tx * ay - ty * ax; const nl = Math.hypot(nx, ny, nz) || 1; nx /= nl; ny /= nl; nz /= nl;
      const bx = ty * nz - tz * ny, by = tz * nx - tx * nz, bz = tx * ny - ty * nx;
      const w = typeof tube === 'function' ? tube(u) : tube;
      const s = spin ? spin(u) : 0, c = Math.cos(s), sn = Math.sin(s);
      const ox = OFF[i * 2] * c - OFF[i * 2 + 1] * sn, oy = OFF[i * 2] * sn + OFF[i * 2 + 1] * c;
      out[i * 4] = p[0] + (nx * ox + bx * oy) * w;
      out[i * 4 + 1] = p[1] + (ny * ox + by * oy) * w;
      out[i * 4 + 2] = p[2] + (nz * ox + bz * oy) * w;
      // w: how much of the outer tube this particle sits on, used for shading
      out[i * 4 + 3] = Math.hypot(OFF[i * 2], OFF[i * 2 + 1]);
    }
    return out;
  }
  const tilt = (p, ax, az) => { // rotate about x then z
    let [x, y, z] = p; const c = Math.cos(ax), s = Math.sin(ax); [y, z] = [y * c - z * s, y * s + z * c];
    const c2 = Math.cos(az), s2 = Math.sin(az); [x, y] = [x * c2 - y * s2, x * s2 + y * c2]; return [x, y, z];
  };
  // wound around a circle of radius Rm in the xz plane, k windings of radius rm
  const wound = (Rm, rm, k) => u => { const a = u * TAU, b = u * TAU * k, rr = Rm + rm * Math.cos(b); return [rr * Math.cos(a), rm * Math.sin(b), rr * Math.sin(a)]; };

  const shapes = [];
  { // 0 ring: the o, wound like yarn
    const w = wound(1.55, 0.52, 28);
    shapes.push(bake(u => tilt(w(u), -1.05, 0.1), 0.045));
  }
  { // 1 two loops and one pipe
    const small = wound(0.5, 0.15, 7), big = wound(1.05, 0.36, 19);
    const cS = -1.85, cB = 0.95;
    shapes.push(bake(u => {
      let p;
      if (u < 0.28) { p = small(u / 0.28); p = [p[0] + cS, p[1], p[2]]; }
      else if (u < 0.36) { const t = (u - 0.28) / 0.08; p = [cS + 0.65 + t * (cB - 1.38 - cS - 0.65), 0.02 * Math.sin(t * PI * 6), 0]; }
      else { p = big((u - 0.36) / 0.64); p = [p[0] + cB, p[1], p[2]]; }
      return tilt(p, -0.95, 0);
    }, u => (u > 0.28 && u < 0.36) ? 0.02 : 0.04));
  }
  { // 2 trefoil knot
    shapes.push(bake(u => {
      const t = u * TAU, s = 0.78;
      return tilt([s * (Math.sin(t) + 2 * Math.sin(2 * t)), s * (Math.cos(t) - 2 * Math.cos(2 * t)), s * -Math.sin(3 * t) * 1.1], 0.12, 0);
    }, 0.085));
  }
  { // 3 ball of thread around a bright core
    shapes.push(bake(u => {
      if (u < 0.22) { // the core: tightly wound small sphere
        const t = u / 0.22, lat = (t * 2 - 1) * PI / 2, lon = t * TAU * 60, r = 0.55;
        return [r * Math.cos(lat) * Math.cos(lon), r * Math.sin(lat), r * Math.cos(lat) * Math.sin(lon)];
      }
      const t = (u - 0.22) / 0.78, lat = Math.asin(t * 2 - 1), lon = t * TAU * 24, r = 2.05;
      return tilt([r * Math.cos(lat) * Math.cos(lon + lat * 3), r * Math.sin(lat), r * Math.cos(lat) * Math.sin(lon + lat * 3)], 0.4, 0.25);
    }, u => u < 0.22 ? 0.07 : 0.035));
  }
  { // 4 the route: drawn straight out to the horizon
    shapes.push(bake(u => {
      const v = 1 - u, z = 6.5 - u * 34, x = -3.2 * v * v * v + 0.6 * Math.sin(u * PI * 2.2) * v, y = -2.4 * v * v + 0.35 * Math.sin(u * PI * 3.0) * v + 0.3;
      return [x, y, z];
    }, u => 0.055 * (1 - u * 0.6)));
  }

  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(new Float32Array(N * 3), 3));
  shapes.forEach((a, k) => geo.setAttribute('p' + k, new THREE.BufferAttribute(a, 4)));
  geo.setAttribute('u', new THREE.BufferAttribute(U, 1));
  { const s = new Float32Array(N); for (let i = 0; i < N; i++) s[i] = R(); geo.setAttribute('sd', new THREE.BufferAttribute(s, 1)); }

  const VS = `
attribute vec4 p0; attribute vec4 p1; attribute vec4 p2; attribute vec4 p3; attribute vec4 p4; attribute float u; attribute float sd;
uniform float uMorph, uTime, uFit, uSize, uDpr, uMotion, uHalo, uPtrS, uFade;
uniform vec2 uOff; uniform vec3 uPtr;
varying float vA; varying float vPulse; varying float vU; varying float vEdge; varying float vFog;
float slot(float k){ return k>4.5 ? 0.0 : k; }
vec4 pick(float k){ if(k<0.5) return p0; if(k<1.5) return p1; if(k<2.5) return p2; if(k<3.5) return p3; return p4; }
vec3 roty(vec3 p, float a){ float c=cos(a), s=sin(a); return vec3(p.x*c+p.z*s, p.y, -p.x*s+p.z*c); }
vec3 idle(float k, vec3 p, float t, float m){
  if(k<0.5) return roty(p, 0.35*sin(t*0.18)*m);
  if(k<1.5) return roty(p, 0.22*sin(t*0.15)*m);
  if(k<2.5) return roty(p, 0.5*sin(t*0.16)*m);
  if(k<3.5) return roty(p, t*0.09*m);
  return p + vec3(0.05*sin(t*0.4+u*9.0), 0.04*cos(t*0.33+u*7.0), 0.0)*m;
}
void main(){
  float m=clamp(uMorph,0.0,5.0); float i0=floor(m); float f=m-i0; if(i0>4.5){ i0=5.0; f=0.0; } float i1=min(i0+1.0,5.0);
  float k0=slot(i0), k1=slot(i1);
  vec4 A=pick(k0), B=pick(k1);
  // the thread is re-routed from its start to its end
  float del=u*0.62 + (sd-0.5)*0.04;
  float fs=clamp((f-del)/0.38,0.0,1.0); float e=fs*fs*(3.0-2.0*fs);
  vec3 a=idle(k0,A.xyz,uTime,uMotion), b=idle(k1,B.xyz,uTime,uMotion);
  vec3 p=mix(a,b,e);
  float mid=sin(3.14159265*fs);
  p += vec3(sin(u*31.0+uTime*0.7), cos(u*27.0+uTime*0.5), sin(u*23.0-uTime*0.6))*mid*0.28;
  vec3 w=p*uFit+vec3(uOff,0.0);
  vec2 d=w.xy-uPtr.xy; float r2=dot(d,d); float push=exp(-r2/0.45)*uPtrS;
  w.xy+=d/(sqrt(r2)+0.2)*push*0.4; w.z+=push*0.3;
  vec4 mv=modelViewMatrix*vec4(w,1.0);
  gl_Position=projectionMatrix*mv;
  // traffic: three pulses travel along the thread
  float pu=0.0;
  for(int j=0;j<3;j++){ float c=fract(uTime*0.03+float(j)/3.0); float dd=abs(u-c); dd=min(dd,1.0-dd); pu=max(pu, exp(-dd*dd*60000.0)); }
  vPulse=pu*(1.0-mid);
  vU=u; vEdge=mix(A.w,B.w,e);
  vFog=clamp((-mv.z-10.0)/12.0,0.0,1.0);
  vA=(1.0-0.3*mid)*uFade*(1.0-vFog*0.85);
  float sz=uSize*(0.8+0.4*sd)*(1.0+0.5*vPulse);
  if(uHalo>0.5){ sz*=4.0; if(sd>0.14) gl_Position=vec4(2.0,2.0,2.0,1.0); }
  gl_PointSize=sz*uDpr*(12.0/max(1.0,-mv.z));
}`;
  const FS = `
uniform float uHalo; uniform vec3 uWhite, uShade, uTeal, uBlue, uBg; uniform float uGain;
varying float vA; varying float vPulse; varying float vU; varying float vEdge; varying float vFog;
float h21(vec2 p){ return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453); }
void main(){
  vec2 c=gl_PointCoord-0.5; float r=length(c);
  vec3 acc=mix(uTeal,uBlue,smoothstep(0.0,1.0,vU));
  if(uHalo>0.5){
    float h=1.0-smoothstep(0.0,0.5,r);
    vec3 col=mix(uWhite,acc,vPulse);
    gl_FragColor=vec4(col, h*h*h*vA*(0.05+0.12*vPulse)*uGain);
    return;
  }
  if(r>0.5) discard;
  if(vA<0.002 || (vA<0.999 && h21(gl_FragCoord.xy)>vA)) discard;
  vec3 col=mix(uWhite,uShade,smoothstep(0.8,1.0,vEdge)*0.3);
  col=mix(col,acc,vPulse);
  col=mix(col,uBg,vFog*0.5);
  gl_FragColor=vec4(col,1.0);
}`;
  const U0 = {
    uMorph: { value: 0 }, uTime: { value: 0 }, uFit: { value: 1 }, uSize: { value: cfg.size || 3 }, uDpr: { value: 1 }, uMotion: { value: 1 },
    uHalo: { value: 0 }, uPtrS: { value: 0 }, uFade: { value: 1 }, uOff: { value: new THREE.Vector2() }, uPtr: { value: new THREE.Vector3(99, 99, 0) },
    uWhite: { value: new THREE.Color(0xf2f0ea) }, uShade: { value: new THREE.Color(0x8d93a3) }, uTeal: { value: new THREE.Color(0x53d9d9) }, uBlue: { value: new THREE.Color(0x3fb0f8) },
    uBg: { value: new THREE.Color(0x16181d) }, uGain: { value: cfg.gain || 1 }
  };
  const solid = new THREE.ShaderMaterial({ uniforms: U0, vertexShader: VS, fragmentShader: FS, depthTest: true, depthWrite: true, blending: THREE.NoBlending });
  const halo = new THREE.ShaderMaterial({ uniforms: Object.assign({}, U0, { uHalo: { value: 1 } }), vertexShader: VS, fragmentShader: FS, transparent: true, depthTest: false, depthWrite: false, blending: THREE.AdditiveBlending });
  const scene = new THREE.Scene(), group = new THREE.Group(); scene.add(group);
  const a = new THREE.Points(geo, solid), b = new THREE.Points(geo, halo); a.frustumCulled = b.frustumCulled = false; b.renderOrder = 2; group.add(a, b);

  // ground: graphite with a soft lift where the thread is, and fine grain
  const bgU = { uRes: { value: new THREE.Vector2(1, 1) }, uC: { value: new THREE.Vector2(.5, .5) }, uTime: U0.uTime, uLift: { value: 1 } };
  const bg = new THREE.Mesh(new THREE.PlaneGeometry(2, 2), new THREE.ShaderMaterial({
    uniforms: bgU, depthTest: false, depthWrite: false,
    vertexShader: 'varying vec2 vUv; void main(){ vUv=uv; gl_Position=vec4(position.xy,0.0,1.0); }',
    fragmentShader: `uniform vec2 uRes, uC; uniform float uTime, uLift; varying vec2 vUv;
      float h(vec2 p){ return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453); }
      void main(){ vec2 q=(vUv-uC)*vec2(uRes.x/uRes.y,1.0); float g=1.0-smoothstep(0.0,1.1,length(q));
        vec3 c=mix(vec3(0.071,0.078,0.094), vec3(0.137,0.149,0.180), g*g*uLift);
        c+=(h(vUv*uRes+fract(uTime))-0.5)*(4.0/255.0); gl_FragColor=vec4(c,1.0); }`
  }));
  bg.frustumCulled = false; bg.renderOrder = -1; scene.add(bg);

  const cam = new THREE.PerspectiveCamera(35, 1, 0.1, 100); cam.position.set(0, 0, 12);
  const halfH = 12 * Math.tan(35 / 2 * PI / 180); let asp = 1;
  function resize(w, h, dpr) {
    asp = w / h; cam.aspect = asp; cam.updateProjectionMatrix(); U0.uDpr.value = dpr; bgU.uRes.value.set(w * dpr, h * dpr);
    const halfW = halfH * asp; let fit, off;
    if (asp >= 1.0) { fit = Math.min(1.25, Math.min(halfW * 0.4, halfH * 0.8) / 2.9); off = [halfW * 0.3, -halfH * 0.02]; }
    else { fit = Math.min(halfW * 0.9 / 3.0, halfH * 0.36 / 2.9); off = [0, halfH * 0.38]; }
    U0.uFit.value = fit; U0.uOff.value.set(off[0], off[1]); bgU.uC.value.set(0.5 + off[0] / halfW * 0.5, 0.5 + off[1] / halfH * 0.5);
  }
  function frame(st) {
    U0.uTime.value = st.t; U0.uMorph.value = st.morph; U0.uMotion.value = st.motion; U0.uPtrS.value = st.ptrS || 0; U0.uFade.value = st.fade == null ? 1 : st.fade; bgU.uLift.value = st.lift == null ? 1 : st.lift; group.visible = U0.uFade.value > 0.002;
    if (st.ptr) U0.uPtr.value.set(st.ptr[0] * halfH * asp, st.ptr[1] * halfH, 0);
    group.rotation.y += ((st.tilt ? st.tilt[0] : 0) * 0.2 - group.rotation.y) * 0.05;
    group.rotation.x += ((st.tilt ? -st.tilt[1] : 0) * 0.1 - group.rotation.x) * 0.05;
    renderer.render(scene, cam);
  }
  return { resize, frame };
};
