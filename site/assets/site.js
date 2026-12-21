/* ofVPN site behaviour: language, header, menu, latest release, changelog, particle light, route map. MIT License, part of ofVPN. */
(function () {
  const REPO = 'ofwangzi/of-vpn';
  const root = document.documentElement;

  /* language: saved choice, else the browser's */
  function setLang(l, save) {
    root.classList.toggle('en', l === 'en');
    root.lang = l === 'en' ? 'en' : 'zh-Hans';
    const v = document.querySelector('[data-view]:not([hidden])');
    const t = v ? v.getAttribute('data-title-' + (l === 'en' ? 'en' : 'zh')) : (document.querySelector('meta[name="title-' + (l === 'en' ? 'en' : 'zh') + '"]') || {}).content;
    if (t) document.title = t;
    if (save) try { localStorage.setItem('ofvpn-lang', l); } catch (e) {}
    if (window.__ofvpnMap) window.__ofvpnMap();
  }
  let lang;
  try { lang = localStorage.getItem('ofvpn-lang'); } catch (e) {}
  if (!lang) lang = /^zh/i.test(navigator.language || '') ? 'zh' : 'en';
  setLang(lang);
  document.querySelectorAll('[data-lang-toggle]').forEach(b => b.addEventListener('click', () => {
    lang = root.classList.contains('en') ? 'zh' : 'en'; setLang(lang, true);
  }));

  /* header turns solid once the page moves */
  const top = document.querySelector('.top');
  const solid = () => top && top.classList.toggle('solid', scrollY > 24);
  addEventListener('scroll', solid, { passive: true }); solid();

  /* small-screen menu */
  const sheet = document.querySelector('.sheet'), mb = document.querySelector('.menu-btn');
  if (sheet && mb) {
    const close = sheet.querySelector('.close');
    const set = o => { sheet.classList.toggle('open', o); mb.setAttribute('aria-expanded', o); document.body.style.overflow = o ? 'hidden' : ''; if (o) (close || sheet).focus(); };
    mb.addEventListener('click', () => set(true));
    close && close.addEventListener('click', () => { set(false); mb.focus(); });
    sheet.addEventListener('click', e => { if (e.target.closest('a')) set(false); });
    addEventListener('keydown', e => { if (e.key === 'Escape' && sheet.classList.contains('open')) { set(false); mb.focus(); } });
  }

  /* the browser demo of the app lives under demo/ on the project site */
  const onPages = /(^|\.)github\.io$/.test(location.hostname);
  document.querySelectorAll('a[data-demo]').forEach(a => { a.href = onPages ? 'demo/' : 'https://ofwangzi.github.io/of-vpn/demo/'; });

  /* latest release, read from GitHub; links already point at releases/latest if this fails */
  const relEls = document.querySelectorAll('[data-release]');
  if (relEls.length) {
    fetch('https://api.github.com/repos/' + REPO + '/releases/latest', { headers: { Accept: 'application/vnd.github+json' } })
      .then(r => r.ok ? r.json() : Promise.reject(r.status))
      .then(rel => {
        const exe = (rel.assets || []).find(a => /_x64-setup\.exe$/i.test(a.name));
        const sums = (rel.assets || []).find(a => /^SHA256SUMS\.txt$/i.test(a.name));
        const v = String(rel.tag_name || '').replace(/^v/, '');
        const d = rel.published_at ? rel.published_at.slice(0, 10) : '';
        const mb = exe ? (exe.size / 1048576).toFixed(1) + ' MB' : '';
        relEls.forEach(el => {
          const k = el.dataset.release;
          if (k === 'version' && v) el.textContent = v;
          else if (k === 'date' && d) el.textContent = d;
          else if (k === 'size' && mb) el.textContent = mb;
          else if (k === 'file' && exe) el.textContent = exe.name;
          else if (k === 'exe' && exe && /^https:\/\/github\.com\//.test(exe.browser_download_url)) el.href = exe.browser_download_url;
          else if (k === 'sums' && sums && /^https:\/\/github\.com\//.test(sums.browser_download_url)) el.href = sums.browser_download_url;
          else if (k === 'show' && v) el.hidden = false;
          else if (k === 'hide' && v) el.hidden = true;
        });
        document.querySelectorAll('[data-file-name]').forEach(el => { if (exe) el.textContent = exe.name; });
      })
      .catch(() => {});
  }

  /* changelog: CHANGELOG.md from this site, else from GitHub */
  const log = document.querySelector('[data-changelog]');
  if (log) {
    const esc = s => s.replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const inline = s => esc(s)
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
      .replace(/\[([^\]]+)\]\((https:\/\/[^)\s]+)\)/g, (m, t, u) => '<a href="' + u + '" rel="noopener">' + t + '</a>');
    function render(md) {
      const out = []; let inList = false, count = 0;
      const lines = md.split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.trimEnd();
        let m;
        if ((m = line.match(/^## \[([^\]]+)\](?:\s*-\s*(\S+))?/))) {
          if (inList) { out.push('</ul>'); inList = false; }
          if (++count > 12) break;
          out.push('<h2 class="rel" id="v' + esc(m[1]) + '">' + esc(m[1]) + '</h2>' + (m[2] ? '<p class="date">' + esc(m[2]) + '</p>' : ''));
        } else if (count && (m = line.match(/^### (.+)/))) {
          if (inList) { out.push('</ul>'); inList = false; }
          out.push('<h3>' + esc(m[1]) + '</h3>');
        } else if (count && (m = line.match(/^- (.+)/))) {
          if (!inList) { out.push('<ul>'); inList = true; }
          out.push('<li>' + inline(m[1]) + '</li>');
        } else if (count && inList && /^\s{2,}\S/.test(line)) {
          out[out.length - 1] = out[out.length - 1].replace(/<\/li>$/, ' ' + inline(line.trim()) + '</li>');
        }
      }
      if (inList) out.push('</ul>');
      return count ? out.join('') : '';
    }
    const srcs = ['CHANGELOG.md', 'https://raw.githubusercontent.com/' + REPO + '/main/CHANGELOG.md'];
    (function next(i) {
      if (i >= srcs.length) return;
      fetch(srcs[i]).then(r => r.ok ? r.text() : Promise.reject()).then(t => {
        const h = render(t); if (!h) return Promise.reject();
        log.innerHTML = h; document.querySelectorAll('[data-changelog-wait]').forEach(e => e.hidden = true);
      }).catch(() => next(i + 1));
    })(0);
  }

  /* fade copy in as it arrives */
  if ('IntersectionObserver' in window) {
    const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add('on'); io.unobserve(e.target); } }), { rootMargin: '0px 0px -8% 0px' });
    document.querySelectorAll('.reveal').forEach(el => io.observe(el));
  } else document.querySelectorAll('.reveal').forEach(el => el.classList.add('on'));

  /* home, first screen: the particle light. It is only there to be looked at; it fades as the page moves on. */
  const Q = new URLSearchParams(location.search);
  const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let lightOn = () => true;
  function startLight() {
    const cv = document.getElementById('gl');
    if (!cv || cv.dataset.started || !window.THREE || !window.makeThread) return;
    cv.dataset.started = '1';
    const coarse = matchMedia('(pointer: coarse)').matches;
    let r, th;
    try { r = new THREE.WebGLRenderer({ canvas: cv, antialias: false, powerPreference: 'high-performance' }); th = makeThread(THREE, r, coarse ? { N: 20000, size: 3.4 } : { N: 34000, size: 3.0 }); }
    catch (e) { cv.style.display = 'none'; return; }
    root.classList.add('gl');
    let ratio = Math.min(devicePixelRatio || 1, 2);
    const size = () => { r.setPixelRatio(ratio); r.setSize(innerWidth, innerHeight, false); th.resize(innerWidth, innerHeight, ratio); };
    let rt; addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(size, 120); }); size();
    const P = { x: 0, y: 0, s: 0, last: -1e9 }, tilt = [0, 0];
    const mv = (x, y) => { P.x = x / innerWidth * 2 - 1; P.y = 1 - y / innerHeight * 2; P.last = performance.now(); };
    addEventListener('mousemove', e => mv(e.clientX, e.clientY), { passive: true });
    addEventListener('touchmove', e => { const t = e.touches[0]; mv(t.clientX, t.clientY); }, { passive: true });
    // the shapes are only for looking at: ring, two loops, knot, ball, a line leaving; each stays eight seconds
    const HOLD = 8, MOVE = 3.5, cyc = (HOLD + MOVE) * 5;
    const morphAt = t => { const x = t % cyc, i = Math.floor(x / (HOLD + MOVE)), f = x - i * (HOLD + MOVE); let k = f < HOLD ? 0 : (f - HOLD) / MOVE; k = k * k * (3 - 2 * k); return i + k; };
    let prev = performance.now(), T = +(Q.get('t') || 0), run = true, frames = 0, acc = 0, idle = 0;
    document.addEventListener('visibilitychange', () => { run = !document.hidden; if (run) { prev = performance.now(); requestAnimationFrame(loop); } });
    function loop(now) {
      if (!run) return;
      const raw = (now - prev) / 1000; prev = now; const dt = Math.min(raw, 1 / 30); T += dt;
      if (frames < 200) { frames++; acc += raw; if (frames % 100 === 0) { if (acc / 100 > 1 / 42 && ratio > 1) { ratio = Math.max(1, ratio * .75); size(); } acc = 0; } }
      const fade = lightOn() ? Math.max(0, Math.min(1, 1 - scrollY / (innerHeight * .75))) : 0;
      cv.style.visibility = lightOn() ? '' : 'hidden';
      const active = now - P.last < 140; P.s += ((active ? 1 : 0) - P.s) * Math.min(1, dt * (active ? 8 : 1.5));
      let tx = P.x, ty = P.y; if (!active && now - P.last > 3000 && !reduceMotion) { tx = .3 * Math.sin(T * .21); ty = .18 * Math.sin(T * .29); }
      tilt[0] += (tx - tilt[0]) * Math.min(1, dt * 1.4); tilt[1] += (ty - tilt[1]) * Math.min(1, dt * 1.4);
      const m = Q.get('m') != null ? +Q.get('m') : (reduceMotion ? 0 : morphAt(T));
      if (fade > 0) idle = 0;
      if (idle < 8) { th.frame({ t: T, morph: m, motion: reduceMotion ? .3 : 1, ptrS: fade > 0 ? P.s : 0, ptr: [P.x, P.y], tilt, fade, lift: .35 + .65 * fade }); if (fade <= 0) idle++; }
      requestAnimationFrame(loop);
    }
    requestAnimationFrame(loop);
  }

  /* home: the route map. Four apps pass the ofVPN station to four exits, drawn top to bottom on every screen;
     on a wide screen it stands in the right seven columns. Scrolling lights one line at a time. */
  const NS = 'http://www.w3.org/2000/svg';
  const APPS = [['Chrome', 'Chrome', 'chrome.exe'], ['VS Code', 'VS Code', 'Code.exe'], ['系统服务', 'System', 'svchost.exe'], ['Edge', 'Edge', 'msedge.exe']];
  const EXITS = [['美国', 'US', '走线路', 'via line'], ['日本', 'Japan', '走线路', 'via line'], ['直连', 'Direct', '不走线路', 'no line', 1], ['新加坡', 'Singapore', '走线路', 'via line']];
  function mk(t, a, p) { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); p.appendChild(e); return e; }
  function tx(p, x, y, cls, s, anchor) { const t = mk('text', { x, y, class: cls, 'text-anchor': anchor || 'start' }, p); t.textContent = s; return t; }
  function rounded(pts, r) {
    let d = 'M' + pts[0][0].toFixed(1) + ' ' + pts[0][1].toFixed(1);
    for (let i = 1; i < pts.length - 1; i++) {
      const a = pts[i - 1], b = pts[i], c = pts[i + 1];
      const l1 = Math.hypot(b[0] - a[0], b[1] - a[1]), l2 = Math.hypot(c[0] - b[0], c[1] - b[1]), rr = Math.min(r, l1 / 2, l2 / 2);
      d += ' L' + (b[0] + (a[0] - b[0]) * rr / l1).toFixed(1) + ' ' + (b[1] + (a[1] - b[1]) * rr / l1).toFixed(1) + ' Q' + b[0].toFixed(1) + ' ' + b[1].toFixed(1) + ' ' + (b[0] + (c[0] - b[0]) * rr / l2).toFixed(1) + ' ' + (b[1] + (c[1] - b[1]) * rr / l2).toFixed(1);
    }
    const z = pts[pts.length - 1]; return d + ' L' + z[0].toFixed(1) + ' ' + z[1].toFixed(1);
  }
  function drawMap(svg) {
    const stage = svg.closest('.stage');
    if (!stage || !stage.getClientRects().length) return;
    const en = root.classList.contains('en'), W = stage.clientWidth, H = stage.clientHeight, wide = W >= 900 && W >= H;
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    let x0, x1, y0, y1;
    if (wide) { const pad = Math.max(22, Math.min(72, W * .05)), fL = Math.max(pad, (W - 1440) / 2 + pad), fR = W - fL, cw = fR - fL; x0 = fL + cw * .54; x1 = fR - cw * .03; y0 = H * .2; y1 = H * .84; }
    else { x0 = W * .12; x1 = W * .88; y0 = H * .44; y1 = H * .9; }
    const gap = wide ? 11 : 9, C = (y0 + y1) / 2, half = wide ? 30 : 26, r = wide ? 22 : 18, k = wide ? 22 : 16;
    const xc = (x0 + x1) / 2, xs = [0, 1, 2, 3].map(i => x0 + (x1 - x0) * i / 3);
    stage.style.setProperty('--ln', (wide ? 18 : 15) + 'px'); stage.style.setProperty('--ls', (wide ? 11 : 10) + 'px');
    const defs = mk('defs', {}, svg), g = mk('linearGradient', { id: 'ofvpn-flow', gradientUnits: 'userSpaceOnUse', x1: 0, y1: y0, x2: 0, y2: y1 }, defs);
    mk('stop', { offset: '0', 'stop-color': '#53d9d9' }, g); mk('stop', { offset: '1', 'stop-color': '#3fb0f8' }, g);
    const gL = mk('g', {}, svg), gT = mk('g', {}, svg), gO = mk('g', {}, svg);
    for (let i = 0; i < 4; i++) {
      const X = xs[i], B = xc + (i - 1.5) * gap, dI = Math.abs(B - X), a = C - half, b = C + half;
      const din = Math.min(dI, (a - y0) * .8), dout = Math.min(dI, (y1 - b) * .8);
      const inP = [[X, y0], [X, a - din - k], [B, a - k], [B, C]], outP = [[B, C], [B, b + k], [X, b + dout + k], [X, y1]];
      const direct = !!EXITS[i][4], G = mk('g', { class: 'ln' + (direct ? ' direct' : ''), 'data-i': i }, gL);
      [['in', inP], ['out', outP]].forEach(([cl, pts]) => { const gg = mk('g', { class: cl }, G), d = rounded(pts, r); mk('path', { d, class: 'h1' }, gg); mk('path', { d, class: 'h2' }, gg); mk('path', { d, class: 'core' }, gg); });
      const full = rounded(inP.concat(outP.slice(1)), r);
      ['pulse wide', 'pulse'].forEach(cl => { const p = mk('path', { d: full, class: cl, pathLength: 1000, stroke: direct ? '#f2f0ea' : 'url(#ofvpn-flow)' }, G); p.style.animationDelay = (-i * 1.75) + 's'; });
      mk('circle', { cx: X, cy: y0, r: 4.5, class: 'term' }, gL); mk('circle', { cx: X, cy: y1, r: 4.5, class: 'term' }, gL);
      const la = mk('g', { class: 'lab', 'data-i': i }, gT), le = mk('g', { class: 'lab exit' + (direct ? ' direct' : ''), 'data-i': i }, gT);
      tx(la, X, y0 - 28, 'n', en ? APPS[i][1] : APPS[i][0], 'middle'); tx(la, X, y0 - 12, 's', APPS[i][2], 'middle');
      tx(le, X, y1 + 28, 'n', en ? EXITS[i][1] : EXITS[i][0], 'middle'); tx(le, X, y1 + 44, 's', en ? EXITS[i][3] : EXITS[i][2], 'middle');
    }
    const st = mk('g', { class: 'station' }, gO), w = gap * 3 + 16, h = half * 2;
    mk('rect', { x: xc - w / 2, y: C - h / 2, width: w, height: h, rx: w / 2 }, st);
    tx(st, xc + w / 2 + 12, C - 2, 't', 'ofVPN'); tx(st, xc + w / 2 + 12, C + 14, 's', en ? 'routes by rule' : '按规则分流');
    const sp = mk('g', { class: 'stop' }, gO);
    for (let j = 0; j < 4; j++) { if (EXITS[j][4]) continue; const mx = xc + (j - 1.5) * gap, my = C + half + 12; mk('line', { x1: mx - 6, y1: my, x2: mx + 6, y2: my }, sp); }
    tx(sp, xc - gap * 1.5 - 14, C + half + 16, '', en ? 'BLOCKED' : '阻断', 'end');
  }
  function startStory(story) {
    if (!story || story.dataset.started) return;
    story.dataset.started = '1';
    const svg = story.querySelector('[data-map]'), stage = story.querySelector('.stage'), steps = [...story.querySelectorAll('.step')];
    let cur = -1;
    const fixed = Q.get('step');
    const read = () => {
      if (!story.getClientRects().length) return;
      const r = story.getBoundingClientRect(), total = story.offsetHeight - innerHeight;
      const p = Math.min(1, Math.max(0, -r.top / total));
      const n = fixed != null ? +fixed : Math.min(5, Math.floor(p * 6.2));
      stage.classList.toggle('in', fixed != null || r.top < innerHeight * .35);
      if (n !== cur) { cur = n; stage.dataset.step = n; steps.forEach(s => s.classList.toggle('on', +s.dataset.s === n)); }
    };
    const redraw = () => drawMap(svg);
    let rt; addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(redraw, 120); });
    addEventListener('scroll', read, { passive: true });
    const prev = window.__ofvpnMap; window.__ofvpnMap = () => { prev && prev(); redraw(); };
    story.__redraw = () => { redraw(); read(); };
    redraw(); read();
  }

  /* inner pages: the station of the section you are reading glows */
  function startRail(scope) {
    const secs = [...scope.querySelectorAll('.body > .sec')];
    if (!secs.length || scope.__rail) return;
    scope.__rail = 1;
    const spy = () => {
      if (!secs[0].getClientRects().length) return;
      const y = innerHeight * .35; let here = secs[0];
      for (const s of secs) if (s.getBoundingClientRect().top <= y) here = s;
      secs.forEach(s => s.classList.toggle('here', s === here));
    };
    addEventListener('scroll', spy, { passive: true }); addEventListener('resize', spy); spy();
  }

  if (document.body.hasAttribute('data-spa')) {
    /* single-file preview: every page is a view, chosen by #name */
    const views = [...document.querySelectorAll('[data-view]')];
    const navLinks = [...document.querySelectorAll('.top nav a, .sheet a')];
    function route() {
      const h = decodeURIComponent(location.hash.slice(1)) || 'home';
      let view = views.find(v => v.dataset.view === h), target = null;
      if (!view) { target = document.getElementById(h); view = (target && target.closest('[data-view]')) || views[0]; }
      views.forEach(v => { v.hidden = v !== view; });
      const isHome = view.dataset.view === 'home';
      document.body.classList.toggle('home', isHome); document.body.classList.toggle('page', !isHome);
      navLinks.forEach(a => { if (a.getAttribute('href') === '#' + view.dataset.view) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
      setLang(lang);
      lightOn = () => isHome;
      if (isHome) startLight();
      const story = view.querySelector('[data-story]');
      if (story) { startStory(story); story.__redraw && story.__redraw(); }
      startRail(view);
      if (target) target.scrollIntoView(); else scrollTo(0, 0);
      solid();
    }
    addEventListener('hashchange', route);
    route();
  } else { startLight(); startStory(document.querySelector('[data-story]')); startRail(document); }
})();
