/* ofVPN site behaviour: language, header, menu, latest release, changelog, route map. MIT License, part of ofVPN. */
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

  /* home: the route map. Four apps, one ofVPN station, four exits; scrolling lights one line at a time. */
  const NS = 'http://www.w3.org/2000/svg';
  const APPS = [['Chrome', 'Chrome', 'chrome.exe'], ['VS Code', 'VS Code', 'Code.exe'], ['系统服务', 'System', 'svchost.exe'], ['Edge', 'Edge', 'msedge.exe']];
  const EXITS = [['美国', 'US', '走线路', 'via line'], ['日本', 'Japan', '走线路', 'via line'], ['直连', 'Direct', '不走线路', 'no line', 1], ['新加坡', 'Singapore', '走线路', 'via line']];
  function mk(t, a, p) { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); p.appendChild(e); return e; }
  function tx(p, x, y, cls, s, anchor) { const t = mk('text', { x, y, class: cls, 'text-anchor': anchor || 'start' }, p); t.textContent = s; return t; }
  function rounded(pts, r) {
    let d = 'M' + pts[0][0].toFixed(1) + ' ' + pts[0][1].toFixed(1);
    for (let i = 1; i < pts.length - 1; i++) {
      const a = pts[i - 1], b = pts[i], c = pts[i + 1];
      const l1 = Math.hypot(b[0] - a[0], b[1] - a[1]), l2 = Math.hypot(c[0] - b[0], c[1] - b[1]);
      const rr = Math.min(r, l1 / 2, l2 / 2);
      const p1 = [b[0] + (a[0] - b[0]) * rr / l1, b[1] + (a[1] - b[1]) * rr / l1], p2 = [b[0] + (c[0] - b[0]) * rr / l2, b[1] + (c[1] - b[1]) * rr / l2];
      d += ' L' + p1[0].toFixed(1) + ' ' + p1[1].toFixed(1) + ' Q' + b[0].toFixed(1) + ' ' + b[1].toFixed(1) + ' ' + p2[0].toFixed(1) + ' ' + p2[1].toFixed(1);
    }
    const z = pts[pts.length - 1]; return d + ' L' + z[0].toFixed(1) + ' ' + z[1].toFixed(1);
  }
  function drawMap(svg) {
    const stage = svg.closest('.stage');
    if (!stage || !stage.getClientRects().length) return;
    const en = root.classList.contains('en');
    const W = stage.clientWidth, H = stage.clientHeight;
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const land = W >= 900 && W >= H;
    let s0, s1, t0, t1, P;
    if (land) { s0 = W * .06; s1 = W * .94; t0 = H * .58; t1 = H * .92; P = (s, t) => [s, t]; }
    else { s0 = H * .43; s1 = H * .9; t0 = W * .12; t1 = W * .88; P = (s, t) => [t, s]; }
    const gap = land ? 12 : 9, C = (s0 + s1) / 2 + (land ? W * .06 : 0), half = land ? 54 : 26, r = land ? 26 : 18, k = land ? 40 : 16;
    const tC = (t0 + t1) / 2, ts = [0, 1, 2, 3].map(i => t0 + (t1 - t0) * i / 3);
    stage.style.setProperty('--ln', (land ? 21 : 15) + 'px'); stage.style.setProperty('--ls', (land ? 11.5 : 10) + 'px');
    const defs = mk('defs', {}, svg);
    const A0 = P(s0, 0), A1 = P(s1, 0);
    const g = mk('linearGradient', { id: 'ofvpn-grad', gradientUnits: 'userSpaceOnUse', x1: A0[0], y1: A0[1], x2: A1[0], y2: A1[1] }, defs);
    mk('stop', { offset: '0', 'stop-color': '#53d9d9' }, g); mk('stop', { offset: '1', 'stop-color': '#3fb0f8' }, g);
    const gL = mk('g', {}, svg), gT = mk('g', {}, svg), gO = mk('g', {}, svg);
    for (let i = 0; i < 4; i++) {
      const tA = ts[i], tB = tC + (i - 1.5) * gap, dI = Math.abs(tB - tA), a = C - half, b = C + half;
      const din = Math.min(dI, (a - s0) * .8), dout = Math.min(dI, (s1 - b) * .8);
      const inPts = [P(s0, tA), P(a - din - k, tA), P(a - k, tB), P(C, tB)];
      const outPts = [P(C, tB), P(b + k, tB), P(b + dout + k, tA), P(s1, tA)];
      const direct = !!EXITS[i][4], col = direct ? '#f2f0ea' : 'url(#ofvpn-grad)';
      const G = mk('g', { class: 'ln' + (direct ? ' direct' : ''), 'data-i': i }, gL);
      [['in', inPts], ['out', outPts]].forEach(([cl, pts]) => {
        const sg = mk('g', { class: cl }, G), d = rounded(pts, r);
        mk('path', { d, class: 'h1', stroke: col }, sg); mk('path', { d, class: 'h2', stroke: col }, sg);
        mk('path', { d, class: 'body', stroke: col }, sg); mk('path', { d, class: 'core' }, sg);
      });
      const full = rounded(inPts.concat(outPts.slice(1)), r);
      ['pulse wide', 'pulse'].forEach(cl => {
        const pu = mk('path', { d: full, class: cl, pathLength: 1000 }, G);
        pu.style.animationDelay = (-i * 1.1) + 's'; pu.style.animationDuration = (4 + i * .35) + 's';
        if (direct) pu.style.stroke = '#f2f0ea';
      });
      const A = P(s0, tA), E = P(s1, tA);
      mk('circle', { cx: A[0], cy: A[1], r: 5, class: 'term' }, gL); mk('circle', { cx: E[0], cy: E[1], r: 5, class: 'term' }, gL);
      const la = mk('g', { class: 'lab', 'data-i': i }, gT), le = mk('g', { class: 'lab exit' + (direct ? ' direct' : ''), 'data-i': i }, gT);
      const an = en ? APPS[i][1] : APPS[i][0], xn = en ? EXITS[i][1] : EXITS[i][0], xs = en ? EXITS[i][3] : EXITS[i][2];
      if (land) {
        tx(la, A[0], A[1] - 30, 'n', an); tx(la, A[0], A[1] - 13, 's', APPS[i][2]);
        tx(le, E[0], E[1] - 30, 'n', xn, 'end'); tx(le, E[0], E[1] - 13, 's', xs, 'end');
      } else {
        tx(la, A[0], A[1] - 30, 'n', an, 'middle'); tx(la, A[0], A[1] - 14, 's', APPS[i][2], 'middle');
        tx(le, E[0], E[1] + 28, 'n', xn, 'middle'); tx(le, E[0], E[1] + 44, 's', xs, 'middle');
      }
    }
    const st = mk('g', { class: 'station' }, gO), span = gap * 3 + 16, len = half * 2, c = P(C, tC);
    const w = land ? len : span, h = land ? span : len;
    mk('rect', { x: c[0] - w / 2, y: c[1] - h / 2, width: w, height: h, rx: Math.min(w, h) / 2 }, st);
    const sub = en ? 'routes by rule' : '按规则分流';
    if (land) { tx(st, c[0], c[1] - h / 2 - 16, '', 'ofVPN', 'middle'); tx(st, c[0], c[1] + h / 2 + 24, 'sub', sub, 'middle'); }
    else { tx(st, c[0] + w / 2 + 12, c[1] - 2, '', 'ofVPN'); tx(st, c[0] + w / 2 + 12, c[1] + 14, 'sub', sub); }
    const sp = mk('g', { class: 'stop' }, gO), blocked = en ? 'BLOCKED' : '阻断';
    for (let j = 0; j < 4; j++) {
      if (EXITS[j][4]) continue;
      const m = P(C + half + (land ? 22 : 12), tC + (j - 1.5) * gap);
      mk('line', { x1: m[0] - (land ? 0 : 6), y1: m[1] - (land ? 6 : 0), x2: m[0] + (land ? 0 : 6), y2: m[1] + (land ? 6 : 0) }, sp);
    }
    if (land) { const mm = P(C + half + 22, tC - gap * 1.5 - 18); tx(sp, mm[0], mm[1] - 6, '', blocked, 'middle'); }
    else tx(sp, tC - gap * 1.5 - 16, C + half + 16, '', blocked, 'end');
  }
  function startStory(story) {
    if (!story || story.dataset.started) return;
    story.dataset.started = '1';
    const svg = story.querySelector('[data-map]'), stage = story.querySelector('.stage'), steps = [...story.querySelectorAll('.step')];
    let cur = -1;
    const read = () => {
      if (!story.getClientRects().length) return;
      const r = story.getBoundingClientRect(), total = story.offsetHeight - innerHeight;
      const p = Math.min(1, Math.max(0, -r.top / total)), n = Math.min(5, Math.floor(p * 6.2));
      if (n !== cur) { cur = n; stage.dataset.step = n; steps.forEach(s => s.classList.toggle('on', +s.dataset.s === n)); }
    };
    const redraw = () => drawMap(svg);
    let rt; addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(redraw, 120); });
    addEventListener('scroll', read, { passive: true });
    const prev = window.__ofvpnMap; window.__ofvpnMap = () => { prev && prev(); redraw(); };
    story.__redraw = redraw;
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
      const story = view.querySelector('[data-story]');
      if (story) { startStory(story); story.__redraw && story.__redraw(); }
      startRail(view);
      if (target) target.scrollIntoView(); else scrollTo(0, 0);
      solid();
    }
    addEventListener('hashchange', route);
    route();
  } else { startStory(document.querySelector('[data-story]')); startRail(document); }
})();
