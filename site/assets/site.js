/* ofVPN site behaviour: language, header, menu, latest release, changelog, light. MIT License, part of ofVPN. */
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
  }
  let lang;
  try { lang = localStorage.getItem('ofvpn-lang'); } catch (e) {}
  if (lang !== 'zh' && lang !== 'en') lang = /^zh/i.test(navigator.language || '') ? 'zh' : 'en';
  setLang(lang);
  document.querySelectorAll('[data-lang-toggle]').forEach(b => b.addEventListener('click', () => {
    lang = root.classList.contains('en') ? 'zh' : 'en'; setLang(lang, true);
  }));

  /* header turns solid once the page moves */
  const top = document.querySelector('.top');
  const solid = () => top && top.classList.toggle('solid', scrollY > 24 && !document.body.classList.contains('home'));
  addEventListener('scroll', solid, { passive: true }); solid();

  /* small-screen menu */
  const sheet = document.querySelector('.sheet'), mb = document.querySelector('.menu-btn');
  if (sheet && mb) {
    const close = sheet.querySelector('.close');
    const bg = [...document.body.children].filter(el => el !== sheet && el.tagName !== 'SCRIPT');
    const set = o => {
      sheet.classList.toggle('open', o); mb.setAttribute('aria-expanded', o); document.body.style.overflow = o ? 'hidden' : '';
      bg.forEach(el => { if (o) el.setAttribute('inert', ''); else el.removeAttribute('inert'); });
      if (o) (close || sheet).focus();
    };
    mb.addEventListener('click', () => set(true));
    close && close.addEventListener('click', () => { set(false); mb.focus(); });
    sheet.addEventListener('click', e => { if (e.target.closest('a')) set(false); });
    addEventListener('keydown', e => {
      if (!sheet.classList.contains('open')) return;
      if (e.key === 'Escape') { set(false); mb.focus(); return; }
      if (e.key !== 'Tab') return;
      const f = [...sheet.querySelectorAll('a[href],button')].filter(el => el.offsetParent !== null);
      if (!f.length) return;
      const i = f.indexOf(document.activeElement);
      if (e.shiftKey && i <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && (i === f.length - 1 || i < 0)) { e.preventDefault(); f[0].focus(); }
    });
    const wide = matchMedia('(min-width: 981px)');
    const onWide = () => { if (wide.matches && sheet.classList.contains('open')) set(false); };
    wide.addEventListener ? wide.addEventListener('change', onWide) : wide.addListener(onWide);
  }

  /* the browser demo of the app lives under demo/ on the project site */
  const onPages = /(^|\.)github\.io$/.test(location.hostname);
  document.querySelectorAll('a[data-demo]').forEach(a => { a.href = onPages ? 'demo/' : 'https://ofwangzi.github.io/of-vpn/demo/'; });

  /* latest release, read from GitHub; links already point at releases/latest if this fails */
  const relEls = document.querySelectorAll('[data-release]');
  if (relEls.length) {
    fetch('https://api.github.com/repos/' + REPO + '/releases/latest', { headers: { Accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout ? AbortSignal.timeout(8000) : undefined })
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
      fetch(srcs[i], { signal: AbortSignal.timeout ? AbortSignal.timeout(8000) : undefined }).then(r => r.ok ? r.text() : Promise.reject()).then(t => {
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

  /* the light: one canvas per page, or one per view in the single-page preview */
  function startLight(cv) {
    if (!cv || cv.dataset.started || !window.runLight) return;
    cv.dataset.started = '1';
    const forms = (cv.dataset.forms || '0,1,2,3,4').split(',').map(Number);
    if (cv.dataset.place !== 'side' && !cv.hasAttribute('data-morph')) {
      const scope = cv.closest('[data-view]') || document;
      const secs = [...scope.querySelectorAll('.chap[data-m]')];
      let target = 0;
      const read = () => {
        if (!secs.length || !secs[0].getClientRects().length) return;
        const mid = scrollY + innerHeight * .5;
        const c = secs.map(s => { const r = s.getBoundingClientRect(); return scrollY + r.top + r.height * .5; });
        let m = 0;
        if (mid >= c[c.length - 1]) m = c.length - 1;
        else for (let i = 0; i < c.length - 1; i++) if (mid >= c[i] && mid < c[i + 1]) {
          const t = (mid - c[i]) / (c[i + 1] - c[i]);
          const k = Math.max(0, Math.min(1, (t - .22) / .56));
          m = i + k * k * (3 - 2 * k); break;
        }
        target = m;
      };
      addEventListener('scroll', read, { passive: true }); addEventListener('resize', read); read();
      // past the last chapter the light steps back so the footer reads cleanly
      const foot = document.querySelector('footer.foot');
      const fade = () => { if (!foot) return 1; const r = foot.getBoundingClientRect(); return Math.max(.35, Math.min(1, (r.top - innerHeight * .25) / (innerHeight * .5))); };
      runLight({ canvas: cv, place: 'home', forms, morph: () => target, fade });
    } else {
      const m = Number(cv.dataset.morph || forms[0]);
      runLight({ canvas: cv, place: 'side', forms, morph: () => m });
    }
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
      document.body.classList.toggle('home', view.dataset.view === 'home');
      navLinks.forEach(a => { if (a.getAttribute('href') === '#' + view.dataset.view) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
      setLang(lang);
      startLight(view.querySelector('canvas.light'));
      if (target) target.scrollIntoView(); else scrollTo(0, 0);
      solid();
    }
    addEventListener('hashchange', route);
    route();
  } else startLight(document.querySelector('canvas.light'));
})();
