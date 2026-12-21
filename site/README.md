# ofVPN website

The official website for ofVPN, deployed to GitHub Pages by `.github/workflows/pages.yml`
together with the mock UI demo:

| Path | Content |
| --- | --- |
| `/` | this folder (`site/`) |
| `/demo/` | the mock UI build (`ui/dist-mock`) |
| `/CHANGELOG.md` | copied from the repository root; rendered by `changelog.html` |

Plain HTML, CSS and JavaScript, no build step. Every page carries both languages inline
(`<span class="zh">` / `<span class="en">`); `assets/site.js` picks one from the visitor's
saved choice or browser language. The shared header and footer are repeated in each page,
so change them in every file.

The look is one strand of light on graphite, with one set of rules for the whole site: one
kind of light (a warm-white core with the icon's teal-to-blue flowing along it), one graphite
ground with fine grain, one type scale, one easing, and one grid (copy on the left, the picture
on the right; on phones the picture sits above the copy).

- The top of the home page is a particle light: `assets/thread.js` (on three.js, vendored in
  `assets/vendor/`) draws a single thread that slowly moves through five shapes and fades out
  as you scroll. It loads on the home page only. For visitors who prefer reduced motion
  it stays on one shape and barely moves; where the browser has no WebGL it is left out.
- Below it, a route map explains what ofVPN is for: four apps (taken from the sample
  connections in the mock UI) pass through ofVPN to their exits. `assets/site.js` draws it as
  SVG, and scrolling lights one line at a time, each with one sentence about a real routing
  feature.
- Each inner page is one line running down the left edge; every section is a station, and
  the station you are reading glows.
- `assets/site.js` also handles language, menu, the latest release (GitHub API, with a
  fallback link to `releases/latest`) and the changelog. Apart from three.js there are no
  third-party scripts; the fonts (Plus Jakarta Sans, Noto Sans SC) come from Google Fonts.

Preview locally from the repository root:

```bash
python3 -m http.server -d site 8080
```

The "try the UI" links point to `demo/`, which exists only on the deployed site; elsewhere
they fall back to the live demo.

Every claim on the site comes from `README.md`, `SECURITY.md`, `CHANGELOG.md` and the code.
Keep it that way when features change.
