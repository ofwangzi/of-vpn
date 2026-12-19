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

- `assets/light.js` draws the white light that takes five forms: ring, binary pair, crystal,
  cage and tunnel. The home page morphs through them on scroll; each inner page shows one.
- `assets/site.js` handles language, menu, the latest release (GitHub API, with a fallback
  link to `releases/latest`), the changelog and starting the light.
- `assets/vendor/three.min.js` is three.js r149 (MIT), vendored so the site loads no
  third-party scripts.

Preview locally from the repository root:

```bash
python3 -m http.server -d site 8080
```

The "try the UI" links point to `demo/`, which exists only on the deployed site; elsewhere
they fall back to the live demo.

Every claim on the site comes from `README.md`, `SECURITY.md`, `CHANGELOG.md` and the code.
Keep it that way when features change.
