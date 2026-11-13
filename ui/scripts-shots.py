# Screenshots of the REAL UI code with the mock backend (VITE_BACKEND=mock, fake fixtures only).
# Usage: (cd ui && VITE_BACKEND=mock npx vite build && npx vite preview --outDir dist-mock --port 4174 &) ; python3 scripts-shots.py
import sys
from playwright.sync_api import sync_playwright
B = "http://127.0.0.1:4174/"
OUT = "/workspace/ofVPN-shots/"
errs = []
ARGS = ["--use-gl=swiftshader", "--enable-unsafe-swiftshader", "--use-angle=swiftshader", "--ignore-gpu-blocklist"]
def go(page, q, wait=1800):
    page.goto(B + "?" + q + "&demo=0&freeze=1"); page.wait_for_timeout(wait)
def scroll(page, t):
    page.evaluate("""(t) => { const m = document.querySelector('main .scroll-thin'); const el = [...m.querySelectorAll('*')].find(e => e.childNodes.length===1 && e.textContent===t);
      if (el) m.scrollTop = el.getBoundingClientRect().top - m.getBoundingClientRect().top + m.scrollTop - 24; }""", t)
    page.wait_for_timeout(400)
with sync_playwright() as p:
    br = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=ARGS)
    ctx = br.new_context(viewport={"width": 1180, "height": 800}, device_scale_factor=2)
    page = ctx.new_page()
    page.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errs.append(str(e)))
    only = sys.argv[1:]
    def want(n): return not only or any(o in n for o in only)
    def snap(n): page.screenshot(path=OUT + n + ".png"); print("saved", n)
    # v5 set (multi-subscription)
    if want("v5-01"): go(page, "theme=dark&conn=on&page=settings"); snap("v5-01-settings-sources-dark")
    if want("v5-02"): go(page, "theme=light&conn=on&page=settings"); snap("v5-02-settings-sources-light")
    if want("v5-03"): go(page, "theme=dark&conn=on&page=settings&insecure=1"); scroll(page, "星河机场"); snap("v5-03-settings-insecure-warning-dark")
    if want("v5-04"): go(page, "theme=dark&conn=on&page=settings&add=yaml"); snap("v5-04-add-dialog-yaml-dark")
    if want("v5-05"): go(page, "theme=light&conn=on&page=settings&add=links"); snap("v5-05-add-dialog-links-light")
    if want("v5-06"): go(page, "theme=dark&conn=on&clip=1", 2200); snap("v5-06-clipboard-prompt-dark")
    if want("v5-07"): go(page, "theme=light&conn=on&clip=1", 2200); snap("v5-07-clipboard-prompt-light")
    if want("v5-08"): go(page, "theme=dark&conn=on&filter=src"); scroll(page, "星河机场"); snap("v5-08-home-by-source-dark")
    if want("v5-09"): go(page, "theme=dark&conn=on&page=nodes&group=src"); snap("v5-09-nodes-by-source-dark")
    if want("v5-10"): go(page, "theme=light&conn=on&page=nodes&group=src"); snap("v5-10-nodes-by-source-light")
    if want("v5-11"):
        go(page, "theme=dark&conn=on&page=settings&add=yaml"); page.get_by_role("button", name="导入", exact=True).click(); page.wait_for_timeout(1300); snap("v5-11-imported-skip-toast-dark")
    if want("v5-12"): go(page, "theme=dark&conn=on&view=onboard&step=1", 2200); snap("v5-12-onboarding-dark")
    # v4 set (main screens)
    if want("v4-01"): go(page, "theme=dark&conn=on"); snap("v4-01-home-dark")
    if want("v4-02"): go(page, "theme=light&conn=on"); snap("v4-02-home-light")
    if want("v4-03"): go(page, "theme=dark&conn=on&view=tray"); snap("v4-03-tray-dark")
    if want("v4-04"): go(page, "theme=light&conn=on&view=tray"); snap("v4-04-tray-light")
    if want("v4-05"): go(page, "theme=dark&conn=down"); snap("v4-05-home-dark-all-down")
    if want("x-06"): go(page, "theme=light&conn=on&page=nodes"); snap("x-06-nodes-light")
    if want("x-07"): go(page, "theme=dark&conn=on&page=analysis"); snap("x-07-analysis-dark")
    if want("x-08"): go(page, "theme=dark&conn=on&page=isp&isp=1"); snap("x-08-isp-dark")
    if want("x-09"): go(page, "theme=light&conn=on&page=settings&reveal=1", 2600); snap("x-09-settings-own-token-revealed-light")
    if want("x-10"): go(page, "theme=light&conn=off"); snap("x-10-home-light-disconnected")
    if want("x-11"): go(page, "theme=dark&conn=on&service=down"); snap("x-11-home-dark-service-down")
    if want("x-12"): go(page, "theme=light&conn=on&page=settings&service=down"); scroll(page, "关于"); snap("x-12-settings-about-service-down-light")

    # Windows 11 Fluent set (keep older v4/v5/x shots for comparison)
    if want("w11-01"): go(page, "theme=dark&conn=on"); snap("w11-01-home-dark")
    if want("w11-02"): go(page, "theme=light&conn=on"); snap("w11-02-home-light")
    if want("w11-03"): go(page, "theme=dark&conn=on&page=nodes"); snap("w11-03-nodes-dark")
    if want("w11-04"): go(page, "theme=dark&conn=on&page=settings"); snap("w11-04-settings-dark")
    if want("w11-05"): go(page, "theme=dark&conn=on&view=tray"); snap("w11-05-tray-dark")
    if want("w11-06"):
        go(page, "theme=dark&conn=on")
        loc = page.locator(".caption-buttons")
        loc.screenshot(path=OUT + "w11-06-titlebar-closeup.png")
        print("saved", "w11-06-titlebar-closeup")
    if want("w11-07"): go(page, "theme=light&conn=on&page=settings"); snap("w11-07-settings-light")

    # Style switch (classic v5 vs Windows 11), live via ?style=
    if want("sw-01"):
        go(page, "theme=dark&conn=on&page=settings&style=win11")
        scroll(page, "外观")
        snap("sw-01-settings-style-dark")
    if want("sw-02"): go(page, "theme=dark&conn=on&style=classic"); snap("sw-02-home-classic-dark")
    if want("sw-03"): go(page, "theme=dark&conn=on&style=win11"); snap("sw-03-home-win11-dark")
    br.close()
print("ERRORS:", errs)
