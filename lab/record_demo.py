"""Record the README's dashboard demo GIF from a real run in the practice lab.

Needs: a running lab (`make lab-up`), Playwright with Chromium and Pillow in the venv
(`pip install playwright pillow`, `playwright install chromium-headless-shell`, and once
`sudo playwright install-deps chromium`), and the dashboard running inside the attacker,
bound to its lab address:

    docker compose -f lab/docker-compose.yml exec -d attacker \
        dolos dashboard --config out/demo.yaml --run-dir out/demo-run --bind 10.66.2.100

`out/demo.yaml` is config/lab.yaml with `approve_followups: true`. Then:

    python lab/record_demo.py "<the dashboard link>" --report-cmd "<command that writes the report>"

Only lab addresses appear; the token is in the URL, which a headless screenshot never shows.
"""

from __future__ import annotations

import argparse
import io
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image
from playwright.sync_api import Page, sync_playwright

WIDTH, HEIGHT = 1280, 800
OUT_WIDTH = 960


class Recorder:
    def __init__(self, page: Page) -> None:
        self.page = page
        self.frames: list[tuple[Image.Image, int]] = []   # image, milliseconds to show it

    def shot(self, hold_ms: int = 180) -> None:
        png = self.page.screenshot()
        img = Image.open(io.BytesIO(png)).convert("RGB")
        img = img.resize((OUT_WIDTH, round(img.height * OUT_WIDTH / img.width)))
        if self.frames and self.frames[-1][0].tobytes() == img.tobytes():
            prev, ms = self.frames[-1]
            self.frames[-1] = (prev, ms + hold_ms // 2)   # unchanged: hold a little longer
            return
        self.frames.append((img, hold_ms))

    def hold(self, ms: int) -> None:
        if self.frames:
            img, have = self.frames[-1]
            self.frames[-1] = (img, have + ms)

    def scroll(self, selector: str, block: str = "start") -> None:
        # The page re-renders as the run goes on: scroll by script, not by a held locator.
        self.page.evaluate(
            "([sel, block]) => { const all = document.querySelectorAll(sel);"
            " const e = all[all.length - 1]; if (e) e.scrollIntoView({block}); }",
            [selector, block])

    def show(self, selector: str, hold_ms: int = 1500) -> None:
        self.scroll(selector)
        self.page.wait_for_timeout(300)
        self.shot()
        self.hold(hold_ms)

    def save(self, path: Path) -> None:
        palette = [f.quantize(colors=128, method=Image.Quantize.MEDIANCUT) for f, _ in self.frames]
        palette[0].save(path, save_all=True, append_images=palette[1:], optimize=True,
                        duration=[ms for _, ms in self.frames], loop=0, disposal=1)


def status(page: Page) -> str:
    return (page.locator("#status-pill").inner_text() or "").strip().lower()


def record(url: str, report_cmd: str | None, out: Path) -> None:
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": WIDTH, "height": HEIGHT})
        page.on("dialog", lambda d: d.accept())
        page.goto(url)
        page.wait_for_selector("#config-list dt", timeout=15000)
        rec = Recorder(page)
        rec.show("#config-card", 2500)

        page.click("#start-btn")
        rec.scroll("#run-card")
        deadline = time.monotonic() + 900
        approved = False
        while time.monotonic() < deadline:
            page.wait_for_timeout(1800)   # one frame per ~2 s of the run keeps the GIF short
            state = status(page)
            if "approval" in state and not approved:
                rec.show("#results-card", 3000)
                page.click("#approve-btn")
                approved = True
                rec.scroll("#run-card")
                continue
            rec.scroll("#run-card")      # the newest steps are at the top of the table
            rec.shot(150)
            if approved and state in {"finished", "stopped", "crashed"}:
                break
        rec.hold(1500)

        if report_cmd:   # the lab writes the report after the run: not part of the recording
            subprocess.run(report_cmd, shell=True, check=True)   # noqa: S602 - operator's own
        page.reload()
        page.wait_for_selector("#summary-box:not([hidden])", timeout=60000)
        for selector, hold_ms in (("#report-card", 2000), ("#summary-box", 3500),
                                  ("#paths-box", 3000), ("#gaps-box", 2500)):
            rec.show(selector, hold_ms)
        box = page.locator("#full-report-box")
        if box.count():
            box.locator("summary").first.click()
            rec.show("#full-report", 1500)
            for _ in range(4):
                page.mouse.wheel(0, 500)
                page.wait_for_timeout(250)
                rec.shot(600)
        rec.hold(2000)
        browser.close()
    rec.save(out)
    total = sum(ms for _, ms in rec.frames) / 1000
    print(f"wrote {out}: {len(rec.frames)} frames, {total:.0f} s, "
          f"{out.stat().st_size / 1e6:.1f} MB")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("url", help="the dashboard link, with its token")
    ap.add_argument("--report-cmd", help="shell command that writes the report after the run")
    ap.add_argument("--out", default="assets/demo.gif")
    args = ap.parse_args()
    record(args.url, args.report_cmd, Path(args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
