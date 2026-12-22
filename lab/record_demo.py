"""Record the dashboard demo (the README's GIF, or a square video for social media) from a
real run in the practice lab.

Needs: a running lab (`make lab-up`), Playwright with Chromium and Pillow in the venv
(`pip install playwright pillow`, `playwright install chromium-headless-shell`, and once
`sudo playwright install-deps chromium`), ffmpeg for `--video`, and the dashboard running
inside the attacker, bound to its lab address:

    docker compose -f lab/docker-compose.yml exec -d attacker \
        dolos dashboard out/demo.yaml --run-dir out/demo-run --bind 10.66.2.100

`out/demo.yaml` is config/lab.yaml with `approve_followups: true`; start from an empty run
directory and without an old out/report.json, so the first frame is idle. Then:

    python lab/record_demo.py "<the dashboard link>" --report-cmd "<writes the report>"
    python lab/record_demo.py "<link>" --report-cmd "..." --video --out demo.mp4

Only lab addresses appear; the token is in the URL, which a headless screenshot never shows.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from PIL import Image
from playwright.sync_api import Page, sync_playwright


@dataclass(frozen=True)
class Profile:
    width: int              # viewport, CSS pixels
    height: int
    scale: float            # device pixels per CSS pixel: larger text in the frame
    out_width: int | None   # resize frames to this width (None: keep)
    every_ms: int           # one frame per this much of the run
    frame_ms: int           # how long one run frame shows
    full_report: bool       # end in the full report
    max_wait_ms: int        # longest an unchanged frame grows while the run waits (a model
                            # thinking for a minute should not become a minute of video)


GIF = Profile(1280, 800, 1.0, 960, 1800, 150, True, 10_000)
# Square for a feed on a phone: a narrower page, zoomed in, fewer frames, no full report.
VIDEO = Profile(900, 900, 1.2, None, 2600, 120, False, 700)


class Recorder:
    def __init__(self, page: Page, profile: Profile, folder: Path) -> None:
        self.page = page
        self.profile = profile
        self.folder = folder
        self.frames: list[list] = []   # [path, milliseconds to show it, hash]
        self.waited = 0                # milliseconds added to the last frame while unchanged

    def shot(self, hold_ms: int | None = None) -> None:
        hold_ms = hold_ms or self.profile.frame_ms
        png = self.page.screenshot()
        digest = hashlib.sha256(png).hexdigest()
        if self.frames and self.frames[-1][2] == digest:
            if self.waited < self.profile.max_wait_ms:   # unchanged: hold a little longer
                self.frames[-1][1] += hold_ms // 2
                self.waited += hold_ms // 2
            return
        self.waited = 0
        img = Image.open(io.BytesIO(png)).convert("RGB")
        if self.profile.out_width:
            w = self.profile.out_width
            img = img.resize((w, round(img.height * w / img.width)))
        path = self.folder / f"{len(self.frames):04d}.png"
        img.save(path)
        self.frames.append([path, hold_ms, digest])

    def hold(self, ms: int) -> None:
        if self.frames:
            self.frames[-1][1] += ms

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

    def seconds(self) -> float:
        return sum(ms for _, ms, _ in self.frames) / 1000

    def save_gif(self, path: Path) -> None:
        frames = [Image.open(p).quantize(colors=128, method=Image.Quantize.MEDIANCUT)
                  for p, _, _ in self.frames]
        frames[0].save(path, save_all=True, append_images=frames[1:], optimize=True,
                       duration=[ms for _, ms, _ in self.frames], loop=0, disposal=1)

    def save_video(self, path: Path) -> None:
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            raise SystemExit("--video needs ffmpeg")
        listing = self.folder / "frames.txt"
        lines = []
        for p, ms, _ in self.frames:
            lines += [f"file '{p.name}'", f"duration {ms / 1000:.3f}"]
        lines.append(f"file '{self.frames[-1][0].name}'")   # the concat demuxer's last frame
        listing.write_text("\n".join(lines) + "\n")
        subprocess.run(
            [ffmpeg, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0",
             "-i", str(listing), "-vf", "fps=30,format=yuv420p", "-c:v", "libx264",
             "-preset", "slow", "-crf", "20", "-movflags", "+faststart", str(path.resolve())],
            check=True, cwd=self.folder)


def status(page: Page) -> str:
    return (page.locator("#status-pill").inner_text() or "").strip().lower()


def record(url: str, report_cmd: str | None, out: Path, profile: Profile, video: bool,
           timeout_s: int) -> None:
    with tempfile.TemporaryDirectory(prefix="dolos-demo-") as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": profile.width, "height": profile.height},
                                device_scale_factor=profile.scale)
        page.on("dialog", lambda d: d.accept())
        page.goto(url)
        page.wait_for_selector("#config-list dt", timeout=15000)
        rec = Recorder(page, profile, Path(tmp))
        rec.show("#config-card", 2500)

        page.click("#start-btn")
        rec.scroll("#run-card")
        deadline = time.monotonic() + timeout_s
        approved = False
        while time.monotonic() < deadline:
            page.wait_for_timeout(profile.every_ms)
            state = status(page)
            if "approval" in state and not approved:
                rec.show("#results-card", 3000)
                page.click("#approve-btn")
                approved = True
                rec.scroll("#run-card")
                continue
            rec.scroll("#run-card")      # the newest steps are at the top of the table
            rec.shot()
            if approved and state in {"finished", "stopped", "crashed"}:
                break
        rec.hold(1500)

        if report_cmd:   # the lab writes the report after the run: not part of the recording
            subprocess.run(report_cmd, shell=True, check=True)   # noqa: S602 - operator's own
        page.reload()
        page.wait_for_selector("#summary-box:not([hidden])", timeout=60000)
        sections = [("#report-card", 2000), ("#summary-box", 3500), ("#paths-box", 3000),
                    ("#gaps-box", 2500)]
        for selector, hold_ms in sections:
            rec.show(selector, hold_ms)
        box = page.locator("#full-report-box")
        if profile.full_report and box.count():
            box.locator("summary").first.click()
            rec.show("#full-report", 1500)
            for _ in range(4):
                page.mouse.wheel(0, 500)
                page.wait_for_timeout(250)
                rec.shot(600)
        rec.hold(2000)
        browser.close()
        if video:
            rec.save_video(out)
        else:
            rec.save_gif(out)
        print(f"wrote {out}: {len(rec.frames)} frames, {rec.seconds():.0f} s, "
              f"{out.stat().st_size / 1e6:.1f} MB")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("url", help="the dashboard link, with its token")
    ap.add_argument("--report-cmd", help="shell command that writes the report after the run")
    ap.add_argument("--video", action="store_true",
                    help="a square MP4 for social media instead of the README's GIF")
    ap.add_argument("--out", help="default: assets/demo.gif, or demo.mp4 with --video")
    ap.add_argument("--timeout", type=int, default=900,
                    help="longest the run may take, in seconds (a model on a CPU: 3600)")
    args = ap.parse_args()
    out = Path(args.out or ("demo.mp4" if args.video else "assets/demo.gif"))
    record(args.url, args.report_cmd, out, VIDEO if args.video else GIF, args.video,
           args.timeout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
