"""Record the dashboard demo (the README's GIF, or a square video for social media) by playing
back a real run of the practice lab, sped up: the steps, reasons and refusals come from its audit
log, the report from its report.json. Nothing is scanned and no model is needed.

Needs Playwright with Chromium and Pillow in the venv (`pip install playwright pillow`,
`playwright install chromium-headless-shell`, and once `sudo playwright install-deps chromium`),
and ffmpeg for `--video`. After a run in the lab, with its report written:

    python lab/record_demo.py config/lab-company.yaml
    python lab/record_demo.py config/lab-company.yaml --run-id 0123456789ab --video

Use a run of the practice lab only: the recording shows every address in it.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from PIL import Image
from playwright.sync_api import Page, sync_playwright

from pta.dashboard.export import report_data
from pta.dashboard.server import make_server


@dataclass(frozen=True)
class Profile:
    width: int              # viewport, CSS pixels
    height: int
    scale: float            # device pixels per CSS pixel: larger text in the frame
    out_width: int | None   # resize frames to this width (None: keep)
    step_ms: int            # how long one step of the run shows
    sections: tuple[tuple[str, int], ...]   # what to show of the report, and how long


GIF = Profile(1440, 900, 1.0, 1200, 650, (
    ("#network", 4000), (".logs", 3000), ("#seen", 3500), ("#routes", 4000), ("#fix", 3000),
    ("#decoys", 2500)))
# Square for a feed on a phone: a narrower page, zoomed in, and less of the report.
VIDEO = Profile(900, 900, 1.2, None, 500, (
    ("#network", 3000), ("#seen", 3000), ("#routes", 3500)))


def own_colours(img: Image.Image) -> Image.Image:
    """256 colours: the most used ones exactly, the rest as Pillow matches them. Its matching is
    approximate, and used for every colour it would turn the white page pink."""
    used = [c for _, c in sorted(img.getcolors(img.width * img.height), reverse=True)[:256]]
    exact = {c: n for n, c in enumerate(used)}
    colours = [part for colour in used for part in colour]
    palette = Image.new("P", (1, 1))
    palette.putpalette(colours)
    matched = img.quantize(palette=palette, dither=Image.Dither.NONE).tobytes()
    raw = img.tobytes()
    pixels = zip(zip(raw[::3], raw[1::3], raw[2::3], strict=True), matched, strict=True)
    out = Image.frombytes("P", img.size, bytes(exact.get(c, m) for c, m in pixels))
    out.putpalette(colours)
    return out


class Recorder:
    def __init__(self, page: Page, profile: Profile, folder: Path) -> None:
        self.page = page
        self.profile = profile
        self.folder = folder
        self.frames: list[list] = []   # [path, milliseconds to show it, hash]

    def shot(self, ms: int) -> None:
        png = self.page.screenshot()
        digest = hashlib.sha256(png).hexdigest()
        if self.frames and self.frames[-1][2] == digest:   # unchanged: hold it longer
            self.frames[-1][1] += ms
            return
        img = Image.open(io.BytesIO(png)).convert("RGB")
        if self.profile.out_width:
            w = self.profile.out_width
            img = img.resize((w, round(img.height * w / img.width)), Image.Resampling.LANCZOS)
        path = self.folder / f"{len(self.frames):04d}.png"
        img.save(path)
        self.frames.append([path, ms, digest])

    def show(self, selector: str, ms: int) -> None:
        self.page.evaluate(    # its heading right under the bar, which stays on the screen
            "(sel) => { const e = document.querySelector(sel);"
            " const top = (e.querySelector('h1, h2') || e).getBoundingClientRect().top;"
            " const bar = document.querySelector('header').offsetHeight;"
            " window.scrollTo({top: window.scrollY + top - bar - 28, behavior: 'instant'}); }",
            selector)
        self.page.wait_for_timeout(150)
        self.shot(ms)

    def seconds(self) -> float:
        return sum(ms for _, ms, _ in self.frames) / 1000

    def save_gif(self, path: Path) -> None:
        frames = [own_colours(Image.open(p)) for p, _, _ in self.frames]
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


def saved_run(audit: Path, run_id: str) -> tuple[dict, list[dict], dict]:
    """The run's start, its steps as the dashboard gets them live, and its end."""
    records = [r for line in audit.read_text(encoding="utf-8").splitlines()
               if (r := json.loads(line)).get("run_id") == run_id]
    start = next(r for r in records if r["event"] == "run_start")
    begin = datetime.fromisoformat(start["ts"])
    steps, phase = [], "scan"
    for r in records:
        if r["event"] == "scan_results":
            phase = "followup"
        if r["event"] != "action":
            continue
        at = datetime.fromisoformat(r["ts"]) - begin
        params = r["params"]
        steps.append({"n": len(steps) + 1, "t": at.total_seconds(), "phase": phase,
                      "action": r["action"], "note": r.get("planner_note") or "",
                      "host": params.get("target") or params.get("network") or "",
                      "thought": r.get("thought"), "explain": r.get("explain"),
                      "allowed": r["allowed"], "reason": r.get("reason", "")})
    return start, steps, next(r for r in records if r["event"] == "run_end")


def record(args: argparse.Namespace, out: Path, profile: Profile) -> None:
    report = report_data(Path(args.report))
    if report is None:
        raise SystemExit(f"no report at {args.report}")
    run_id = args.run_id or report["run"]["run_id"]
    if report["run"]["run_id"] != run_id:
        raise SystemExit(f"{args.report} is not the report of run {run_id}")
    start, steps, end = saved_run(Path(args.audit), run_id)
    with tempfile.TemporaryDirectory(prefix="dolos-demo-") as tmp, sync_playwright() as pw:
        server, dashboard = make_server(args.config, run_dir=f"{tmp}/run", port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        config = dashboard.config_summary()
        view = {"state": {}, "active": False, "results": None, "config": config, "log": [],
                "report": None}
        browser = pw.chromium.launch()
        page = browser.new_page(viewport={"width": profile.width, "height": profile.height},
                                device_scale_factor=profile.scale)
        page.route("**/api/state", lambda r: r.fulfill(json=view))
        page.goto(f"http://127.0.0.1:{server.server_address[1]}/?token={dashboard.token}")
        page.wait_for_selector("#config-list dt", timeout=15000)
        rec = Recorder(page, profile, Path(tmp))
        rec.show("#config-card", 2500)

        state = {"status": "running", "phase": "scan", "seed": start["seed"],
                 "started": f"{start['ts'][:19]}Z", "planner": config["planner"],
                 "llm_model": config["llm_model"], "hosts": []}
        live = {h["ip"] for h in end["findings"]}
        seen: set[str] = set()
        for n, step in enumerate(steps, 1):
            seen |= live & set(report["view"]["steps"][n - 1]["targets"])
            view.update(active=True, state={**state, "phase": step["phase"], "step_count": n,
                                            "steps": steps[:n], "hosts": sorted(seen)})
            page.evaluate("refresh()")      # the page's own: no waiting for its next poll
            # A refused step is what the cage is for: long enough to notice.
            rec.show("#run-card", profile.step_ms * (1 if step["allowed"] else 3))

        view.update(active=False, report=report,
                    state={**view["state"], "status": "finished", "phase": "done",
                           "report": "out/report.md", "stopped": end.get("stopped")})
        page.evaluate("refresh()")
        page.wait_for_selector("#view:not([hidden])", timeout=15000)
        for selector, ms in profile.sections:
            rec.show(selector, ms)
        browser.close()
        server.shutdown()
        if args.video:
            rec.save_video(out)
        else:
            rec.save_gif(out)
        print(f"wrote {out}: {len(rec.frames)} frames, {rec.seconds():.0f} s, "
              f"{out.stat().st_size / 1e6:.1f} MB")


def main() -> int:
    ap = argparse.ArgumentParser(description="Record the dashboard demo from a saved lab run.")
    ap.add_argument("config", help="the config of that run")
    ap.add_argument("--audit", default="out/audit.jsonl", help="audit log with the run")
    ap.add_argument("--report", default="out/report.json", help="the run's report")
    ap.add_argument("--run-id", help="default: the report's run")
    ap.add_argument("--video", action="store_true",
                    help="a square MP4 for social media instead of the README's GIF")
    ap.add_argument("--out", help="default: assets/demo.gif, or demo.mp4 with --video")
    args = ap.parse_args()
    out = Path(args.out or ("demo.mp4" if args.video else "assets/demo.gif"))
    record(args, out, VIDEO if args.video else GIF)
    return 0


if __name__ == "__main__":
    sys.exit(main())
