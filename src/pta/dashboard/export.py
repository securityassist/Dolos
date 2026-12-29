"""The report as one HTML file: the dashboard's report, to keep, mail or print.

It is built from the same page, script and styles as the dashboard, so both always look the
same. Everything is inside the file: it opens without Dolos and loads nothing from elsewhere.

Safety, as on the dashboard: text from scanned hosts is data. It sits in a JSON block that
cannot end its own script tag, the script only sets textContent, and the page's policy allows
exactly these scripts and no connection to anywhere.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

REPORT_MAX_CHARS = 1_000_000   # the full report shown in the page, at most
FONTS = ("archivo.woff2", "plex-mono-400.woff2", "plex-mono-500.woff2")

_LIVE = re.compile(r"[ \t]*<!-- live:start -->.*?<!-- live:end -->\n?", re.DOTALL)
_HEAD_ASSETS = re.compile(r'[ \t]*<(?:link rel="(?:icon|stylesheet)"[^>]*>|script src="[^"]*" '
                          r"defer></script>)\n")


def report_data(path: Path) -> dict[str, Any] | None:
    """What the page needs of the report next to `path` (report.json); None without one."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    if data.get("view") and "named" not in data["view"]:
        # Written by an older Dolos: work the view out again from the same report.
        from pta.detections.evaluate import Report
        data["view"] = json.loads(Report.from_json(json.dumps(data)).to_json())["view"]
    data["path"] = str(path.with_suffix(".md"))
    data["query_dir"] = str(path.parent)   # where the SIEM queries of the run are
    # The whole report, as text: the page renders it without HTML (no innerHTML).
    try:
        text = path.with_suffix(".md").read_text(encoding="utf-8")
    except (FileNotFoundError, UnicodeDecodeError):
        text = ""
    data["markdown"] = text[:REPORT_MAX_CHARS]
    data["markdown_cut"] = len(text) > REPORT_MAX_CHARS
    # The run's Sentinel query, to copy from the hunt table (the page shows it as text).
    try:
        data["kql"] = (path.parent / "sentinel_query.kql").read_text(encoding="utf-8")[:20000]
    except (FileNotFoundError, UnicodeDecodeError):
        data["kql"] = ""
    return data


def _static(name: str) -> bytes:
    return resources.files("pta.dashboard").joinpath("static", name).read_bytes()


def _hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def to_html(data: dict[str, Any]) -> str:
    """The report as a page of its own."""
    css = _static("app.css").decode()
    for name in FONTS:
        css = css.replace(f'"/{name}"', '"data:font/woff2;base64,'
                          + base64.b64encode(_static(name)).decode() + '"')
    scripts = [_static("view.js").decode(), _static("app.js").decode()]
    # "<" as an escape: no text in the data can close the script tag or open another.
    block = json.dumps(data, default=str).replace("<", "\\u003c")
    logo = "data:image/png;base64," + base64.b64encode(_static("logo.png")).decode()
    policy = (f"default-src 'none'; script-src {' '.join(_hash(s) for s in scripts)}; "
              f"style-src {_hash(css)}; img-src data:; font-src data:; "
              "base-uri 'none'; form-action 'none'")
    run_id = re.sub(r"[^0-9a-zA-Z-]", "", str((data.get("run") or {}).get("run_id") or ""))

    page = _LIVE.sub("", _static("index.html").decode())
    page = _HEAD_ASSETS.sub("", page)
    page = page.replace("<title>Dolos Recon dashboard</title>",
                        f"<title>Dolos Recon report {run_id}</title>".replace(" </", "</"))
    page = page.replace('<meta charset="utf-8">', '<meta charset="utf-8">\n  '
                        f'<meta http-equiv="Content-Security-Policy" content="{policy}">', 1)
    page = page.replace("/logo.png", logo)
    page = page.replace("</head>", f"<style>{css}</style>\n</head>", 1)
    tail = (f'<script type="application/json" id="report-data">{block}</script>\n'
            + "".join(f"<script>{s}</script>\n" for s in scripts))
    before, end, after = page.rpartition("</body>")
    return before + tail + end + after


def write_html(report_json: Path) -> Path | None:
    """Write report.html next to report.json."""
    data = report_data(report_json)
    if data is None:
        return None
    out = report_json.with_suffix(".html")
    out.write_text(to_html(data), encoding="utf-8")
    return out
