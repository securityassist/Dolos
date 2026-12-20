"""Every link in the README resolves, and the table of contents lists every chapter."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _without_code(text: str) -> str:
    return re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)


def _slug(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


TEXT = _without_code(README)
HEADINGS = re.findall(r"^#{1,6} (.+)$", TEXT, flags=re.M)
LINKS = re.findall(r"\]\(([^)\s]+)\)", TEXT) + re.findall(r'(?:src|srcset|href)="([^"]+)"', TEXT)


def test_headings_have_unique_anchors():
    slugs = [_slug(h) for h in HEADINGS]
    assert len(slugs) == len(set(slugs))


def test_every_anchor_link_points_at_a_heading():
    anchors = {_slug(h) for h in HEADINGS}
    links = {link[1:] for link in LINKS if link.startswith("#")}
    assert links
    assert links <= anchors, f"broken: {sorted(links - anchors)}"


def test_every_file_link_exists():
    paths = {link.split("#")[0] for link in LINKS if not re.match(r"#|https?:|mailto:", link)}
    assert paths
    assert not [p for p in sorted(paths) if not (ROOT / p).exists()]


def test_contents_lists_every_chapter_in_order():
    contents = TEXT.split("## Contents\n", 1)[1].split("\n## ", 1)[0]
    listed = re.findall(r"\]\(#([^)]+)\)", contents)
    after = TEXT.split("## Contents\n", 1)[1]
    chapters = [_slug(h) for h in re.findall(r"^#{2,3} (.+)$", after, flags=re.M)]
    chapters.remove("developed-by-security-assist")
    assert listed == chapters
