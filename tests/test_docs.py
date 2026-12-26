"""Every link in the README and the docs resolves, and every docs page is in the index."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PAGES = [ROOT / "README.md", *sorted(DOCS.rglob("*.md"))]


def _without_code(text: str) -> str:
    return re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)


def _slug(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def _text(page: Path) -> str:
    return _without_code(page.read_text(encoding="utf-8"))


def _anchors(page: Path) -> list[str]:
    return [_slug(h) for h in re.findall(r"^#{1,6} (.+)$", _text(page), flags=re.M)]


def _links(page: Path) -> list[str]:
    text = _text(page)
    return re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(
        r'(?:src|srcset|href)="([^"]+)"', text
    )


def _name(page: Path) -> str:
    return str(page.relative_to(ROOT))


@pytest.mark.parametrize("page", PAGES, ids=_name)
def test_headings_have_unique_anchors(page):
    slugs = _anchors(page)
    assert len(slugs) == len(set(slugs)), sorted(s for s in slugs if slugs.count(s) > 1)


@pytest.mark.parametrize("page", PAGES, ids=_name)
def test_every_link_resolves(page):
    broken = []
    for link in _links(page):
        if re.match(r"https?:|mailto:", link):
            continue
        path, _, anchor = link.partition("#")
        target = (page.parent / path).resolve() if path else page
        if not target.exists():
            broken.append(link)
        elif anchor and target.suffix == ".md" and anchor not in _anchors(target):
            broken.append(link)
    assert not broken, f"broken in {_name(page)}: {broken}"


def test_every_docs_page_is_in_the_index():
    index = DOCS / "README.md"
    linked = {(DOCS / link.split("#")[0]).resolve() for link in _links(index)}
    pages = {p.resolve() for p in DOCS.rglob("*.md")} - {index.resolve()}
    assert not sorted(map(str, pages - linked))


def test_readme_stays_short():
    assert len((ROOT / "README.md").read_text(encoding="utf-8").splitlines()) < 200


def test_readme_links_to_the_docs():
    assert "docs/README.md" in _links(ROOT / "README.md")
