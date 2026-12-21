"""The management summary: which routes to close first, in a few lines.

Every fact in it comes from the fixed rules (the route, its impact class, its hosts). The local
model only chooses the order and adds one sentence per route on why. That sentence is checked
here: if it names an address, a host or domain name, or a number that is not in the route's own
lines, it is dropped. So a small model can help with language and order, but cannot add a fact.
"""

from __future__ import annotations

import re
from typing import Any

from pta.planner.paths import IMPACT_ORDER

TOP = 3

_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_NAME = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", re.IGNORECASE)
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")
# Ordinary words with a dot that are not names: the model may write "e.g." or "i.e.".
_NOT_NAMES = {"e.g", "i.e"}


def _facts(path: dict[str, Any]) -> str:
    parts = [path.get("title", ""), *path.get("hosts", []), *path.get("evidence", []),
             *path.get("assumptions", [])]
    parts += [f"{s.get('what', '')} {s.get('technique', '')}" for s in path.get("steps", [])]
    parts.append(f"{len(path.get('hosts', []))} hosts")
    return "\n".join(str(p) for p in parts).lower()


def grounded(reason: str, path: dict[str, Any]) -> bool:
    """True if every address, name and number in the sentence appears in the route's facts."""
    facts = _facts(path)
    text = reason.lower()
    addresses = set(_IPV4.findall(text))
    if any(a not in facts for a in addresses):
        return False
    rest = _IPV4.sub(" ", text)
    names = {n for n in _NAME.findall(rest) if n not in _NOT_NAMES and not _NUMBER.fullmatch(n)}
    if any(n not in facts for n in names):
        return False
    numbers = set(_NUMBER.findall(_NAME.sub(" ", rest)))
    fact_numbers = set(_NUMBER.findall(facts))
    return all(n in fact_numbers for n in numbers)


def summary(paths: list[dict[str, Any]] | None,
            choices: list[dict[str, str]] | None) -> dict[str, Any]:
    """At most three routes to close first. The model's order and reasons where it gave usable
    ones, otherwise the rules' order (impact class first) without any model text."""
    paths = paths or []
    by_id = {p["id"]: p for p in paths}
    picked = [c for c in choices or [] if c.get("id") in by_id][:TOP]
    by_model = bool(picked)
    if not by_model:
        ordered = sorted(paths, key=lambda p: IMPACT_ORDER.get(p.get("impact", "low"), 3))
        picked = [{"id": p["id"], "reason": ""} for p in ordered[:TOP]]
    lines = []
    for c in picked:
        p = by_id[c["id"]]
        hosts = p.get("hosts", [])
        lines.append({
            "id": p["id"], "title": p["title"], "impact": p.get("impact", ""),
            "hosts": hosts,
            "facts": f"{p.get('impact', '?').upper()}, {len(hosts)} "
                     f"host{'s' if len(hosts) != 1 else ''}: {', '.join(hosts[:6])}"
                     + (f" and {len(hosts) - 6} more" if len(hosts) > 6 else ""),
            "reason": c.get("reason") or ""})
    return {"by_model": by_model, "lines": lines}
