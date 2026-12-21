"""A small Sigma evaluator for the tests: enough of the Sigma 2.0 spec to run the Dolos Sigma
rules on the raw lab logs, the way a SIEM would after converting them.

Supported: field maps and value lists, the modifiers the rules use (startswith, endswith,
contains, re, gte, gt, lte, lt), `null`, conditions with and/or/not/parentheses, and
value_count / event_count correlations with group-by and a timespan. Matching is
case-insensitive, as in Sigma.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

FIXTURES = Path("tests/fixtures/lab")
# The services scenario's Zeek logs (WordPress, SMTP, NFS, SNMP, zone transfer): read next to
# the lab's, as one sensor would have logged both runs.
SERVICES = Path("tests/fixtures/services")
# The Zeek logs of the actions added in 1.1, against the lab's domain controller.
ACTIONS = Path("tests/fixtures/actions")


def _webserver(path: Path) -> list[dict[str, Any]]:
    """nginx JSON access log in Sigma's webserver taxonomy (W3C field names)."""
    out = []
    for line in path.read_text().splitlines():
        n = json.loads(line)
        out.append({"ts": float(n["ts"]), "c-ip": n["src_ip"], "s-ip": n["dst_ip"],
                    "cs-method": n["method"], "cs-uri-stem": n["uri"].split("?", 1)[0],
                    "cs-uri-query": n["uri"].partition("?")[2], "sc-status": int(n["status"])})
    return out


def _zeek(name: str):
    def read() -> list[dict[str, Any]]:
        rows = []
        for base in (FIXTURES, SERVICES, ACTIONS):
            path = base / "zeek" / f"{name}.log"
            if path.is_file():
                rows += [json.loads(line) for line in path.read_text().splitlines() if line]
        return rows
    return read


LOGSOURCES = {
    ("zeek", "conn", None): _zeek("conn"),
    ("zeek", "dns", None): _zeek("dns"),
    ("zeek", "kerberos", None): _zeek("kerberos"),
    ("zeek", "ldap_search", None): _zeek("ldap_search"),
    ("zeek", "http", None): _zeek("http"),
    ("zeek", "snmp", None): _zeek("snmp"),
    ("zeek", "rpc", None): _zeek("rpc"),
    ("zeek", "dce_rpc", None): _zeek("dce_rpc"),
    (None, None, "webserver"): lambda: _webserver(FIXTURES / "web" / "access.json"),
}


def load(path: str | Path) -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all(Path(path).read_text()) if d]


def events_for(rule: dict[str, Any]) -> list[dict[str, Any]]:
    ls = rule["logsource"]
    return LOGSOURCES[(ls.get("product"), ls.get("service"), ls.get("category"))]()


def _value_matches(actual: Any, expected: Any, mods: list[str]) -> bool:
    if expected is None:
        return actual in (None, "")
    if actual is None:
        return False
    if any(m in mods for m in ("gte", "gt", "lte", "lt")):
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gte": a >= e, "gt": a > e, "lte": a <= e, "lt": a < e}[mods[0]]
    a, e = str(actual).lower(), str(expected).lower()
    if "re" in mods:
        return re.search(str(expected), str(actual)) is not None
    if "startswith" in mods:
        return a.startswith(e)
    if "endswith" in mods:
        return a.endswith(e)
    if "contains" in mods:
        return e in a
    return a == e


def _selection(event: dict[str, Any], sel: dict[str, Any]) -> bool:
    for key, expected in sel.items():
        field, *mods = key.split("|")
        values = expected if isinstance(expected, list) else [expected]
        if not any(_value_matches(event.get(field), v, mods) for v in values):
            return False
    return True


def matches(event: dict[str, Any], detection: dict[str, Any]) -> bool:
    names = {k: _selection(event, v) for k, v in detection.items() if k != "condition"}
    tokens = re.findall(r"\(|\)|\w+", detection["condition"])
    expr = []
    for t in tokens:
        if t in {"and", "or", "not", "(", ")"}:
            expr.append(t)
        elif t in names:
            expr.append(str(names[t]))
        else:
            raise ValueError(f"unsupported condition token {t!r}")
    return bool(eval(" ".join(expr), {"__builtins__": {}}))  # noqa: S307 - tokens checked above


def fire(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the rule file raises on its log source: matching events for a plain rule, or one
    result per group that meets a correlation's condition."""
    base = {d.get("name") or d["id"]: d for d in docs if "detection" in d}
    corr = next((d for d in docs if "correlation" in d), None)
    if corr is None:
        (rule,) = base.values()
        return [e for e in events_for(rule) if matches(e, rule["detection"])]
    c = corr["correlation"]
    rule = base[c["rules"][0]]
    hits = sorted((e for e in events_for(rule) if matches(e, rule["detection"])),
                  key=lambda e: float(e["ts"]))
    span = int(c["timespan"][:-1]) * {"s": 1, "m": 60, "h": 3600}[c["timespan"][-1]]
    cond = c["condition"]
    threshold = cond.get("gte", cond.get("gt", 0) + 1)
    groups: dict[tuple, list[dict[str, Any]]] = {}
    for e in hits:
        groups.setdefault(tuple(e.get(g) for g in c.get("group-by", [])), []).append(e)
    results = []
    for key, events in groups.items():
        best = 0
        for i, first in enumerate(events):
            window = [e for e in events[i:] if float(e["ts"]) - float(first["ts"]) <= span]
            n = (len({json.dumps(e.get(cond["field"])) for e in window})
                 if c["type"] == "value_count" else len(window))
            best = max(best, n)
        if best >= threshold:
            results.append({"group": key, "count": best})
    return results
