"""The attack graph for the dashboard: Dolos -> hosts -> what an attacker gains.

Built from what the report already holds: the routes (planner/paths.py) and the outcome of
each service against the list of known exploited vulnerabilities (planner/vulns.py). Nothing
new is derived and nothing is sent. The dashboard only draws this; it never decides an edge.

Three columns:

  * start: Dolos, where every route begins (an attacker on the same network);
  * hosts: only hosts on a route, or with a vulnerable or possibly vulnerable service;
  * goals: what a route gives an attacker: accounts or the domain, a foothold on a host,
    data, or information to plan with.

An edge from start to a host carries the weakness (a CVE, or a misconfiguration such as
"SMB signing not required"); an edge from a host to a goal carries the route and the ATT&CK
technique of its first step. Labels are fixed texts or parsed values: never free text that a
scanned host sent.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

MAX_HOSTS = 40

GOALS = {
    "accounts": "Accounts / domain",
    "foothold": "Foothold on a host",
    "data": "Data",
    "information": "Information",
}

# Per route: what an attacker gains, and the weakness on the host, in a few words.
ROUTES: dict[str, tuple[str, str]] = {
    "known-exploited": ("foothold", ""),                 # the label is the CVE
    "password-spraying": ("accounts", "account names readable"),
    "kerberoasting": ("accounts", "service account to crack offline"),
    "smb-relay": ("accounts", "SMB signing not required"),
    "adcs-web-enrollment": ("accounts", "certificate web enrollment"),
    "domain-trusts": ("accounts", "domain trust visible"),
    "file-shares": ("data", "readable file share"),
    "nfs-exports": ("data", "NFS export open"),
    "smbv1": ("foothold", "SMBv1 on"),
    "remote-management": ("foothold", "management port from another segment"),
    "wordpress": ("foothold", "WordPress components visible"),
    "phishing": ("foothold", "mail addresses confirmed"),
    "zone-transfer": ("information", "zone transfer allowed"),
    "snmp-public": ("information", "SNMP community public"),
}
IMPACT_ORDER = {"high": 0, "medium": 1, "low": 2}
OUTCOME_ORDER = {"vulnerable": 0, "misconfiguration": 1, "possibly vulnerable": 2}


def _ip_key(ip: str) -> tuple[int, ...]:
    try:
        return tuple(ipaddress.ip_address(ip).packed)
    except ValueError:
        return (255,) * 16


def _safe(text: Any, limit: int = 120) -> str:
    return re.sub(r"[^\w .,:;()/@+-]", "", str(text or ""))[:limit].strip()


def _cve_ids(v: dict[str, Any], limit: int = 2) -> str:
    ids = [_safe(c.get("id"), 20) for c in (v.get("cves") or [])[:limit]]
    more = len(v.get("cves") or []) - len(ids) + int(v.get("more") or 0)
    return ", ".join(ids) + (f" +{more}" if more > 0 else "")


def _evidence_for(path: dict[str, Any], ip: str) -> list[str]:
    """The route's evidence lines about this host (they start with its address)."""
    lines = [e for e in path.get("evidence") or []
             if e == ip or e.startswith((ip + " ", ip + ":"))]
    return [_safe(e, 240) for e in (lines or path.get("evidence") or [])[:4]]


def attack_graph(paths: list[dict[str, Any]] | None,
                 findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Nodes and edges for the dashboard. Empty edges when no route follows."""
    by_ip = {str(f.get("ip")): f for f in findings if f.get("ip")}
    edges: list[dict[str, Any]] = []
    rank: dict[str, tuple[int, int]] = {}   # host -> (best impact, best outcome)

    def note(ip: str, impact: str, outcome: str) -> None:
        r = (IMPACT_ORDER.get(impact, 3), OUTCOME_ORDER.get(outcome, 3))
        rank[ip] = min(rank.get(ip, r), r)

    for path in paths or []:
        goal, weakness = ROUTES.get(path["id"], ("information", path["id"]))
        impact = path.get("impact") or "low"
        steps = path.get("steps") or []
        do = {a["host"]: a["do"] for a in path.get("actions") or []}
        for ip in path.get("hosts") or []:
            found = [v for v in (by_ip.get(ip) or {}).get("vulns") or []
                     if v.get("outcome") == "vulnerable"]
            if path["id"] == "known-exploited" and not found:   # findings without outcomes
                edges.append({
                    "from": "start", "to": ip, "kind": "weakness",
                    "label": "known exploited CVE", "outcome": "vulnerable",
                    "route": path["id"], "evidence": _evidence_for(path, ip),
                    "close": _safe(do.get(ip, path.get("close")), 300)})
            elif path["id"] == "known-exploited":
                for v in found:
                    edges.append({
                        "from": "start", "to": ip, "kind": "weakness",
                        "label": _cve_ids(v), "outcome": "vulnerable",
                        "port": v.get("port"), "route": path["id"],
                        "evidence": [_safe(f"{ip}:{v.get('port')} {v.get('banner')}", 200),
                                     _safe(v.get("reason"), 200)],
                        "close": _safe(do.get(ip, path.get("close")), 300)})
            else:
                edges.append({
                    "from": "start", "to": ip, "kind": "weakness", "label": weakness,
                    "outcome": "misconfiguration", "route": path["id"],
                    "evidence": _evidence_for(path, ip),
                    "close": _safe(do.get(ip, path.get("close")), 300)})
            edges.append({
                "from": ip, "to": goal, "kind": "route", "route": path["id"],
                "label": steps[0]["technique"] if steps else "", "impact": impact,
                "title": _safe(path.get("title"), 120),
                "steps": [{"what": _safe(s["what"], 160), "technique": s["technique"]}
                          for s in steps],
                "assumptions": [_safe(a, 200) for a in path.get("assumptions") or []],
                "detect": _safe(path.get("detect"), 240)})
            note(ip, impact, "vulnerable" if path["id"] == "known-exploited"
                 else "misconfiguration")

    for ip, f in by_ip.items():   # possibly vulnerable: shown, but no route follows from it
        for v in f.get("vulns") or []:
            if v.get("outcome") == "possibly vulnerable" and v.get("cves"):
                edges.append({
                    "from": "start", "to": ip, "kind": "weakness", "label": _cve_ids(v),
                    "outcome": "possibly vulnerable", "port": v.get("port"), "route": None,
                    "evidence": [_safe(f"{ip}:{v.get('port')} {v.get('banner')}", 200),
                                 _safe(v.get("reason"), 200)],
                    "close": "Check the installed version or the vendor's advisory; update "
                             "if it is affected."})
                note(ip, "low", "possibly vulnerable")

    hosts = sorted(rank, key=lambda ip: (*rank[ip], _ip_key(ip)))
    shown, more = hosts[:MAX_HOSTS], len(hosts) - MAX_HOSTS
    edges = [e for e in edges if e["from"] in ("start", *shown) and
             (e["kind"] == "route" or e["to"] in shown)]
    goals = [g for g in GOALS if any(e["to"] == g for e in edges)]
    nodes = [{"id": "start", "kind": "start", "label": "Dolos",
              "detail": "an attacker on this network, without an account"
              + ("; the service account route needs one, as this run had"
                 if any(p["id"] == "kerberoasting" for p in paths or []) else "")}]
    for ip in shown:
        f = by_ip.get(ip) or {}
        nodes.append({"id": ip, "kind": "host", "label": ip,
                      "detail": _safe(f.get("vendor") or f.get("domain") or "", 40),
                      "impact": ["high", "medium", "low", "low"][rank[ip][0]]})
    for g in goals:
        impacts = [e["impact"] for e in edges if e["to"] == g and e["kind"] == "route"]
        nodes.append({"id": g, "kind": "goal", "label": GOALS[g],
                      "impact": min(impacts, key=lambda i: IMPACT_ORDER[i])})
    return {"nodes": nodes, "edges": edges, "more_hosts": max(more, 0),
            "without_route": len([ip for ip in by_ip if ip not in rank])}


def markdown(graph: dict[str, Any]) -> list[str]:
    """The same graph as text: one line per host and route."""
    labels = {n["id"]: n["label"] for n in graph["nodes"]}
    lines = []
    for e in graph["edges"]:
        if e["kind"] != "route":
            continue
        weak = sorted({w["label"] for w in graph["edges"] if w["kind"] == "weakness"
                       and w["to"] == e["from"] and w.get("route") == e["route"]})
        lines.append(f"- Dolos → {e['from']} ({'; '.join(weak)}) → {labels[e['to']]} "
                     f"({e['label']})")
    possible = [e for e in graph["edges"] if e.get("outcome") == "possibly vulnerable"]
    lines += [f"- Dolos → {e['to']}:{e.get('port')} ({e['label']}, possibly vulnerable: "
              "no route until confirmed)" for e in possible]
    if graph.get("more_hosts"):
        lines.append(f"- and {graph['more_hosts']} more host(s) on a route")
    return lines
