"""Where to place a decoy: the three places this run says pay off most.

A decoy only works where an intruder comes. A run shows where that is: which segments it swept,
which servers it asked for shares, which web servers it probed, whether it queried DNS or the
domain. This module turns that into at most three placements, ranked by:

1. what the SOC missed: a decoy there gives an alert where detection falls short. From `dolos
   compare` when it ran; else from Dolos's own rule pack, and the report says so;
2. how early the intruder came there: a decoy at step 3 fires before it has learned much;
3. how much else it catches.

Picked one at a time, each adding what the earlier picks did not cover, so two file servers do
not take two of the three places. Every decoy is something new (a host, a share, a path, a
record, an account) that no legitimate user has reason to touch, never an existing host, and
never on a fragile or excluded one. Advice only: Dolos places nothing. Sends nothing either:
everything comes from the run's audit log and findings.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from pta.cage.actions import REGISTRY

TOP = 3

# What a decoy of each kind catches, of the techniques Dolos's actions execute.
SWEEP = {"T1018", "T1046"}
WEB = {"T1595.002", "T1595.003", "T1589.003"}
WEB_ACTIONS = {"http_probe", "web_fingerprint", "web_content_scan", "wordpress_enum"}
SHARE_ACTIONS = {"smb_list_shares", "smb_enum", "nfs_list_exports", "rsync_module_list"}
DNS = {"T1590.002"}
ACCOUNT = {"T1087.002", "T1201", "T1482"}

ALERT = {
    "device": "any connection to it: nothing else has a reason to talk to that address",
    "share": "access auditing on that share (Windows: events 5140 and 5145)",
    "web": "a request for that path in the web server's access log",
    "dns": "a query for that name in the DNS server's query log",
    "account": "any lookup or logon of that account (Windows: event 4662 with auditing on "
               "the object, or your identity product's honeytoken alert)",
}

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")


@dataclass
class Decoy:
    kind: str
    where: str
    what: str
    catches: set[str]           # techniques this run executed that the decoy would catch
    step: int                   # the first step that came there
    on_route: bool = False
    missed: list[str] = field(default_factory=list)   # of `catches`, what the SOC missed

    def as_dict(self, rank: int) -> dict[str, Any]:
        return {"rank": rank, "kind": self.kind, "where": self.where, "what": self.what,
                "catches": sorted(self.catches), "missed": self.missed, "step": self.step,
                "on_route": self.on_route, "alert": ALERT[self.kind]}


def _techniques(step: dict[str, Any]) -> set[str]:
    spec = REGISTRY.get(str(step.get("action")))
    return set(spec.mitre) if spec else set()


def _ips(step: dict[str, Any]) -> set[str]:
    return set(_IP.findall(str(step.get("target") or "")))


def _free_address(segment: str, live: set[str], scope: list[str],
                  exclude: list[str]) -> str | None:
    """An address in scope and in the segment that did not answer, among the live hosts:
    the one nearest their middle, so the decoy sits where the real hosts are."""
    try:
        net = ipaddress.ip_network(segment, strict=False)
        nets = [ipaddress.ip_network(s, strict=False) for s in scope]
        out = [ipaddress.ip_network(e, strict=False) for e in exclude]
    except ValueError:
        return None
    if net.version != 4 or net.num_addresses > 65536:
        return None
    here = sorted(int(ipaddress.ip_address(ip)) for ip in live
                  if ipaddress.ip_address(ip) in net)
    if not here:
        return None
    middle = here[len(here) // 2]
    best: tuple[int, int] | None = None
    for addr in net.hosts():
        if str(addr) in live or not any(addr in n for n in nets) \
                or any(addr in e for e in out):
            continue
        distance = abs(int(addr) - middle)
        if best is None or distance < best[0]:
            best = (distance, int(addr))
    return str(ipaddress.ip_address(best[1])) if best else None


def candidates(steps: list[dict[str, Any]], findings: list[dict[str, Any]],
               network: dict[str, Any] | None, paths: list[dict[str, Any]] | None,
               scope: list[str], exclude: list[str]) -> list[Decoy]:
    """Every decoy the run gives grounds for, before ranking."""
    done = [s for s in steps if s.get("allowed", True)]
    executed = set().union(*(_techniques(s) for s in done)) if done else set()
    hosts = {str(f.get("ip")): f for f in findings if f.get("ip")}
    fragile = {ip for ip, f in hosts.items() if f.get("skipped")}
    on_route = {ip for p in paths or [] for ip in p.get("hosts") or []}
    out: list[Decoy] = []

    def first(match: Any) -> int | None:
        return next((int(s["n"]) for s in done if match(s)), None)

    # A decoy host per segment the run swept: anything scanning the range touches it, so it
    # counts the sweep and the scan. It offers what the intruder went for elsewhere, but only
    # an intruder who picks this address for that would touch it: not counted.
    sweep_step = first(lambda s: _techniques(s) & SWEEP)
    if sweep_step is not None:
        extra = executed & ({"T1135"} | WEB | {"T1602.001"})
        offers = [name for name, tech in (("a file share", {"T1135"}), ("a web page", WEB),
                                          ("SNMP", {"T1602.001"})) if extra & tech]
        for seg in (network or {}).get("segments") or []:
            live = {str(ip) for ip in seg.get("hosts") or []} | set(hosts)
            addr = _free_address(str(seg.get("network") or ""), live, scope, exclude)
            if not addr:
                continue
            what = "a decoy host" + (f" that offers {', '.join(offers)}" if offers else "")
            out.append(Decoy("device", f"{addr} (unused, in {seg.get('network')}; reserve it "
                             "in DHCP)", what, executed & SWEEP, sweep_step))

    for ip, f in hosts.items():
        if ip in fragile:
            continue
        mine = [s for s in done if ip in _ips(s)]
        share = next((int(s["n"]) for s in mine if s.get("action") in SHARE_ACTIONS), None)
        if share is not None and (f.get("shares") or 445 in (f.get("ports") or [])):
            out.append(Decoy("share", ip, "a decoy share (such as Finance-Archive) with a "
                             "decoy document in it", {"T1135"} & executed, share, ip in on_route))
        web = [s for s in mine if s.get("action") in WEB_ACTIONS]
        if web:
            out.append(Decoy("web", ip, "a canary path (such as /backup.zip or /.env) that no "
                             "page links to", set().union(*(_techniques(s) for s in web)) & WEB,
                             int(web[0]["n"]), ip in on_route))

    dns_step = first(lambda s: _techniques(s) & DNS)
    if dns_step is not None:
        server = next((ip for ip, f in hosts.items() if ip not in fragile
                       and (53 in (f.get("ports") or []) or 53 in (f.get("udp_ports") or []))),
                      None)
        out.append(Decoy("dns", server or "your internal DNS server", "a decoy DNS record "
                         "(name and reverse entry) that no client uses", DNS, dns_step))

    account_step = first(lambda s: _techniques(s) & ACCOUNT)
    domain = next((str(f["domain"]) for f in findings
                   if f.get("domain") and _DOMAIN.match(str(f["domain"]))), None)
    if account_step is not None and domain:
        out.append(Decoy("account", f"domain {domain}", "a honeytoken account with an "
                         "attractive name and no use", executed & ACCOUNT, account_step))
    return [d for d in out if d.catches]


def _rank(d: Decoy, covered: frozenset[str], missed: set[str]) -> tuple[int, int, int, int]:
    new = d.catches - covered
    return (-len(new & missed), -len(new), d.step, -int(d.on_route))


def top(decoys: list[Decoy], missed: set[str], n: int = TOP) -> list[Decoy]:
    """Pick one at a time: the most missed techniques not yet covered, then the most not yet
    covered at all, then the earliest step. Once everything is covered, a second place for
    the same technique still beats an empty slot: a decoy the intruder skips catches nothing."""
    picked: list[Decoy] = []
    covered: set[str] = set()
    pool = list(decoys)
    while pool and len(picked) < n:
        best = min(pool, key=lambda d, done=frozenset(covered): _rank(d, done, missed))
        pool.remove(best)
        best.missed = sorted(best.catches & missed)
        covered |= best.catches
        picked.append(best)
    return picked


def place(run: Any, missed: set[str]) -> list[dict[str, Any]]:
    """The top three for a run (a RunTrace): plain dicts for report.json and the report."""
    if run is None:
        return []
    found = candidates(run.steps, run.findings, run.network, run.paths, run.scope,
                       run.exclude)
    return [d.as_dict(i) for i, d in enumerate(top(found, missed), 1)]
