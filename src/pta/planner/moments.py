"""A quick test of the model's choices: a set of fixed moments instead of whole runs.

A moment is a small invented network, the steps a run already took there, and what a good next
step would be. The steps are played through the real cage and planner against a fake network
(no packet is sent); then the model chooses, a few turns at most. Read as a trend: it says how
the model handles these situations, not what it finds on a real network.
"""

from __future__ import annotations

import ipaddress
import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import quoteattr

import yaml

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.executor import ProcResult
from pta.planner.llm import ChatClient, LlmPlanner, _same_step
from pta.planner.subnet_recon import Proposal


def _strs(value: Any) -> list[str]:
    return [str(v) for v in (value if isinstance(value, list) else [value])]


class FakeNet:
    """Answers the cage's commands for a described network, in the tools' own formats.

    Per host: `ports` (nmap's top 100 has them), `wide` (only the top 1000 has them), `rare`
    (only when asked for by number), `udp`, `titles`, `http_only` / `https_only`, `shares`,
    `cert`, `zone`, `domain`, `snmp`, and `silent` (no answer to a sweep)."""

    def __init__(self, hosts: dict[str, dict[str, Any]]):
        self.hosts = {str(ip): h or {} for ip, h in hosts.items()}

    def __call__(self, argv: list[str], timeout_s: float) -> ProcResult:
        tool = {"nmap": self._nmap, "httpx": self._httpx, "smbclient": self._smb,
                "dig": self._dig}.get(argv[0])
        return ProcResult(argv, 0, tool(argv) if tool else "", "", 0.01)

    def _nmap(self, argv: list[str]) -> str:
        targets = argv[argv.index("-oX") + 2:]
        if "-sn" in argv:
            net = ipaddress.ip_network(targets[0], strict=False)
            hosts = [(ip, "") for ip, h in self.hosts.items()
                     if ipaddress.ip_address(ip) in net and not h.get("silent")]
        else:
            hosts = [(ip, self._ports(argv, self.hosts.get(ip, {}))) for ip in targets]
        body = "".join(
            f'<host><status state="up" reason="syn-ack"/><address addr="{ip}" addrtype="ipv4"/>'
            f"<ports>{ports}</ports></host>" for ip, ports in hosts)
        return ('<?xml version="1.0"?><nmaprun>' + body
                + '<runstats><finished exit="success"/></runstats></nmaprun>')

    def _ports(self, argv: list[str], host: dict[str, Any]) -> str:
        udp = "-sU" in argv
        known = dict(host.get("udp") or {}) if udp else dict(host.get("ports") or {})
        if not udp:
            if "--top-ports" not in argv or int(argv[argv.index("--top-ports") + 1]) > 500:
                known |= host.get("wide") or {}
            if "-p" in argv:
                known |= host.get("rare") or {}
        if "-p" in argv:
            asked = set(argv[argv.index("-p") + 1].split(","))
            known = {p: name for p, name in known.items() if str(p) in asked}
        scripts = next((a.split("=", 1)[1] for a in argv if a.startswith("--script=")), "")
        out = []
        for port, name in sorted(known.items()):
            found = "".join(f"<script id={quoteattr(sid)} output={quoteattr(text)}/>"
                            for sid, text in self._scripts(scripts, port, host))
            out.append(f'<port protocol="{"udp" if udp else "tcp"}" portid="{port}"><state '
                       f'state="open"/><service name={quoteattr(name)} method="table"/>{found}'
                       "</port>")
        return "".join(out)

    def _scripts(self, scripts: str, port: int, host: dict[str, Any]) -> list[tuple[str, str]]:
        cert, domain = host.get("cert"), host.get("domain")
        found = []
        if "ssl-cert" in scripts and cert and port not in host.get("http_only", []):
            names = ", ".join([f"DNS:{n}" for n in cert.get("names", [])]
                              + [f"IP Address:{a}" for a in cert.get("addresses", [])])
            cn = cert.get("names", ["server"])[0]
            found.append(("ssl-cert", f"Subject: commonName={cn}\nSubject Alternative Name: "
                                      f"{names}\nIssuer: commonName={cn}"))
        if "ldap-rootdse" in scripts and domain and port == 389:
            context = ",".join(f"DC={part}" for part in domain.split("."))
            found.append(("ldap-rootdse", f"\n  defaultNamingContext: {context}\n"))
        if "snmp-sysdescr" in scripts and host.get("snmp"):
            found.append(("snmp-sysdescr", host["snmp"]))
        return found

    def _httpx(self, argv: list[str]) -> str:
        scheme, _, rest = argv[argv.index("-u") + 1].partition("://")
        ip, _, port_text = rest.partition(":")
        host, port = self.hosts.get(ip, {}), int(port_text.split("/")[0] or 80)
        everything = {**(host.get("ports") or {}), **(host.get("wide") or {}),
                      **(host.get("rare") or {})}
        https = "https" in everything.get(port, "") and port not in host.get("http_only", [])
        if port not in everything or https != (scheme == "https"):
            return ""
        return json.dumps({"title": (host.get("titles") or {}).get(port, ""),
                           "webserver": "nginx", "tech": ["Nginx"], "status_code": 200})

    def _smb(self, argv: list[str]) -> str:
        ip = argv[argv.index("-L") + 1].strip("/")
        return "".join(f"Disk|{s}|\n" for s in self.hosts.get(ip, {}).get("shares", []))

    def _dig(self, argv: list[str]) -> str:
        server = next((a[1:] for a in argv if a.startswith("@")), "")
        zone, host = argv[argv.index(f"@{server}") + 1], self.hosts.get(server, {})
        if "axfr" not in argv or (host.get("zone") or {}).get("name") != zone:
            return "; Transfer failed."
        soa = f"{zone}.\t3600\tIN\tSOA\tns.{zone}. admin.{zone}. 1 3600 600 604800 300\n"
        return soa + "".join(f"{name}.{zone}.\t3600\tIN\tA\t{ip}\n"
                             for name, ip in host["zone"]["records"].items()) + soa


@dataclass
class Moment:
    name: str
    about: str
    scope: list[str]
    hosts: dict[str, dict[str, Any]]
    played: list[dict[str, Any]]
    want: list[dict[str, Any]]
    avoid: list[dict[str, Any]] = field(default_factory=list)
    lab: bool = False     # the practice lab has a lead of this kind too


def load_moments(path: str | Path) -> list[Moment]:
    return [Moment(**m) for m in yaml.safe_load(Path(path).read_text())["moments"]]


def fits(rule: dict[str, Any], action: str, params: dict[str, Any]) -> bool:
    """Does a step match a rule: its action, target and port, and at least so many top ports?"""
    if "action" in rule and action not in _strs(rule["action"]):
        return False
    if "target" in rule:
        named = _strs(params.get("targets") or []) + _strs(params.get("target") or [])
        if not set(named) & set(_strs(rule["target"])):
            return False
    if "port" in rule and rule["port"] not in [params.get("port"), *(params.get("ports") or [])]:
        return False
    if "top_ports" in rule and (params.get("top_ports") or 0) < rule["top_ports"]:
        return False
    return all(params.get(k) == rule[k] for k in ("scheme", "domain", "network") if k in rule)


@dataclass
class Played:
    moment: Moment
    hit: int | None = None        # the turn with a wanted step
    steps: list[str] = field(default_factory=list)
    lost: int = 0                 # unusable answers and refused steps
    seconds: float = 0.0
    events: list[dict[str, Any]] = field(default_factory=list)


def _take(executor: CageExecutor, planner: LlmPlanner, p: Proposal) -> bool:
    outcome = executor.execute(p.action, p.params)
    planner.observe(p, outcome)
    if outcome.fragile_hosts:
        planner.skip_hosts(outcome.fragile_hosts)
    return outcome.allowed


def prepare(moment: Moment, client: ChatClient, workdir: Path, seed: int = 1,
            **options: Any) -> tuple[CageExecutor, LlmPlanner]:
    """The run as it stands at this moment, with the steps already taken."""
    scope = Scope(moment.scope)
    executor = CageExecutor(scope, AuditLog(workdir / f"{moment.name}-{seed}.jsonl"),
                            runner=FakeNet(moment.hosts), sleep=lambda s: None)
    executor.start_run(mode="moment")
    planner = LlmPlanner(list(scope.networks), random.Random(seed), scope.excluded,  # noqa: S311
                         client=client, seed=seed, **options)
    for step in moment.played:
        step = dict(step)
        action = step.pop("action")
        key = "llm:" + _same_step(action, step)
        planner._used_keys.add(key)
        planner.proposed += 1
        if not _take(executor, planner, Proposal(action, step, "", key, host=step.get("target"))):
            raise ValueError(f"moment {moment.name}: the cage refused {action} {step}")
    if not planner._unscanned():
        planner.plan_followups()
    planner.part = 2      # every moment is about a lead
    return executor, planner


def play(moment: Moment, client: ChatClient, workdir: Path, seed: int = 1, turns: int = 2,
         **options: Any) -> Played:
    executor, planner = prepare(moment, client, workdir, seed, **options)
    result, start = Played(moment), time.monotonic()
    for turn in range(1, turns + 1):
        p = planner.next()
        if p is None or planner.fallback is not None:
            result.steps.append("done" if p is None else "gave up")
            break
        result.steps.append(f"{p.action} {json.dumps(p.params)} | {p.thought}"
                            + (f" | leads: {', '.join(map(str, planner.leads))}"
                               if planner.leads else ""))
        if any(fits(rule, p.action, p.params) for rule in moment.avoid):
            break
        if any(fits(rule, p.action, p.params) for rule in moment.want):
            result.hit = turn
            break
        result.lost += not _take(executor, planner, p)
    result.seconds = time.monotonic() - start
    result.events = planner.drain_events()
    result.lost += sum(1 for e in result.events if e["kind"] == "unusable")
    return result


def markdown(results: list[Played]) -> str:
    def share(rows: list[Played]) -> str:
        return f"{sum(r.hit is not None for r in rows)} of {len(rows)}"

    lines = ["| Moment | Good step | Lost turns | Seconds | First choice |",
             "|---|---|---|---|---|"]
    lines += [f"| {r.moment.name} | {f'turn {r.hit}' if r.hit else 'no'} | {r.lost} | "
              f"{r.seconds:.0f} | {(r.steps or ['-'])[0].split(' | ')[0][:90]} |" for r in results]
    lab = [r for r in results if r.moment.lab]
    other = [r for r in results if not r.moment.lab]
    return "\n".join([*lines, "", f"good: {share(results)} (like the practice lab {share(lab)}, "
                      f"other kinds {share(other)}); lost turns {sum(r.lost for r in results)}; "
                      f"{sum(r.seconds for r in results) / 60:.0f} minutes"])
