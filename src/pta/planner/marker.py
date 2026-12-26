"""The log marker: one harmless, unique string at the end of a run, so a SOC can search its
SIEM for it and see which logs actually arrive.

It is not reconnaissance and changes nothing that is measured: it goes out after the last step,
the report's rule pack and visibility stop at the moment it starts, and it is recorded as its
own audit event, so no step count, technique or score includes it. Its targets come only from
what this run found, in a fixed order; no planner or model chooses them or the value.

- web: one GET for /<marker> on at most MAX_WEB web servers;
- dns: one A query for <marker>.<domain>, without recursion, to at most MAX_DNS DNS servers,
  for a domain this run learned from a host inside the scope.

Finding the marker in a table proves that this one log source works. Not finding it is a hint,
not proof, and a web marker says nothing about SMB, LDAP or Windows logs.
"""
from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from pta.cage.actions import run_marker
from pta.cage.executor import CageExecutor

MAX_WEB = 5
MAX_DNS = 2
DNS_PORT = 53
WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888}


def _ip_key(ip: str) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(ip)


def _is_web(port: int, svc: Any) -> bool:
    name = str(getattr(svc, "name", "") or "")
    return port in WEB_PORTS or name.startswith("http") or name == "ssl/http"


def _is_tls(port: int, svc: Any) -> bool:
    return port in {443, 8443} or str(getattr(svc, "name", "") or "") in {"https", "ssl/http"}


def targets(planner: Any) -> tuple[list[tuple[str, int, str]], list[str], str | None]:
    """(web servers as (ip, port, scheme), DNS servers, the domain): from this run's findings
    only, in address order, never a host the run skipped. At most one web port per host."""
    skipped = set(getattr(planner, "skipped", set()))
    hosts = {ip: h for ip, h in planner.hosts.items() if ip not in skipped}
    web: list[tuple[str, int, str]] = []
    for ip in sorted(hosts, key=_ip_key):
        ports = [(p, s) for p, s in sorted(hosts[ip].services.items()) if _is_web(p, s)]
        if ports:
            port, svc = ports[0]
            web.append((ip, port, "https" if _is_tls(port, svc) else "http"))
    dns = [ip for ip in sorted(hosts, key=_ip_key)
           if DNS_PORT in hosts[ip].services or DNS_PORT in getattr(hosts[ip], "udp", set())]
    domains = sorted({d for h in hosts.values()
                      for d in (getattr(h, "domain", None), getattr(h, "dns_domain", None)) if d})
    return web[:MAX_WEB], dns[:MAX_DNS], (domains[0] if domains else None)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def send(executor: CageExecutor, planner: Any, *, enabled: bool, stopped: str) -> dict[str, Any]:
    """Send the marker if the run may, and record what happened as `marker_result`. The
    caller decides `stopped` allows it; the cage still checks scope, window and the value."""
    marker = run_marker(executor.audit.run_id)
    result: dict[str, Any] = {"marker": marker, "web": [], "dns": [], "domain": None,
                              "started": None, "reason": ""}
    if not enabled:
        result["reason"] = "turned off in the configuration (log_marker: false)"
    else:
        web, dns, domain = targets(planner)
        result["domain"] = domain
        if dns and not domain:
            dns = []
            result["note"] = "a DNS server was found, but no domain: no DNS marker"
        if not web and not dns:
            result["reason"] = "no web or DNS server found in this run: nothing sent"
        else:
            result["started"] = _now()
            for ip, port, scheme in web:
                out = executor.send_marker("web", ip, port=port, scheme=scheme)
                result["web"].append({"target": ip, "port": port, "scheme": scheme,
                                      "allowed": out.allowed, "reason": out.reason})
            for ip in dns:
                out = executor.send_marker("dns", ip, domain=domain)
                result["dns"].append({"target": ip, "domain": domain,
                                      "allowed": out.allowed, "reason": out.reason})
            if not any(x["allowed"] for x in result["web"] + result["dns"]):
                result["reason"] = "every marker request was refused by the cage"
    executor.audit.record("marker_result", stopped=stopped, **result)
    return result


def may_send(stopped: str) -> bool:
    """Only after a run that ended on its own: out of leads, out of steps or out of time. Never
    after the operator stopped it, the scan window closed or the authorization ran out, and not
    when the follow-ups were never approved."""
    return (stopped == "no more leads" or stopped.startswith("step limit")
            or stopped.startswith("time limit"))
