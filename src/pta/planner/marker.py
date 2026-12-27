"""The log marker: one harmless, unique string at the end of a run, so a SOC can search its
SIEM for it and see which logs actually arrive.

It is not reconnaissance and changes nothing that is measured: it goes out after the last step,
the report's rule pack and visibility stop at the moment it starts, and it is recorded as its
own audit event, so no step count, technique or score includes it. Its targets come only from
what this run found, in a fixed order; no planner or model chooses them or the value.

- web: one GET for /<marker> on at most MAX_WEB web servers;
- dns: one A query for <marker>.<domain>, without recursion, to at most MAX_DNS DNS servers,
  for a domain this run learned from a host inside the scope;
- ldap: in assumed-breach mode only, one failed logon as <marker>@<domain> (a name that does
  not exist) to at most MAX_LDAP domain controllers, so the marker appears in the
  authentication log as the name that was tried;
- smb: in assumed-breach mode only, one failed SMB logon as the bare <marker> name (no
  password) to at most MAX_SMB SMB servers, so the marker appears in the Windows/Samba
  authentication log (event 4625, "no such user").

The ldap and smb markers log on; no password is sent and no real account is touched, so nothing
is locked out. Finding the marker in a table proves that this one log source works. Not finding
it is a hint, not proof, and a web marker says nothing about SMB, LDAP or Windows logs.
"""
from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from pta.cage.actions import run_marker
from pta.cage.executor import CageExecutor

MAX_WEB = 5
MAX_DNS = 2
MAX_LDAP = 2
MAX_SMB = 2
DNS_PORT = 53
LDAP_PORTS = {389, 636, 3268, 3269}
SMB_PORTS = {139, 445}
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


def ldap_targets(planner: Any) -> list[str]:
    """The domain controllers this run found (an LDAP port open), in address order."""
    skipped = set(getattr(planner, "skipped", set()))
    hosts = {ip: h for ip, h in planner.hosts.items() if ip not in skipped}
    return [ip for ip in sorted(hosts, key=_ip_key)
            if LDAP_PORTS & set(hosts[ip].services)][:MAX_LDAP]


def smb_targets(planner: Any) -> list[str]:
    """The SMB servers this run found (port 139 or 445 open), in address order."""
    skipped = set(getattr(planner, "skipped", set()))
    hosts = {ip: h for ip, h in planner.hosts.items() if ip not in skipped}
    return [ip for ip in sorted(hosts, key=_ip_key)
            if SMB_PORTS & set(hosts[ip].services)][:MAX_SMB]


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def send(executor: CageExecutor, planner: Any, *, enabled: bool, stopped: str) -> dict[str, Any]:
    """Send the marker if the run may, and record what happened as `marker_result`. The
    caller decides `stopped` allows it; the cage still checks scope, window and the value."""
    marker = run_marker(executor.audit.run_id)
    result: dict[str, Any] = {"marker": marker, "web": [], "dns": [], "ldap": [], "smb": [],
                              "domain": None, "started": None, "reason": ""}
    # In assumed-breach mode the marker also logs on, over LDAP and SMB, so the SOC can see
    # whether the domain controller's and the file server's authentication logs reach the SIEM.
    in_breach = getattr(executor, "credential", None) is not None
    ldap = ldap_targets(planner) if in_breach else []
    smb = smb_targets(planner) if in_breach else []
    if not enabled:
        result["reason"] = "turned off in the configuration (log_marker: false)"
    else:
        web, dns, domain = targets(planner)
        result["domain"] = domain
        if (dns or ldap) and not domain:
            if ldap:
                result["note"] = "a domain controller was found, but no domain name: no LDAP " \
                                 "marker"
            elif dns:
                result["note"] = "a DNS server was found, but no domain: no DNS marker"
            dns, ldap = [], []
        if not web and not dns and not ldap and not smb:
            result["reason"] = "no web, DNS, LDAP or SMB server found in this run: nothing sent"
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
            for ip in ldap:
                out = executor.send_marker("ldap", ip, domain=domain)
                result["ldap"].append({"target": ip, "login_name": f"{marker}@{domain}",
                                       "allowed": out.allowed, "reason": out.reason})
            for ip in smb:
                out = executor.send_marker("smb", ip)
                result["smb"].append({"target": ip, "login_name": marker,
                                      "allowed": out.allowed, "reason": out.reason})
            sent = result["web"] + result["dns"] + result["ldap"] + result["smb"]
            if not any(x["allowed"] for x in sent):
                result["reason"] = "every marker request was refused by the cage"
    executor.audit.record("marker_result", stopped=stopped, **result)
    return result


def may_send(stopped: str) -> bool:
    """Only after a run that ended on its own: out of leads, out of steps or out of time. Never
    after the operator stopped it, the scan window closed or the authorization ran out, and not
    when the follow-ups were never approved."""
    return (stopped == "no more leads" or stopped.startswith("step limit")
            or stopped.startswith("time limit"))
