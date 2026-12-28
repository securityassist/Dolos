"""What the report's network map says next to the ports: what a host called itself, what stood
open there, which addresses were only named, and which steps found an open route.

Worked out from the run's own results, like the rest of the view (runview.py): nothing is asked
of the network. Names come from scanned hosts, so they are data, shown as text.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_TITLE = re.compile(r"\btitle (?:'([^']*)'|\"([^\"]*)\")")
_RECORD = re.compile(r"\b([A-Za-z0-9_-]+)(?:\.[A-Za-z0-9_-]+)+ ((?:\d{1,3}\.){3}\d{1,3})\b")
_NOTHING = ("refused", "no ", "0 ", "nothing", "timed out", "not ")

# What a host shows when a route starts there, in a few words for its card on the map.
BADGES = {
    "file-shares": "Shares listed", "zone-transfer": "Zone readable",
    "snmp-public": "SNMP on public", "smb-relay": "SMB signing off",
    "password-spraying": "Accounts readable", "remote-management": "Remote login open",
    "nfs-exports": "NFS exports listed", "domain-trusts": "Trusts readable",
    "kerberoasting": "Service accounts", "known-exploited": "Known exploited",
    "adcs-web-enrollment": "Web enrolment open",
}
# The steps that found a route: which actions, and what they did there in a few words.
FOUND_BY: dict[str, tuple[set[str], str]] = {
    "file-shares": ({"smb_list_shares", "smb_enum"}, "File shares listed"),
    "nfs-exports": ({"nfs_list_exports"}, "NFS exports listed"),
    "zone-transfer": ({"dns_zone_transfer"}, "DNS zone copied"),
    "snmp-public": ({"snmp_query"}, "Device read out"),
    "password-spraying": ({"smb_enum", "ldap_query", "kerbrute_userenum"}, "Accounts listed"),
    "domain-trusts": ({"domain_trust_enum"}, "Trusts read"),
    "known-exploited": ({"vuln_scan"}, "Exploited version found"),
}
KINDS = {"domain controller": "Domain controller", "router or DNS server": "DNS server",
         "NAS or file server": "File server"}


def _cap(text: str) -> str:
    text = text.strip(" -|:,._")
    return text[:1].upper() + text[1:]


def _title(step: dict[str, Any]) -> str:
    found = _TITLE.search(step["learned"]) if step["action"] == "web_fingerprint" else None
    return (found.group(1) or found.group(2) or "") if found else ""


def records(run_steps: list[dict[str, Any]]) -> dict[str, str]:
    """Address -> first label of its name, from the zones a DNS server handed out."""
    out: dict[str, str] = {}
    for s in run_steps:
        if s["action"] == "dns_zone_transfer":
            for name, ip in _RECORD.findall(s["learned"]):
                out.setdefault(ip, name)
    return out


def label(host: dict[str, Any], finding: dict[str, Any], run_steps: list[dict[str, Any]],
          names: dict[str, str]) -> str:
    """What to call a host: its role if the ports give one, else what it said about itself."""
    if host["kind"] in KINDS:
        return KINDS[host["kind"]]
    if host["kind"] == "unknown":
        for s in run_steps:
            if host["ip"] in s["targets"] and _title(s):
                return _cap(re.split(r" [-|\u2013] ", _title(s))[0])[:60]
        if finding.get("snmp"):
            return _cap(str(finding["snmp"]).split(",")[0])[:60]
        if host["ip"] in names:
            return names[host["ip"]]
        if not host["ports"] and not host["udp_ports"]:
            return "No open ports"
    return _cap(host["kind"])


def badges(host: dict[str, Any], finding: dict[str, Any],
           paths: list[dict[str, Any]]) -> list[str]:
    out = []
    for p in paths:
        if host["ip"] not in (p.get("hosts") or []):
            continue
        shares = len(finding.get("shares") or [])
        if p.get("id") == "file-shares" and shares:
            out.append(f"{shares} share{'' if shares == 1 else 's'} listed")
        else:
            out.append(BADGES.get(str(p.get("id")), "Open route"))
    return list(dict.fromkeys(out))


def route_steps(paths: list[dict[str, Any]],
                run_steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per route and host, the first step that found it."""
    out: dict[int, dict[str, Any]] = {}
    for p in paths:
        actions, what = FOUND_BY.get(str(p.get("id")), (set(), ""))
        for ip in p.get("hosts") or []:
            step = next((s for s in run_steps if s["action"] in actions and ip in s["targets"]
                         and s["status"] != "refused"
                         and not s["learned"].lower().startswith(_NOTHING)), None)
            if step:
                out.setdefault(step["n"], {"n": step["n"], "what": what})
    return [out[n] for n in sorted(out)]


def _within(ip: str, networks: list[str]) -> str:
    try:
        addr = ipaddress.ip_address(ip)
        return next((n for n in networks if addr in ipaddress.ip_network(n, strict=False)), "")
    except ValueError:
        return ""


def named(run: Any, run_steps: list[dict[str, Any]], live: set[str],
          segments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Addresses that a result named and no scan found: where the name stood, and whether Dolos
    tried them. What an intruder would look at next."""
    out: dict[str, dict[str, Any]] = {}

    def add(ip: str, name: str, source: str) -> None:
        if ip not in live and not _within(ip, run.exclude) and ip not in run.source:
            out.setdefault(ip, {"ip": ip, "label": name[:60] or "Unknown", "source": source})

    def from_text(text: str, source: str) -> None:
        """"Service status on 10.0.0.5:8080": the words before the address say what it is."""
        for m in _IP.finditer(text):
            before = re.split(r" [-|\u2013] |[,;]", text[:m.start()])[-1]
            add(m.group(), _cap(re.sub(r"\b(?:on|at|to|via)\s*$", "", before.strip())), source)

    for s in run_steps:
        from_text(_title(s), "In a page title")
    for f in run.findings:
        for share in f.get("shares") or []:
            from_text(str(share), "In a share name")
        for cert in (f.get("certificates") or {}).values():
            for ip in cert.get("addresses") or []:
                add(str(ip), str(cert.get("subject") or ""), "In a certificate")
        from_text(str(f.get("snmp") or ""), "In the SNMP reply")
    for ip, name in records(run_steps).items():
        add(ip, name, "In the DNS zone")

    done = [s for s in run_steps if s["status"] != "refused"]
    scanned = {t for s in done if s["action"] == "port_scan" for t in s["targets"]}
    swept = [t for s in done if s["action"] == "ping_sweep" for t in s["targets"]]
    near = [str(s.get("network")) for s in segments if s.get("hops") == 0]
    for ip, item in out.items():
        item["segment"] = _within(ip, [str(s.get("network")) for s in segments])
        # On Dolos's own segment a sweep misses nobody; behind a filter it proves nothing.
        item["tried"] = ip in scanned or bool(_within(ip, swept) and _within(ip, near))
    return sorted(out.values(), key=lambda x: ipaddress.ip_address(x["ip"]))
