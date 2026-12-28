"""What the dashboard's run view shows: one run, arranged for the SOC and for IT.

Built from the report (run trace, coverage, step visibility, SIEM check), never from the network:
every value here was already in the audit log or the sensor's telemetry. It answers, in order:

- what sits where: every live host, grouped by what it most likely is (from its ports and
  maker: a guess, and the page says so), with what is open and which steps went there;
- what ran when: every step with its tool's start and end in UTC, the command, the ATT&CK
  technique and tactic, what recorded it and how fast, and the agent's thinking time between;
- what the SOC should have seen: per technique in plain words, whether it was on the network,
  whether the user's own SIEM saw it, and what to do;
- what to do: for IT (exposures, most serious first), and for whoever runs Dolos (how the
  agent used its time).

Text from scanned hosts (makers, service names, what a step learned) travels as data; the page
puts it in as text, never as HTML.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from pta.cage.actions import NO_NETWORK_TRACE
from pta.cage.policy import PACES
from pta.detections import decoys, netmap
from pta.planner.observe import _utf8

TACTICS = {"TA0043": "Reconnaissance", "TA0007": "Discovery", "TA0009": "Collection"}
# Every technique Dolos's actions can execute: name, tactic, and the actions that do it.
TECHNIQUES: dict[str, tuple[str, str, str]] = {
    "T1018": ("Remote System Discovery", "TA0007",
              "ping_sweep, cldap_ping, dns_srv_lookup, ipv6_discovery"),
    "T1046": ("Network Service Discovery", "TA0007",
              "port_scan, service_detect, udp_scan, rpc_endpoint_enum, …"),
    "T1040": ("Network Sniffing", "TA0007", "passive_discovery"),
    "T1135": ("Network Share Discovery", "TA0007",
              "smb_list_shares, smb_enum, nfs_list_exports, rsync_module_list"),
    "T1087.002": ("Account Discovery: Domain Account", "TA0007",
                  "smb_enum, ldap_query, kerbrute_userenum"),
    "T1201": ("Password Policy Discovery", "TA0007", "password_policy_discovery"),
    "T1482": ("Domain Trust Discovery", "TA0007", "domain_trust_enum"),
    "T1590": ("Gather Victim Network Information", "TA0043", "tls_cert_inspect"),
    "T1590.002": ("Gather Victim Network Information: DNS", "TA0043",
                  "reverse_dns_sweep, dns_zone_transfer"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "TA0043",
                  "vuln_scan, web_fingerprint, nse_safe"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "TA0043",
                  "http_probe, web_content_scan"),
    "T1589.002": ("Gather Victim Identity Information: Email Addresses", "TA0043",
                  "smtp_user_enum"),
    "T1589.003": ("Gather Victim Identity Information: Employee Names", "TA0043",
                  "wordpress_enum"),
    "T1602.001": ("Data from Configuration Repository: SNMP (MIB Dump)", "TA0009",
                  "snmp_query"),
}
# What each technique means here, in plain words: the first column of the SOC table.
DID = {
    "T1018": "Looked for live hosts and domain controllers",
    "T1046": "Scanned for open ports and services",
    "T1040": "Listened for device names",
    "T1135": "Asked servers for their file shares",
    "T1087.002": "Asked for account names in the domain",
    "T1201": "Read the domain's password policy",
    "T1482": "Read which domains trust each other",
    "T1590": "Read the names in TLS certificates",
    "T1590.002": "Asked DNS servers for names and zones",
    "T1595.002": "Read which software servers run",
    "T1595.003": "Tried well-known paths on web servers",
    "T1589.002": "Asked a mail server which addresses exist",
    "T1589.003": "Asked WordPress for its authors",
    "T1602.001": "Read device information over SNMP",
}

ADMIN = {22, 23, 3389, 5900, 5985, 5986}
SHARE = {111, 139, 445, 2049}
UPNP = {1900, 5000, 49152}
VIDEO = {554}
PRINT = {515, 631, 9100}
GROUPS = ["Network", "Storage", "Cameras", "Media", "Printers", "Smart home / IoT", "Servers",
          "Unknown"]
MAKERS = {"athom": "smart-home hub (Homey)", "bsh": "home appliance",
          "espressif": "smart device (Wi-Fi module)", "tuya": "smart plug or device",
          "amazon": "smart speaker", "texas instruments": "IoT device",
          "google": "smart speaker or cast device", "sonos": "speaker", "philips": "smart light",
          "signify": "smart light", "shelly": "smart switch", "nest": "thermostat or camera"}


def classify(f: dict[str, Any]) -> tuple[str, str]:
    """(group, likely kind) from a host's ports and maker. A guess, and labelled one."""
    ports = set(f.get("ports") or []) | set(f.get("udp_ports") or [])
    maker = _utf8(str(f.get("vendor") or "")).lower()
    if f.get("skipped") or ports & PRINT:
        return ("Printers", "printer") if ports & PRINT else ("Unknown", "fragile device")
    if ports & {88, 389} and ports & {445, 135}:      # before DNS: most run that too
        return "Servers", "domain controller"
    if 53 in ports:
        return "Network", "router or DNS server"
    if ports & {139, 445, 2049}:
        return "Storage", "NAS or file server"
    if ports & VIDEO or "ring" in maker or "hikvision" in maker or "axis" in maker:
        return "Cameras", "IP camera" if ports & VIDEO else "camera or doorbell"
    if ports & {8008, 8009} or any(m in maker for m in ("samsung", "lg electronics", "roku")):
        return "Media", "TV or cast device"
    for key, kind in MAKERS.items():
        if key in maker:
            return "Smart home / IoT", kind
    if ports & {3389, 5985, 1433, 3306, 5432}:
        return "Servers", "server"
    return "Unknown", "unknown"


def upnp_ports(ports: list[int]) -> list[int]:
    """Open ports that are likely UPnP. Not 49152 on a host with the Windows RPC mapper (135):
    there it is the first of the ports Windows hands out to RPC services."""
    return [p for p in ports if p in UPNP and not (p == 49152 and 135 in ports)]


def port_class(port: int, ports: list[int]) -> str:
    if port in ADMIN:
        return "admin"
    if port in SHARE:
        return "share"
    if port in upnp_ports(ports):
        return "upnp"
    if port in VIDEO:
        return "video"
    return "other"


def _ts(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _iso(d: datetime) -> str:
    return d.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _targets(step: dict[str, Any]) -> list[str]:
    text = str(step.get("target") or "").split(" (domain")[0]
    return [t.strip() for t in text.split(",") if t.strip()]


def steps(run: Any, visibility: list[Any]) -> list[dict[str, Any]]:
    """Every step, refused ones too, with its tool's start and end and what recorded it."""
    vis = [v if isinstance(v, dict) else v.__dict__ | {"visible": v.visible} for v in visibility]
    timeout = PACES.get(run.pace, PACES["normal"]).action_timeout_s
    out, k = [], 0
    prev = _ts(run.started)
    for s in run.steps:
        end = _ts(s.get("ts") or "")
        took = float(s.get("took_s") or 0)
        begin = end - timedelta(seconds=took) if end else None
        v = None
        if s.get("allowed", True) and k < len(vis):
            v, k = vis[k], k + 1
        rcs = s.get("rc") or []
        if not s.get("allowed", True):
            status = "refused"
        elif -1 in rcs and took >= timeout - 1:
            status = "timeout"
        elif v and v.get("sends_nothing"):
            status = "no trace"
        elif v and v.get("visible"):
            status = "logged"
        else:
            status = "not logged"
        mitre = s.get("mitre") or []
        out.append({
            "n": s["n"], "action": s.get("action"), "mitre": mitre,
            "tactic": TECHNIQUES.get(mitre[0], ("", ""))[1] if mitre else "",
            "start": _iso(begin) if begin else "", "end": _iso(end) if end else "",
            "took_s": took,
            "think_s": round((begin - prev).total_seconds(), 1) if begin and prev else 0.0,
            "argv": s.get("argv") or [], "targets": _targets(s), "by": s.get("by"),
            "reasoning": s.get("reasoning") or "", "learned": s.get("learned") or "",
            "status": status, "reason": s.get("reason") or "",
            "seen_by": (v or {}).get("seen_by") or [], "rows": (v or {}).get("rows") or 0,
            "first_s": (v or {}).get("first_s"),
        })
        prev = end or prev
    return out


def hosts(run: Any, run_steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for f in run.findings:
        ip = str(f.get("ip"))
        group, kind = classify(f)
        ports = list(f.get("ports") or [])
        out.append({
            # A report from before the maker-name fix still holds the mangled name: read it back.
            "ip": ip,
            "vendor": _utf8(f["vendor"]) if f.get("vendor") else None, "group": group, "kind": kind,
            "ports": ports, "udp_ports": list(f.get("udp_ports") or []),
            "services": f.get("services") or {}, "skipped": bool(f.get("skipped")),
            "classes": sorted({port_class(p, ports) for p in ports}),
            "vulns": [v for v in f.get("vulns") or [] if v.get("outcome") == "vulnerable"],
            "steps": [s["n"] for s in run_steps if s["status"] != "refused" and ip in s["targets"]],
        })
    return out


def techniques(run_steps: list[dict[str, Any]], coverage: list[Any],
               soc: dict[str, Any] | None) -> list[dict[str, Any]]:
    cov = {c.technique: c for c in coverage}
    siem = {t.get("technique"): t for t in (soc or {}).get("techniques") or []}
    out = []
    for tid, (name, tactic, tools) in TECHNIQUES.items():
        ran = [s for s in run_steps if tid in s["mitre"] and s["status"] != "refused"]
        c = cov.get(tid)
        out.append({
            "id": tid, "name": name, "tactic": tactic, "tools": tools,
            "steps": [s["n"] for s in ran], "actions": sorted({str(s["action"]) for s in ran}),
            "seen_by": list(c.seen_by) if c else [],
            "siem": siem[tid].get("verdict") if tid in siem else None,
            "siem_alerts": list(siem[tid].get("alerts") or []) if tid in siem else [],
        })
    return out


SOC_ORDER = ["missed", "unchecked", "seen", "silent"]


def soc_rows(report: Any) -> list[dict[str, Any]]:
    """What the SOC should have seen: per technique the run executed, was it on the network
    (Dolos's sensor), did the user's own SIEM see it, and what to do. Missed ones first."""
    if report.run is None:
        return []
    siem = {t.get("technique"): t for t in (report.soc or {}).get("techniques") or []}
    ran = [s for s in steps(report.run, report.steps) if s["status"] != "refused"]
    out = []
    for c in report.coverage:
        mine = [s for s in ran if c.technique in s["mitre"]]
        checked = siem.get(c.technique) or {}
        network = ("silent" if c.no_trace else "not measured" if c.visible is None
                   else "seen" if c.visible else "not seen")
        verdict = ("silent" if c.no_trace else
                   {"detected": "seen", "missed": "missed"}.get(checked.get("verdict"),
                                                                 "unchecked"))
        if verdict == "missed":
            todo = checked.get("todo") or "Check that a source that records it reaches your SIEM."
        else:
            todo = {"seen": "Nothing: your SIEM saw it.",
                    "silent": "Nothing: " + "; ".join(
                        NO_NETWORK_TRACE[a] for a in c.actions if a in NO_NETWORK_TRACE) + ".",
                    "unchecked": "Look for it in your SIEM with the query of this run."}[verdict]
        out.append({
            "id": c.technique, "name": TECHNIQUES.get(c.technique, (c.technique, "", ""))[0],
            "did": DID.get(c.technique, c.technique), "actions": list(c.actions),
            "steps": [s["n"] for s in mine],
            "targets": sorted({t for s in mine for t in s["targets"]}),
            "network": network, "seen_by": list(c.seen_by), "siem": verdict,
            "alerts": list(checked.get("alerts") or []) if verdict == "seen" else [],
            "todo": todo[:1].upper() + todo[1:]})
    return sorted(out, key=lambda r: (SOC_ORDER.index(r["siem"]), min(r["steps"] or [0])))


def time_split(run: Any, run_steps: list[dict[str, Any]]) -> dict[str, float]:
    """Where the run's time went: tools running, tools that hit their time limit, and the
    rest, when nothing went over the network (the agent thinking, pauses)."""
    begin, end = _ts(run.started), _ts(run.ended)
    total = (end - begin).total_seconds() if begin and end else 0.0
    tools = sum(s["took_s"] for s in run_steps if s["status"] not in ("timeout", "refused"))
    timed_out = sum(s["took_s"] for s in run_steps if s["status"] == "timeout")
    return {"run_s": round(total, 1), "tools_s": round(tools, 1),
            "timeout_s": round(timed_out, 1),
            "idle_s": round(max(0.0, total - tools - timed_out), 1)}


def fixes(host_list: list[dict[str, Any]], segments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What IT can do, most serious first. Exposures from the run's own results, not tested."""
    out: list[dict[str, Any]] = []
    for h in host_list:
        for v in h["vulns"]:
            cves = ", ".join(c.get("id", "") for c in (v.get("cves") or [])[:3])
            out.append({"level": "critical", "host": h["ip"],
                        "title": f"Update the software on port {v.get('port')} of {h['ip']}",
                        "do": f"Update the software on port {v.get('port')}",
                        "why": f"A known exploited vulnerability matches its version ({cves})."})
    smart = [h for h in host_list if h["group"] in ("Smart home / IoT", "Cameras", "Media")]
    if len(segments) == 1 and len(smart) >= 3:
        out.append({"level": "serious", "host": "",
                    "title": f"Separate the {len(smart)} smart devices, cameras and TVs",
                    "do": f"Separate the {len(smart)} smart devices, cameras and TVs",
                    "why": f"They share {segments[0].get('network')} with everything else, with "
                           "no filtering between them. A guest or IoT network (VLAN) keeps a "
                           "compromised plug or camera away from your files."})
    for h in host_list:
        admin = [p for p in h["ports"] if p in ADMIN]
        if admin:
            what = next((h["services"].get(str(p)) for p in admin if h["services"].get(str(p))),
                        "remote management")
            out.append({"level": "serious", "host": h["ip"],
                        "title": f"Limit remote login on {h['ip']} · {h['kind']}",
                        "do": "Limit remote login",
                        "why": f"Port {', '.join(map(str, admin))} ({what}) answers every device "
                               "on the network. Allow it from the admin's machine only, or turn "
                               "it off."})
    for h in host_list:
        share = [p for p in h["ports"] if p in SHARE]
        if share:
            out.append({"level": "warning", "host": h["ip"],
                        "title": f"Check file sharing on {h['ip']} · {h['kind']}",
                        "do": "Check file sharing",
                        "why": f"SMB/NFS (port {', '.join(map(str, share))}) answers every "
                               "device. Turn off SMB1 and guest access; export NFS to named "
                               "hosts only."})
        if upnp_ports(h["ports"]):
            out.append({"level": "warning", "host": h["ip"],
                        "title": f"Turn off UPnP on {h['ip']} · {h['kind']}, if nothing needs it",
                        "do": "Turn off UPnP, if nothing needs it",
                        "why": "UPnP lets devices open ports on the router by themselves."})
        if [p for p in h["ports"] if p in VIDEO]:
            out.append({"level": "warning", "host": h["ip"],
                        "title": f"Check the video stream of {h['ip']} · {h['kind']}",
                        "do": "Check the video stream",
                        "why": "RTSP (554) is open: make sure it asks for a password and the "
                               "firmware is current."})
    for h in host_list:
        if h["skipped"]:
            out.append({"level": "note", "host": h["ip"],
                        "title": f"{h['ip']} · {h['kind']}: fragile, and reachable by everyone",
                        "do": "Shield this fragile device",
                        "why": "Dolos left it alone after the first scan. A printer rarely needs "
                               "to be reachable from smart devices."})
    return out


def quality(run: Any, run_steps: list[dict[str, Any]], split: dict[str, float]) -> list[str]:
    """How the agent used its time: for whoever runs Dolos, not for the SOC."""
    lines = []
    if split["run_s"]:
        lines.append(f"{len(run_steps)} steps in {round(split['run_s'] / 60)} min; ended by: "
                     f"{run.stopped or 'the planner'}. Tools ran "
                     f"{round((split['tools_s'] + split['timeout_s']) / 60)} min; "
                     f"{round(100 * split['idle_s'] / split['run_s'])}% of the time nothing "
                     "went over the network (the agent thinking, pauses).")
    for i, s in enumerate(run_steps):
        if s["status"] == "timeout":
            nxt = run_steps[i + 1] if i + 1 < len(run_steps) else None
            lines.append(f"Step {s['n']} ({s['action']}) hit the {round(s['took_s'])} s action "
                         f"limit and learned: \"{s['learned'][:80]}\"."
                         + (f" Step {nxt['n']} ({nxt['action']}) took {nxt['took_s']} s."
                            if nxt else ""))
        elif s["status"] == "refused":
            lines.append(f"Step {s['n']} ({s['action']}) was refused by the cage: "
                         f"{s['learned'].replace('REFUSED by the guard ', '')[:160]}")
    unusable = [e for e in run.events if e.get("kind") == "unusable"]
    if unusable:
        lines.append(f"{len(unusable)} answer(s) from the model were no usable step.")
    counts: dict[str, list[str]] = {}
    for s in run_steps:
        for t in s["targets"]:
            if "/" not in t and s["status"] != "refused":
                counts.setdefault(t, []).append(f"#{s['n']} {s['action']}")
    for ip, acts in counts.items():
        if len(acts) >= 4:
            lines.append(f"{len(acts)} steps went to {ip}: {', '.join(acts)}.")
    return lines


def build(report: Any, missed: set[str]) -> dict[str, Any] | None:
    run = report.run
    if run is None:
        return None
    run_steps = steps(run, report.steps)
    host_list = hosts(run, run_steps)
    segments = list((run.network or {}).get("segments") or [])
    split = time_split(run, run_steps)
    paths = run.paths or []
    findings = {str(f.get("ip")): f for f in run.findings}
    records = netmap.records(run_steps)
    for h in host_list:
        h["label"] = netmap.label(h, findings[h["ip"]], run_steps, records)
        h["found"] = netmap.badges(h, findings[h["ip"]], paths)
    return {
        "source": run.source, "followups_at": run.followups_at, "segments": segments,
        "tactics": TACTICS, "groups": GROUPS, "steps": run_steps, "hosts": host_list,
        "techniques": techniques(run_steps, report.coverage, report.soc),
        "soc_rows": soc_rows(report), "time": split,
        "fixes": fixes(host_list, segments), "quality": quality(run, run_steps, split),
        "decoys": decoys.place(run, missed),
        "named": netmap.named(run, run_steps, set(findings), segments),
        "route_steps": netmap.route_steps(paths, run_steps),
    }
