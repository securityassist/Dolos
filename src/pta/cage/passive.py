"""passive_discovery: what Dolos's own sensor heard, without sending a packet.

Devices announce and ask for names over mDNS (5353), LLMNR (5355) and NBT-NS (137). Dolos's
Zeek sensor records these multicast and broadcast name queries (and nothing else of other
hosts). This reads them back and keeps only what ties a name to an in-scope address:

  * an NBT-NS name registration (a device claiming its own NetBIOS name);
  * an mDNS or LLMNR answer that gives an in-scope address for a name;
  * an mDNS or LLMNR reverse answer (a PTR) that names an in-scope address.

Kept per finding: the address, the host name and the protocol. Never a user name, never the
names a device merely asked for (only their number), never anything of an address outside
the scope or excluded from it. That is the data minimization the GDPR asks for: device names
can contain a person's name, so only names of in-scope devices are kept, and only as long as
the run output (retention_days).
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from pta.cage.scope import Scope, ScopeError

NAME_PORTS = {5353: "mDNS", 5355: "LLMNR", 137: "NBT-NS"}
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_REVERSE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.in-addr\.arpa$", re.I)
MAX_NAMES = 512


def _in_scope(scope: Scope, network: ipaddress.IPv4Network, ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address) or addr not in network:
        return False
    try:
        scope.check_host(ip)
    except ScopeError:
        return False
    return True


def read_names(log: Path, network: str, scope: Scope, since: float) -> tuple[int, str]:
    """(returncode, stdout): one JSON object per name found, then a summary line."""
    if not log.is_file():
        return 1, json.dumps({"error": "no sensor log (is the Zeek sensor running?)"})
    net = ipaddress.ip_network(network)
    found: dict[tuple[str, str], str] = {}
    heard = 0
    with log.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                z: dict[str, Any] = json.loads(line)
            except ValueError:
                continue
            port = z.get("id.resp_p")
            proto = NAME_PORTS.get(port) if isinstance(port, int) else None
            if proto is None or not isinstance(z.get("ts"), int | float) or z["ts"] < since:
                continue
            heard += 1
            name = str(z.get("query") or "").rstrip(".")
            reverse = _REVERSE.fullmatch(name)
            if reverse and proto != "NBT-NS":
                ip = ".".join(reversed(reverse.groups()))
                for answer in z.get("answers") or []:
                    target = str(answer).rstrip(".")
                    if _NAME.fullmatch(target) and not _REVERSE.fullmatch(target) \
                            and _in_scope(scope, net, ip):
                        found.setdefault((ip, target.lower()), proto)
                continue
            if not _NAME.fullmatch(name):
                continue   # service types (_ipp._tcp), odd bytes: not a host name
            if proto == "NBT-NS":
                orig = str(z.get("id.orig_h") or "")
                if str(z.get("opcode_name", "")).startswith("netbios-registration") \
                        and _in_scope(scope, net, orig):
                    found.setdefault((orig, name.lower()), proto)
                continue
            for answer in z.get("answers") or []:
                if isinstance(answer, str) and _in_scope(scope, net, answer):
                    found.setdefault((answer, name.lower()), proto)
            if len(found) >= MAX_NAMES:
                break
    lines = [json.dumps({"ip": ip, "name": name, "protocol": proto})
             for (ip, name), proto in sorted(found.items(),
                                             key=lambda kv: (ipaddress.ip_address(kv[0][0]),
                                                             kv[0][1]))]
    lines.append(json.dumps({"heard": heard, "names": len(found)}))
    return 0, "\n".join(lines)
