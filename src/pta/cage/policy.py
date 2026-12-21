"""Run-time policy of the cage: when Dolos may act, how hard it may push, and which hosts it
stops touching once it has seen what they are.

Three rules, enforced by the executor next to the scope check:

* **Authorization period and scan window.** In production a run only acts between the
  authorization's start and end date, and inside the agreed scan window (days and hours in
  a given time zone). Outside them every proposal is refused, and the run stops.
* **Timing ceiling.** nmap timing above the ceiling is lowered to it before the command line
  is built (production: -T3, nmap's default). The audit log records the change.
* **Fragile devices.** Printers and industrial controllers can misbehave when probed:
  a raw print port prints the probe, an old PLC can hang. As soon as any scan shows one of
  their ports open on a host, the cage excludes that host for the rest of the run, in every
  environment. The host stays in the results; nothing more is sent to it.
* **Traceroute only when agreed.** A ping sweep may trace the route to the hosts it finds
  (routers on the way answer, which shows the segments between them), but only when the
  configuration turns it on. Off by default, in every environment.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo

import defusedxml.ElementTree as ET  # noqa: N817 - the stdlib's own alias

# Open ports that mark a host as fragile. Probing these devices further (service detection,
# NSE scripts, UDP) is what knocks them over; a TCP connect scan that found the port is not.
FRAGILE_PORTS: dict[int, str] = {
    102: "Siemens S7 (ISO-TSAP)",
    502: "Modbus/TCP",
    515: "printer (LPD)",
    631: "printer (IPP)",
    1911: "Niagara Fox (building automation)",
    2404: "IEC 60870-5-104 (power grid)",
    4840: "OPC UA",
    9100: "printer (raw/JetDirect)",
    20000: "DNP3",
    44818: "EtherNet/IP (Rockwell)",
    47808: "BACnet (building automation)",
}

WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


@dataclass(frozen=True)
class Window:
    """Days and hours in which a run may act. `end` before `start` crosses midnight
    (19:00-07:00 on 'mon' runs from Monday 19:00 to Tuesday 07:00); end 24:00 is midnight."""

    days: tuple[str, ...]
    start: dt.time
    end: dt.time | None          # None: 24:00
    tz: ZoneInfo

    def contains(self, moment: dt.datetime) -> bool:
        local = moment.astimezone(self.tz)
        now = local.time()
        day = WEEKDAYS[local.weekday()]
        prev = WEEKDAYS[(local.weekday() - 1) % 7]
        end = self.end
        if end is None or end > self.start:          # same day
            return day in self.days and now >= self.start and (end is None or now < end)
        # Crosses midnight: the evening part belongs to today, the morning part to yesterday.
        return (day in self.days and now >= self.start) or (prev in self.days and now < end)

    def describe(self) -> str:
        end = "24:00" if self.end is None else self.end.strftime("%H:%M")
        return f"{','.join(self.days)} {self.start.strftime('%H:%M')}-{end} {self.tz.key}"


@dataclass
class Policy:
    """The run-time rules. The default (lab) policy has no dates or window, and the widest
    timing the registry allows; the fragile-device rule always applies."""

    environment: str = "lab"
    max_timing: int = 4
    valid_from: dt.date | None = None
    valid_until: dt.date | None = None
    window: Window | None = None
    traceroute: bool = False
    # Listen for the names in-scope devices announce (passive_discovery): on unless switched
    # off. Sends nothing.
    passive: bool = True
    # One ICMPv6 echo to all nodes on the link (ipv6_discovery), on this interface only.
    ipv6: bool = False
    interface: str | None = None
    fragile_ports: dict[int, str] = field(default_factory=lambda: dict(FRAGILE_PORTS))
    clock: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.UTC)

    def blocked(self) -> str | None:
        """Why the cage may not act right now, or None if it may."""
        now = self.clock()
        tz = self.window.tz if self.window else dt.UTC
        today = now.astimezone(tz).date()
        if self.valid_from and today < self.valid_from:
            return f"authorization starts on {self.valid_from.isoformat()}"
        if self.valid_until and today > self.valid_until:
            return f"authorization expired on {self.valid_until.isoformat()}"
        if self.window and not self.window.contains(now):
            return f"outside the scan window ({self.window.describe()})"
        return None

    def fragile_in(self, nmap_xml: str) -> dict[str, list[int]]:
        """Hosts in an nmap XML report with a fragile port open: {ip: [ports]}."""
        if "<nmaprun" not in nmap_xml:
            return {}
        try:
            root = ET.fromstring(nmap_xml)
        except ET.ParseError:
            return {}
        found: dict[str, list[int]] = {}
        for host in root.iter("host"):
            addr = next((a.get("addr") for a in host.iter("address")
                         if a.get("addrtype") == "ipv4"), None)
            if not addr:
                continue
            for port in host.iter("port"):
                state = port.find("state")
                try:
                    number = int(port.get("portid", ""))
                except ValueError:
                    continue
                if (state is not None and state.get("state") == "open"
                        and number in self.fragile_ports):
                    found.setdefault(addr, []).append(number)
        return found
