"""The network segments Dolos could see from where it stands, for the report.

Built only from what the run already collected; nothing here sends a packet:

  * whether nmap saw a host's Ethernet address: then it is on Dolos's own link, whatever
    its TTL says;
  * the TTL of each host's answer to the sweep (how many routers lie in between, an
    estimate from the usual starting values 64, 128 and 255);
  * the routers on the way, when the configuration turned traceroute on;
  * port states: a filtered port got no answer at all (something dropped the probe), a
    closed one answered with a reset (reached, nothing listening);
  * interfaces a device reported over SNMP, and addresses in a DNS zone it handed out.

The result states facts, without a verdict: which segments, how they are reached, what runs
there, and where filtering shows. Whether a segment should be reachable from Dolos's position
is for the analyst to judge. Networks outside the scope are listed as seen, never scanned.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from pta.cage.policy import FRAGILE_PORTS

if TYPE_CHECKING:
    from pta.planner.subnet_recon import HostState

Net = ipaddress.IPv4Network

PRINTER_PORTS = {515, 631, 9100}
# Roles a host plays, by the TCP ports it has open. A host can have several.
ROLE_PORTS: dict[str, set[int]] = {
    "web": {80, 443, 8000, 8080, 8443, 8888},
    "file sharing": {139, 445, 2049},
    "database": {1433, 1521, 3306, 5432, 6379, 27017},
    "mail": {25, 110, 143, 465, 587, 993, 995},
    "DNS": {53},
    "remote management": {22, 23, 3389, 5900, 5901, 5985, 5986},
    "printer": PRINTER_PORTS,
    "OT / building control": set(FRAGILE_PORTS) - PRINTER_PORTS,
}
ICMP_REPLIES = {"echo-reply", "timestamp-reply", "addressmask-reply"}
TCP_REPLIES = {"syn-ack", "reset", "conn-refused"}
INITIAL_TTLS = (64, 128, 255)


def hops_from_ttl(ttl: int | None) -> int | None:
    """Routers between Dolos and a host, from the TTL its answer arrived with."""
    if not ttl or ttl <= 0:
        return None
    start = next((t for t in INITIAL_TTLS if ttl <= t), None)
    return start - ttl if start else None


def roles(host: HostState) -> list[str]:
    ports = set(host.services)
    found = [name for name, wanted in ROLE_PORTS.items() if ports & wanted]
    if 88 in ports and ports & {389, 3268}:
        found.insert(0, "domain controller")
    if 161 in host.udp and "remote management" not in found:
        found.append("remote management")
    return found


def _routers(host: HostState) -> list[str]:
    return [ip for _ttl, ip in host.trace if ip != host.ip]


def _in(ip: str, nets: Iterable[Net]) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


def _known_subnets(hosts: Mapping[str, HostState]) -> list[Net]:
    """Subnets that devices reported for their own interfaces (SNMP), narrowest first."""
    nets = {ipaddress.IPv4Interface(n).network for h in hosts.values() for n in h.snmp_nets}
    return sorted(nets, key=lambda n: -n.prefixlen)


def _segment_of(ip: str, subnets: list[Net]) -> tuple[Net, str]:
    addr = ipaddress.ip_address(ip)
    for net in subnets:
        if addr in net and net.prefixlen >= 16:
            return net, "SNMP"
    return ipaddress.ip_network(f"{ip}/24", strict=False), "/24"


def network_map(
    hosts: Mapping[str, HostState], scope: list[Net], excluded: Iterable[Net] = (),
    *, traceroute: bool = False, names: Mapping[str, Iterable[str]] | None = None,
    ipv6: Iterable[str] = (),
) -> dict[str, Any]:
    excluded = list(excluded)
    subnets = _known_subnets(hosts)
    groups: dict[tuple[str, tuple[str, ...] | int | None], list[HostState]] = {}
    named_by: dict[str, str] = {}
    for ip in sorted(hosts, key=ipaddress.ip_address):
        host = hosts[ip]
        net, how = _segment_of(ip, subnets)
        named_by[str(net)] = how
        path: tuple[str, ...] | int | None
        if host.trace and _routers(host):
            path = tuple(_routers(host))
        elif host.trace or host.mac:   # no router on the way, or seen on Dolos's own link
            path = 0
        else:
            path = hops_from_ttl(host.ttl)
        groups.setdefault((str(net), path), []).append(host)

    segments = []
    for (net, path), members in groups.items():
        if isinstance(path, tuple):
            hops, via, measured = len(path), list(path), "traceroute"
        elif path == 0 and any(h.trace for h in members):
            hops, via, measured = 0, [], "traceroute"
        elif any(h.mac for h in members):
            hops, via, measured = 0, [], "link layer"
        else:
            hops, via, measured = path, [], "TTL" if path is not None else None
        role_count: dict[str, int] = {}
        for h in members:
            for r in roles(h):
                role_count[r] = role_count.get(r, 0) + 1
        scanned = [str(s) for s in scope if s.overlaps(ipaddress.ip_network(net))]
        segments.append({
            "network": net, "named_by": named_by[net], "scanned": scanned,
            "hops": hops, "measured_by": measured, "via": via,
            "hosts": [h.ip for h in members], "roles": role_count,
            "port_scanned": sum(1 for h in members if h.filtered or h.closed or h.services),
            "filtered": sum(1 for h in members if h.filtered),
            "tcp_only": sum(1 for h in members if h.reason in TCP_REPLIES),
            "icmp": sum(1 for h in members if h.reason in ICMP_REPLIES),
            # On the link, yet the TTL says routed: a device that forwards for others.
            "odd_ttl": sorted((h.ip for h in members
                               if h.mac and (hops_from_ttl(h.ttl) or 0) > 0),
                              key=ipaddress.ip_address),
        })
    segments.sort(key=lambda s: (s["hops"] if s["hops"] is not None else 99,
                                 ipaddress.ip_network(s["network"])))

    routers: dict[str, list[str]] = {}
    for seg in segments:
        for r in seg["via"]:
            routers.setdefault(r, [])
            if seg["network"] not in routers[r]:
                routers[r].append(seg["network"])

    inside = list(scope)
    seen: dict[str, set[str]] = {}
    for h in hosts.values():
        for n in h.snmp_nets:
            net = ipaddress.IPv4Interface(n).network
            if not any(net.overlaps(s) for s in inside):   # overlapping: already a segment
                seen.setdefault(str(net), set()).add(f"SNMP interfaces of {h.ip}")
        for _name, value in h.zone_addrs:
            try:
                addr = ipaddress.IPv4Address(value)
            except ValueError:
                continue
            if not _in(str(addr), inside):
                net = ipaddress.ip_network(f"{addr}/24", strict=False)
                # Next to the scope: name the address itself, not its whole /24.
                key = str(addr) if any(net.overlaps(s) for s in inside) else str(net)
                seen.setdefault(key, set()).add(f"DNS zone from {h.ip}")
    for r in routers:
        if not _in(r, inside):
            seen.setdefault(r, set()).add("router on the way (traceroute)")
    seen_list = [{"network": n, "sources": sorted(src)}
                 for n, src in sorted(seen.items(), key=lambda kv: ipaddress.ip_network(kv[0]))]
    if excluded:   # never report something the operator asked to leave alone as a lead
        seen_list = [s for s in seen_list
                     if not any(ipaddress.ip_network(s["network"]).subnet_of(e)
                                for e in excluded if e.version == 4)]

    return {
        "traceroute": traceroute,
        "segments": segments,
        "routers": [{"ip": r, "in_scope": _in(r, inside), "segments": nets}
                    for r, nets in routers.items()],
        "seen_not_scanned": seen_list[:64],
        # Host names without an address in the scope (certificate names): seen, never resolved.
        **({"names_seen": [{"name": n, "sources": sorted(src)}
                           for n, src in sorted((names or {}).items())][:64]} if names else {}),
        # Answers to the IPv6 multicast ping (opt-in): listed, never scanned.
        **({"ipv6_seen": sorted(set(ipv6))[:128]} if ipv6 else {}),
        "observations": observations(segments, seen_list, traceroute),
    }


def where(seg: dict[str, Any]) -> str:
    """How Dolos reaches a segment, in words."""
    if seg["hops"] == 0:
        return "same segment as Dolos"
    if seg["hops"] is None:
        return "unknown (no TTL in the answers)"
    hops = f"{seg['hops']} hop{'s' if seg['hops'] != 1 else ''}"
    if seg["via"]:
        return f"via {' > '.join(seg['via'])} ({hops})"
    return f"routed, about {hops} (from the TTL)"


def observations(segments: list[dict[str, Any]], seen: list[dict[str, Any]],
                 traceroute: bool) -> list[str]:
    out = []
    for seg in segments:
        net = seg["network"]
        place = f"on Dolos's own segment ({net})" if seg["hops"] == 0 else f"in {net}"
        for role in ("domain controller", "remote management", "database",
                     "OT / building control", "printer"):
            n = seg["roles"].get(role, 0)
            if n:
                out.append(f"{role} reachable from Dolos's position on {n} host"
                           f"{'s' if n != 1 else ''} {place}")
        if seg["port_scanned"]:
            if seg["filtered"]:
                out.append(f"{net}: ports were filtered (no answer at all) on {seg['filtered']} "
                           f"of {seg['port_scanned']} scanned hosts: a firewall on the way or "
                           "on the hosts themselves")
            else:
                out.append(f"{net}: no filtering seen; every port that was not open answered "
                           "with a reset")
        odd = seg.get("odd_ttl") or []
        if odd:
            out.append(f"{', '.join(odd[:6])}{' and more' if len(odd) > 6 else ''}: on Dolos's "
                       "own link, but answered with a lowered TTL: a device that forwards "
                       "traffic itself, such as a mesh access point, a VM host or a router")
        if seg["tcp_only"] and not seg["icmp"]:
            out.append(f"{net}: every host answered the sweep over TCP, none over ICMP: ping "
                       "may be dropped on the way")
    if seen:
        out.append(f"{len(seen)} network(s) or address(es) outside the scope showed up in the "
                   "results; they were not scanned")
    if not traceroute and any(s["hops"] for s in segments):
        out.append("traceroute was off: routed segments are estimated from the TTL; turn on "
                   "segments.traceroute in scope.yaml to see the routers")
    return out
