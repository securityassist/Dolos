"""Scope enforcement: every target must be an IP or CIDR inside the configured private scope.

Hostnames are never accepted (no DNS, so no rebinding tricks). IPv6 is out of scope for v1.

Exclusions carve addresses out of the scope: gateways, critical servers, the Dolos host
itself. An excluded host is never a target, and a network that contains excluded addresses
may only be swept if the action passes every one of them on (nmap --exclude).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

# Widest network a scope entry may cover. /16 = 65k addresses; anything wider is a mistake.
MAX_SCOPE_PREFIX = 16


class ScopeError(ValueError):
    """Raised when a scope definition or a target falls outside the allowed boundary."""


def _parse_scope_network(cidr: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(cidr, strict=True)
    except ValueError as exc:
        raise ScopeError(f"invalid scope CIDR {cidr!r}: {exc}") from exc
    if not isinstance(net, ipaddress.IPv4Network):
        raise ScopeError(f"IPv6 scope {cidr!r} is not supported in v1")
    if net.prefixlen < MAX_SCOPE_PREFIX:
        raise ScopeError(f"scope {cidr!r} is wider than /{MAX_SCOPE_PREFIX}")
    if (
        not net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_unspecified
        or net.is_reserved
    ):
        raise ScopeError(f"scope {cidr!r} is not a private (RFC1918) network")
    return net


def parse_exclusion(value: str) -> ipaddress.IPv4Network:
    """An IPv4 address or CIDR to keep out of reach ('10.0.0.1' or '10.0.0.64/28')."""
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ScopeError(f"invalid exclusion {value!r}: {exc}") from exc
    if not isinstance(net, ipaddress.IPv4Network):
        raise ScopeError(f"IPv6 exclusion {value!r} is not supported in v1")
    return net


def format_network(net: ipaddress.IPv4Network) -> str:
    """'10.0.0.1' for a single address, '10.0.0.64/28' otherwise (both work for nmap)."""
    return str(net.network_address) if net.prefixlen == 32 else str(net)


class Scope:
    """The set of networks the simulator is allowed to touch, minus the exclusions."""

    def __init__(self, cidrs: Iterable[str], exclude: Iterable[str] = ()):
        networks = [_parse_scope_network(c) for c in cidrs]
        if not networks:
            raise ScopeError("scope is empty")
        self.networks: tuple[ipaddress.IPv4Network, ...] = tuple(networks)
        self.excluded: tuple[ipaddress.IPv4Network, ...] = tuple(
            parse_exclusion(e) for e in exclude)

    def excludes_within(self, net: ipaddress.IPv4Network) -> list[ipaddress.IPv4Network]:
        """The exclusions a sweep of `net` must pass on, so it skips them."""
        return [ex for ex in self.excluded if ex.overlaps(net)]

    def check_host(self, value: str) -> ipaddress.IPv4Address:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ScopeError(f"target {value!r} is not an IP address") from exc
        if not isinstance(addr, ipaddress.IPv4Address):
            raise ScopeError(f"IPv6 target {value!r} is not supported in v1")
        if not any(addr in net for net in self.networks):
            raise ScopeError(f"target {value} is outside scope")
        if any(addr in ex for ex in self.excluded):
            raise ScopeError(f"target {value} is excluded")
        return addr

    def check_network(
        self, value: str, skips: Iterable[str] = (),
    ) -> ipaddress.IPv4Network:
        """Check a network target; `skips` are the addresses the action will leave out."""
        try:
            net = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ScopeError(f"target {value!r} is not a valid CIDR") from exc
        if not isinstance(net, ipaddress.IPv4Network):
            raise ScopeError(f"IPv6 target {value!r} is not supported in v1")
        if not any(net.subnet_of(s) for s in self.networks):
            raise ScopeError(f"target network {value} is outside scope")
        skipped = [parse_exclusion(s) for s in skips]
        for ex in self.excludes_within(net):
            if net.subnet_of(ex):
                raise ScopeError(f"target network {value} is excluded")
            if not any(ex.subnet_of(s) for s in skipped):
                raise ScopeError(
                    f"target network {value} contains excluded {format_network(ex)}, "
                    "which the action does not skip")
        return net

    def check(self, value: str, skips: Iterable[str] = ()) -> None:
        """Check a host ('10.0.0.5') or network ('10.0.0.0/24') target."""
        if "/" in value:
            self.check_network(value, skips)
        else:
            self.check_host(value)

    def __repr__(self) -> str:
        excl = f", exclude={[format_network(e) for e in self.excluded]}" if self.excluded else ""
        return f"Scope({[str(n) for n in self.networks]}{excl})"
