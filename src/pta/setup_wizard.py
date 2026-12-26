"""`dolos init`: write config/scope.yaml for your own network.

It looks at this host's interfaces (`ip -j`), proposes the subnet of the default route as the
scope, keeps this host out of reach (and in production the default gateway), asks for more
exclusions and an explicit confirmation that you are authorized to scan, then validates and
writes the config.
Interface detection runs only here, never as a cage action.

Everything can be given as flags too (`--yes` for no questions), for scripted installs.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import math
import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeVar

from pydantic import ValidationError

from pta import models
from pta.cage.policy import MAX_RUN_S, PACES
from pta.cage.scope import (
    MAX_SCOPE_PREFIX,
    Scope,
    ScopeError,
    format_network,
    parse_exclusion,
)
from pta.config import Authorization, LlmSettings, RunConfig, ScanWindow, load_config

# Interfaces that belong to containers or VMs on this host, not to the network to test.
VIRTUAL_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "tailscale", "wg")


@dataclass
class Interface:
    name: str
    addresses: list[ipaddress.IPv4Interface] = field(default_factory=list)


@dataclass
class HostNetwork:
    interfaces: list[Interface]
    gateway: str | None = None
    gateway_dev: str | None = None

    def own_ips(self) -> list[str]:
        return [str(a.ip) for i in self.interfaces for a in i.addresses]


Run = Callable[[list[str]], str]


# passive_discovery: the name announcements devices send to everyone on the link (mDNS 5353,
# LLMNR 5355, NBT-NS 137), multicast or broadcast only. Nothing else of other hosts.
PASSIVE_FILTER = ("(udp and (port 5353 or port 5355 or port 137) "
                  "and (dst net 224.0.0.0/4 or broadcast))")


def sensor_filter(net: HostNetwork, interface: str | None, passive: bool = False) -> str:
    """The capture filter for Dolos's own sensor: only traffic to or from this host.

    Dolos needs to see its own scans, nothing else. Without a filter, a sensor on a SPAN port
    would log every user's connections, DNS queries and URLs: personal data Dolos has no
    use for. The address is the one on the sensor's interface, or, for a mirror port without
    an address, the one on the default route."""
    by_name = {i.name: i for i in net.interfaces}
    for name in (interface, net.gateway_dev):
        iface = by_name.get(name or "")
        if iface and iface.addresses:
            ips = [str(a.ip) for a in iface.addresses]
            break
    else:
        ips = net.own_ips()
    if not ips:
        raise ValueError("no address of this host found for the sensor filter")
    own = " or ".join(f"host {ip}" for ip in ips)
    return f"ip and ({own}" + (f" or {PASSIVE_FILTER}" if passive else "") + ")"


def _run_ip(argv: list[str]) -> str:
    exe = shutil.which("ip")
    if exe is None:
        # Without it the wizard cannot see this host's own addresses and gateway, and so
        # cannot keep them out of the scope. Stop rather than write a config without them.
        raise SystemExit("cannot read this host's network interfaces: `ip` (iproute2) is "
                         "missing; rebuild the image")
    proc = subprocess.run(  # noqa: S603 - fixed argv
        [exe, *argv[1:]], capture_output=True, text=True, check=False, timeout=10)
    return proc.stdout if proc.returncode == 0 else ""


def detect(run: Run = _run_ip) -> HostNetwork:
    """This host's private IPv4 interfaces and its default gateway."""
    interfaces = []
    for entry in json.loads(run(["ip", "-j", "-4", "addr", "show"]) or "[]"):
        name = entry.get("ifname", "")
        if name.startswith(VIRTUAL_PREFIXES):
            continue
        iface = Interface(name)
        for info in entry.get("addr_info", []):
            if info.get("family") != "inet":
                continue
            addr = ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}")
            if addr.ip.is_private and not addr.ip.is_loopback and not addr.ip.is_link_local:
                iface.addresses.append(addr)
        if iface.addresses:
            interfaces.append(iface)
    routes = json.loads(run(["ip", "-j", "-4", "route", "show", "default"]) or "[]")
    gateway = routes[0].get("gateway") if routes else None
    gateway_dev = routes[0].get("dev") if routes else None
    return HostNetwork(interfaces, gateway, gateway_dev)


def propose_scope(net: HostNetwork) -> tuple[list[str], str | None]:
    """The subnet of the default-route interface (or the first one); narrowed to the /24
    around this host when the subnet is wider than Dolos allows. Returns (scope, interface)."""
    ifaces = sorted(net.interfaces, key=lambda i: i.name != net.gateway_dev)
    if not ifaces:
        return [], None
    addr = ifaces[0].addresses[0]
    network = addr.network
    if network.prefixlen < MAX_SCOPE_PREFIX:
        network = ipaddress.IPv4Network(f"{addr.ip}/24", strict=False)
    return [str(network)], ifaces[0].name


def propose_exclude(net: HostNetwork, scope: list[str], gateway: bool = True) -> list[str]:
    """This host's own addresses, where they fall inside the scope, and in production the
    gateway too: everyone's traffic depends on it, it may belong to another team, and a
    router that blocks scanners could cut Dolos off mid-run. In a test network it stays in
    scope, as it is one of an intruder's first targets (admin page, DNS, UPnP)."""
    nets = [ipaddress.IPv4Network(s) for s in scope]
    out = []
    for ip in [*net.own_ips(), *([net.gateway] if net.gateway and gateway else [])]:
        if any(ipaddress.IPv4Address(ip) in n for n in nets) and ip not in out:
            out.append(ip)
    return out


def count_targets(scope: list[str], exclude: list[str]) -> int:
    """Addresses Dolos may touch: usable hosts in the scope minus the exclusions."""
    excluded = [parse_exclusion(e) for e in exclude]
    return sum(
        1
        for s in scope
        for host in ipaddress.IPv4Network(s).hosts()
        if not any(host in ex for ex in excluded)
    )


def render(cfg: RunConfig, interface: str | None) -> str:
    auth = cfg.authorization
    if auth is None:
        raise ValueError("a config written by `dolos init` always records the authorization")
    lines = [
        "# Dolos run configuration for your own network, written by `dolos init`.",
        "# This file can only say WHERE Dolos may look, never WHAT it may do: the actions are",
        "# fixed in code. Unknown keys are rejected. Re-run `dolos init` or edit by hand.",
        "",
        "# Networks Dolos may touch. Private IPv4 only, no wider than /16.",
        "scope:",
        *[f"  - {s}" for s in cfg.scope],
        "",
        "# Never touched: this host, in production the gateway, and anything else you named.",
        "exclude:" + ("" if cfg.exclude else " []"),
        *[f"  - {e}" for e in cfg.exclude],
        "",
        "# After the nmap scan: wait for `dolos approve` (true) or go straight on (false).",
        f"approve_followups: {'true' if cfg.approve_followups else 'false'}",
        "",
        "# Who drives the run: scripted (no AI), or llm (a local model via Ollama; nothing",
        "# leaves this host). Another model: ./dolos model",
        f"planner: {cfg.planner}",
        "llm:",
        f"  model: {cfg.llm.model}",
        f"  max_steps: {cfg.llm.max_steps}",
        "  # Beyond 30 live hosts the budget grows by this many steps per 10 hosts, up to",
        "  # step_cap.",
        f"  extra_steps_per_10_hosts: {cfg.llm.extra_steps_per_10_hosts}",
        f"  step_cap: {cfg.llm.step_cap}",
        "",
        "# production: authorization period, scan window and nmap timing up to -T3 enforced.",
        "# test: a test network; the authorization period holds, but there is no scan window",
        "# (runs may act at any hour) and nmap timing goes up to -T4.",
        f"environment: {cfg.environment}",
        "",
        "# Who confirmed that Dolos may scan this scope, under which engagement or change, and",
        "# until when. Written to the audit log of every run; the cage refuses every action",
        "# outside this period.",
        "authorization:",
        f"  by: {json.dumps(auth.by)}",
        f"  date: {auth.date.isoformat()}",
        f"  reference: {json.dumps(auth.reference)}",
        *([f"  valid_until: {auth.valid_until.isoformat()}"] if auth.valid_until else []),
        f"  note: {json.dumps(auth.note)}",
        "",
        "# When Dolos may act, in local time. Outside it the cage refuses every action and a",
        "# running run stops. An end before the start crosses midnight; \"24:00\" is midnight.",
        *(["window:",
           f"  days: [{', '.join(cfg.window.days)}]",
           f"  start: \"{cfg.window.start}\"",
           f"  end: \"{cfg.window.end}\"",
           f"  timezone: {cfg.window.timezone}"] if cfg.window else []),
        "",
        "# Every report shows the network segments Dolos could see from here. traceroute:",
        "# true also traces the route to the hosts found, so the routers between segments",
        "# show; they answer the probes and may log them. Off unless agreed.",
        "segments:",
        f"  traceroute: {'true' if cfg.segments.traceroute else 'false'}",
        "  # Read back the host names in-scope devices announced on the link (mDNS, LLMNR,",
        "  # NBT-NS) while Dolos ran. Sends nothing; keeps only names of in-scope, not",
        "  # excluded addresses, never user names.",
        f"  passive: {'true' if cfg.segments.passive else 'false'}",
        "  # One ICMPv6 echo to all nodes on the link, to list the IPv6 addresses that answer.",
        "  # Never scanned, but excluded hosts may answer too. Off unless agreed.",
        f"  ipv6: {'true' if cfg.segments.ipv6 else 'false'}",
        *([f"  interface: {cfg.segments.interface}"] if cfg.segments.interface else []),
        "",
        "# The report lists possible attack paths: analysis of the findings, nothing is tested.",
        "# false leaves them out, for example when the report goes to a wider audience.",
        f"attack_paths: {'true' if cfg.attack_paths else 'false'}",
        "",
        "# At the end of a run that ended on its own, send one harmless, unique string (the",
        "# log marker) to at most 5 web and 2 DNS servers it found, so your SOC can search its",
        "# SIEM for it and see which logs arrive. Never allowlist it. false sends nothing.",
        f"log_marker: {'true' if cfg.log_marker else 'false'}",
        "",
        "# Days to keep run output (it holds host and account names): ./dolos purge",
        f"retention_days: {cfg.retention_days}",
        "",
        "# How fast a run moves: fast, normal, slow (pauses of minutes) or crawl (low and slow:",
        "# 120 s between probes, at most 100 ports a scan, hours).",
        f"pace: {cfg.pace}",
        "",
        "# Hard stop for a run, in seconds, at most 12 hours at any pace (the wait for approval",
        "# does not count). On a CPU, one /24 takes about an hour.",
        f"max_duration_s: {cfg.max_duration_s}",
        "",
        "# How long a run waits for ./dolos approve after the scan results, in seconds.",
        f"approval_wait_s: {cfg.approval_wait_s}",
        "",
        "# Empty: a fresh variation every run. A number replays the same run.",
        "seed:" + (f" {cfg.seed}" if cfg.seed is not None else ""),
        "",
        "audit_path: out/audit.jsonl",
        "# kusto: after a run, load Dolos's own Zeek telemetry into the local Kusto emulator",
        "# and write the detection report to out/report.md.",
        f"sink: {cfg.sink}",
    ]
    if interface:
        lines += ["", f"# Zeek listens on: {interface} (see config/sensor.env)"]
    return "\n".join(lines) + "\n"


# --- interaction --------------------------------------------------------------------


Ask = Callable[[str], str]
T = TypeVar("T")


def _ask(ask: Ask, question: str, default: str = "") -> str:
    shown = f" [Enter = {default}]" if default else ""
    answer = ask(f"{question}{shown}: ").strip()
    return answer or default


def _split(text: str) -> list[str]:
    return [x for x in text.replace(",", " ").split() if x]


def _yes(text: str) -> bool:
    answer = text.strip().lower()
    if answer in {"y", "yes", "j", "ja"}:
        return True
    if answer in {"n", "no", "nee"}:
        return False
    raise ValueError("please answer yes or no")


def _until_valid(ask: Ask, question: str, default: str, parse: Callable[[str], T]) -> T:
    """Ask until the answer is usable: a typo costs one question, not the whole wizard."""
    while True:
        try:
            return parse(_ask(ask, question, default))
        except ValidationError as exc:
            print(f"  {exc.errors()[0]['msg'].removeprefix('Value error, ')}")
        except (ScopeError, ValueError) as exc:
            print(f"  {exc}")


def _networks(text: str) -> list[str]:
    networks = _split(text)
    if not networks:
        raise ValueError("give at least one network, for example 192.168.1.0/24")
    Scope(networks)
    return networks


def _exclusions(text: str) -> list[str]:
    return [format_network(parse_exclusion(x)) for x in _split(text)]


def _duration(text: str) -> int:
    if not text.isdigit() or not 10 <= int(text) <= MAX_RUN_S:
        raise ValueError(f"give a number of seconds, from 10 to {MAX_RUN_S}")
    return int(text)


def _pace(text: str) -> str:
    if text not in PACES:
        raise ValueError(f"choose one of: {', '.join(PACES)}")
    return text


ENVIRONMENTS = {"production": "production", "prod": "production", "p": "production",
                "test": "test", "t": "test"}


def _environment(text: str) -> str:
    try:
        return ENVIRONMENTS[text.strip().lower()]
    except KeyError:
        raise ValueError("answer production or test") from None


# A slow run needs the time to be slow in.
PACE_DURATION = {"slow": 4 * 3600, "crawl": 12 * 3600}


def _proposed_duration(pace: str, planner: str, model: str, scope: list[str]) -> int:
    return max(PACE_DURATION.get(pace, 0), _default_duration(planner, model, scope))


def _length(low: int, high: int) -> Callable[[str], str]:
    def parse(text: str) -> str:
        if not low <= len(text) <= high:
            raise ValueError(f"give {low} to {high} characters")
        return text
    return parse


def _valid_until(text: str) -> dt.date:
    try:
        day = dt.date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("give a date as YYYY-MM-DD, for example 2027-01-31") from exc
    Authorization(by="--", date=dt.date.today(), valid_until=day)   # the period's own rules
    return day


def _window(text: str) -> dict:
    window = parse_window(text)
    try:
        ScanWindow(**window)
    except ValidationError as exc:
        if any(e["type"] == "string_pattern_mismatch" for e in exc.errors()):
            raise ValueError("give the hours as HH:MM-HH:MM, for example 09:00-17:00") from exc
        raise
    return window


def _timezone(text: str) -> str:
    return ScanWindow(days=["mon"], start="00:00", end="24:00", timezone=text).timezone


def ask_model(ask: Ask, current: str | None = None) -> str:
    """Show the models next to what this machine has, and let the operator pick."""
    machine = models.detect_machine()
    print("\n" + models.menu(machine))
    while True:
        answer = _ask(ask, "Which model? (number or name)",
                      current or models.recommend(machine).name)
        try:
            name = LlmSettings(model=models.resolve(answer)).model
        except ValueError as exc:   # pydantic's ValidationError is a ValueError
            errors = exc.errors() if isinstance(exc, ValidationError) else []
            print(f"  {errors[0]['msg'] if errors else exc}")
            continue
        for warning in models.warnings(name, machine):
            print(f"  note: {warning}")
        return name


# Office hours by default: the point of a run is to see whether the SOC notices it, so run it
# while the SOC is there to notice.
DEFAULT_WINDOW = "mon-fri 09:00-17:00"
DEFAULT_TIMEZONE = "Europe/Amsterdam"
DEFAULT_VALID_DAYS = 30


def parse_window(text: str, timezone: str = DEFAULT_TIMEZONE) -> dict:
    """'mon-fri 09:00-17:00' or 'mon,wed,sat 19:00-07:00' -> the config's window mapping."""
    from pta.cage.policy import WEEKDAYS

    try:
        days_part, hours = text.lower().split()
        start, end = hours.split("-")
    except ValueError as exc:
        raise ValueError(f"window {text!r}: expected e.g. 'mon-fri 09:00-17:00'") from exc
    days: list[str] = []
    for part in days_part.split(","):
        if "-" in part:
            first, _, last = part.partition("-")
            if first not in WEEKDAYS or last not in WEEKDAYS:
                raise ValueError(f"window {text!r}: unknown day in {part!r}")
            i, j = WEEKDAYS.index(first), WEEKDAYS.index(last)
            days += [WEEKDAYS[(i + k) % 7] for k in range((j - i) % 7 + 1)]
        else:
            if part not in WEEKDAYS:
                raise ValueError(f"window {text!r}: unknown day {part!r}")
            days.append(part)
    return {"days": [d for d in WEEKDAYS if d in days], "start": start, "end": end,
            "timezone": timezone}


def _default_duration(planner: str, model: str, scope: list[str] | None = None) -> int:
    """A model thinks per step: on a CPU, one /24 takes about an hour. Propose an hour per
    256 addresses in scope, up to the longest run Dolos allows."""
    if planner != "llm":
        return 1800
    addresses = sum(ipaddress.ip_network(n, strict=False).num_addresses for n in scope or [])
    return min(MAX_RUN_S, 3600 * max(1, math.ceil(addresses / 256)))


def build_config(args: argparse.Namespace, net: HostNetwork, ask: Ask | None) -> tuple[
        RunConfig, str | None]:
    """Combine flags, detection and answers into a validated config."""
    proposed_scope, proposed_iface = propose_scope(net)
    scope = args.scope or proposed_scope
    interface = args.interface or proposed_iface

    if ask:
        if net.interfaces:
            print("This host:")
            for i in net.interfaces:
                print(f"  {i.name:<10} {', '.join(str(a) for a in i.addresses)}")
            print(f"  gateway    {net.gateway or 'none found'}\n")
        else:
            print("Could not detect this host's network (no `ip` command?). Enter it by hand.\n")
        scope = _until_valid(ask, "Networks to scan (CIDR, space separated)", " ".join(scope),
                             _networks)

    if not scope:
        raise SystemExit("no scope: give --scope 192.168.1.0/24")

    # Asked first: it decides whether the gateway is kept out of reach, and the scan window.
    window = None
    if ask:
        environment = _until_valid(
            ask, "Production or test network? Production keeps the gateway out of reach and"
            " has a scan window; test scans the gateway too, at any hour (production/test)",
            getattr(args, "environment", None) or "production", _environment)
        if environment == "production":
            window = _until_valid(ask, "Scan window (days and local hours)",
                                  args.window or DEFAULT_WINDOW, _window)
            window["timezone"] = _until_valid(ask, "Time zone",
                                              args.timezone or DEFAULT_TIMEZONE, _timezone)
    else:
        environment = getattr(args, "environment", None) or "production"

    exclude = list(args.exclude or [])
    for ip in propose_exclude(net, scope, gateway=environment == "production"):
        if ip not in exclude:
            exclude.append(ip)
    if ask:
        print(f"Kept out of reach automatically: {', '.join(exclude) or 'nothing'}"
              + ("  (this host and the gateway)" if environment == "production"
                 else "  (this host; the gateway stays in scope in a test network)"))
        more = _until_valid(ask, "Other addresses or CIDRs to never touch (critical servers)",
                            "", _exclusions)
        exclude += [m for m in more if m not in exclude]
        approve_followups = _until_valid(
            ask, "Wait for your approval after the nmap scan? (yes/no)", "yes", _yes)
        # The local LLM agent drives every run; the scripted planner is test infrastructure.
        planner = "llm"
        llm_model = ask_model(ask, args.llm_model)
        pace = _until_valid(
            ask, "Pace: fast, normal, slow (pauses of minutes) or crawl (low and slow, hours)",
            getattr(args, "pace", None) or "normal", _pace)
        max_duration = _until_valid(
            ask, "Maximum run time in seconds",
            str(args.max_duration or _proposed_duration(pace, planner, llm_model, scope)),
            _duration)
        interface = _ask(ask, "Interface for the Zeek sensor", interface or "")
        traceroute = _until_valid(
            ask, "Trace the route to the hosts found, to show the network segments in between?"
            " Routers on the way answer, and may log it (yes/no)",
            "yes" if args.traceroute else "no", _yes)
        passive = _until_valid(
            ask, "Read back the host names devices announce on the link (mDNS, LLMNR, NBT-NS)?"
            " Sends nothing, keeps no user names (yes/no)",
            "no" if getattr(args, "no_passive", False) else "yes", _yes)
        ipv6 = _until_valid(
            ask, "List the devices that answer an IPv6 multicast ping on the sensor interface?"
            " Never scanned, but excluded hosts may answer too (yes/no)",
            "yes" if getattr(args, "ipv6", False) else "no", _yes)
        print("\nDolos scans and probes the networks above (read-only). Only do this on "
              "networks you are authorized to test.")
        if not _until_valid(ask, "Are you authorized to test these networks? (yes/no)", "",
                            _yes):
            raise SystemExit("not authorized: nothing written")
        by = _until_valid(ask, "Your name (recorded as the person who authorized the scan)",
                          args.authorized_by or "", _length(2, 200))
        reference = _until_valid(ask, "Reference of the engagement letter or change ticket",
                                 args.reference or "", _length(1, 100))
        valid_until = _until_valid(
            ask, "Authorization valid until (YYYY-MM-DD)",
            args.valid_until or (dt.date.today()
                                 + dt.timedelta(days=DEFAULT_VALID_DAYS)).isoformat(),
            _valid_until)
        note = _until_valid(ask, "Note (SOC informed, contact, ...)", args.note or "",
                            _length(0, 500))
    else:
        if not args.authorized_by or not args.reference:
            raise SystemExit("--yes needs --authorized-by NAME and --reference TICKET: "
                             "confirm you are authorized, and under which engagement")
        reference = args.reference
        valid_until = (dt.date.fromisoformat(args.valid_until) if args.valid_until
                       else dt.date.today() + dt.timedelta(days=DEFAULT_VALID_DAYS))
        if environment == "test":
            if args.window or args.timezone:
                raise SystemExit("--environment test has no scan window: leave out --window "
                                 "and --timezone")
            window = None
        else:
            window = parse_window(args.window or DEFAULT_WINDOW,
                                  args.timezone or DEFAULT_TIMEZONE)
        approve_followups = not args.no_approve
        traceroute = bool(args.traceroute)
        passive = not getattr(args, "no_passive", False)
        ipv6 = bool(getattr(args, "ipv6", False))
        planner = "llm"
        llm_model = args.llm_model or models.DEFAULT
        pace = getattr(args, "pace", None) or "normal"
        max_duration = args.max_duration or _proposed_duration(pace, planner, llm_model, scope)
        by, note = args.authorized_by, args.note or ""

    cfg = RunConfig.model_validate({
        "environment": environment,
        "scope": scope,
        "exclude": [format_network(parse_exclusion(e)) for e in exclude],
        "approve_followups": approve_followups,
        "planner": planner,
        "llm": {"model": llm_model},
        "authorization": {"by": by, "date": dt.date.today(), "reference": reference,
                          "valid_until": valid_until, "note": note},
        "window": window,
        "segments": {"traceroute": traceroute, "passive": passive, "ipv6": ipv6,
                     **({"interface": interface} if ipv6 and interface else {})},
        "pace": pace,
        "max_duration_s": max_duration,
        "seed": None,
        "audit_path": "out/audit.jsonl",
        "sink": "kusto",
    })
    return cfg, interface or None


def not_writable(args: argparse.Namespace) -> list[Path]:
    """What Dolos must write but cannot: the two config files, and the run output next to the
    config folder. Files of an older Dolos, which ran as root, are the usual reason."""
    config = Path(args.out).absolute().parent
    out = config.parent / "out"
    sensor = out / "field" / "zeek"   # the sensor runs as the same user and writes here
    paths = [config, Path(args.out), Path(args.sensor_env), out, out / "run",
             out / "audit.jsonl", sensor,
             *(sorted(sensor.glob("*.log")) if os.access(sensor, os.X_OK) else [])]
    blocked = []
    for path in paths:
        try:
            if path.exists() and not os.access(path, os.W_OK):
                blocked.append(path)
        except PermissionError:   # inside a folder that is reported already
            continue
    return blocked


def main(args: argparse.Namespace, ask: Ask | None = input, run: Run = _run_ip) -> int:
    blocked = not_writable(args)
    if blocked:   # before the questions, not after the last one
        root = Path(args.out).absolute().parent.parent   # the deploy folder
        print("Dolos cannot write to: " + ", ".join(os.path.relpath(p, root) for p in blocked))
        print("They belong to another user. On the host, in the deploy folder, run:")
        print(f"  sudo chown -R {os.getuid()}:{os.getgid()} out config")
        print("and then ./dolos init again. Nothing was changed.")
        return 2
    net = detect(run)
    try:
        cfg, interface = build_config(args, net, None if args.yes else ask)
    except (ValidationError, ScopeError, ValueError) as exc:
        print(f"invalid configuration:\n{exc}")
        return 2
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(cfg, interface), encoding="utf-8")
    print(f"\nwrote {out}")
    if interface:
        env = Path(args.sensor_env)
        capture = sensor_filter(net, interface, passive=cfg.segments.passive)
        env.write_text(f"ZEEK_INTERFACE={interface}\nZEEK_FILTER={capture}\n", encoding="utf-8")
        print(f"wrote {env} (Zeek listens on {interface}, only for {capture})")
    print(f"scope {', '.join(cfg.scope)}: up to {count_targets(cfg.scope, cfg.exclude)} "
          f"addresses; excluded {', '.join(cfg.exclude) or 'nothing'}")
    if cfg.environment == "test":
        print("environment test: no scan window, runs may act at any hour (nmap up to -T4)")
    if cfg.window and not cfg.window.build().contains(dt.datetime.now(dt.UTC)):
        print(f"note: the scan window is closed now; `dolos start` will refuse until it opens "
              f"({cfg.window.build().describe()}). To change it: {out}")
    print("next: `dolos start`")
    return 0


def model_main(args: argparse.Namespace, ask: Ask | None = input) -> int:
    """`dolos model [NAME]`: choose another local model for an existing config."""
    path = Path(args.config)
    try:
        cfg = load_config(str(path))
        name = models.resolve(args.name) if args.name else ask_model(ask, cfg.llm.model)
        models.set_model(path, name)
    except FileNotFoundError:
        print(f"no config at {path}: run `dolos init` first")
        return 2
    except ValueError as exc:
        print(f"not changed: {exc}")
        return 2
    print(f"{path}: llm.model is now {name}")
    if cfg.planner != "llm":
        print("the config's planner is still scripted: use `dolos start --planner llm`, or set "
              "`planner: llm`")
    if cfg.max_duration_s < _default_duration("llm", name, cfg.scope):
        print(f"a model may need more time than max_duration_s: {cfg.max_duration_s} "
              f"(at most {MAX_RUN_S})")
    return 0
