"""The execution layer: the only path from a planner's proposal to a running process.

A planner (scripted now, an LLM later) may propose anything. The executor accepts a proposal
only if: the action exists in the registry, its parameters validate against the action's
strict schema, every target is inside scope, and every argv starts with an allowed binary.
Anything else is refused *before* a process starts, and the refusal is audited.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import signal
import socket
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pta.cage.actions import (
    ALLOWED_BINARIES,
    MARKER_ACTION,
    REGISTRY,
    ActionSpec,
    registry_fingerprint,
    run_marker,
)
from pta.cage.audit import AuditLog
from pta.cage.credentialed import (
    CREDENTIALED_REGISTRY,
    LOGGED_ON,
    NO_CONNECTION,
    Credential,
    build_ldap_marker,
    credentialed_fingerprint,
)
from pta.cage.passive import read_names
from pta.cage.policy import Policy
from pta.cage.scope import Scope, ScopeError, format_network, parse_exclusion


@dataclass
class ProcResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_s: float


@dataclass
class Outcome:
    action: str
    allowed: bool
    reason: str = ""
    results: list[ProcResult] = field(default_factory=list)
    fragile_hosts: list[str] = field(default_factory=list)   # excluded by the policy just now
    # vuln_scan: one outcome per service (planner/vulns.py), from the local list only.
    vulns: list[dict[str, Any]] = field(default_factory=list)


Runner = Callable[[list[str], float], ProcResult]


_TIMING = re.compile(r"-T[0-5]")

# Log-marker kinds that log on (a username crosses the wire): assumed-breach mode only.
LOGIN_MARKER_KINDS = {"ldap", "smb"}


def _without(argv: list[str], *flags: str) -> list[str]:
    """argv without these flags and the value after each."""
    out, skip = [], False
    for a in argv:
        if skip:
            skip = False
        elif a in flags:
            skip = True
        else:
            out.append(a)
    return out


def _no_dns(argv: list[str]) -> list[str]:
    """nmap resolves the name of every host it finds through this host's resolver. That can
    be a public resolver: internal addresses would leave the network, and the lookups add DNS
    noise to the measurement. -n turns it off. Only -R (reverse_dns_sweep) asks, and only the
    DNS server it names (--dns-servers)."""
    if argv[:1] == ["nmap"] and "-R" not in argv and "-n" not in argv:
        return ["nmap", "-n", *argv[1:]]
    return argv
PASSIVE_LOOKBACK_S = 3600   # passive_discovery: how long before the run the sensor counts


def local_source_ips(networks: list[ipaddress.IPv4Network]) -> list[str]:
    """The address this host sends from towards each scope network: the IP a sensor or a
    SIEM sees as the source of the run, and the key for finding its alerts in Sentinel.

    A UDP socket that is connected but never sent on asks the kernel for the route without a
    single packet leaving the machine.
    """
    found: list[str] = []
    for net in networks:
        probe = str(net.network_address + 1) if net.num_addresses > 1 else str(net.network_address)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect((probe, 9))
                ip = sock.getsockname()[0]
        except OSError:
            continue
        if ip not in found and ip != "0.0.0.0":  # noqa: S104 - a value compared, not bound
            found.append(ip)
    return found


def resolve_host(name: str) -> set[str]:
    """The IPv4 addresses this host gives a name (hosts file or its resolver)."""
    try:
        found = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return set()
    return {str(info[4][0]) for info in found}


def subprocess_runner(argv: list[str], timeout_s: float) -> ProcResult:
    exe = shutil.which(argv[0])
    if exe is None:
        raise FileNotFoundError(f"{argv[0]} is not installed")
    start = time.monotonic()
    try:
        proc = subprocess.run(  # noqa: S603 - argv list from validated models, never a shell
            [exe, *argv[1:]],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            check=False,
        )
        return ProcResult(argv, proc.returncode, proc.stdout, proc.stderr,
                          time.monotonic() - start)
    except subprocess.TimeoutExpired as exc:
        return ProcResult(argv, -1, exc.stdout or "", f"timeout after {timeout_s}s",
                          time.monotonic() - start)


def interruptible_runner(argv: list[str], timeout_s: float) -> ProcResult:
    """Like subprocess_runner, but the tool runs in its own process group.

    If anything interrupts the wait (an operator's stop arrives as an exception from the
    signal handler), the whole group is killed before the exception travels on, so no nmap
    keeps scanning after Dolos was told to stop.
    """
    exe = shutil.which(argv[0])
    if exe is None:
        raise FileNotFoundError(f"{argv[0]} is not installed")
    start = time.monotonic()
    proc = subprocess.Popen(  # noqa: S603 - argv list from validated models, never a shell
        [exe, *argv[1:]],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return ProcResult(argv, proc.returncode, out, err, time.monotonic() - start)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        out, _ = proc.communicate()
        return ProcResult(argv, -1, out or "", f"timeout after {timeout_s}s",
                          time.monotonic() - start)
    except BaseException:
        _kill_group(proc)
        raise


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def _explanation(explain: Mapping[str, Any] | None) -> dict[str, Any]:
    """An LLM agent's structured reason for a step, for the audit log only: the goal (1-5), the
    earlier steps it builds on, and what it expects. Never used to build a command line."""
    if not isinstance(explain, Mapping):
        return {}
    out: dict[str, Any] = {}
    goal = explain.get("objective")
    if isinstance(goal, int) and not isinstance(goal, bool) and 1 <= goal <= 5:
        out["objective"] = goal
    based = explain.get("based_on")
    if isinstance(based, list):
        steps = [n for n in based if isinstance(n, int) and not isinstance(n, bool) and n > 0]
        if steps:
            out["based_on"] = steps[:3]
    expect = explain.get("expect")
    if isinstance(expect, str) and expect.strip():
        out["expect"] = expect.strip()[:300]
    return out


class CageExecutor:
    def __init__(
        self,
        scope: Scope,
        audit: AuditLog,
        runner: Runner = subprocess_runner,
        timeout_s: float = 300.0,
        sleep: Callable[[float], None] = time.sleep,
        source_ips: Callable[[list[ipaddress.IPv4Network]], list[str]] = local_source_ips,
        policy: Policy | None = None,
        sensor_dir: str | os.PathLike[str] | None = None,
        kev: Any = None,
        credential: Credential | None = None,
        resolve: Callable[[str], set[str]] = resolve_host,
    ):
        self.scope = scope
        # The list of known exploited vulnerabilities (planner/vulns.KevList), read once,
        # read-only. None: vuln_scan identifies versions but cannot check them.
        self.kev = kev
        self.policy = policy or Policy()
        # Dolos's own Zeek logs: what passive_discovery reads. Never written to here.
        self.sensor_dir = sensor_dir
        self.started = time.time()
        self.fragile: dict[str, list[int]] = {}
        # Hosts a port scan finished: only there is it known that no fragile port is open.
        self.port_scanned: set[str] = set()
        self.audit = audit
        self.runner = runner
        self.timeout_s = timeout_s
        self.sleep = sleep
        self.source_ips = source_ips
        self.fingerprint = registry_fingerprint()
        self._explain: dict[str, Any] = {}
        # Seconds the run has left (set by the scenario loop): no action outlives the run.
        self.time_left: Callable[[], float] | None = None
        self._marker = False   # set only inside send_marker
        # The assumed-breach account, or None (the default mode). When set, the credentialed
        # actions are available; the password is never logged, only the bind identity.
        self.credential = credential
        self.resolve = resolve
        self.logon_refused = False   # a refused logon ends the use of the account for this run

    # One marker request may take this long: curl gives up after 5 s, dig after 3 s.
    MARKER_TIMEOUT_S = 10.0

    def _timeout(self) -> float:
        """How long one tool may run: the pace's limit, but never past the end of the scan
        window or of the run."""
        limits = [max(self.timeout_s, self.policy.action_timeout_s)]
        window = self.policy.seconds_left()
        if window is not None:
            limits.append(window)
        if self._marker:   # sent after the run's own time: only the window still binds
            limits = [self.MARKER_TIMEOUT_S] + ([window] if window is not None else [])
        elif self.time_left is not None:
            limits.append(self.time_left())
        return max(1.0, min(limits))

    def exclude_hosts(self, hosts: list[str]) -> None:
        """Narrow the scope for the rest of the run (hosts the operator skipped): from now
        on the cage refuses them like any other exclusion. It can only ever shrink."""
        if hosts:
            self.scope = Scope([str(n) for n in self.scope.networks],
                               [str(n) for n in self.scope.excluded] + list(hosts))

    def start_run(self, **meta: Any) -> None:
        self.started = time.time()
        self.audit.record(
            "run_start",
            registry_sha256=self.fingerprint,
            scope=[str(n) for n in self.scope.networks],
            exclude=[str(n) for n in self.scope.excluded],
            source_ips=self.source_ips(list(self.scope.networks)),
            policy=self._policy_record(),
            cve_list=self.kev.describe() if self.kev else None,
            **self._mode_record(),
            **meta,
        )

    def _mode_record(self) -> dict[str, Any]:
        """What the run_start says about the mode. The default mode adds nothing, so its
        record and fingerprint are unchanged. Assumed breach names the bind identity (never
        the password) and the credentialed fingerprint."""
        if self.credential is None:
            return {}
        return {"assumed_breach": True, "bind_identity": self.credential.bind_dn,
                "domain_controllers": [f"{dc.host} ({dc.ip})" for dc in self.credential.dcs],
                "credentialed_sha256": credentialed_fingerprint()}

    def _dc_problem(self, target: str, domain: str | None) -> str | None:
        """Why a logon may not go to this address, or None. Only the domain controllers the
        operator named, and only while the name still leads to the address the scope check
        approved: ldapsearch connects by name, for the certificate check."""
        cred = self.credential
        host = cred.dc_host(target) if cred else None
        if cred is None or host is None:
            return f"{target} is not a configured domain controller (assumed_breach)"
        if (domain or "").lower() != cred.domain.lower():
            return f"{domain} is not the configured domain (assumed_breach)"
        found = self.resolve(host)
        if found != {target}:
            return (f"{host} resolves to {', '.join(sorted(found)) or 'nothing'} on this host, "
                    f"not to {target}: fix DNS or add it to /etc/hosts")
        return None

    def _policy_record(self) -> dict[str, Any]:
        p = self.policy
        return {
            "environment": p.environment,
            "pace": p.pace,
            "max_timing": p.max_timing,
            **({"scan_delay_s": p.scan_delay_s} if p.scan_delay_s else {}),
            **({"max_top_ports": p.max_top_ports} if p.max_top_ports else {}),
            **({"valid_from": p.valid_from.isoformat()} if p.valid_from else {}),
            **({"valid_until": p.valid_until.isoformat()} if p.valid_until else {}),
            **({"window": p.window.describe()} if p.window else {}),
            "traceroute": p.traceroute,
            "passive": p.passive,
            "ipv6": p.ipv6,
            "fragile_ports": sorted(p.fragile_ports),
        }

    def end_run(self, **meta: Any) -> None:
        self.audit.record("run_end", **meta)

    def _event(self, action: str) -> str:
        """The audit event of an action. The marker has its own, so nothing that counts steps
        (coverage, the pace analysis, the scorecard, the SIEM comparison) ever counts it."""
        return "marker" if action == MARKER_ACTION else "action"

    def send_marker(self, kind: str, target: str, *, port: int | None = None,
                    scheme: str | None = None, domain: str | None = None) -> Outcome:
        """The run's log marker, through every check execute() makes. The value is not a
        parameter: the cage derives it from this run's id."""
        params: dict[str, Any] = {"kind": kind, "target": target,
                                  "marker": run_marker(self.audit.run_id)}
        for key, value in (("port", port), ("scheme", scheme), ("domain", domain)):
            if value is not None:
                params[key] = value
        self._marker = True
        try:
            return self.execute(MARKER_ACTION, params)
        finally:
            self._marker = False

    def _deny(self, action: str, params: Any, reason: str, note: str | None,
              thought: str | None = None) -> Outcome:
        self.audit.record(self._event(action), action=action, params=params, allowed=False,
                          reason=reason,
                          **({"planner_note": note} if note else {}),
                          **({"thought": thought} if thought else {}),
                          **({"explain": self._explain} if self._explain else {}))
        return Outcome(action=action, allowed=False, reason=reason)

    def _skip_exclusions(self, spec: Any, model: Any) -> tuple[Any, list[str]]:
        """A sweep of a whole network must skip every configured exclusion inside it. The cage
        adds the ones the proposal left out, so a forgotten `exclude` costs no step: it can only
        make the action smaller, never wider. Returns the model and what was added."""
        if "exclude" not in type(model).model_fields:
            return model, []
        have = [parse_exclusion(e) for e in model.exclude]
        added: list[str] = []
        for target in model.scope_targets():
            if "/" not in target:
                continue
            net = parse_exclusion(target)
            for ex in self.scope.excludes_within(net):
                if net.subnet_of(ex):
                    continue   # the whole target is excluded: the scope check refuses it
                if not any(ex.subnet_of(h) for h in have):
                    have.append(ex)
                    added.append(format_network(ex))
        if not added:
            return model, []
        return spec.params.model_validate(
            {**model.model_dump(), "exclude": [*model.exclude, *added]}), added

    def execute(
        self, action: str, params: Mapping[str, Any], note: str | None = None,
        thought: str | None = None,
        explain: Mapping[str, Any] | None = None,
    ) -> Outcome:
        """Run one proposal if the cage allows it.

        `note` is the planner's reason for the step; `thought` is an LLM agent's own reasoning
        for it. Both are written to the audit log and never used to build a command line.
        """
        raw_params = dict(params) if isinstance(params, Mapping) else repr(params)
        note = str(note)[:500] if note else None
        thought = str(thought)[:500] if thought else None
        self._explain = _explanation(explain)

        spec = REGISTRY.get(action) if isinstance(action, str) else None
        credentialed = spec is None and isinstance(action, str) \
            and action in CREDENTIALED_REGISTRY
        if credentialed:
            if self.credential is None:
                return self._deny(str(action), raw_params, "needs the assumed-breach "
                                  "credential; not in this mode", note, thought)
            spec = CREDENTIALED_REGISTRY[action]
        if spec is None:
            return self._deny(str(action), raw_params, "unknown action", note, thought)

        if spec.internal and not self._marker:
            return self._deny(action, raw_params, "not a planner action", note, thought)

        try:
            model = spec.params.model_validate(raw_params)
        except ValidationError as exc:
            errors = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
            return self._deny(action, raw_params, f"invalid parameters: {errors}", note, thought)

        if action == MARKER_ACTION and model.marker != run_marker(self.audit.run_id):
            return self._deny(action, raw_params, "not this run's marker", note, thought)

        blocked = self.policy.blocked()
        if blocked:
            return self._deny(action, raw_params, f"policy: {blocked}", note, thought)

        if getattr(model, "traceroute", False) and not self.policy.traceroute:
            return self._deny(action, raw_params,
                              "policy: traceroute is off in this configuration", note, thought)

        if action == "passive_discovery" and not self.policy.passive:
            return self._deny(action, raw_params,
                              "policy: passive discovery is off in this configuration",
                              note, thought)
        if action == "ipv6_discovery":
            if not self.policy.ipv6:
                return self._deny(action, raw_params,
                                  "policy: IPv6 discovery is off in this configuration",
                                  note, thought)
            if getattr(model, "interface", None) != self.policy.interface:
                return self._deny(action, raw_params,
                                  "policy: IPv6 discovery only on the configured interface",
                                  note, thought)

        try:
            model, added = self._skip_exclusions(spec, model)
            for target in model.scope_targets():
                self.scope.check(target, model.scope_skips())
        except (ScopeError, ValidationError) as exc:
            return self._deny(action, raw_params, f"scope: {exc}", note, thought)

        if action == "udp_scan" and self.policy.fragile_ports \
                and model.target not in self.port_scanned:
            return self._deny(action, raw_params, "no finished port_scan of this host yet: the "
                              "cage must first know that it is not a printer or controller",
                              note, thought)

        capped: dict[str, list[int | str]] = {}
        timing = getattr(model, "timing", None)
        if isinstance(timing, int) and timing > self.policy.max_timing:
            model = model.model_copy(update={"timing": self.policy.max_timing})
            capped["timing"] = [timing, self.policy.max_timing]
        # The pace decides the delay between probes, never the proposal.
        delay = getattr(model, "scan_delay", None)
        if isinstance(delay, int) and delay != self.policy.scan_delay_s:
            model = model.model_copy(update={"scan_delay": self.policy.scan_delay_s})
            capped["scan_delay"] = [delay, self.policy.scan_delay_s]
        most = self.policy.max_top_ports
        if most and hasattr(model, "top_ports"):
            ports = getattr(model, "ports", None)
            if ports and len(ports) > most:
                return self._deny(action, raw_params, f"policy: at pace {self.policy.pace} a "
                                  f"scan covers at most {most} ports", note, thought)
            top = model.top_ports
            if not ports and top and top > most:
                model = model.model_copy(update={"top_ports": most})
                capped["top_ports"] = [top, most]

        if action == MARKER_ACTION and model.kind in LOGIN_MARKER_KINDS \
                and self.credential is None:
            # ldap and smb markers are logon attempts: assumed-breach mode only.
            return self._deny(action, raw_params, f"a {model.kind} marker needs the "
                              "assumed-breach credential", note, thought)
        if action == MARKER_ACTION and model.kind == "ldap":
            problem = self._dc_problem(model.target, model.domain)
            if problem:
                return self._deny(action, raw_params, problem, note, thought)
            argvs = build_ldap_marker(model.target, model.marker, self.credential)
        elif credentialed:
            problem = "an earlier logon was refused: the account is not used again, so it " \
                      "cannot be locked out" if self.logon_refused \
                else self._dc_problem(model.target, model.domain)
            if problem:
                return self._deny(action, raw_params, problem, note, thought)
            argvs = spec.build(model, self.credential)
        else:
            argvs = spec.build(model)
        if action == "port_scan":
            argvs += self._fragile_check(spec, model)
        argvs = [_no_dns(argv) for argv in argvs]
        paced = [self._paced(argv) for argv in argvs]
        if paced != argvs:
            capped["pace"] = [self.policy.pace]   # the pace changed a fixed rate in the command
            argvs = paced
        for argv in argvs:
            if spec.reader:
                break   # reads the sensor's logs; no process is started
            if not argv or argv[0] not in ALLOWED_BINARIES:
                return self._deny(action, raw_params, f"binary not allowed: {argv[:1]}",
                                  note, thought)

        outcome = Outcome(action=action, allowed=True)
        interrupted = False
        try:
            for i, argv in enumerate(argvs):
                if i and spec.pacing_s:
                    self.sleep(spec.pacing_s)
                if spec.reader:
                    res = self._read_sensor(argv, model)
                    outcome.results.append(res)
                    continue
                try:
                    res = self.runner(argv, self._timeout())
                except FileNotFoundError as exc:
                    res = ProcResult(argv, 127, "", str(exc), 0.0)
                outcome.results.append(res)
                if spec.first_answer and res.stdout.strip():
                    break
            if action == "vuln_scan":
                self._match_vulns(model.target, outcome)
        except BaseException:
            # Stopped mid-action (operator stop, Ctrl-C): the part that ran is still audited.
            interrupted = True
            raise
        finally:
            codes = {r.returncode for r in outcome.results}
            if credentialed and codes - LOGGED_ON - NO_CONNECTION:
                self.logon_refused = True
            # Without a logon nothing was read: not a technique the SOC could have seen.
            executed = not credentialed or bool(codes & LOGGED_ON) \
                or any("dn:" in (r.stdout or "") for r in outcome.results)
            self.audit.record(
                self._event(action),
                action=action,
                params=model.model_dump(),
                allowed=True,
                mitre=list(spec.mitre) if executed else [],
                targets=model.scope_targets(),
                **({"planner_note": note} if note else {}),
                **({"thought": thought} if thought else {}),
                **({"explain": self._explain} if self._explain else {}),
                **({"interrupted": True} if interrupted else {}),
                **({"capped": capped} if capped else {}),
                **({"exclude_added": added} if added else {}),
                **self._vulns_record(action, outcome),
                invocations=[
                    {"argv": r.argv, "returncode": r.returncode,
                     "duration_s": round(r.duration_s, 3)}
                    for r in outcome.results
                ],
            )
        if action == "port_scan":
            from pta.planner.subnet_recon import scan_covered
            self.port_scanned |= scan_covered(outcome, model.scope_targets())
        self._guard_fragile(outcome)
        return outcome

    def _paced(self, argv: list[str]) -> list[str]:
        """The pace for actions with a fixed rate in their command line, not in a parameter:
        nmap's -T3 and no delay, ffuf's 50 requests a second, kerbrute's burst of names."""
        pol, slow = self.policy, self.policy.pace in ("slow", "crawl")
        if argv[:1] == ["nmap"]:
            out = [f"-T{pol.max_timing}" if _TIMING.fullmatch(a) and int(a[2]) > pol.max_timing
                   else a for a in argv]
            if pol.scan_delay_s and "--scan-delay" not in out:
                out[1:1] = ["--scan-delay", f"{pol.scan_delay_s}s"]
            return out
        if argv[:1] == ["ffuf"] and slow:
            out = _without(argv, "-rate", "-t") + ["-t", "1"]
            # crawl: the pace's delay between requests; slow: a tenth of normal's 50 a second
            return out + (["-p", str(pol.scan_delay_s)] if pol.scan_delay_s else ["-rate", "5"])
        if argv[:1] == ["kerbrute"] and slow:
            delay_ms = pol.scan_delay_s * 1000 if pol.scan_delay_s else 1000
            return [argv[0], argv[1], "--delay", str(delay_ms), *argv[2:]]
        return argv

    def _fragile_check(self, spec: ActionSpec, model: Any) -> list[list[str]]:
        """A TCP port scan also looks at the fragile ports it would not cover: Modbus (502),
        S7 (102) and EtherNet/IP (44818) are not in nmap's top ports. Without this, a PLC that
        answers on nothing else gets follow-ups. Same targets, timing and delay as the scan."""
        missing = sorted(set(self.policy.fragile_ports) - set(getattr(model, "ports", None) or []))
        if not missing:
            return []
        return spec.build(model.model_copy(update={"ports": missing, "top_ports": None}))

    def _match_vulns(self, target: str, outcome: Outcome) -> None:
        """vuln_scan: each service the scan saw against the local list. Sends nothing."""
        if self.kev is None or not outcome.results:
            return
        from pta.planner import vulns
        from pta.planner.observe import parse_nmap_xml

        for scan in parse_nmap_xml(outcome.results[0].stdout):
            if scan.ip != target:
                continue
            services = [{"port": s.port, "name": s.name, "product": s.product,
                         "version": s.version, "extrainfo": s.extrainfo, "cpe": s.cpe,
                         "guessed": s.guessed} for s in scan.open_ports.values()]
            outcome.vulns = [v.to_dict() for v in vulns.assess_host(scan.ip, services,
                                                                     self.kev)]

    def _vulns_record(self, action: str, outcome: Outcome) -> dict[str, Any]:
        if action != "vuln_scan":
            return {}
        if self.kev is None:
            return {"vulns_skipped": "no CVE list: run ./dolos update-cve"}
        return {"vulns": outcome.vulns}

    def _in_scope(self, ip: str) -> bool:
        try:
            self.scope.check_host(ip)
        except ScopeError:
            return False
        return True

    def _read_sensor(self, argv: list[str], model: Any) -> ProcResult:
        """passive_discovery: read the sensor's dns.log, keep in-scope host names only."""
        start = time.monotonic()
        if self.sensor_dir is None:
            code, out = 1, '{"error": "no sensor configured for this run"}'
        else:
            log = Path(self.sensor_dir) / "dns.log"
            # Devices announce their names rarely (NBT-NS at boot and on refresh): what the
            # sensor heard from an hour before the run on. Older log lines are not read.
            code, out = read_names(log, model.network, self.scope,
                                   self.started - PASSIVE_LOOKBACK_S)
        return ProcResult(argv, code, out, "", time.monotonic() - start)

    def _guard_fragile(self, outcome: Outcome) -> None:
        """A host that showed a printer or industrial-control port gets nothing more."""
        new: dict[str, list[int]] = {}
        for res in outcome.results:
            for ip, ports in self.policy.fragile_in(res.stdout or "").items():
                if ip not in self.fragile and self._in_scope(ip):
                    new[ip] = sorted(set(new.get(ip, []) + ports))
        if not new:
            return
        self.fragile.update(new)
        self.exclude_hosts(sorted(new))
        outcome.fragile_hosts = sorted(new)
        for ip, ports in sorted(new.items()):
            self.audit.record("fragile_host", ip=ip, ports=ports,
                              kinds=[self.policy.fragile_ports[p] for p in ports],
                              reason="fragile device: excluded for the rest of the run")
