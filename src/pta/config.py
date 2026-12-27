"""Run configuration.

There is intentionally no field for tools, flags or scripts: configuration can say *where*
the simulator may look, never *what* it may do. Unknown keys are rejected, so a config that
tries to add e.g. `allowed_tools:` fails loudly instead of being silently ignored.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pta.cage.actions import _DOMAIN
from pta.cage.policy import MAX_RUN_S, PACES, WEEKDAYS, Policy, Window
from pta.cage.scope import Scope, ScopeError, parse_exclusion

Weekday = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
# The longest an authorization may run before someone has to confirm it again.
MAX_AUTHORIZATION_DAYS = 366


class Authorization(BaseModel):
    """Who confirmed that Dolos may scan the scope, for which period, and under which
    engagement or change. Written to the audit log of every run. In production, `reference`
    and `valid_until` are required, and the cage only acts from `date` to `valid_until`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    by: str = Field(min_length=2, max_length=200)
    date: dt.date
    reference: str = Field(default="", max_length=100)   # engagement letter, change ticket
    valid_until: dt.date | None = None
    note: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _period(self) -> Authorization:
        if self.valid_until is not None:
            if self.valid_until < self.date:
                raise ValueError("authorization valid_until is before its date")
            if (self.valid_until - self.date).days > MAX_AUTHORIZATION_DAYS:
                raise ValueError(f"an authorization may run at most {MAX_AUTHORIZATION_DAYS} "
                                 "days; renew it instead")
        return self


class ScanWindow(BaseModel):
    """When a run may act, in local time: e.g. weekdays 19:00 to 07:00. An end before the
    start crosses midnight; end "24:00" is midnight."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    days: list[Weekday] = Field(min_length=1, max_length=7)
    start: str = Field(pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
    end: str = Field(pattern=r"^(([01][0-9]|2[0-3]):[0-5][0-9]|24:00)$")
    timezone: str = "Europe/Amsterdam"

    @field_validator("timezone")
    @classmethod
    def _known_zone(cls, v: str) -> str:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"unknown time zone {v!r}") from exc
        return v

    @model_validator(mode="after")
    def _not_empty(self) -> ScanWindow:
        if self.start == self.end:
            raise ValueError("scan window start and end are equal; use 00:00 to 24:00 for "
                             "the whole day")
        return self

    def build(self) -> Window:
        from zoneinfo import ZoneInfo

        def hhmm(text: str) -> dt.time:
            hours, minutes = map(int, text.split(":"))
            return dt.time(hours, minutes)

        days = tuple(d for d in WEEKDAYS if d in self.days)
        return Window(days, hhmm(self.start), None if self.end == "24:00" else hhmm(self.end),
                      ZoneInfo(self.timezone))


class LlmSettings(BaseModel):
    """The local model that drives the run when `planner: llm`. Its endpoint comes from
    PTA_OLLAMA_URL and must be local (this host, a private address or a container name)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model: str = Field(default="qwen3.5:4b", pattern=r"^[A-Za-z0-9._:/-]{1,100}$")

    @field_validator("model")
    @classmethod
    def _local_only(cls, v: str) -> str:
        # Ollama serves these from its own cloud: scan results would leave the network.
        if v.lower().endswith("cloud"):
            raise ValueError(f"{v} runs in Ollama's cloud; Dolos only uses local models")
        return v

    max_steps: int = Field(default=30, ge=1, le=80)      # steps the model may take, sweep included
    # A big network needs more steps: beyond the first 30 live hosts, the budget grows by this
    # many steps per 10 hosts found, up to step_cap. 0 keeps it at max_steps.
    extra_steps_per_10_hosts: int = Field(default=2, ge=0, le=10)
    step_cap: int = Field(default=120, ge=1, le=400)
    max_invalid: int = Field(default=3, ge=1, le=10)     # unusable answers in a row -> fallback
    timeout_s: int = Field(default=1200, ge=10, le=3600)  # per answer; CPUs are slow
    # Context window in tokens. The prompt grows with the hosts found; 16384 fits a /24 lab
    # run. Larger costs memory (about 1 GB more per doubling on a 4B model).
    num_ctx: int = Field(default=16384, ge=4096, le=131072)

    @model_validator(mode="after")
    def _cap_fits(self) -> LlmSettings:
        if self.step_cap < self.max_steps:
            raise ValueError(f"step_cap {self.step_cap} is lower than max_steps {self.max_steps}")
        return self


class Segments(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    # Trace the route to the hosts a ping sweep finds. Routers on the way answer, which shows
    # the segments between Dolos and the hosts. Off unless the engagement agrees to it.
    traceroute: bool = False
    # Listen for the host names in-scope devices announce over mDNS, LLMNR and NBT-NS
    # (passive_discovery). Sends nothing and keeps no user names.
    passive: bool = True
    # One ICMPv6 echo to all nodes on the link, to list the IPv6 addresses that answer. They
    # are never scanned, but excluded hosts may answer too: off unless the engagement agrees.
    ipv6: bool = False
    interface: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,15}$")

    @model_validator(mode="after")
    def _ipv6_needs_interface(self) -> Segments:
        if self.ipv6 and not self.interface:
            raise ValueError("segments.ipv6 needs segments.interface (the link to ask on)")
        return self


class DomainControllerSettings(BaseModel):
    """One server the assumed-breach account may log on to."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str       # the name in its certificate, e.g. dc01.corp.example
    ip: str         # its address, inside the scope

    @field_validator("host")
    @classmethod
    def _host_valid(cls, v: str) -> str:
        if not _DOMAIN.fullmatch(v):
            raise ValueError("host must be a lowercase, fully qualified name such as "
                             "dc01.corp.example")
        return v

    @field_validator("ip")
    @classmethod
    def _ip_valid(cls, v: str) -> str:
        return str(ipaddress.IPv4Address(v))


class AssumedBreach(BaseModel):
    """Opt-in: authenticated, read-only Active Directory reconnaissance with one ordinary
    account the operator supplies. This is the single exception to "Dolos never uses
    credentials": it logs on, to test the detections that only fire on a logged-on read.

    Dolos never guesses, sprays or harvests a password. `password_file` is a path to a file
    holding only the account's password; the cage hands it to ldapsearch with -y, so the
    password never reaches a command line or the audit log. The bind identity is logged.

    The password only goes to the `domain_controllers` listed here, never to a host a run
    found, and only over TLS with a certificate that `ca_file` vouches for.

    In production and test the engagement must explicitly permit this: `acknowledged: true`
    confirms that logged-on reads with this account are in scope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bind: str = Field(min_length=3, max_length=256)        # UPN (user@domain) or an LDAP DN
    password_file: str = Field(min_length=1, max_length=4096)
    domain: str                                            # the AD domain, e.g. corp.example
    domain_controllers: list[DomainControllerSettings] = Field(min_length=1, max_length=4)
    ca_file: str = Field(min_length=1, max_length=4096)    # PEM: the CA of their certificates
    acknowledged: bool = False

    @field_validator("domain")
    @classmethod
    def _domain_valid(cls, v: str) -> str:
        if not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v

    def build(self) -> object:
        from pta.cage.credentialed import Credential, DomainController

        return Credential(bind_dn=self.bind, password_file=self.password_file,
                          ca_file=self.ca_file, domain=self.domain,
                          dcs=tuple(DomainController(d.host, d.ip)
                                    for d in self.domain_controllers))


class RunConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    # production (the default): authorization with reference and end date, a scan window and
    # nmap timing no higher than -T3 are required. test: a test network; the same
    # authorization, but no scan window (runs may act at any hour) and timing up to -T4.
    # lab: for the practice lab and tests.
    environment: Literal["production", "test", "lab"] = "production"
    scope: list[str] = Field(min_length=1)
    # Addresses or CIDRs inside the scope that must never be touched.
    exclude: list[str] = Field(default_factory=list, max_length=64)
    # After the nmap phase: wait for `dolos approve` before the follow-up steps (True), or go
    # straight on (False).
    approve_followups: bool = True
    authorization: Authorization | None = None
    # Who drives the run: the local LLM agent (Ollama). "scripted" (no AI) is test
    # infrastructure, for the practice lab's fixed scenarios, CI and the scorecard.
    planner: Literal["scripted", "llm"] = "llm"
    llm: LlmSettings = Field(default_factory=LlmSettings)
    seed: int | None = None
    # How fast the run moves: fast, normal, slow, or crawl (low and slow, hours). The cage
    # enforces the nmap timing, the delay between probes and the ports per scan that go with
    # it.
    pace: Literal["fast", "normal", "slow", "crawl"] = "normal"
    # Hard stop for a run, at any pace up to 12 hours. The scan window still holds.
    max_duration_s: int = Field(default=600, ge=10, le=MAX_RUN_S)
    # How long a run waits for `dolos approve` after the scan results. The wait does not
    # count as max_duration_s; the scan window and the authorization still hold.
    approval_wait_s: int = Field(default=8 * 3600, ge=60, le=7 * 86400)
    window: ScanWindow | None = None
    # Days to keep run output (audit log, results, reports, sensor logs): `dolos purge`.
    # They hold host names and account names, which can be personal data.
    retention_days: int = Field(default=90, ge=1, le=3650)
    segments: Segments = Field(default_factory=Segments)
    # List possible attack paths in the report: analysis of the findings, nothing is tested.
    # false leaves them out of the report, the results and the audit log.
    attack_paths: bool = True
    # At the end of a run that ended on its own, send one harmless, unique string (the log
    # marker) to at most 5 web servers and 2 DNS servers it found, so the SOC can search its
    # SIEM for it and see which logs arrive. false sends nothing.
    log_marker: bool = True
    audit_path: str = "out/audit.jsonl"
    # After a run: `sensor` reads what Dolos's own sensor recorded and writes the report, `none`
    # writes no report. `kusto` is the old name of `sensor` and still works. A sink that sends
    # telemetry to your own Sentinel is planned, not built, so `sentinel` is refused.
    sink: Literal["none", "sensor", "kusto"] = "sensor"
    # Opt-in assumed-breach mode: authenticated, read-only AD reconnaissance with one supplied
    # account. None (the default) keeps Dolos credential-free; the default actions are unchanged.
    assumed_breach: AssumedBreach | None = None

    @field_validator("sink", mode="before")
    @classmethod
    def _sink_built(cls, v: object) -> object:
        if v == "sentinel":
            raise ValueError("sink: sentinel is planned, not built yet; use sensor or none. "
                             "Dolos sends nothing to Sentinel.")
        return v

    @field_validator("scope")
    @classmethod
    def _scope_valid(cls, v: list[str]) -> list[str]:
        Scope(v)  # raises ScopeError (a ValueError) on anything outside the boundary
        return v

    @field_validator("exclude")
    @classmethod
    def _exclude_valid(cls, v: list[str]) -> list[str]:
        for item in v:
            parse_exclusion(item)
        return v

    @model_validator(mode="after")
    def _scope_not_fully_excluded(self) -> RunConfig:
        scope = self.build_scope()
        for net in scope.networks:
            if any(net.subnet_of(ex) for ex in scope.excluded):
                raise ValueError(f"scope {net} is entirely excluded")
        return self

    @model_validator(mode="after")
    def _domain_controllers_in_scope(self) -> RunConfig:
        scope = self.build_scope()
        for dc in self.assumed_breach.domain_controllers if self.assumed_breach else []:
            try:
                scope.check_host(dc.ip)
            except ScopeError as exc:
                raise ValueError(f"assumed_breach domain controller {dc.host}: {exc}") from exc
        return self

    @model_validator(mode="after")
    def _production_rules(self) -> RunConfig:
        if self.environment == "lab":
            return self
        problems = []
        auth = self.authorization
        if auth is None:
            problems.append("an authorization (by, date, reference, valid_until)")
        else:
            if not auth.reference.strip():
                problems.append("authorization.reference (engagement letter or change ticket)")
            if auth.valid_until is None:
                problems.append("authorization.valid_until")
        if self.environment == "production" and self.window is None:
            problems.append("a scan window (window: days, start, end, timezone)")
        if self.assumed_breach is not None and not self.assumed_breach.acknowledged:
            problems.append("assumed_breach.acknowledged: true (the engagement must explicitly "
                            "permit logged-on reads with the supplied account)")
        if problems:
            raise ValueError(f"environment {self.environment} needs " + "; ".join(problems)
                             + " (or set environment: lab for the practice lab)")
        return self

    def build_scope(self) -> Scope:
        return Scope(self.scope, self.exclude)

    def build_credential(self) -> object | None:
        """The assumed-breach account, or None (the default, credential-free mode)."""
        return self.assumed_breach.build() if self.assumed_breach else None

    def build_policy(self) -> Policy:
        pace = PACES[self.pace]
        paced = {"pace": self.pace, "scan_delay_s": pace.scan_delay_s,
                 "max_top_ports": pace.max_top_ports,
                 "action_timeout_s": pace.action_timeout_s}
        if self.environment == "lab":
            return Policy(environment="lab", max_timing=min(4, pace.max_timing), **paced,
                          window=self.window.build() if self.window else None,
                          traceroute=self.segments.traceroute,
                          passive=self.segments.passive, ipv6=self.segments.ipv6,
                          interface=self.segments.interface)
        auth = self.authorization
        # test: the lab's timing ceiling, but the authorization period still holds, and a
        # window if one was written by hand.
        ceiling = 4 if self.environment == "test" else 3
        return Policy(environment=self.environment, max_timing=min(ceiling, pace.max_timing),
                      **paced,
                      valid_from=auth.date if auth else None,
                      valid_until=auth.valid_until if auth else None,
                      window=self.window.build() if self.window else None,
                      traceroute=self.segments.traceroute,
                      passive=self.segments.passive, ipv6=self.segments.ipv6,
                      interface=self.segments.interface)


def load_config(path: str | Path) -> RunConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return RunConfig.model_validate(data)
