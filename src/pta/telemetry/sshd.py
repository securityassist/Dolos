"""OpenSSH sshd syslog lines (auth.log) to ASIM.

Every TCP connection sshd accepted becomes one NetworkSession record (EventType
EndpointNetworkSession: the host's own view), with how it ended. Each logon attempt becomes an
Authentication record. Lines of one connection are tied together by the sshd process id,
because some of them (kex_exchange_identification, error:) do not repeat the client address.

Accepted line formats:
  Dec 16 19:03:20 ssh auth.info sshd[61]: ...                       (busybox syslogd, the lab)
  Dec 16 19:03:20 ssh sshd[61]: ...                                 (classic rsyslog)
  2026-12-16T19:03:20.123456+01:00 ssh sshd[61]: ...                (rsyslog RFC 3339, Ubuntu)
  ... sshd-session[61]: ...                                         (OpenSSH 9.8+)
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

from pta.telemetry.asim import ip_version, record

VENDOR, PRODUCT = "OpenBSD", "OpenSSH"  # the ASIM designators for OpenSSH

_PREFIX = re.compile(
    r"^(?:(?P<iso>\d{4}-\d\d-\d\dT\S+)|(?P<bsd>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d))"
    r" (?P<host>\S+) (?:[a-z0-9]+\.[a-z]+ )?sshd(?:-session)?\[(?P<pid>\d+)\]: (?P<msg>.*)$"
)
_IP = r"(?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
_CONNECT = re.compile(rf"^Connection from {_IP} on (?P<dip>[0-9a-fA-F.:]+) port (?P<dport>\d+)")
_WHO = r"(?:authenticating user \S+ |invalid user \S+ |user \S+ )?"  # optional user prefix
_ENDS = [  # (pattern, outcome); the first one that matches ends the connection
    (re.compile(rf"^Connection closed by {_WHO}{_IP}"), "closed by client"),
    (re.compile(rf"^Connection reset by {_WHO}{_IP}"), "reset by client"),
    (re.compile(rf"^Disconnected from {_WHO}{_IP}"), "disconnected"),
    (re.compile(rf"^Received disconnect from {_IP}"), "client disconnect"),
    (re.compile(rf"^Unable to negotiate with {_IP}: (?P<why>.*?)(?: \[preauth\])?$"),
     "negotiation failed"),
    (re.compile(rf"^banner exchange: Connection from {_IP}: (?P<why>.*)$"),
     "banner exchange failed"),
    (re.compile(r"^Timeout before authentication for " + _IP), "login timeout"),
]
_KEX = re.compile(r"^kex_exchange_identification: (?P<why>.*)$")
_ACCEPTED = re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP}")
_FAILED = re.compile(
    rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from {_IP}")
_INVALID = re.compile(rf"^Invalid user (?P<user>\S*) from {_IP}")

_METHOD = {
    "password": "Username & Password",
    "keyboard-interactive/pam": "Username & Password",
    "publickey": "PKI",
}
# Outcomes that mean the client never completed an SSH handshake: a scanner, a fingerprinting
# probe, or a client that only wanted the banner.
_PROTOCOL_FAILURES = {"negotiation failed", "banner exchange failed", "kex failed"}


@dataclass
class _Conn:
    start: datetime
    src: str
    sport: int
    dst: str
    dport: int
    outcome: str = ""
    detail: str = ""
    authenticated: bool = False
    end: datetime | None = None
    notes: list[str] = field(default_factory=list)
    # An "Invalid user" line waiting to see whether a "Failed ... invalid user" line follows.
    pending_invalid: tuple[datetime, re.Match[str]] | None = None


def _timestamp(m: re.Match[str], year: int, tz: tzinfo) -> datetime:
    if m["iso"]:
        return datetime.fromisoformat(m["iso"])
    dt = datetime.strptime(f"{year} {m['bsd']}", "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
    # Classic syslog has no year. A date in the future means the line is from last year.
    if dt > datetime.now(UTC) + timedelta(days=1):
        dt = dt.replace(year=year - 1)
    return dt


def parse(
    lines: Iterable[str], *, host: str, year: int | None = None, tz: tzinfo = UTC,
) -> Iterator[dict[str, Any]]:
    year = year or datetime.now(UTC).year
    open_conns: dict[str, _Conn] = {}

    def session(c: _Conn) -> dict[str, Any]:
        failed = c.outcome in _PROTOCOL_FAILURES and not c.authenticated
        return record(
            start=c.start,
            end=c.end,
            event_type="EndpointNetworkSession",
            EventSubType="End",
            result="Failure" if failed else "Success",
            EventResultDetails="Terminated" if failed else None,
            EventOriginalResultDetails="; ".join(x for x in (c.outcome, c.detail) if x) or None,
            vendor=VENDOR,
            product=PRODUCT,
            dvc=host,
            dvc_ip=c.dst,
            SrcIpAddr=c.src,
            SrcPortNumber=c.sport,
            DstIpAddr=c.dst,
            DstPortNumber=c.dport,
            NetworkProtocol="TCP",
            NetworkProtocolVersion=ip_version(c.src),
            NetworkDirection="Inbound",
            NetworkApplicationProtocol="SSH",
            NetworkDuration=int((c.end - c.start).total_seconds() * 1000) if c.end else None,
            AdditionalFields={"authenticated": c.authenticated, "messages": c.notes} if c.notes
            else {"authenticated": c.authenticated},
        )

    def logon(ts: datetime, m: re.Match[str], ok: bool, why: str | None, dst: str | None):
        return record(
            start=ts,
            event_type="Logon",
            EventSubType="Remote",
            result="Success" if ok else "Failure",
            EventResultDetails=why,
            vendor=VENDOR,
            product=PRODUCT,
            dvc=host,
            dvc_ip=dst,
            LogonProtocol="SSH",
            LogonMethod=_METHOD.get(m.groupdict().get("method") or "", "Other")
            if m.groupdict().get("method") else None,
            SrcIpAddr=m["ip"],
            SrcPortNumber=int(m["port"]),
            TargetIpAddr=dst,
            TargetHostname=host,
            TargetUsername=m["user"] or None,
            TargetUsernameType="Simple",
            TargetAppName="sshd",
        )

    def finish(c: _Conn) -> Iterator[dict[str, Any]]:
        if c.pending_invalid:
            yield logon(*c.pending_invalid, False, "No such user", c.dst)
        yield session(c)

    for raw in lines:
        m = _PREFIX.match(raw.rstrip("\n"))
        if not m:
            continue
        ts, pid, msg = _timestamp(m, year, tz), m["pid"], m["msg"]
        conn = open_conns.get(pid)

        if c := _CONNECT.match(msg):
            open_conns[pid] = _Conn(ts, c["ip"], int(c["port"]), c["dip"], int(c["dport"]))
            continue
        if conn is None:
            continue
        dst = conn.dst

        if k := _KEX.match(msg):
            conn.outcome, conn.detail = "kex failed", k["why"]
            continue
        if msg.startswith("error: "):
            conn.notes.append(msg.removeprefix("error: "))
            continue
        if a := _ACCEPTED.match(msg):
            conn.authenticated = True
            yield logon(ts, a, True, None, dst)
            continue
        if f := _FAILED.match(msg):
            conn.pending_invalid = None  # this line is the record for that attempt
            why = "No such user" if f["invalid"] else (
                "Incorrect key" if f["method"] == "publickey" else "Incorrect password")
            yield logon(ts, f, False, why, dst)
            continue
        if i := _INVALID.match(msg):
            # Followed by "Failed ... for invalid user" when a credential is tried; then that
            # line is the one record. If none follows, this line is still a logon attempt.
            conn.pending_invalid = (ts, i)
            continue

        for pattern, outcome in _ENDS:
            if e := pattern.match(msg):
                # A "Connection closed" right after a kex failure keeps the kex outcome.
                if not (conn.outcome == "kex failed" and outcome == "closed by client"):
                    conn.outcome = outcome
                    conn.detail = e.groupdict().get("why") or conn.detail
                conn.end = ts
                yield from finish(open_conns.pop(pid))
                break

    # Connections still open at the end of the log (sshd still running): report what we have.
    for conn in open_conns.values():
        yield from finish(conn)
