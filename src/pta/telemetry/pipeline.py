"""Read every sensor log of a lab run and write ASIM rows, one JSON Lines file per table."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from pta.telemetry import nginx, samba, sshd, zeek

Parser = Callable[[Iterable[str]], Iterator[dict[str, Any]]]


@dataclass(frozen=True)
class Source:
    name: str
    path: str      # relative to the lab log directory
    table: str
    parse: Parser


# The bundled lab (lab/docker-compose.yml). Host names match the containers.
LAB_SOURCES: tuple[Source, ...] = (
    Source("zeek-conn", "zeek/conn.log", "ASimNetworkSessionLogs", zeek.conn),
    Source("zeek-http", "zeek/http.log", "ASimWebSessionLogs", zeek.http),
    Source("zeek-dns", "zeek/dns.log", "ASimDnsActivityLogs", zeek.dns),
    Source("zeek-ldap", "zeek/ldap_search.log", "ASimNetworkSessionLogs", zeek.ldap_search),
    Source("zeek-kerberos", "zeek/kerberos.log", "ASimAuthenticationEventLogs", zeek.kerberos),
    Source("zeek-smtp", "zeek/smtp.log", "ASimNetworkSessionLogs", zeek.smtp),
    Source("zeek-snmp", "zeek/snmp.log", "ASimNetworkSessionLogs", zeek.snmp),
    Source("zeek-rpc", "zeek/rpc.log", "ASimNetworkSessionLogs", zeek.rpc),
    Source("zeek-dce-rpc", "zeek/dce_rpc.log", "ASimNetworkSessionLogs", zeek.dce_rpc),
    Source("nginx", "web/access.json", "ASimWebSessionLogs", partial(nginx.access, host="web")),
    Source("sshd", "ssh/auth.log", "*", partial(sshd.parse, host="ssh")),
    Source("samba", "smb/smbd.log", "ASimAuthenticationEventLogs",
           partial(samba.auth, host="smb")),
    Source("samba-dc", "dc/samba.log", "ASimAuthenticationEventLogs",
           partial(samba.auth, host="dc", app="samba")),
)

# Your own network (deploy/docker-compose.yml): only Dolos's own Zeek sensor. The servers'
# logs (web, SSH, SMB) live on the servers, in your SIEM; rules that need them report
# "no telemetry" instead of a blind spot.
FIELD_SOURCES: tuple[Source, ...] = (
    Source("zeek-conn", "zeek/conn.log", "ASimNetworkSessionLogs", zeek.conn),
    Source("zeek-http", "zeek/http.log", "ASimWebSessionLogs", zeek.http),
    Source("zeek-dns", "zeek/dns.log", "ASimDnsActivityLogs", zeek.dns),
    Source("zeek-ldap", "zeek/ldap_search.log", "ASimNetworkSessionLogs", zeek.ldap_search),
    Source("zeek-kerberos", "zeek/kerberos.log", "ASimAuthenticationEventLogs", zeek.kerberos),
    Source("zeek-smtp", "zeek/smtp.log", "ASimNetworkSessionLogs", zeek.smtp),
    Source("zeek-snmp", "zeek/snmp.log", "ASimNetworkSessionLogs", zeek.snmp),
    Source("zeek-rpc", "zeek/rpc.log", "ASimNetworkSessionLogs", zeek.rpc),
    Source("zeek-dce-rpc", "zeek/dce_rpc.log", "ASimNetworkSessionLogs", zeek.dce_rpc),
)

SOURCE_SETS: dict[str, tuple[Source, ...]] = {"lab": LAB_SOURCES, "field": FIELD_SOURCES}


def _table_of(row: dict[str, Any], source: Source) -> str:
    """sshd writes to two tables; every other source to exactly one."""
    if source.table != "*":
        return source.table
    if row["EventType"] == "Logon":
        return "ASimAuthenticationEventLogs"
    return "ASimNetworkSessionLogs"


@dataclass
class Result:
    tables: dict[str, list[dict[str, Any]]]
    counts: dict[str, int]       # rows per source
    missing: list[str]           # sources whose log file does not exist


def normalize(
    log_dir: str | Path, sources: Iterable[Source] = LAB_SOURCES, since: str | None = None,
    until: str | None = None,
) -> Result:
    """Normalize every source's log. `since` (ISO 8601 UTC, like TimeGenerated) drops older
    rows: a sensor that runs for days keeps one growing log, and a report covers one run.
    `until` drops rows from that moment on: the log marker's, sent after the last step, so it
    never makes a rule fire or counts as a step's traffic."""
    log_dir = Path(log_dir)
    tables: dict[str, list[dict[str, Any]]] = {}
    counts: dict[str, int] = {}
    missing: list[str] = []
    for source in sources:
        path = log_dir / source.path
        if not path.is_file():
            missing.append(source.name)
            continue
        with path.open(encoding="utf-8", errors="replace") as fh:
            rows = [r for r in source.parse(fh)
                    if (since is None or r["TimeGenerated"] >= since)
                    and (until is None or r["TimeGenerated"] < until)]
        counts[source.name] = len(rows)
        for row in rows:
            tables.setdefault(_table_of(row, source), []).append(row)
    for rows in tables.values():
        rows.sort(key=lambda r: r["TimeGenerated"])
    return Result(tables, counts, missing)


def write_jsonl(result: Result, out_dir: str | Path) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for table, rows in sorted(result.tables.items()):
        path = out_dir / f"{table}.jsonl"
        with path.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        written.append(path)
    return written
