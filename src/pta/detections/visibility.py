"""Visibility, apart from detection: did any log source record a step of the run at all?

Seeing something and alerting on it are two different things. Here visibility is measured,
not estimated: for each step the cage ran, the telemetry is searched for rows from Dolos's
own address to that step's targets while the step ran. A step nobody recorded needs a log
source; a step that was recorded but raised no alert needs a rule. The two call for
different work, so the report keeps them apart.

Reads the run's audit log and the loaded ASIM tables. Sends nothing anywhere.
"""

from __future__ import annotations

import ipaddress
import json
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pta.telemetry.kusto import Kusto, KustoError

TABLES = ("ASimNetworkSessionLogs", "ASimWebSessionLogs", "ASimDnsActivityLogs",
          "ASimAuthenticationEventLogs")
# Zeek stamps a connection with its start, so the step's own span is enough; a little slack
# for the clocks of the sensor and the Dolos host.
BEFORE = timedelta(seconds=2)
AFTER = timedelta(seconds=5)
# Passive listening sends nothing: there is nothing to record. A TLS handshake is recorded
# (conn, ssl) but no rule can tell it from any client's: visible, never detectable.
SENDS_NOTHING = {"passive_discovery"}


# Steps that overlap in time can be credited with each other's traffic to the same target;
# the planner runs one step at a time, so that is rare and only ever errs towards "visible".


@dataclass
class StepVisibility:
    n: int
    action: str
    techniques: list[str]
    targets: list[str]
    seen_by: list[str] = field(default_factory=list)   # e.g. "Zeek conn", "Samba"
    sends_nothing: bool = False
    rows: int = 0                     # log rows recorded for the step
    first_s: float | None = None      # first row's time minus the step's start
    interval_s: float | None = None   # average time between its rows: the step's pace

    @property
    def visible(self) -> bool:
        return bool(self.seen_by)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def run_steps(audit_path: str | Path, run_id: str) -> tuple[list[str], list[dict[str, Any]]]:
    """The run's source addresses and its allowed action steps, with their time span.

    An action record is written when the step ends; its start is that time minus the
    duration of its invocations."""
    records = [json.loads(line) for line in Path(audit_path).read_text(encoding="utf-8")
               .splitlines() if line.strip()]
    mine = [r for r in records if r.get("run_id") == run_id]
    sources = next((list(r.get("source_ips") or []) for r in mine
                    if r.get("event") == "run_start"), [])
    steps, n = [], 0
    for r in mine:
        if r.get("event") != "action":
            continue
        n += 1      # a refused step sent nothing, but keeps its number as everywhere else
        if not r.get("allowed"):
            continue
        end = _parse(r["ts"])
        took = sum(float(i.get("duration_s") or 0) for i in r.get("invocations") or [])
        steps.append({"n": n, "action": r.get("action"),
                      "techniques": list(r.get("mitre") or []),
                      "targets": list(r.get("targets") or []),
                      "begin": end - timedelta(seconds=took),
                      "start": end - timedelta(seconds=took) - BEFORE, "end": end + AFTER})
    return sources, steps


def _kql_time(t: datetime) -> str:
    return f"datetime({t.strftime('%Y-%m-%dT%H:%M:%S.%fZ')})"


def _target_rows(steps: list[dict[str, Any]]) -> list[str]:
    """datatable rows: one per step and target. A network target matches any address in it."""
    rows = []
    for s in steps:
        for target in s["targets"] or [""]:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            is_host = net.num_addresses == 1
            host, rng = (str(net.network_address), "") if is_host else ("", str(net))
            rows.append(f"{s['n']}, {_kql_time(s['start'])}, {_kql_time(s['end'])}, "
                        f"'{host}', '{rng}'")
    return rows


def query(sources: list[str], steps: list[dict[str, Any]]) -> str | None:
    """One KQL query over every table: which source products saw each step."""
    rows = _target_rows(steps)
    if not rows or not sources:
        return None
    lo = min(s["start"] for s in steps)
    hi = max(s["end"] for s in steps)
    srcs = ", ".join(f"'{ip}'" for ip in sources if ipaddress.ip_address(ip))
    return (
        "let Steps = datatable(N:int, StepStart:datetime, StepEnd:datetime, Host:string, "
        f"Range:string) [{', '.join(rows)}];\n"
        f"union isfuzzy=true withsource=Table {', '.join(TABLES)}\n"
        f"| where TimeGenerated between ({_kql_time(lo)} .. {_kql_time(hi)})\n"
        f"| where SrcIpAddr in ({srcs})\n"
        "| extend Kind = tostring(column_ifexists('EventOriginalType', ''))\n"
        "| extend Log = case(isnotempty(Kind), Kind, Table == 'ASimDnsActivityLogs', 'dns',\n"
        "    Table == 'ASimWebSessionLogs', 'http', Table == 'ASimNetworkSessionLogs', 'conn',"
        " 'kerberos')\n"
        "| extend Seen = iff(EventProduct == 'Zeek', strcat('Zeek ', Log), EventProduct)\n"
        "| extend Dst = iff(Table == 'ASimAuthenticationEventLogs',"
        " tostring(column_ifexists('TargetIpAddr', '')),"
        " tostring(column_ifexists('DstIpAddr', '')))\n"
        "| extend K = 1 | join kind=inner (Steps | extend K = 1) on K\n"
        "| where TimeGenerated between (StepStart .. StepEnd)\n"
        "| where Dst == Host or (isnotempty(Range) and ipv4_is_in_range(Dst, Range))"
        "\n| summarize SeenBy = make_set(Seen, 20), Rows = count(), First = min(TimeGenerated),"
        " Last = max(TimeGenerated) by N")


def _log_name(table: str, row: dict[str, Any]) -> str:
    """The source that wrote a row, as `query` names it: "Zeek conn", "Samba"."""
    product = str(row.get("EventProduct") or "")
    if product != "Zeek":
        return product
    return "Zeek " + (str(row.get("EventOriginalType") or "") or {
        "ASimDnsActivityLogs": "dns", "ASimWebSessionLogs": "http",
        "ASimNetworkSessionLogs": "conn"}.get(table, "kerberos"))


def match(tables: dict[str, list[dict[str, Any]]], sources: list[str],
          steps: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """What `query` returns, straight from the normalized rows: per step which sources saw it,
    how many rows, the first and the last. Needs no database."""
    own = set(sources)
    rows: list[tuple[datetime, str, str]] = []
    for table in TABLES:
        for row in tables.get(table, []):
            when = _when(row.get("TimeGenerated"))
            if when and row.get("SrcIpAddr") in own:
                # A logon row names its target TargetIpAddr, the other tables DstIpAddr.
                dst = str(row.get("DstIpAddr") or row.get("TargetIpAddr") or "")
                rows.append((when, dst, _log_name(table, row)))
    rows.sort(key=lambda r: r[0])
    times = [r[0] for r in rows]
    out: dict[int, dict[str, Any]] = {}
    for s in steps:
        hosts, ranges = set(), []
        for target in s["targets"]:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            if net.num_addresses == 1:
                hosts.add(str(net.network_address))
            else:
                ranges.append(net)
        hits = [(when, log) for when, dst, log in
                rows[bisect_left(times, s["start"]):bisect_right(times, s["end"])]
                if dst in hosts or any(_inside(dst, net) for net in ranges)]
        if hits:
            out[s["n"]] = {"SeenBy": sorted({log for _, log in hits}), "Rows": len(hits),
                           "First": hits[0][0], "Last": hits[-1][0]}
    return out


def _inside(ip: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def step_visibility(logs: Kusto | dict[str, list[dict[str, Any]]], audit_path: str | Path,
                    run_id: str) -> list[StepVisibility]:
    """Per step what recorded it. `logs` is the sensor's normalized rows per table (a run's own
    report), or a Kusto engine that holds them (`pta evaluate`)."""
    sources, steps = run_steps(audit_path, run_id)
    seen: dict[int, dict[str, Any]] = {}
    # Passive listening sends nothing: other steps' traffic in its time span is not its own.
    sent = [s for s in steps if s["action"] not in SENDS_NOTHING]
    if isinstance(logs, dict):
        seen = match(logs, sources, sent)
    elif text := query(sources, sent):
        try:
            for row in logs.query(text):
                seen[int(row["N"])] = row
        except KustoError:
            seen = {}
    out = []
    for s in steps:
        row = seen.get(s["n"]) or {}
        rows = int(row.get("Rows") or 0)
        first = _when(row.get("First"))
        last = _when(row.get("Last"))
        out.append(StepVisibility(
            n=s["n"], action=str(s["action"]), techniques=s["techniques"],
            targets=s["targets"], seen_by=sorted(str(x) for x in row.get("SeenBy") or []),
            sends_nothing=s["action"] in SENDS_NOTHING, rows=rows,
            first_s=round((first - s["begin"]).total_seconds(), 1) if first else None,
            interval_s=round((last - first).total_seconds() / (rows - 1), 2)
            if first and last and rows > 1 else None))
    return out


def _when(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str) and value:
        # Kusto gives 7 fractional digits; Python reads at most 6.
        value = re.sub(r"(\.\d{6})\d+", r"\1", value)
        try:
            t = _parse(value)
        except ValueError:
            return None
        return t if t.tzinfo else t.replace(tzinfo=UTC)
    return None


__all__ = ["StepVisibility", "query", "run_steps", "step_visibility"]
