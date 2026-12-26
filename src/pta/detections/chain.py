"""The detection chain per step: when it was logged, ingested and alerted on.

Detection is the last link. Before it, a step has to reach a log (the sensor or endpoint
stamps it) and the SIEM has to ingest that log; only then can a rule run on it. Measuring each
link shows where time goes: a rule can be right and still late because ingestion lags.

The numbers come from the SIEM export of `pta siem-query`: per table and minute, the first
event time and the first ingestion time of rows that name the Dolos host, and per alert the
time it was created. Nothing is sent anywhere; no threshold or verdict on time is invented.
"""

from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any

# Telemetry rows in the export carry this kind; alert rows have "alert" or no kind at all.
TELEMETRY = "telemetry"
# A step's own traffic: from its start until shortly after it ended (sensors stamp late
# connections when they close).
LOGGED_SLACK = timedelta(minutes=5)

COLUMNS = {
    "source": ("Table", "index", "data_stream.dataset"),
    "generated": ("FirstGeneratedUtc", "first_time"),
    "ingested": ("FirstIngestedUtc", "first_index"),
    "max_delay": ("MaxIngestDelaySec", "max_delay"),
    "rows": ("Rows", "count"),
}


@dataclass
class Telemetry:
    source: str
    generated: str               # first event time in that table and minute
    ingested: str | None         # first ingestion time, when the SIEM gives it
    max_delay_s: float | None    # largest ingestion delay in that table and minute
    rows: int


@dataclass
class StepChain:
    n: int
    action: str
    logged_s: float | None = None        # first log row minus the step's start
    ingested_s: float | None = None      # ingestion minus event time, for that first row
    max_ingest_s: float | None = None    # the worst ingestion delay around the step
    alerted_s: float | None = None       # first alert created minus the step's end
    alert: str = ""
    sources: list[str] | None = None


def is_telemetry(row: dict[str, Any]) -> bool:
    return str(row.get("Kind") or "").lower() == TELEMETRY


# The log marker's rows (one per table that received it): neither telemetry nor alerts.
MARKER = "marker"


def is_marker(row: dict[str, Any]) -> bool:
    return str(row.get("Kind") or "").lower() == MARKER


def _pick(row: dict[str, Any], role: str) -> Any:
    for col in COLUMNS[role]:
        value = row.get(col)
        if value not in (None, "", []):
            return value
    return None


def load_telemetry(rows: list[dict[str, Any]], parse_ts) -> list[Telemetry]:
    out = []
    for row in rows:
        if not is_telemetry(row):
            continue
        generated = _pick(row, "generated")
        if generated in (None, ""):
            continue
        ingested = _pick(row, "ingested")
        delay = _pick(row, "max_delay")
        try:
            max_delay = float(delay) if delay not in (None, "") else None
        except ValueError:
            max_delay = None
        try:
            rows_n = int(float(_pick(row, "rows") or 0))
        except ValueError:
            rows_n = 0
        out.append(Telemetry(
            source=str(_pick(row, "source") or "?"),
            generated=parse_ts(generated).isoformat(),
            ingested=parse_ts(ingested).isoformat() if ingested not in (None, "") else None,
            max_delay_s=max_delay, rows=rows_n))
    return out


def _s(a: datetime, b: datetime) -> float:
    return round((a - b).total_seconds(), 1)


def chain(steps: list[Any], matched: dict[int, list[Any]], telemetry: list[Telemetry],
          parse_ts) -> list[StepChain]:
    """Per step: logged, ingested and alerted after. `steps` are the run's steps (with `ts`,
    the end, and `took_s`); `matched` maps a step number to the alerts tied to it."""
    out = []
    for step in steps:
        end = parse_ts(step.ts)
        start = end - timedelta(seconds=step.took_s or 0)
        mine = [t for t in telemetry
                if start - timedelta(seconds=1) <= parse_ts(t.generated) <= end + LOGGED_SLACK]
        c = StepChain(n=step.n, action=step.action,
                      sources=sorted({t.source for t in mine}) or None)
        if mine:
            first = min(mine, key=lambda t: parse_ts(t.generated))
            c.logged_s = _s(parse_ts(first.generated), start)
            if first.ingested:
                c.ingested_s = _s(parse_ts(first.ingested), parse_ts(first.generated))
            delays = [t.max_delay_s for t in mine if t.max_delay_s is not None]
            c.max_ingest_s = max(delays) if delays else None
        created = [(parse_ts(a.created), a.name) for a in matched.get(step.n, []) if a.created]
        if created:
            when, name = min(created)
            c.alerted_s, c.alert = _s(when, end), name
        out.append(c)
    return out


def _fmt(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    if abs(seconds) >= 3600:
        return f"{seconds / 3600:.1f} h"
    if abs(seconds) >= 60:
        return f"{seconds / 60:.1f} min"
    return f"{seconds:.0f} s"


def _summary(values: list[float]) -> str:
    if not values:
        return "no data in the export"
    return f"median {_fmt(statistics.median(values))}, worst {_fmt(max(values))}"


def markdown(chains: list[StepChain]) -> list[str]:
    if not any(c.logged_s is not None or c.alerted_s is not None for c in chains):
        return []
    lines = ["## The chain, step by step", "",
             "Each link before a detection takes time. Logged: the first row in your SIEM that "
             "names the Dolos host, after the step started. Ingested: how long the SIEM took to "
             "store that row. Alerted: the first alert tied to the step, after the step ended. "
             "Per table and minute, from the export; nothing is judged, the numbers are yours "
             "to weigh.", "",
             f"- **Logged:** {_summary([c.logged_s for c in chains if c.logged_s is not None])}",
             f"- **Ingested:** "
             f"{_summary([c.ingested_s for c in chains if c.ingested_s is not None])}"
             + (f" (largest delay around a step: "
                f"{_fmt(max(c.max_ingest_s for c in chains if c.max_ingest_s is not None))})"
                if any(c.max_ingest_s is not None for c in chains) else ""),
             f"- **Alerted:** "
             f"{_summary([c.alerted_s for c in chains if c.alerted_s is not None])}", "",
             "| # | Action | Logged after | Ingested after | Alerted after | First alert | "
             "Tables |", "|---|---|---|---|---|---|---|"]
    for c in chains:
        lines.append(f"| {c.n} | {c.action} | {_fmt(c.logged_s)} | {_fmt(c.ingested_s)} | "
                     f"{_fmt(c.alerted_s)} | {c.alert or '-'} | "
                     f"{', '.join(c.sources or []) or '-'} |")
    return lines + [""]


def to_json(chains: list[StepChain]) -> list[dict[str, Any]]:
    return [asdict(c) for c in chains]
