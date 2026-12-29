"""Match a Dolos run against what your own SIEM saw: Sentinel, Splunk, Elastic, or any other.

The workflow for a run in a real network:

  1. `pta siem-query` turns the run (from the audit log) into one query for your SIEM: every
     alert in the run's time window that names the Dolos host's IP, from any rule or product
     (the Dolos rules, your own rules, EDR). Sentinel (KQL), Splunk Enterprise Security (SPL)
     and Elastic Security (ES|QL) are built in.
  2. You run that query in your SIEM and export the result as CSV or JSON.
  3. `pta compare <export>` puts the alerts next to what the run executed: per ATT&CK
     technique and per step, which alerts belong to it, and which steps nothing caught.
     The columns of the three SIEMs are recognized; for any other export, `--map` names
     the columns (time, end, name, techniques...).

Nothing is sent anywhere: the query is text you paste yourself, and the comparison reads a file
you exported yourself.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pta.cage.actions import NO_NETWORK_TRACE
from pta.detections.chain import StepChain, is_marker, is_telemetry, load_telemetry
from pta.detections.chain import chain as chain_of
from pta.detections.chain import markdown as chain_markdown
from pta.detections.chain import to_json as chain_json
from pta.detections.rules import Rule
from pta.detections.sources import DECEPTION, product_techniques

# Alerts are written after the activity they describe (query period, ingestion delay), and an
# alert's own StartTime/EndTime can be a few minutes off a step's audit timestamp.
ALERT_DELAY = timedelta(hours=2)
MATCH_SLACK = timedelta(minutes=10)


class SiemError(Exception):
    pass


_DISPLAY_FORMATS = ("%m/%d/%Y, %I:%M:%S.%f %p", "%m/%d/%Y, %I:%M:%S %p",
                    "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S")


def _parse_ts(value: Any) -> datetime:
    """ISO 8601, epoch seconds (Splunk), or the display format of a portal export. A time
    without a zone is taken as UTC, the zone every query here asks for."""
    text = str(value).strip()
    try:
        ts = datetime.fromtimestamp(float(text), tz=UTC)
    except ValueError:
        try:
            ts = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            for fmt in _DISPLAY_FORMATS:
                try:
                    ts = datetime.strptime(text, fmt)
                    break
                except ValueError:
                    continue
            else:
                raise SiemError(f"not a time: {text!r}") from None
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def _kql_time(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Step:
    n: int
    ts: str                 # when the step ended (the audit record's time)
    action: str
    target: str
    techniques: list[str]
    took_s: float = 0.0     # how long its commands ran: its start is ts minus this


@dataclass
class Run:
    run_id: str
    start: str
    end: str
    source_ips: list[str]
    scope: list[str]
    steps: list[Step]
    # The log marker (planner/marker.py): its value and when it was sent, or empty when the
    # run sent none. Not a step: nothing here counts it as one.
    marker: str = ""
    marker_at: str = ""
    marker_sent: list[dict[str, Any]] = field(default_factory=list)


def load_run(audit_path: str | Path, run_id: str | None = None) -> Run:
    """A run from the audit log: by id, or else the last scenario run (or last run)."""
    path = Path(audit_path)
    if not path.is_file():
        raise SiemError(f"no audit log at {path}")
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
               if line.strip()]
    starts = [r for r in records if r.get("event") == "run_start"]
    if run_id:
        starts = [r for r in starts if r.get("run_id") == run_id]
        if not starts:
            raise SiemError(f"run {run_id} is not in {path}")
    else:
        starts = [r for r in starts if r.get("mode") == "scenario"] or starts
        if not starts:
            raise SiemError(f"no run in {path}")
    start = starts[-1]
    mine = [r for r in records if r.get("run_id") == start.get("run_id")]
    steps: list[Step] = []
    for r in mine:
        if r.get("event") != "action" or not r.get("allowed"):
            continue
        params = r.get("params") if isinstance(r.get("params"), dict) else {}
        target = ", ".join(r.get("targets") or []) or params.get("target") \
            or params.get("network") or ""
        took = sum(float(i.get("duration_s") or 0) for i in r.get("invocations") or [])
        steps.append(Step(n=len(steps) + 1, ts=r["ts"], action=str(r.get("action")),
                          target=str(target), techniques=list(r.get("mitre") or []),
                          took_s=round(took, 3)))
    # The run's window ends at its last step: the marker came after it, outside the run.
    marker = next((r for r in mine if r.get("event") == "marker_result"), {})
    sent = [r for r in mine if r.get("event") == "marker" and r.get("allowed")]
    recon = [r for r in mine if r.get("event") not in ("marker", "marker_result")]
    end = recon[-1]["ts"] if recon else start["ts"]
    return Run(run_id=str(start.get("run_id")), start=start["ts"], end=end,
               source_ips=list(start.get("source_ips") or []),
               scope=list(start.get("scope") or []), steps=steps,
               marker=str(marker.get("marker") or "") if sent else "",
               marker_at=str(marker.get("started") or "") if sent else "",
               marker_sent=[{"kind": (r.get("params") or {}).get("kind"),
                             "target": (r.get("params") or {}).get("target"), "ts": r["ts"]}
                            for r in sent])


# SIEM -> file name for the query written next to the audit log after a run
SIEMS = {
    "sentinel": "sentinel_query.kql",
    "splunk": "splunk_query.spl",
    "elastic": "elastic_query.esql",
}


def correlation_query(run: Run, source_ips: list[str] | None = None,
                      siem: str = "sentinel") -> str:
    """The query for one SIEM: every alert of the run's window that names the Dolos host."""
    if siem not in SIEMS:
        raise SiemError(f"unknown SIEM {siem!r}; built in: {', '.join(SIEMS)}")
    ips = source_ips or run.source_ips
    if not ips:
        raise SiemError(
            "the audit log does not say which IP the run came from (runs before this "
            "version did not record it): pass --source-ip with the Dolos host's address")
    start, end = _parse_ts(run.start), _parse_ts(run.end)
    return {"sentinel": _sentinel_query, "splunk": _splunk_query,
            "elastic": _elastic_query}[siem](run, ips, start, end)


def _splunk_query(run: Run, ips: list[str], start: datetime, end: datetime) -> str:
    # Notable events of Enterprise Security. info_min_time/info_max_time are the window the
    # correlation search looked at: the activity's time, not the time the alert was written.
    lo = int((start - timedelta(minutes=15)).timestamp())
    hi = int((end + ALERT_DELAY).timestamp())
    ip_list = ", ".join(json.dumps(ip) for ip in ips)
    return f"""```Dolos run {run.run_id}: notable events that name the Dolos host, from any search.
Run in Splunk Enterprise Security > Search, Export > CSV, then:
pta compare <file.csv> --run-id {run.run_id}```
search index=notable earliest={lo} latest={hi}
    (src IN ({ip_list}) OR src_ip IN ({ip_list}) OR dest IN ({ip_list})
     OR dest_ip IN ({ip_list}) OR orig_src IN ({ip_list}))
| eval techniques=mvjoin('annotations.mitre_attack', ","), Kind="alert"
| table Kind, _time, info_min_time, info_max_time, search_name, rule_name, severity, urgency,
    techniques, src, dest, event_id
| append [search index=* earliest={lo} latest={hi}
    (src IN ({ip_list}) OR src_ip IN ({ip_list}) OR dest IN ({ip_list})
     OR dest_ip IN ({ip_list})) NOT index=notable
  | eval delay=_indextime-_time, Table=index.":".sourcetype
  | bin _time span=1m
  | stats min(_time) as FirstGeneratedUtc, min(_indextime) as FirstIngestedUtc,
      max(delay) as MaxIngestDelaySec, count as Rows by Table, _time
  | eval Kind="telemetry"]
| sort Kind, _time
"""


def _elastic_query(run: Run, ips: list[str], start: datetime, end: datetime) -> str:
    lo = _kql_time(start - timedelta(minutes=15))
    hi = _kql_time(end + ALERT_DELAY)
    ip_list = ", ".join(f'TO_IP("{ip}")' for ip in ips)
    return f"""// Dolos run {run.run_id}: Elastic Security alerts that name the Dolos host.
// Run in Kibana > Discover (ES|QL), Share > CSV. For the chain (logged, ingested), also run
// the second query at the bottom and export it, then give both files:
//   pta compare <alerts.csv> <telemetry.csv> --run-id {run.run_id}
FROM .alerts-security.alerts-*
| WHERE @timestamp >= TO_DATETIME("{lo}") AND @timestamp <= TO_DATETIME("{hi}")
| WHERE source.ip IN ({ip_list}) OR destination.ip IN ({ip_list})
| KEEP @timestamp, kibana.alert.original_time, kibana.alert.rule.name,
    kibana.alert.severity, kibana.alert.rule.threat.technique.id,
    kibana.alert.rule.threat.technique.subtechnique.id, kibana.alert.uuid
| SORT @timestamp

// The chain, as a second query: per data set and minute, when rows that name the Dolos
// host were logged (@timestamp) and ingested (event.ingested).
// FROM logs-*
// | WHERE @timestamp >= TO_DATETIME("{lo}") AND @timestamp <= TO_DATETIME("{hi}")
// | WHERE source.ip IN ({ip_list}) OR destination.ip IN ({ip_list})
// | EVAL delay = DATE_DIFF("seconds", @timestamp, event.ingested)
// | STATS FirstGeneratedUtc = MIN(@timestamp), FirstIngestedUtc = MIN(event.ingested),
//     MaxIngestDelaySec = MAX(delay), Rows = COUNT(*)
//     BY Table = data_stream.dataset, TelemetryMinuteUtc = BUCKET(@timestamp, 1 minute)
// | EVAL Kind = "telemetry"
"""


# Raw Sentinel tables that can carry the Dolos host's address, and the columns it can be in.
# ingestion_time() needs the raw table: the ASIM parsers project it away.
TELEMETRY_TABLES = ("DeviceNetworkEvents", "SecurityEvent", "WindowsEvent", "Syslog",
                    "CommonSecurityLog", "W3CIISLog", "ASimNetworkSessionLogs",
                    "ASimDnsActivityLogs", "ASimWebSessionLogs", "ASimAuthenticationEventLogs")
IP_COLUMNS = ("SrcIpAddr", "DstIpAddr", "RemoteIP", "LocalIP", "IpAddress", "SourceIP",
              "DestinationIP", "cIP", "SyslogMessage")


def _sentinel_query(run: Run, ips: list[str], start: datetime, end: datetime) -> str:
    delay = f"{int(ALERT_DELAY.total_seconds() // 3600)}h"
    ip_list = ", ".join(json.dumps(ip) for ip in ips)
    ip_cols = ", ".join(f'tostring(column_ifexists("{c}", ""))' for c in IP_COLUMNS)
    return f"""// Dolos run {run.run_id}: alerts that name the Dolos host, from any rule or product,
// and per table and minute when its rows were logged and ingested (the chain).
// Run in Microsoft Sentinel > Logs, then Export > CSV (all columns) and give the file to:
//   pta compare <file.csv> --run-id {run.run_id}
let DolosIps = dynamic([{ip_list}]);
let RunStart = datetime({_kql_time(start)});
let RunEnd = datetime({_kql_time(end)});
let Incidents = SecurityIncident
    | where TimeGenerated >= RunStart
    | summarize arg_max(TimeGenerated, IncidentNumber, Title, Status, AlertIds, CreatedTime)
        by IncidentName
    | mv-expand AlertId = AlertIds to typeof(string)
    | project AlertId, IncidentNumber, IncidentTitle = Title, IncidentStatus = Status,
        IncidentCreatedUtc = tostring(CreatedTime);
let Alerts = SecurityAlert
    | where TimeGenerated between ((RunStart - 15m) .. (RunEnd + {delay}))
    | where StartTime <= RunEnd + 15m and EndTime >= RunStart - 15m
    | where Entities has_any (DolosIps) or ExtendedProperties has_any (DolosIps)
        or CompromisedEntity has_any (DolosIps)
    | summarize arg_max(TimeGenerated, *) by SystemAlertId
    | join kind=leftouter Incidents on $left.SystemAlertId == $right.AlertId
    | project Kind = "alert", AlertStartUtc = tostring(StartTime),
        AlertEndUtc = tostring(EndTime), AlertCreatedUtc = tostring(TimeGenerated),
        AlertName, AlertSeverity, ProductName, ProviderName, Tactics,
        Techniques = tostring(Techniques), IncidentNumber, IncidentTitle, IncidentStatus,
        IncidentCreatedUtc, SystemAlertId;
let Telemetry = union isfuzzy=true withsource=Table {", ".join(TELEMETRY_TABLES)}
    | where TimeGenerated between ((RunStart - 15m) .. (RunEnd + 1h))
    | extend Ingested = ingestion_time()
    | extend Ips = strcat_array(pack_array({ip_cols}), " ")
    | where Ips has_any (DolosIps)
    | summarize FirstGenerated = min(TimeGenerated), FirstIngested = min(Ingested),
        MaxDelay = max(Ingested - TimeGenerated), Rows = count()
        by Table, Minute = bin(TimeGenerated, 1m)
    | project Kind = "telemetry", Table, TelemetryMinuteUtc = tostring(Minute),
        FirstGeneratedUtc = tostring(FirstGenerated), FirstIngestedUtc = tostring(FirstIngested),
        MaxIngestDelaySec = tolong(MaxDelay / 1s), Rows;
{_marker_part(run)}union Alerts, Telemetry{", Markers" if run.marker else ""}
| order by Kind asc, AlertStartUtc asc, TelemetryMinuteUtc asc
"""


# How long after it was sent the marker is searched for: ingestion can lag.
MARKER_SEARCH = timedelta(hours=1)


def _marker_part(run: Run) -> str:
    """Rows of Kind "marker": per table, how often the run's marker arrived and when first.
    Not alerts and not telemetry: they only say which log sources received it."""
    if not run.marker:
        return ""
    at = _kql_time(_parse_ts(run.marker_at))
    return f"""// The log marker: which tables received it. `search` reads every table: slow on a
// big workspace, and it may cost money. Not finding it is a hint, not proof.
let Markers = search "{run.marker}"
    | where TimeGenerated between (datetime({at}) - 5m .. datetime({at}) + 1h)
    | summarize Rows = count(), FirstGenerated = min(TimeGenerated) by Table = $table
    | project Kind = "marker", Table, Rows, FirstGeneratedUtc = tostring(FirstGenerated);
"""


def marker_query(run: Run) -> str | None:
    """marker_search.kql: the marker alone, for a quick look in Sentinel. None without one."""
    if not run.marker:
        return None
    at = _kql_time(_parse_ts(run.marker_at))
    return f"""// Dolos run {run.run_id}: where its log marker "{run.marker}" arrived.
// Dolos sent it once, after the last step, to the web and DNS servers this run found. Each table
// that has it received traffic from those requests: that log source works. A table without it
// proves nothing about other sources: a web marker says nothing about SMB, LDAP or Windows logs.
// `search` reads every table in the workspace: it can be slow and, on some plans, cost money.
// Never allowlist or exclude this value: an attacker could hide behind it.
search "{run.marker}"
| where TimeGenerated between (datetime({at}) - 5m .. datetime({at}) + 1h)
| summarize Rows = count(), FirstGenerated = min(TimeGenerated) by Table = $table
| order by FirstGenerated asc
"""


@dataclass
class Alert:
    name: str
    start: str
    end: str
    severity: str = ""
    product: str = ""
    techniques: list[str] = field(default_factory=list)
    incident: str = ""
    dolos_rule: str = ""          # key of the Dolos rule this alert came from, if any
    created: str = ""             # when the SIEM created the alert, if the export says


_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Column names per role, in order of preference: Sentinel (the `siem-query` projection and raw
# SecurityAlert), Splunk ES notables, Elastic Security alerts, then common generic names. The
# first column present in an export is used; `techniques` reads every matching column.
COLUMNS: dict[str, tuple[str, ...]] = {
    "start": ("AlertStartUtc", "StartTime", "info_min_time", "kibana.alert.original_time",
              "TimeGenerated", "_time", "@timestamp", "start_time", "timestamp", "time"),
    "end": ("AlertEndUtc", "EndTime", "info_max_time", "end_time"),
    "name": ("AlertName", "DisplayName", "search_name", "rule_name", "kibana.alert.rule.name",
             "rule.name", "rule", "name", "title", "signature"),
    "techniques": ("Techniques", "techniques", "annotations.mitre_attack",
                   "kibana.alert.rule.threat.technique.id",
                   "kibana.alert.rule.threat.technique.subtechnique.id",
                   "threat.technique.id", "mitre_technique_id", "mitre", "tags"),
    "severity": ("AlertSeverity", "severity", "urgency", "kibana.alert.severity", "level"),
    "product": ("ProductName", "ProviderName", "product", "source", "vendor"),
    "incident": ("IncidentNumber", "incident", "case_id"),
    "created": ("AlertCreatedUtc", "TimeGenerated", "_time", "@timestamp"),
}


def _flatten(row: Any, prefix: str = "") -> dict[str, Any]:
    """Nested JSON (Elastic documents, Splunk `result` wrappers) as dotted column names."""
    if not isinstance(row, dict):
        return {}
    out: dict[str, Any] = {}
    for key, value in row.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flatten(value, name + "."))
        else:
            out[name] = value
    return out


def _rows(p: Path) -> list[dict[str, Any]]:
    text = p.read_text(encoding="utf-8-sig")
    if p.suffix.lower() not in {".json", ".jsonl", ".ndjson"}:
        return list(csv.DictReader(text.splitlines()))
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:   # newline-delimited JSON
        data = [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict) and "tables" in data:          # Azure Monitor Logs API
        table = data["tables"][0]
        names = [c["name"] for c in table["columns"]]
        return [dict(zip(names, row, strict=False)) for row in table["rows"]]
    if isinstance(data, dict) and "columns" in data and "values" in data:   # ES|QL
        names = [c["name"] for c in data["columns"]]
        return [dict(zip(names, row, strict=False)) for row in data["values"]]
    if isinstance(data, dict) and "hits" in data:            # Elasticsearch search
        data = [h.get("_source", h) for h in data["hits"].get("hits", [])]
    rows = data if isinstance(data, list) else [data]
    return [_flatten(r.get("result", r) if isinstance(r, dict) else {}) for r in rows]


def _pick(row: dict[str, Any], role: str, mapping: dict[str, str]) -> Any:
    if role in mapping:
        return row.get(mapping[role])
    for col in COLUMNS[role]:
        value = row.get(col)
        if value not in (None, "", []):
            return value
    return None


def _text(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return "" if value is None else str(value)


def load_rows(paths: str | Path | list[str | Path]) -> list[dict[str, Any]]:
    """Every row of one or more exports (an alert export and a telemetry export, say)."""
    if isinstance(paths, (str, Path)):
        paths = [paths]
    rows: list[dict[str, Any]] = []
    for p in paths:
        rows += _rows(Path(p))
    return rows


def load_alerts(path: str | Path | list[str | Path], rules: list[Rule] | None = None,
                mapping: dict[str, str] | None = None) -> list[Alert]:
    """Alerts from a SIEM export of the `siem-query` result, or of any alert search with a
    time and a name per row: CSV, JSON, newline-delimited JSON, or the result shapes of the
    Azure Logs API, ES|QL and Elasticsearch. `mapping` names columns the defaults miss,
    e.g. {"start": "EventTime", "name": "Offense"}."""
    p = Path(path[0] if isinstance(path, list) else path)
    mapping = mapping or {}
    unknown = set(mapping) - set(COLUMNS)
    if unknown:
        raise SiemError(f"unknown column role(s) {sorted(unknown)}; roles: {', '.join(COLUMNS)}")
    by_name = {r.name: r for r in rules or []}
    alerts = []
    for row in load_rows(path):
        if is_telemetry(row) or is_marker(row):   # the chain's and the marker's rows
            continue
        start = _pick(row, "start", mapping)
        if start in (None, ""):
            raise SiemError(
                f"{p}: a row has no time column ({', '.join(COLUMNS['start'][:6])}, ...); "
                "export the result of `pta siem-query`, or name the column with "
                "--map start=<column>")
        name = _text(_pick(row, "name", mapping))
        if "techniques" in mapping:
            raw = _text(row.get(mapping["techniques"]))
        else:
            raw = " ".join(_text(row.get(c)) for c in COLUMNS["techniques"])
        techniques = list(dict.fromkeys(t.upper() for t in _TECHNIQUE.findall(raw.upper())))
        rule = by_name.get(name)
        if rule and not techniques:   # an imported Dolos rule: its techniques are known
            techniques = list(rule.relevantTechniques)
        if not techniques:            # a Defender for Identity alert, exported without them
            techniques = product_techniques(name)
        begin = _parse_ts(_text(start))
        end_raw = _pick(row, "end", mapping)
        finish = _parse_ts(_text(end_raw)) if end_raw not in (None, "") else begin
        incident = _text(_pick(row, "incident", mapping))
        created_raw = _pick(row, "created", mapping)
        try:
            created = _parse_ts(_text(created_raw)).isoformat() \
                if created_raw not in (None, "") else ""
        except SiemError:
            created = ""
        alerts.append(Alert(
            name=name, start=begin.isoformat(), end=max(begin, finish).isoformat(),
            severity=_text(_pick(row, "severity", mapping)),
            product=_text(_pick(row, "product", mapping)),
            techniques=techniques, incident=incident if incident not in {"0", "None"} else "",
            dolos_rule=rule.key if rule else "", created=created))
    return alerts


def _related(step_technique: str, alert_technique: str) -> bool:
    """The same technique, or one is the parent of the other: an alert for T1595 counts for a
    step of T1595.002 (Sentinel alerts often carry only the parent), and the other way round.
    Two siblings do not: an alert for T1595.003 (wordlist scanning) says nothing about a
    T1595.002 step (vulnerability scanning), and counting it would hide a blind spot."""
    step_parent, alert_parent = step_technique.split(".")[0], alert_technique.split(".")[0]
    return step_technique == alert_technique or step_parent == alert_technique \
        or alert_parent == step_technique


@dataclass
class StepMatch:
    step: Step
    alerts: list[str]               # alert names that belong to this step

    @property
    def caught(self) -> bool:
        return bool(self.alerts)


@dataclass
class TechniqueMatch:
    technique: str
    actions: list[str]
    steps: int
    alerts: list[str]
    todo: str | None = None     # for a missed technique: what closes the gap
    # For a missed technique, from the export's telemetry rows: "rows" (log rows around its
    # steps, no alert), "no rows" (telemetry, but none around its steps) or "unknown" (the
    # export has no telemetry at all).
    logs: str = ""

    @property
    def verdict(self) -> str:
        if self.alerts:
            return "detected"
        # Passive listening and the like: nothing on the network for any SIEM to see.
        if self.actions and all(a in NO_NETWORK_TRACE for a in self.actions):
            return "no network trace"
        return "missed"


@dataclass
class Comparison:
    run: Run
    alerts: list[Alert]
    steps: list[StepMatch]
    techniques: list[TechniqueMatch]
    unmatched: list[Alert]          # alerts on the Dolos host that fit no step
    chain: list[StepChain] = field(default_factory=list)   # logged, ingested, alerted
    # Alerts that began once the marker was sent: they may be about the marker, so they
    # count for no step. And per table, the marker rows the export holds.
    after_marker: list[Alert] = field(default_factory=list)
    markers: list[dict[str, Any]] = field(default_factory=list)
    marker_searched: bool = False   # the export came from a query that looked for it

    @property
    def missed(self) -> list[str]:
        return [t.technique for t in self.techniques if t.verdict == "missed"]

    def to_json(self) -> str:
        return json.dumps({
            "run": asdict(self.run),
            "alerts": [asdict(a) for a in self.alerts],
            "techniques": [{**asdict(t), "verdict": t.verdict} for t in self.techniques],
            "steps": [{**asdict(s.step), "alerts": s.alerts, "caught": s.caught}
                      for s in self.steps],
            "unmatched_alerts": [asdict(a) for a in self.unmatched],
            "missed": self.missed,
            "chain": chain_json(self.chain),
            "after_marker_alerts": [asdict(a) for a in self.after_marker],
            "marker": {"value": self.run.marker, "sent": self.run.marker_sent,
                       "searched": self.marker_searched, "tables": self.markers},
        }, indent=2)


def _overlaps(step: Step, alert: Alert) -> bool:
    ts = _parse_ts(step.ts)
    return _parse_ts(alert.start) - MATCH_SLACK <= ts <= _parse_ts(alert.end) + MATCH_SLACK


def compare(run: Run, alerts: list[Alert],
            telemetry_rows: list[dict[str, Any]] | None = None) -> Comparison:
    """Tie each alert to the steps it is about: same technique (or its parent/child) and a
    time window that covers the step. An alert without techniques ties to nothing, so it is
    listed separately instead of quietly counting as a detection."""
    if run.marker_at:   # an alert that began once the marker went out may be about it
        at = _parse_ts(run.marker_at)
        late = [a for a in alerts if _parse_ts(a.start) >= at]
        alerts = [a for a in alerts if _parse_ts(a.start) < at]
    else:
        late = []
    used: set[int] = set()
    matches = []
    tied: dict[int, list[Alert]] = {}
    techniques: dict[str, TechniqueMatch] = {}
    for step in run.steps:
        names: set[str] = set()
        for t in step.techniques:
            tm = techniques.setdefault(t, TechniqueMatch(t, [], 0, []))
            tm.steps += 1
            if step.action not in tm.actions:
                tm.actions.append(step.action)
            # An alert counts only for the techniques it names itself: a Kerberos alert on a
            # step that also lists shares (T1135) says nothing about the shares.
            for i, alert in enumerate(alerts):
                if any(_related(t, a) for a in alert.techniques) and _overlaps(step, alert):
                    names.add(alert.name)
                    used.add(i)
                    if alert not in tied.setdefault(step.n, []):
                        tied[step.n].append(alert)
                    label = (f"{alert.name} ({alert.product})"
                             if "Defender" in alert.product else alert.name)
                    if label not in tm.alerts:
                        tm.alerts.append(label)
        matches.append(StepMatch(step=step, alerts=sorted(names)))
    for tm in techniques.values():
        tm.alerts.sort()
    telemetry = load_telemetry(telemetry_rows or [], _parse_ts)
    chains = chain_of(run.steps, tied, telemetry, _parse_ts)
    # For each missed technique, from the same per-step telemetry as the chain: were there log
    # rows around its steps? That tells a rule problem from a collection problem.
    logged = {c.n for c in chains if c.logged_s is not None}
    for tm in techniques.values():
        if tm.verdict != "missed":
            continue
        if not telemetry:
            tm.logs = "unknown"
        elif any(s.n in logged for s in run.steps if tm.technique in s.techniques):
            tm.logs = "rows"
        else:
            tm.logs = "no rows"
    rows = telemetry_rows or []
    markers = [{"table": str(r.get("Table") or "?"), "rows": _int(r.get("Rows")),
                "first": str(r.get("FirstGeneratedUtc") or "")} for r in rows if is_marker(r)]
    return Comparison(run=run, alerts=alerts, steps=matches,
                      techniques=[techniques[k] for k in sorted(techniques)],
                      unmatched=[a for i, a in enumerate(alerts) if i not in used],
                      chain=chains, after_marker=late, markers=markers,
                      marker_searched=bool(markers) or _searched_marker(rows))


def _int(value: Any) -> int:
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


def _searched_marker(rows: list[dict[str, Any]]) -> bool:
    """An export of the current query has a Kind column; with no marker rows in it, the marker
    was searched for and not found. An older export (or another SIEM) says nothing."""
    return any("Kind" in r for r in rows)


LOGS = {
    "rows": "log rows seen, no alert: check the rule",
    "no rows": "no log rows seen: check log collection",
    "unknown": "cannot tell: no telemetry in the export",
}


def add_advice(c: Comparison, rules: list[Rule],
               visibility: dict[str, dict[str, Any]] | None = None) -> None:
    """What to do about each technique the SIEM missed. With the field run's own report
    (`visibility`: technique -> visible, seen_by), it says whether Dolos's own sensor recorded
    it: then the source exists and has to reach the SIEM, or a rule is missing there."""
    for t in c.techniques:
        if t.verdict != "missed":
            continue
        claiming = [r for r in rules if r.covers(t.technique)]
        default = [r.key for r in claiming if not r.sensor]
        sensor = [r.key for r in claiming if r.sensor]
        if default:
            rule = f"import {', '.join(default)} from detections/"
        elif sensor:
            rule = (f"import {', '.join(sensor)} from detections/sensor/ if you have that "
                    "sensor")
        else:
            rule = f"write a rule for {t.technique}"
        advice = DECEPTION.get(t.technique)
        canary = f". Where no source can see it, place a canary: {advice}" if advice else ""
        seen = (visibility or {}).get(t.technique) or {}
        if seen.get("visible") is True:
            t.todo = (f"Dolos's own sensor recorded it ({', '.join(seen.get('seen_by') or [])}): "
                      f"make sure that source reaches your SIEM, then {rule}{canary}")
        elif seen.get("visible") is False:
            t.todo = (f"not even Dolos's own sensor recorded it: collect a source on the way to "
                      f"{', '.join(t.actions)}'s targets, then {rule}{canary}")
        else:
            t.todo = (f"check that a source recording {', '.join(t.actions)} reaches your "
                      f"SIEM, then {rule}{canary}")


def _cell(text: Any, limit: int = 120) -> str:
    line = " ".join(str(text or "").split()).replace("|", "/")
    return line if len(line) <= limit else line[: limit - 1] + "…"


def _marker_markdown(c: Comparison) -> list[str]:
    run = c.run
    if not run.marker:
        return []
    kinds = sorted({str(m.get("kind")) for m in run.marker_sent})
    lines = ["## Log marker", "",
             f"Dolos sent `{run.marker}` once, after the last step ({', '.join(kinds)}, to "
             f"{', '.join(sorted({str(m.get('target')) for m in run.marker_sent}))}).", ""]
    if c.markers:
        lines += ["| Table | Rows | First seen (UTC) |", "|---|---|---|",
                  *[f"| {_cell(m['table'], 60)} | {m['rows']} | {m['first'][:19] or '-'} |"
                    for m in c.markers], "",
                  "Each of these tables receives the log source that saw the marker: that "
                  "source works. It says nothing about other sources: a web marker does not show "
                  "that SMB, LDAP or Windows logs arrive."]
    elif c.marker_searched:
        lines += ["Not found in the export. A hint, not proof: the receiving server may not log "
                  "these requests, or the log has not been ingested yet. Search again later with "
                  "`marker_search.kql`."]
    else:
        lines += ["The export does not say: it is not from this run's `sentinel_query.kql`. "
                  "Run `marker_search.kql` in Sentinel to look for it."]
    return lines + [""]


def to_markdown(c: Comparison) -> str:
    run = c.run
    lines = [
        "# Dolos Recon run compared with your SIEM", "",
        f"Run `{run.run_id}`: {run.start} to {run.end}, from "
        f"{', '.join(run.source_ips) or 'unknown IP'}, scope {', '.join(run.scope)}.", "",
        f"{len(run.steps)} executed steps, {len(c.alerts)} alerts on the Dolos host in "
        f"your SIEM, {len(c.missed)} of {len(c.techniques)} techniques missed.", "",
    ]
    missed = [t for t in c.techniques if t.verdict == "missed"]
    if missed:
        lines += ["## Missed by your SIEM: what to do", "",
                  "*Logs* is read from the export's telemetry rows around the technique's steps: "
                  "the same rows as the chain below.", "",
                  "| Technique | Executed by | Logs | What to do |", "|---|---|---|---|",
                  *[f"| {t.technique} | {', '.join(t.actions)} | {LOGS.get(t.logs, '-')} | "
                    f"{_cell(t.todo, 300) or '-'} |" for t in missed], ""]
    lines += _marker_markdown(c)
    lines += chain_markdown(c.chain)
    lines += [
        "## Per technique", "",
        "| Technique | Executed by | Steps | Alerts | Verdict |", "|---|---|---|---|---|",
    ]
    for t in c.techniques:
        verdict = {"detected": "detected", "missed": "**missed**"}.get(t.verdict, t.verdict)
        lines.append(f"| {t.technique} | {', '.join(t.actions)} | {t.steps} | "
                     f"{_cell(', '.join(t.alerts)) or '-'} | {verdict} |")
    lines += ["", "*Missed*: the run did this and no alert on the Dolos host covers that "
              "technique around that time. That is a blind spot in your SOC, not only in the "
              "Dolos rules.", "",
              "## Per step", "", "| # | Time (UTC) | Action | Target | Techniques | Alerts |",
              "|---|---|---|---|---|---|"]
    for m in c.steps:
        s = m.step
        lines.append(f"| {s.n} | {s.ts[11:19]} | {s.action} | {_cell(s.target, 40)} | "
                     f"{', '.join(s.techniques)} | {_cell(', '.join(m.alerts)) or '**none**'} |")
    if c.after_marker:
        lines += ["", "## Alerts that began after the log marker", "",
                  "They began once the marker was sent, so they may be about the marker and "
                  "count for no step. Check them by hand.", "",
                  "| Start (UTC) | Alert | Product |", "|---|---|---|",
                  *[f"| {a.start[:19]} | {_cell(a.name)} | {a.product} |"
                    for a in c.after_marker]]
    if c.unmatched:
        lines += ["", "## Alerts on the Dolos host that fit no step", "",
                  "They name the Dolos IP in the run's window, but carry no technique of a "
                  "step at that time (or no technique at all). Check them by hand.", "",
                  "| Start (UTC) | Alert | Product | Techniques | Incident |",
                  "|---|---|---|---|---|"]
        for a in c.unmatched:
            lines.append(f"| {a.start[:19]} | {_cell(a.name)} | {a.product} | "
                         f"{', '.join(a.techniques) or '-'} | {a.incident or '-'} |")
    return "\n".join(lines) + "\n"
