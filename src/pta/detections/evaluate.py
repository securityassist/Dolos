"""The report of a run, and the check of Dolos's own detection rules.

A run's report (`field_report`) needs only the audit log and the sensor's logs: what was found,
and per technique whether the step was on the network. Whether the SOC saw it comes from the
user's own SIEM (`dolos compare`), never from Dolos's rules.

`evaluate` is for whoever builds or changes the rules (the lab, the tests, `pta evaluate`): it
runs every rule in a Kusto engine against the loaded telemetry. Two views:
  * per rule: did it fire, and on how many result rows; and did its data source deliver
    anything at all;
  * per ATT&CK technique the run actually executed (taken from the cage's audit log): did at
    least one rule that claims that technique fire? A technique that was executed but caught
    by no rule is a blind spot, unless every rule for it lacked its data source: then the
    verdict is "no telemetry", which is a gap in what was collected, not in the rules. A
    technique that only actions without any network trace executed (NO_NETWORK_TRACE, such
    as passive listening) is "no network trace": nothing exists for a rule to see.

It also tells who drove the run, from the audit log: the scripted planner (no AI) or a local
LLM agent. For an agent it shows its trace (each step, who chose it, its reasoning, the cage's
verdict), its turns that did not become a step, and its closing assessment.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pta.cage.actions import NO_NETWORK_TRACE
from pta.detections import decoys, runview
from pta.detections.pace import RulePace, blind_pace
from pta.detections.pace import markdown as pace_markdown
from pta.detections.pace import to_json as pace_json
from pta.detections.rules import Rule
from pta.detections.sources import DECEPTION, sentinel_source
from pta.detections.visibility import StepVisibility, step_visibility
from pta.planner.graph import attack_graph
from pta.planner.graph import markdown as graph_markdown
from pta.planner.summary import summary
from pta.telemetry.kusto import Kusto, KustoError

# Audit entries this far outside the loaded telemetry's time range still count as part of the
# run (sensors flush with a delay; Zeek reports a connection when it ends).
WINDOW_SLACK = timedelta(minutes=2)


@dataclass
class RuleResult:
    key: str
    name: str
    severity: str
    techniques: list[str]
    fired: bool
    rows: int
    sample: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    telemetry: bool = True       # did the rule's data source deliver any rows?
    sensor: bool = False         # from the optional sensor set (detections/sensor/)
    sentinel: str = ""           # what feeds it in an endpoint-heavy Sentinel


@dataclass
class TechniqueCoverage:
    technique: str
    actions: list[str]          # cage actions that executed it
    rules_fired: list[str]      # keys of rules that claim it and fired
    rules_silent: list[str]     # keys of rules that claim it, had data, and did not fire
    rules_no_data: list[str] = field(default_factory=list)  # claim it, but got no data
    no_trace: bool = False      # only executed by actions that leave no network trace
    # Visibility, apart from detection (visibility.py): None when it was not measured.
    visible: bool | None = None
    seen_by: list[str] = field(default_factory=list)   # log sources that recorded its steps
    gap: str | None = None      # not visible / no rule / rule did not fire
    todo: str | None = None     # what closes the gap
    tested: bool = True         # False: no rule ran on this telemetry (a run's own report)

    @property
    def detected(self) -> bool:
        return bool(self.rules_fired)

    @property
    def verdict(self) -> str:
        if self.rules_fired:
            return "detected"
        if self.rules_no_data and not self.rules_silent:
            return "no telemetry"
        if self.no_trace:
            return "no network trace"
        return "blind spot" if self.tested else "not tested"


@dataclass
class RunTrace:
    run_id: str
    planner: dict[str, Any]
    steps: list[dict[str, Any]]         # n, action, target, by, reasoning, allowed, reason
    events: list[dict[str, Any]]        # an agent's turns that did not become a step
    assessment: str | None = None
    network: dict[str, Any] | None = None   # the segments seen (planner/netmap.py)
    paths: list[dict[str, Any]] | None = None   # possible attack paths; None: turned off
    path_choices: list[dict[str, str]] = field(default_factory=list)   # the model's view of them
    pace: str = "normal"
    # From run_start and run_end: what the report's header and host table show.
    scope: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    started: str = ""
    ended: str = ""
    stopped: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)   # per host, from run_end
    cve_list: dict[str, Any] | None = None   # the KEV list the run checked against, if any
    source: list[str] = field(default_factory=list)   # the Dolos host's own addresses
    followups_at: str = ""      # when the follow-up phase began (the approval record)
    marker: dict[str, Any] | None = None   # the log marker's result (planner/marker.py)
    breach: dict[str, Any] | None = None   # the assumed-breach reads (planner/breach.py)

    @property
    def label(self) -> str:
        p = self.planner
        if p.get("kind") != "llm":
            return "scripted planner (no AI)"
        model = p.get("model") or "?"
        if not p.get("fallback"):
            return f"local LLM agent ({model}): it chose every step"
        n = p.get("fallback_at_step") or 0
        if n == 0:
            return (f"local LLM agent ({model}) could not be used; the scripted planner "
                    f"(no AI) ran the whole run. Reason: {p['fallback']}")
        return (f"local LLM agent ({model}) chose steps 1 to {n}; then the scripted planner "
                f"(no AI) took over. Reason: {p['fallback']}")


@dataclass
class Report:
    window: tuple[str, str] | None
    rules: list[RuleResult]
    coverage: list[TechniqueCoverage]
    run: RunTrace | None = None
    steps: list[StepVisibility] = field(default_factory=list)   # per step: who recorded it
    paces: list[RulePace] = field(default_factory=list)          # per rule: its blind pace
    # `pta compare`'s result for this run (compare.json): what the user's own SIEM saw.
    soc: dict[str, Any] | None = None

    @property
    def gaps(self) -> list[TechniqueCoverage]:
        return [c for c in self.coverage if c.gap]

    @property
    def blind_spots(self) -> list[str]:
        return [c.technique for c in self.coverage if c.verdict == "blind spot"]

    @property
    def missed(self) -> set[str]:
        """What the user's own SIEM missed, for ranking decoys; empty before `dolos compare`."""
        return set((self.soc or {}).get("missed") or [])

    @property
    def no_telemetry(self) -> list[str]:
        return [c.technique for c in self.coverage if c.verdict == "no telemetry"]

    def to_json(self) -> str:
        data = {
            "window": self.window,
            "rules": [asdict(r) for r in self.rules],
            "coverage": [{**asdict(c), "detected": c.detected, "verdict": c.verdict}
                         for c in self.coverage],
            "blind_spots": self.blind_spots,
            "no_telemetry": self.no_telemetry,
            "steps": [{**asdict(s), "visible": s.visible} for s in self.steps],
            "paces": pace_json(self.paces),
            "run": ({**asdict(self.run), "label": self.run.label,
                     "summary": summary(self.run.paths, self.run.path_choices)}
                    if self.run else None),
            "soc": self.soc,
            "graph": (attack_graph(self.run.paths, self.run.findings)
                      if self.run and self.run.paths is not None else None),
            "decoys": decoys.place(self.run, self.missed),
            "view": runview.build(self, self.missed),
        }
        return json.dumps(data, indent=2, default=str)

    @classmethod
    def from_json(cls, text: str) -> Report:
        """The report back from report.json, to render it again (after `pta compare`)."""
        data = json.loads(text)

        def load(kind: type, item: dict[str, Any]) -> Any:
            return kind(**{f.name: item[f.name] for f in fields(kind) if f.name in item})

        window = data.get("window")
        return cls(window=tuple(window) if window else None,
                   rules=[load(RuleResult, r) for r in data.get("rules") or []],
                   coverage=[load(TechniqueCoverage, c) for c in data.get("coverage") or []],
                   run=load(RunTrace, data["run"]) if data.get("run") else None,
                   steps=[load(StepVisibility, st) for st in data.get("steps") or []],
                   paces=[load(RulePace, pc) for pc in data.get("paces") or []],
                   soc=data.get("soc"))


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def data_window(kusto: Kusto) -> tuple[str, str] | None:
    rows = kusto.query(
        "union isfuzzy=true ASimNetworkSessionLogs, ASimWebSessionLogs,"
        " ASimAuthenticationEventLogs, ASimDnsActivityLogs"
        " | summarize First = min(TimeGenerated), Last = max(TimeGenerated)")
    if not rows or rows[0]["First"] is None:
        return None
    return rows[0]["First"], rows[0]["Last"]


def available_sources(kusto: Kusto) -> set[tuple[str, str]]:
    """(table, EventProduct) pairs that hold at least one row."""
    rows = kusto.query(
        "union isfuzzy=true withsource=Table ASimNetworkSessionLogs, ASimWebSessionLogs,"
        " ASimAuthenticationEventLogs, ASimDnsActivityLogs"
        " | summarize Rows = count() by Table, EventProduct")
    return {(r["Table"], r["EventProduct"]) for r in rows if r.get("Rows")}


def executed_actions(
    audit_path: str | Path, window: tuple[str, str] | None, run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Allowed actions from the audit log that fall inside the telemetry window. Without a
    window (no telemetry at all), those of the run `run_id` only, never of earlier runs."""
    path = Path(audit_path)
    if not path.is_file():
        return []
    lo = hi = None
    if window:
        lo, hi = _parse_ts(window[0]) - WINDOW_SLACK, _parse_ts(window[1]) + WINDOW_SLACK
    actions = []
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        if entry.get("event") != "action" or not entry.get("allowed"):
            continue
        if lo and not (lo <= _parse_ts(entry["ts"]) <= hi):
            continue
        if not lo and run_id is not None and entry.get("run_id") != run_id:
            continue
        actions.append(entry)
    return actions


def run_trace(
    audit_path: str | Path, window: tuple[str, str] | None,
) -> RunTrace | None:
    """The last run in the audit log that started before the telemetry window ended: a
    scenario run if there is one, else a single `pta exec`."""
    path = Path(audit_path)
    if not path.is_file():
        return None
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
               if line.strip()]
    hi = _parse_ts(window[1]) if window else None
    starts = [r for r in records if r.get("event") == "run_start"
              and (hi is None or _parse_ts(r["ts"]) <= hi)]
    starts = [r for r in starts if r.get("mode") == "scenario"] or starts
    if not starts:
        return None
    run_id = starts[-1].get("run_id")
    mine = [r for r in records if r.get("run_id") == run_id]
    planner: dict[str, Any] = {"kind": "scripted"}
    for r in mine:   # the latest word wins: scan_results, then run_end
        if isinstance(r.get("planner"), dict):
            planner = r["planner"]
    steps, events, assessment, choices = [], [], None, []
    learned: dict[Any, str] = {}
    network = None
    for r in mine:   # the latest word wins: scan_results, then run_end
        if isinstance(r.get("network"), dict):
            network = r["network"]
    paths = next((r["paths"] for r in mine if isinstance(r.get("paths"), list)), None)
    for r in mine:
        if r.get("event") == "action":
            params = r.get("params") if isinstance(r.get("params"), dict) else {}
            target = ", ".join(r.get("targets") or []) or params.get("target") \
                or params.get("network") or ""
            if params.get("domain"):
                target = f"{target} (domain {params['domain']})"
            explain = r.get("explain") if isinstance(r.get("explain"), dict) else {}
            by = "model" if r.get("thought") else "scripted"
            calls = [i for i in r.get("invocations") or [] if isinstance(i, dict)]
            steps.append({
                "n": len(steps) + 1, "action": r.get("action"), "target": str(target),
                "by": by,
                # For the SOC: when it ended, how long its tools ran, what exactly ran.
                "ts": str(r.get("ts") or ""),
                "took_s": round(sum(float(i.get("duration_s") or 0) for i in calls), 1),
                "argv": [" ".join(str(a) for a in i.get("argv") or [])[:600] for i in calls][:8],
                "rc": [i.get("returncode") for i in calls][:8],
                "mitre": [str(m) for m in r.get("mitre") or []],
                "reasoning": r.get("thought") or r.get("planner_note") or "",
                "allowed": bool(r.get("allowed")), "reason": r.get("reason"),
                "goal": explain.get("objective") if by == "model"
                else GOAL_OF_ACTION.get(str(r.get("action")), 4),
                "based_on": explain.get("based_on") or [],
                "expect": explain.get("expect") or "",
                "learned": "",
            })
        elif r.get("event") == "step_learned":
            learned[r.get("step")] = r.get("text") or ""
        elif r.get("event") == "agent_event":
            events.append({k: v for k, v in r.items()
                           if k in {"kind", "turn", "thought", "problem", "open_objectives",
                                    "reason", "at_step", "leads"}})
        elif r.get("event") == "agent_assessment":
            assessment = r.get("text")
        elif r.get("event") == "agent_paths":
            choices = r.get("choices") or []
    for st in steps:
        st["learned"] = learned.get(st["n"], "")
    approval = next((r for r in mine if r.get("event") == "approval"), {})
    policy = starts[-1].get("policy") if isinstance(starts[-1].get("policy"), dict) else {}
    end = next((r for r in reversed(mine) if r.get("event") == "run_end"), {})
    return RunTrace(run_id=str(run_id), planner=planner, steps=steps, events=events,
                    assessment=assessment, network=network, paths=paths,
                    path_choices=choices, pace=str(policy.get("pace") or "normal"),
                    scope=list(starts[-1].get("scope") or []),
                    exclude=list(starts[-1].get("exclude") or []),
                    started=str(starts[-1].get("ts") or ""), ended=str(end.get("ts") or ""),
                    stopped=str(end.get("stopped") or ""),
                    findings=[f for f in end.get("findings") or [] if isinstance(f, dict)],
                    cve_list=(starts[-1].get("cve_list")
                              if isinstance(starts[-1].get("cve_list"), dict) else None),
                    source=[str(ip) for ip in starts[-1].get("source_ips") or []],
                    followups_at=str(approval.get("ts") or ""),
                    marker=next(({k: v for k, v in r.items()
                                  if k not in {"event", "ts", "run_id", "seq", "prev_hash"}}
                                 for r in mine if r.get("event") == "marker_result"), None),
                    breach=next(({k: v for k, v in r.items()
                                  if k not in {"event", "ts", "run_id", "seq", "prev_hash"}}
                                 for r in mine if r.get("event") == "breach_result"), None))


def run_rule(
    kusto: Kusto, rule: Rule, sample_rows: int = 3,
    available: set[tuple[str, str]] | None = None,
) -> RuleResult:
    base = {"key": rule.key, "name": rule.name, "severity": rule.severity,
            "techniques": rule.relevantTechniques,
            "telemetry": True if available is None else rule.has_telemetry(available),
            "sensor": rule.sensor, "sentinel": sentinel_source(rule.key, rule.sensor)}
    try:
        rows = kusto.query(rule.query)
    except KustoError as exc:
        return RuleResult(**base, fired=False, rows=0, error=str(exc))
    return RuleResult(**base, fired=rule.fires(len(rows)), rows=len(rows),
                      sample=rows[:sample_rows])


def coverage(rules: list[Rule], results: list[RuleResult],
             actions: list[dict[str, Any]]) -> list[TechniqueCoverage]:
    fired = {r.key for r in results if r.fired}
    no_data = {r.key for r in results if not r.telemetry and not r.fired}
    by_technique: dict[str, set[str]] = {}
    for action in actions:
        for technique in action.get("mitre", []):
            by_technique.setdefault(technique, set()).add(action["action"])
    out = []
    for technique in sorted(by_technique):
        claiming = [r.key for r in rules if r.covers(technique)]
        out.append(TechniqueCoverage(
            technique=technique,
            actions=sorted(by_technique[technique]),
            rules_fired=[k for k in claiming if k in fired],
            rules_silent=[k for k in claiming if k not in fired and k not in no_data],
            rules_no_data=[k for k in claiming if k in no_data],
            no_trace=all(a in NO_NETWORK_TRACE for a in by_technique[technique]),
        ))
    return out


def _sources_of(rules: list[Rule]) -> str:
    names = sorted({f"{c.connectorId} ({', '.join(c.dataTypes)})"
                    for r in rules for c in r.requiredDataConnectors})
    return ", ".join(names) or "a network sensor on the way to the target"


def _canary(technique: str, claiming: list[Rule]) -> str:
    """Decoy advice where an endpoint-heavy Sentinel has no source for the technique."""
    advice = DECEPTION.get(technique)
    if not advice:
        return ""
    if claiming and all(r.sensor for r in claiming):
        return f"; without such a sensor, place a canary: {advice}"
    return f"; or place a canary: {advice}"


def add_visibility(cov: list[TechniqueCoverage], steps: list[StepVisibility]) -> None:
    """Per technique: did the sensor record any of its steps, and in which log."""
    for c in cov:
        mine = [s for s in steps if c.technique in s.techniques]
        if mine:
            c.visible = any(s.visible for s in mine)
            c.seen_by = sorted({src for s in mine for src in s.seen_by})


def add_gaps(cov: list[TechniqueCoverage], rules: list[Rule],
             steps: list[StepVisibility]) -> None:
    """The negative list: per technique no rule caught, why not and what closes it.

    Not visible: no log source recorded any of its steps, so collect one. Visible but no
    rule names it: write one. Visible and a rule names it but stayed silent: tune it."""
    add_visibility(cov, steps)
    for c in cov:
        if c.verdict in ("detected", "no network trace"):
            continue
        claiming = [r for r in rules if r.covers(c.technique)]
        if c.verdict == "no telemetry":
            c.gap = "no telemetry"
            c.todo = (f"bring this source to your SIEM and check there: {_sources_of(claiming)}"
                      + _canary(c.technique, claiming))
        elif c.visible is False:
            c.gap = "not visible"
            c.todo = (f"collect a log source that records it: {_sources_of(claiming)}"
                      + _canary(c.technique, claiming))
        elif not claiming:
            c.gap = "no rule"
            c.todo = (f"write a rule for {c.technique} on what saw it "
                      f"({', '.join(c.seen_by) or 'see the steps'})"
                      + _canary(c.technique, claiming))
        else:
            c.gap = "rule did not fire"
            c.todo = (f"tune {', '.join(r.key for r in claiming)}: check the threshold at the "
                      "top of its query against what this run did")


def evaluate(kusto: Kusto, rules: list[Rule], audit_path: str | Path) -> Report:
    window = data_window(kusto)
    try:
        available = available_sources(kusto)
    except KustoError:
        available = None
    results = [run_rule(kusto, rule, available=available) for rule in rules]
    trace = run_trace(audit_path, window)
    actions = executed_actions(audit_path, window, trace.run_id if trace else None)
    cov = coverage(rules, results, actions)
    steps = step_visibility(kusto, audit_path, trace.run_id) if trace and window else []
    add_gaps(cov, rules, steps)
    return Report(window=window, rules=results, coverage=cov, run=trace, steps=steps,
                  paces=blind_pace(rules, steps) if steps else [])


def field_report(tables: dict[str, list[dict[str, Any]]], audit_path: str | Path) -> Report:
    """The report of the last run, from its audit log and the sensor's rows. Runs no rules."""
    stamps = [row["TimeGenerated"] for rows in tables.values() for row in rows]
    trace = run_trace(audit_path, None)
    actions = executed_actions(audit_path, None, trace.run_id) if trace else []
    cov = coverage([], [], actions)
    for c in cov:
        c.tested = False
    # No rows at all is a sensor that did not record, not a run nobody could see.
    steps = step_visibility(tables, audit_path, trace.run_id) if trace and stamps else []
    add_visibility(cov, steps)
    return Report(window=(min(stamps), max(stamps)) if stamps else None, rules=[], coverage=cov,
                  run=trace, steps=steps)


def _cell(text: Any, limit: int = 220) -> str:
    """Text for one markdown table cell: one line, no pipes, cut short."""
    line = " ".join(str(text or "").split()).replace("|", "/")
    return line if len(line) <= limit else line[: limit - 1] + "…"


# The objective a scripted step serves, by its action: 1 hosts, 2 services, 3 identity
# infrastructure, 4 what a host exposes (the default).
GOAL_OF_ACTION = {
    **dict.fromkeys(("ping_sweep", "passive_discovery", "ipv6_discovery"), 1),
    **dict.fromkeys(("port_scan", "udp_scan", "service_detect", "nse_safe"), 2),
    **dict.fromkeys(("cldap_ping", "dns_srv_lookup", "dns_zone_transfer", "domain_trust_enum",
                     "kerbrute_userenum", "ldap_query", "password_policy_discovery",
                     "reverse_dns_sweep", "rpc_endpoint_enum", "adcs_endpoint_discovery"), 3),
}

_EVENT = {
    "done": "said it was done",
    "done_challenged": "said it was done while objectives were open; was asked again",
    "repaired": "gave a step with conflicting parameters; Dolos kept the more specific one",
    "unusable": "gave an answer that could not be a step",
    "fallback": "handed over to the scripted planner",
}


def _segments_markdown(network: dict[str, Any] | None) -> list[str]:
    if not network or not network.get("segments"):
        return []
    from pta.planner.netmap import where

    traced = network.get("traceroute")
    lines = ["## Network segments", "",
             "What Dolos could reach from its position, built from the run's own results "
             f"(traceroute was {'on' if traced else 'off'}"
             + ("" if traced else ": routed segments are estimated from the TTL") + ").", "",
             "| Segment | Reached | Live hosts | Roles | Filtering signs |",
             "|---|---|---|---|---|"]
    for seg in network["segments"]:
        name = seg["network"] + ("" if seg.get("named_by") == "SNMP" else " (by address)")
        scanned = seg.get("scanned") or []
        if scanned and scanned != [seg["network"]]:
            name += f"; scanned: {', '.join(scanned)}"
        roles = ", ".join(f"{r} ({n})" for r, n in seg["roles"].items()) or "-"
        signs = []
        if seg.get("port_scanned"):
            signs.append(f"filtered ports on {seg['filtered']} of {seg['port_scanned']} hosts"
                         if seg["filtered"] else "none: closed ports answered")
        if seg.get("tcp_only") and not seg.get("icmp"):
            signs.append("no ICMP answers")
        lines.append(f"| {_cell(name, 80)} | {_cell(where(seg), 80)} | {len(seg['hosts'])} | "
                     f"{_cell(roles, 160)} | {_cell('; '.join(signs) or '-', 120)} |")
    routers = network.get("routers") or []
    if routers:
        lines += ["", "Routers on the way: " + "; ".join(
            f"{r['ip']} (to {', '.join(r['segments'])}"
            + ("" if r.get("in_scope") else ", outside the scope") + ")" for r in routers)]
    seen = network.get("seen_not_scanned") or []
    if seen:
        lines += ["", "Seen outside the scope, **not scanned**:", ""]
        lines += [f"- {s['network']}: {', '.join(s['sources'])}" for s in seen]
    if network.get("observations"):
        lines += ["", "Observations:", ""]
        lines += [f"- {_cell(o, 300)}" for o in network["observations"]]
    lines += ["", "Dolos reports what it could reach from its position; whether that is "
              "intended is for you to judge.", ""]
    return lines


def _worklist_markdown(paths: list[dict[str, Any]] | None,
                       choices: list[dict[str, str]]) -> list[str]:
    """The report's first section: what to do, by impact, with an action per host."""
    if paths is None:
        return []
    lines = ["## Close these routes", "",
             "What this run's findings open up, most impact first: high gives an attacker "
             "accounts or the domain, medium data or a foothold, low information to plan with. "
             "Within a class, the routes that need the fewest assumptions come first. Dolos "
             "tested none of them; the evidence for each is further down.", ""]
    if not paths:
        return lines + ["No route follows from what this run saw. That does not prove there "
                        "is none.", ""]
    for n, p in enumerate(paths, 1):
        hosts = ", ".join(p["hosts"][:6]) + (f" and {len(p['hosts']) - 6} more"
                                            if len(p["hosts"]) > 6 else "")
        lines.append(f"{n}. **{p.get('impact', '?').upper()}: {p['title']}** ({hosts})")
        for a in p.get("actions") or []:
            lines.append(f"    - {a['host']}: {_cell(a['do'], 300)}")
        if not p.get("actions"):
            lines.append(f"    - {_cell(p['close'], 300)}")
    lines.append("")
    return lines


def _summary_markdown(paths: list[dict[str, Any]] | None,
                      choices: list[dict[str, str]]) -> list[str]:
    """Which routes to close first. Facts from the rules; order and reasons from the model."""
    if not paths:
        return []
    s = summary(paths, choices)
    note = ("Order and the sentence after each route by the local model; every fact from the "
            "fixed rules. A sentence that named anything not in the findings was dropped."
            if s["by_model"] else
            "By the fixed rules: the routes with the most impact. No model text.")
    number = {p["id"]: n for n, p in enumerate(paths, 1)}
    lines = ["## Summary", "", note, ""]
    for i, line in enumerate(s["lines"], 1):
        why = f" Why first: {_cell(line['reason'], 240)}" if line["reason"] else ""
        lines.append(f"{i}. **{line['title']}** (route {number[line['id']]}): "
                     f"{line['facts']}.{why}")
    return lines + [""]


def _references_line(p: dict[str, Any]) -> list[str]:
    ref = p.get("references") or {}
    parts = []
    if ref.get("mitre"):
        parts.append("ATT&CK mitigations " + ", ".join(ref["mitre"]))
    if ref.get("cis"):
        parts.append("CIS Controls v8.1 safeguards "
                     + ", ".join(c.removeprefix("CIS Controls ") for c in ref["cis"]))
    if ref.get("microsoft"):
        parts.append("Microsoft: " + "; ".join(f"'{m}'" for m in ref["microsoft"]))
    return [f"- **References:** {'. '.join(parts)}."] if parts else []


def _paths_markdown(paths: list[dict[str, Any]] | None) -> list[str]:
    """The evidence behind each route of the work list."""
    if not paths:
        return []
    lines = ["## Evidence per route (not tested)", "",
             "What an attacker could try next, given what this run saw. Dolos tested none of "
             "these steps: it only does reconnaissance. Fixed rules derive the routes from the "
             "findings.", ""]
    for n, p in enumerate(paths, 1):
        steps = "; then ".join(f"{s['what']} ({s['technique']})" for s in p["steps"])
        assumes = "; ".join(p["assumptions"]) or "nothing further: the information is already out"
        lines += [f"### {n}. {p['title']}", "",
                  "- **Seen:**", *[f"  - {_cell(e, 300)}" for e in p["evidence"][:12]],
                  *([f"  - and {len(p['evidence']) - 12} more"] if len(p["evidence"]) > 12 else []),
                  f"- **Possible next steps, not tested:** {steps}.",
                  f"- **Only works if:** {assumes}.",
                  f"- **Close it:** {p['close']}",
                  *_references_line(p),
                  f"- **Where it would show:** {p['detect']}", ""]
    return lines


def _logged_markdown(steps: list[StepVisibility]) -> list[str]:
    """When each step showed up in Dolos's own telemetry: the first link of the chain."""
    shown = [s for s in steps if not s.sends_nothing]
    if not shown:
        return []
    lines = ["## When each step showed up in the logs", "",
             "First recorded is the time of the step's first log row minus the step's start. "
             "Locally, Dolos loads its telemetry after the run, so this shows how the sensors "
             "stamp events, not how long ingestion takes; `pta compare` measures logged, "
             "ingested and alerted in your own SIEM. A small negative value means the row "
             "came a moment before the step's recorded start: a step that follows close on "
             "another at the same target can share its rows, or the clocks differ slightly.",
             "",
             "| Step | Action | Targets | Recorded by | Rows | First recorded |",
             "|---|---|---|---|---|---|"]
    for s in shown:
        first = "-" if s.first_s is None else f"{s.first_s:+.1f} s"
        lines.append(f"| {s.n} | {s.action} | {_cell(', '.join(s.targets), 60)} | "
                     f"{', '.join(s.seen_by) or 'nothing'} | {s.rows} | {first} |")
    return lines + [""]


def _gaps_markdown(report: Report) -> list[str]:
    """Where detection falls short: per technique no rule caught, why, and what to do."""
    if not report.coverage:
        return []
    caught = sum(1 for c in report.coverage if c.verdict == "detected")
    lines = ["## Where your detection falls short", "",
             f"{caught} of {len(report.coverage)} techniques this run executed were detected. "
             "For each of the others: did any log source record it at all (visibility), and "
             "what closes the gap. Not visible: collect a source. Visible but no rule: write "
             "one. Visible and a rule that stayed silent: tune it.", ""]
    gaps = report.gaps
    if not gaps:
        return lines + ["No gap: every technique was detected, or leaves no network trace.", ""]
    lines += ["| Technique | Executed by | Recorded by | Gap | What to do |",
              "|---|---|---|---|---|"]
    for c in gaps:
        seen = ", ".join(c.seen_by) or ("nothing" if c.visible is False else "not measured")
        lines.append(f"| {c.technique} | {', '.join(c.actions)} | {_cell(seen, 80)} | "
                     f"{c.gap} | {_cell(c.todo, 240)} |")
    return lines + [""]


def _drive_markdown(run: RunTrace) -> list[str]:
    lines = ["## Who drove the run", "", f"Planner: {run.label}", ""]
    if run.planner.get("kind") != "llm":
        return lines
    lines += ["## Agent trace", "",
              "Every step of the run, who chose it, and why. Goal is the agent's objective "
              "(1 hosts, 2 services, 3 identity infrastructure, 4 what each host exposes, "
              "5 what to go after first). Builds on names the earlier steps whose results led "
              "to it; the model gave it, Dolos checked that those steps ran. Why and expected "
              "are the model's words. Learned is what Dolos read from the step's output, not "
              "the model. Steps of the scripted planner carry its note.", "",
              "| # | Action | Target | Chosen by | Goal | Builds on | Why | Expected | Learned "
              "| Cage |", "|---|---|---|---|---|---|---|---|---|---|"]
    for st in run.steps:
        cage = "allowed" if st["allowed"] else f"**refused**: {_cell(st['reason'], 120)}"
        by = "model" if st["by"] == "model" else "scripted (no AI)"
        goal = st.get("goal") or "-"
        based = ", ".join(str(n) for n in st.get("based_on") or []) or "-"
        lines.append(f"| {st['n']} | {st['action']} | {_cell(st['target'], 40)} | {by} | "
                     f"{goal} | {based} | {_cell(st['reasoning'])} | "
                     f"{_cell(st.get('expect'), 120) or '-'} | "
                     f"{_cell(st.get('learned'), 160) or '-'} | {cage} |")
    if run.events:
        lines += ["", "Turns of the model that were not a step:", ""]
        for ev in run.events:
            detail = ev.get("problem") or ev.get("open_objectives") or ev.get("reason") \
                or ev.get("thought") or ""
            lines.append(f"- turn {ev.get('turn')}: {_EVENT.get(ev.get('kind'), ev.get('kind'))}"
                         + (f" ({_cell(detail, 200)})" if detail else ""))
    if run.assessment:   # older runs only: the model no longer writes free text
        lines += ["", "## Agent assessment (older run)", "", "> " + _cell(run.assessment, 2000),
                  "", "Free text by the model, from a Dolos version before the grounded "
                  "summary. It was never executed; check it against the trace and the coverage."]
    lines.append("")
    return lines


def _run_markdown(run: RunTrace) -> list[str]:
    """The run's own sections, in report order (without the detection gaps)."""
    return (_summary_markdown(run.paths, run.path_choices)
            + _worklist_markdown(run.paths, run.path_choices) + _segments_markdown(run.network)
            + _paths_markdown(run.paths) + _drive_markdown(run))


NO_TELEMETRY = (
    "No telemetry at all reached this report: Dolos's own sensor recorded nothing during the "
    "run, so it cannot say what was visible on the network. That says nothing about your SOC. "
    "Check the sensor with `docker compose logs zeek` in deploy/ (or `./dolos up`, which checks "
    "it), then run again.")


QUERY_FILES = ("sentinel_query.kql", "splunk_query.spl", "elastic_query.esql")

RULE_PACK_INTRO = (
    "A check of the detection rules Dolos ships (in `detections/`, to import into your SIEM), "
    "run on what Dolos's own sensor recorded. It tells you whether these rules work against "
    "this kind of behaviour; it is not a verdict on your own detection. That is part 2.")


def _header_markdown(report: Report) -> list[str]:
    run = report.run
    lines = ["# Dolos Recon report", ""]
    if run:
        if run.scope:
            lines.append(f"- **Scope:** {', '.join(run.scope)}"
                         + (f", excluding {', '.join(e.removesuffix('/32') for e in run.exclude)}"
                            if run.exclude else ""))
        if run.started:
            lines.append(f"- **Run:** `{run.run_id}`, {run.started[:19].replace('T', ' ')} to "
                         f"{(run.ended or '?')[:19].replace('T', ' ')} UTC"
                         + (f", ended by: {run.stopped}" if run.stopped else ""))
        lines += [f"- **Planner:** {run.label}", f"- **Pace:** {run.pace}"]
        cve = run.cve_list
        lines.append(f"- **Known exploited vulnerabilities:** CISA KEV list of "
                     f"{cve.get('fetched') or '?'}, {cve.get('cves', '?')} CVEs" if cve else
                     "- **Known exploited vulnerabilities:** no CVE list: run "
                     "`./dolos update-cve`")
    if report.window:
        lines.append(f"- **Telemetry window:** {report.window[0]} to {report.window[1]}")
    return lines + [""]


def _open_hosts(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [f for f in findings if f.get("ports") or f.get("udp_ports")]


def _soc_counts(soc: dict[str, Any]) -> tuple[int, int]:
    techniques = [t for t in soc.get("techniques") or []
                  if t.get("verdict") != "no network trace"]
    return sum(1 for t in techniques if t.get("verdict") == "detected"), len(techniques)


def _overview_markdown(report: Report) -> list[str]:
    """The opening lines: what was found, what to close, and whether the SOC saw it."""
    run = report.run
    lines = ["## Summary", ""]
    if run and run.findings:
        live, open_ = len(run.findings), len(_open_hosts(run.findings))
        lines.append(f"- **Found:** {live} live hosts, {open_} with open ports "
                     "(part 1, *Hosts and services*).")
        n = _vuln_counts(run.findings)
        if any(n.values()):
            lines.append(f"- **Known exploited:** {n['vulnerable']} vulnerable, "
                         f"{n['possibly vulnerable']} possibly vulnerable, {n['unknown']} "
                         f"unknown, {n['no match']} no match (part 1, *Known exploited "
                         "vulnerabilities*).")
    if run and run.paths is not None:
        lines.append(f"- **To close:** {len(run.paths)} route(s) an attacker could take next"
                     + (" (part 1, *Close these routes*)." if run.paths else "."))
    if report.soc:
        seen, total = _soc_counts(report.soc)
        lines.append(f"- **Your SOC:** your SIEM saw {seen} of {total} techniques this run "
                     "executed (part 2).")
    else:
        lines.append("- **Your SOC:** not checked yet. Part 2 says how, in three steps.")
    lines.append("")
    if run and run.paths:
        lines += _summary_markdown(run.paths, run.path_choices)[2:]   # without its heading
    return lines


def _hosts_markdown(findings: list[dict[str, Any]]) -> list[str]:
    """Every live host and what it runs, most open ports first."""
    if not findings:
        return []
    lines = ["## Hosts and services", "",
             "What each live host showed to anyone on this network, without logging in. "
             "Software names come from nmap; a name with \"?\" is a guess from the port "
             "number.", "",
             "| Host | Maker | Open ports and software | Notes |", "|---|---|---|---|"]
    def order(f: dict[str, Any]) -> tuple[int, list[int]]:
        ports = len(f.get("ports") or []) + len(f.get("udp_ports") or [])
        return -ports, [int(x) for x in str(f.get("ip") or "").split(".") if x.isdigit()]

    shown = sorted(_open_hosts(findings), key=order)
    for f in shown:
        services = f.get("services") or {}
        ports = [f"{p} {services[str(p)]}" if services.get(str(p)) else str(p)
                 for p in f.get("ports") or []]
        ports += [f"{p}/udp" for p in f.get("udp_ports") or []]
        notes = []
        if f.get("skipped"):
            notes.append("fragile device (printer or control system): left alone after the "
                         "first scan")
        if f.get("domain"):
            notes.append(f"domain {f['domain']}")
        if f.get("smb_signing_required") is False:
            notes.append("SMB signing not required")
        if f.get("smbv1"):
            notes.append("SMBv1 on")
        if f.get("users"):
            notes.append(f"{len(f['users'])} account names readable")
        if f.get("shares"):
            notes.append(f"shares: {', '.join(f['shares'][:5])}")
        if f.get("wordpress"):
            notes.append("WordPress")
        if f.get("snmp"):
            notes.append("SNMP answers a default community")
        for v in f.get("vulns") or []:
            if v.get("outcome") in ("vulnerable", "possibly vulnerable") and v.get("cves"):
                notes.append(f"{v['outcome']} on {v.get('port')}: {v['cves'][0].get('id')}")
        lines.append(f"| {f.get('ip')} | {_cell(f.get('vendor'), 40) or '-'} | "
                     f"{_cell('; '.join(ports), 400)} | {_cell('; '.join(notes), 200) or '-'} |")
    rest = [f for f in findings if f not in shown]
    quiet = [str(f.get("ip")) for f in rest if not f.get("not_port_scanned")]
    unscanned = [str(f.get("ip")) for f in rest if f.get("not_port_scanned")]
    if quiet:
        lines += ["", f"No open ports found on: {', '.join(quiet)}."]
    if unscanned:
        lines += ["", f"**Not port-scanned** (never reached, or the scan stopped at its time "
                      f"limit before it finished them): {', '.join(unscanned)}. Nothing is known "
                      "about their ports."]
    return lines + [""]


def _vuln_rows(findings: list[dict[str, Any]], outcome: str) -> list[dict[str, Any]]:
    rows = [{**v, "ip": f.get("ip")} for f in findings for v in f.get("vulns") or []
            if v.get("outcome") == outcome]
    return sorted(rows, key=lambda v: ([int(x) for x in str(v["ip"]).split(".")
                                        if x.isdigit()], v.get("port") or 0))


def _vuln_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    from pta.planner import vulns
    return vulns.counts([v for f in findings for v in f.get("vulns") or []])


def _cves_cell(v: dict[str, Any]) -> str:
    cves = v.get("cves") or []
    shown = [f"{c.get('id')} ({c.get('affected')}; KEV {c.get('added') or '?'}"
             + (", ransomware" if c.get("ransomware") else "") + ")" for c in cves[:3]]
    more = len(cves) - len(shown) + int(v.get("more") or 0)
    return _cell("; ".join(shown) + (f"; and {more} more" if more > 0 else ""), 400)


def _vulns_markdown(run: RunTrace) -> list[str]:
    """Part 1: the versions found, against the list of known exploited vulnerabilities."""
    n = _vuln_counts(run.findings)
    scanned = any(st.get("action") == "vuln_scan" and st.get("allowed") for st in run.steps)
    if not any(n.values()):
        if not scanned:
            return []
        return ["## Known exploited vulnerabilities", "",
                "vuln_scan ran, but there was no CVE list to check the versions against. "
                "Run `./dolos update-cve` before the next run." if not run.cve_list else
                "vuln_scan ran and found no service it could check.", ""]
    lines = ["## Known exploited vulnerabilities", "",
             "Each version nmap identified, checked against the CISA list of known exploited "
             "vulnerabilities (KEV) on this host. Version-based: nothing was exploited or "
             "probed, so a fix the vendor backported is not visible.", "",
             f"**{n['vulnerable']} vulnerable, {n['possibly vulnerable']} possibly vulnerable, "
             f"{n['unknown']} unknown, {n['no match']} no match.**", ""]
    for outcome, title in (("vulnerable", "Vulnerable"),
                           ("possibly vulnerable", "Possibly vulnerable")):
        rows = _vuln_rows(run.findings, outcome)
        if rows:
            lines += [f"### {title}", "",
                      "| Host:port | Software (nmap) | CVE (affected versions; KEV date) | Why |",
                      "|---|---|---|---|"]
            lines += [f"| {v['ip']}:{v.get('port')} | {_cell(v.get('banner'), 80) or '-'} | "
                      f"{_cves_cell(v)} | {_cell(v.get('reason'), 160)} |" for v in rows]
            lines.append("")
    rows = _vuln_rows(run.findings, "unknown")
    if rows:
        lines += ["### Unknown: could not be assessed", "",
                  "| Host:port | Software (nmap) | What is missing |", "|---|---|---|"]
        lines += [f"| {v['ip']}:{v.get('port')} | {_cell(v.get('banner'), 80) or '-'} | "
                  f"{_cell(v.get('reason'), 160)} |" for v in rows]
        lines.append("")
    if n["no match"]:
        lines += [f"{n['no match']} service(s) with a known version match no known exploited "
                  "vulnerability; they are listed in appendix D.", ""]
    return lines


def _no_match_markdown(run: RunTrace) -> list[str]:
    rows = _vuln_rows(run.findings, "no match")
    if not rows:
        return []
    return ["## Checked, no known exploited vulnerability", "",
            "| Host:port | Software (nmap) |", "|---|---|",
            *[f"| {v['ip']}:{v.get('port')} | {_cell(v.get('banner'), 80) or '-'} |"
              for v in rows], ""]


NETWORK_TEXT = {"seen": "seen", "not seen": "**not seen**", "silent": "nothing to detect",
                "not measured": "not measured"}
SIEM_TEXT = {"seen": "seen", "missed": "**missed**", "unchecked": "not checked yet",
             "silent": "nothing to detect"}


def _soc_markdown(report: Report, query_dir: str = "out") -> list[str]:
    """Part 2: per technique, was it on the network, did the user's SIEM see it, what to do."""
    lines = ["## What your SOC should have seen", ""]
    soc = report.soc
    if not soc:
        files = ", ".join(f"`{query_dir}/{q}`" for q in QUERY_FILES)
        lines += [
            "**Your SOC's detection has not been checked yet.** That is the question that "
            "matters: did your SOC see what the agent did? Three steps, nothing leaves this "
            "host:", "",
            f"1. Run the query for your SIEM in your SIEM: {files}. It finds every alert "
            "(and log row) in the run's time window that names the Dolos host.",
            "2. Export the result as CSV or JSON.",
            "3. Run `./dolos compare export.csv`. The table below then shows, per technique, "
            "whether your SIEM saw it and what to do if not.", ""]
    else:
        seen, total = _soc_counts(soc)
        lines += [f"Your SIEM saw **{seen} of {total}** techniques this run executed "
                  f"({len(soc.get('alerts') or [])} alerts on the Dolos host). *Missed*: the run "
                  "did it and no alert on the Dolos host covers it around that time.", ""]
    if report.window is None:
        lines += [f"**{NO_TELEMETRY}**", ""]
    rows = runview.soc_rows(report)
    if rows:
        lines += ["*On the network* is what Dolos's own sensor (Zeek, on this host) recorded: a "
                  "witness, not a verdict. If your SIEM missed a technique that was seen there, "
                  "the data existed, and the gap is in what your SOC collects or in its rules.",
                  "", "| What Dolos did | On the network | Your SIEM | What to do |",
                  "|---|---|---|---|"]
    for row in rows:
        network = NETWORK_TEXT[row["network"]]
        if row["seen_by"]:
            network += f": {', '.join(row['seen_by'])}"
        siem = SIEM_TEXT[row["siem"]]
        if row["alerts"]:
            siem += f": {', '.join(row['alerts'])}"
        lines.append(f"| {_cell(row['did'], 120)} ({row['id']}) | {_cell(network, 120)} | "
                     f"{_cell(siem, 160)} | {_cell(row['todo'], 300)} |")
    if not soc:
        return lines + [""]
    if soc.get("unmatched_alerts"):
        lines += ["", f"{len(soc['unmatched_alerts'])} alert(s) on the Dolos host fit no step: "
                  "see `compare.md`."]
    chain = soc.get("chain") or []
    if chain:
        from pta.detections.chain import StepChain
        from pta.detections.chain import markdown as chain_markdown
        steps = [StepChain(**{f.name: c[f.name] for f in fields(StepChain) if f.name in c})
                 for c in chain]
        block = chain_markdown(steps)
        if block:   # the medians only; the step table is in compare.md
            lines += ["", "How fast it went, in your SIEM:", "",
                      *[ln for ln in block if ln.startswith("- **")]]
    return lines + [""]


def _hunt_markdown(report: Report) -> list[str]:
    """Part 2: every step with what a SOC analyst needs to find it in their own logs."""
    if report.run is None:
        return []
    rows = runview.steps(report.run, report.steps)
    if not rows:
        return []
    source = ", ".join(report.run.source) or "the Dolos host"
    status = {"logged": "logged", "no trace": "sends nothing", "refused": "refused by the cage",
              "timeout": "timed out", "not logged": "**not logged**"}
    lines = ["## Find each step in your SIEM", "",
             f"Source: {source}. Times in UTC, when the tool started; the dashboard shows the "
             "same as a timeline. *Dolos's sensor* is what Zeek on this host recorded, a witness "
             "for whether the step reached the network; your SIEM may differ.", "",
             "| # | Time (UTC) | Took | Technique | Command | Target | Dolos's sensor |",
             "|---|---|---|---|---|---|---|"]
    for s in rows:
        when = s["start"][11:19] if s["start"] else "-"
        cmd = (_cell(" ; ".join(s["argv"]), 240) if s["argv"]
               else f"none: {_cell(s['reason'], 120)}")
        seen = (f"{', '.join(s['seen_by'])}: {s['rows']} rows" if s["seen_by"]
                else status.get(s["status"], s["status"]))
        target = _cell(", ".join(s["targets"]), 80) or "-"
        lines.append(f"| {s['n']} | {when} | {s['took_s']:g} s | {', '.join(s['mitre']) or '-'} | "
                     f"`{cmd.replace('`', chr(39))}` | {target} | {_cell(seen, 120)} |")
    return lines + [""]


def _marker_markdown(report: Report) -> list[str]:
    """Part 2: the log marker, what was sent where, or why nothing was."""
    m = report.run.marker if report.run else None
    if not m:
        return []
    lines = ["## Log marker", ""]
    requests = ((m.get("web") or []) + (m.get("dns") or []) + (m.get("ldap") or [])
                + (m.get("smb") or []))
    sent = [x for x in requests if x.get("allowed")]
    if not sent:
        return lines + [f"Nothing sent: {m.get('reason') or 'no reason recorded'}.", ""]
    web = [f"{x['scheme']}://{x['target']}:{x['port']}/{m['marker']}"
           for x in m.get("web") or [] if x.get("allowed")]
    dns = [f"{x['target']} (A {m['marker']}.{x['domain']})"
           for x in m.get("dns") or [] if x.get("allowed")]
    ldap = [f"{x['target']} (failed logon as {x['login_name']})"
            for x in m.get("ldap") or [] if x.get("allowed") and x.get("reached", True)]
    lost = [x["target"] for x in m.get("ldap") or []
            if x.get("allowed") and not x.get("reached", True)]
    smb = [f"{x['target']} (failed logon as {x['login_name']})"
           for x in m.get("smb") or [] if x.get("allowed")]
    lines += [f"After the last step Dolos sent one harmless, unique string, `{m['marker']}`, so "
              "you can see which of your logs arrive: search for it in your SIEM "
              "(`marker_search.kql` next to this report). It is not an attack technique: no "
              "step, score or detection here counts it, and the rule pack above ran on the "
              "telemetry from before it.", ""]
    if web:
        lines.append(f"- **Web (one GET each):** {', '.join(web)}")
    if dns:
        lines.append(f"- **DNS (one query each, no recursion):** {', '.join(dns)}")
    if ldap:
        lines.append(f"- **LDAP (one failed logon each, random password):** {', '.join(ldap)}. "
                     "The name does not exist, so no account is locked out; look for it in your "
                     "authentication log (a failed logon, status \"no such user\").")
    if smb:
        lines.append(f"- **SMB (one failed logon each, random password):** {', '.join(smb)}. "
                     "Look for it in your Windows or Samba authentication log (event 4625, "
                     "status \"no such user\").")
    if lost:
        lines.append(f"- **LDAP, not delivered:** {', '.join(lost)}. The server gave no failed "
                     "logon (no connection, a certificate that was not accepted, or another "
                     "answer), so do not expect the marker in its log.")
    refused = [x for x in requests if not x.get("allowed")]
    if refused:
        why = [_cell(f"{x['target']}: {x.get('reason')}", 120) for x in refused]
        lines.append(f"- **Refused by the cage:** {', '.join(why)}")
    if m.get("note"):
        lines.append(f"- {m['note']}.")
    lines += ["", "Finding it in a table proves that the log source behind it works, nothing more: "
              "a web marker does not show that SMB, LDAP or Windows logs arrive. Not finding it "
              "is a hint, not proof. Never allowlist or exclude this value: an attacker could "
              "hide behind it.", ""]
    return lines


def _breach_markdown(report: Report) -> list[str]:
    """Part 1: what the assumed-breach reads found, if the mode ran. Read-only, with one
    supplied account; the password was never logged."""
    b = report.run.breach if report.run else None
    if not b:
        return []
    lines = ["## Assumed breach: read with one account", "",
             f"This run used assumed-breach mode: it logged on as `{b.get('bind_identity')}`, one "
             "ordinary account you supplied, and read Active Directory the way an intruder would "
             "after phishing a single user. Read-only; no password is in this report or the audit "
             "log. A successful logon is a sign-in event (4624) and the reads are what the "
             "directory logs and Defender for Identity can see.", ""]
    failed = [r for r in b.get("reads") or [] if r.get("status") not in (None, "ok")]
    for r in failed:
        lines.append(f"- **{r['action']} on {r['target']}: {r['status']}.** "
                     f"{_cell(r.get('detail') or '', 240)}")
    if any(r["status"] == "logon refused" for r in failed):
        lines.append("- Dolos stopped after this one refused logon, so it cannot lock the "
                     "account out. Check the account name and the password file.")
    if failed:
        lines.append("")
    if b.get("reason"):
        return lines + ["**Nothing was read.** This says nothing about what the account could "
                        f"read: {_cell(b['reason'], 300)}", ""]
    admins = b.get("admins") or []
    spn = b.get("spn_accounts") or []
    if admins:
        lines += ["**Privileged group members** (who an intruder would try to become):", ""]
        for g in admins:
            if g.get("members"):
                members = ", ".join(_cell(m, 60) for m in g["members"])
                lines.append(f"- **{_cell(g.get('group', '?'), 60)}**: {members}")
        empty = [_cell(g.get("group", "?"), 60) for g in admins if not g.get("members")]
        if empty:
            lines.append(f"- **No members listed:** {', '.join(empty)}. Most likely empty. The "
                         "directory does not list accounts that have the group as their primary "
                         "group, or members this account may not read.")
        lines.append("")
    if spn:
        lines += ["**Kerberoastable accounts** (a service principal name, so an intruder can ask "
                  "for a ticket and crack it offline). Dolos listed them only; it requested no "
                  "ticket:", "",
                  "| Account | Service principal name |", "|---|---|"]
        for a in spn:
            names = ", ".join(_cell(s, 60) for s in a.get("spns") or []) or "?"
            lines.append(f"| {_cell(a.get('account', '?'), 40)} | {names} |")
        lines.append("")
    if not admins and not spn:
        lines += ["The logon worked and the reads ran, but returned nothing to list. "
                  "The account may be too limited, or the directory is empty of these objects.", ""]
    lines += ["Close the route by reducing privileged-group membership and by giving service "
              "accounts long, random passwords (or group managed service accounts), so a stolen "
              "account reads little and a kerberoastable ticket cannot be cracked.", ""]
    return lines


def _decoys_markdown(report: Report) -> list[str]:
    """Part 2: the three places where a decoy pays off most, from where this run went."""
    top = decoys.place(report.run, report.missed)
    if not top:
        return []
    places = ("the place" if len(top) == 1
              else f"the {['two', 'three'][len(top) - 2]} places" if len(top) <= 3
              else f"the {len(top)} places")
    lines = ["## Where to place a decoy", "",
             "A decoy is something new that no legitimate user touches, so any touch is an "
             f"alert you can trust. These are {places} "
             + ("where this run's intruder came and a decoy most closes a gap in your SIEM's "
                "detection." if report.soc else
                "where this run's intruder came early and a decoy catches most. Run `./dolos "
                "compare` to rank them by what your SIEM missed.")
             + " Advice only: Dolos placed nothing.", "",
             "| # | Where | Decoy | Why here | Alerts on |", "|---|---|---|---|---|"]
    for d in top:
        why = f"step {d['step']}"
        if d["missed"]:
            why += f"; missed: {', '.join(d['missed'])}"
        rest = [t for t in d["catches"] if t not in d["missed"]]
        if rest:
            why += f"; also catches {', '.join(rest)}"
        if d["on_route"]:
            why += "; on a route"
        lines.append(f"| {d['rank']} | {_cell(d['where'], 120)} | {_cell(d['what'], 160)} | "
                     f"{_cell(why, 200)} | {_cell(d['alert'], 200)} |")
    return lines + [""]


def _rule_pack_markdown(report: Report) -> list[str]:
    """Appendix A: the shipped rules on Dolos's own sensor."""
    if not report.rules:      # a run's own report runs none
        return []
    lines = ["## The Dolos rule pack on Dolos's sensor", "", RULE_PACK_INTRO, ""]
    if report.window is None:
        lines += [f"**{NO_TELEMETRY}**", ""]
    if report.coverage:
        caught = sum(1 for c in report.coverage if c.verdict == "detected")
        lines += [f"The rules caught {caught} of {len(report.coverage)} techniques this run "
                  "executed.", "",
                  "| Technique | Executed by | Recorded by | Caught by | Verdict |",
                  "|---|---|---|---|---|"]
        for c in report.coverage:
            verdict = {"detected": "caught", "blind spot": "**not caught**",
                       "no telemetry": "no telemetry",
                       "no network trace": "no network trace",
                       "not tested": "not tested"}[c.verdict]
            seen = ", ".join(c.seen_by) or {False: "nothing", None: "-"}.get(c.visible, "-")
            lines.append(f"| {c.technique} | {', '.join(c.actions)} | {_cell(seen, 80)} | "
                         f"{', '.join(c.rules_fired) or '-'} | {verdict} |")
        notes = []
        if report.no_telemetry:
            notes.append("*No telemetry*: every rule for this technique needs a log source "
                         "that delivered nothing (for example the servers' own logs, which "
                         "live in your SIEM, not in Dolos).")
        if any(c.verdict == "no network trace" for c in report.coverage):
            notes.append("*No network trace*: " + "; ".join(
                f"{a}: {why}" for a, why in NO_NETWORK_TRACE.items()) + ". No rule can see "
                "these.")
        lines += ["", *notes] if notes else []
        gaps = report.gaps
        if gaps:
            lines += ["", "### What would make the rules catch it", "",
                      "Not visible: collect a source. Visible but no rule: write one. Visible "
                      "and a rule that stayed silent: tune it.", "",
                      "| Technique | Gap | What to do |", "|---|---|---|"]
            lines += [f"| {c.technique} | {c.gap} | {_cell(c.todo, 240)} |" for c in gaps]
        lines.append("")
    if report.rules:
        lines += ["### Rules", "",
                  "Rules marked *sensor set* need a network sensor or web server log of their "
                  "own; the others run on what an endpoint-heavy Sentinel collects.", "",
                  "| Rule | Severity | Techniques | In Sentinel | Result |",
                  "|---|---|---|---|---|"]
        for r in report.rules:
            if r.error:
                result = f"ERROR: {r.error}"
            elif r.fired:
                result = f"**fires** ({r.rows} rows)"
            else:
                result = "does not fire" if r.telemetry else "no telemetry from its source"
            where = ("*sensor set*: " if r.sensor else "") + _cell(r.sentinel, 120)
            lines.append(f"| {r.name} | {r.severity} | {', '.join(r.techniques)} | {where} "
                         f"| {result} |")
        lines.append("")
    pace = pace_markdown(report.paces, relevant_only=True)
    if pace:
        lines += pace[:-1] + ["", "Only the rules this run measured, or that would be blind "
                              "at this pace; every rule is in report.json.", ""]
    return lines


def to_markdown(report: Report, query_dir: str = "out") -> str:
    run = report.run
    lines = _header_markdown(report) + _overview_markdown(report)
    lines += ["# Part 1: what an intruder learns", ""]
    if run:
        lines += _worklist_markdown(run.paths, run.path_choices)
        if run.paths is not None:
            glance = graph_markdown(attack_graph(run.paths, run.findings))
            if glance:
                lines += ["### Routes at a glance", "", *glance, ""]
        lines += _hosts_markdown(run.findings) + _vulns_markdown(run)
        lines += _segments_markdown(run.network) + _breach_markdown(report)
    lines += ["# Part 2: would your SOC have seen it", ""]
    lines += (_soc_markdown(report, query_dir) + _hunt_markdown(report)
              + _marker_markdown(report) + _decoys_markdown(report))
    lines += ["# Appendix", ""]
    appendix = [_rule_pack_markdown(report), _logged_markdown(report.steps)]
    if run:
        appendix += [_paths_markdown(run.paths), _no_match_markdown(run)]
    for letter, block in zip("ABCD", [b for b in appendix if b], strict=False):
        lines += [f"## {letter}. " + block[0].removeprefix("## "), *block[1:]]
    if run:
        lines += _drive_markdown(run)
    return "\n".join(lines) + "\n"
