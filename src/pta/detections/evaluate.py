"""Run every detection rule against the loaded telemetry and report what fired.

Two views:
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
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pta.cage.actions import NO_NETWORK_TRACE
from pta.detections.pace import RulePace, blind_pace
from pta.detections.pace import markdown as pace_markdown
from pta.detections.pace import to_json as pace_json
from pta.detections.rules import Rule
from pta.detections.sources import DECEPTION, sentinel_source
from pta.detections.visibility import StepVisibility, step_visibility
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
        return "blind spot"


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

    @property
    def gaps(self) -> list[TechniqueCoverage]:
        return [c for c in self.coverage if c.gap]

    @property
    def blind_spots(self) -> list[str]:
        return [c.technique for c in self.coverage if c.verdict == "blind spot"]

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
        }
        return json.dumps(data, indent=2, default=str)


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
            steps.append({
                "n": len(steps) + 1, "action": r.get("action"), "target": str(target),
                "by": by,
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
                                    "reason", "at_step"}})
        elif r.get("event") == "agent_assessment":
            assessment = r.get("text")
        elif r.get("event") == "agent_paths":
            choices = r.get("choices") or []
    for st in steps:
        st["learned"] = learned.get(st["n"], "")
    policy = starts[-1].get("policy") if isinstance(starts[-1].get("policy"), dict) else {}
    return RunTrace(run_id=str(run_id), planner=planner, steps=steps, events=events,
                    assessment=assessment, network=network, paths=paths,
                    path_choices=choices, pace=str(policy.get("pace") or "normal"))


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


def add_gaps(cov: list[TechniqueCoverage], rules: list[Rule],
             steps: list[StepVisibility]) -> None:
    """The negative list: per technique no rule caught, why not and what closes it.

    Not visible: no log source recorded any of its steps, so collect one. Visible but no
    rule names it: write one. Visible and a rule names it but stayed silent: tune it."""
    for c in cov:
        mine = [s for s in steps if c.technique in s.techniques]
        if mine:
            c.visible = any(s.visible for s in mine)
            c.seen_by = sorted({src for s in mine for src in s.seen_by})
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
    "run. Every rule below therefore says \"no telemetry\", which says nothing about the "
    "rules. Check the sensor with `docker compose logs zeek` in deploy/ (or `./dolos up`, "
    "which checks it), then run again.")


def to_markdown(report: Report) -> str:
    lines = ["# Dolos report", ""]
    if report.window:
        lines += [f"Telemetry window: {report.window[0]} to {report.window[1]}", ""]
    run = report.run
    if run:
        lines += [f"Planner: {run.label}", "", f"Pace: {run.pace}", ""]
        lines += _summary_markdown(run.paths, run.path_choices)
        lines += _worklist_markdown(run.paths, run.path_choices)
    lines += _gaps_markdown(report)
    lines += pace_markdown(report.paces) + _logged_markdown(report.steps)
    if run:
        lines += _segments_markdown(run.network) + _paths_markdown(run.paths)
    lines += ["## Rules", ""]
    if report.window is None and report.rules:
        lines += [f"**{NO_TELEMETRY}**", ""]
    lines += ["Rules marked *sensor set* need a network sensor or web server log of their own; "
              "the others run on what an endpoint-heavy Sentinel collects.", "",
              "| Rule | Severity | Techniques | In Sentinel | Result |", "|---|---|---|---|---|"]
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
    lines += ["", "## Coverage of what the run executed", ""]
    if not report.coverage:
        lines.append("No executed actions found in the audit log for this telemetry window.")
    else:
        lines += ["| Technique | Executed by | Recorded by | Detected by | Verdict |",
                  "|---|---|---|---|---|"]
        for c in report.coverage:
            verdict = {"detected": "detected", "blind spot": "**blind spot**",
                       "no telemetry": "no telemetry",
                       "no network trace": "no network trace"}[c.verdict]
            seen = ", ".join(c.seen_by) or {False: "nothing", None: "-"}.get(c.visible, "-")
            lines.append(f"| {c.technique} | {', '.join(c.actions)} | {_cell(seen, 80)} | "
                         f"{', '.join(c.rules_fired) or '-'} | {verdict} |")
        if report.no_telemetry:
            lines += ["", "*No telemetry*: every rule for this technique needs a log source "
                      "that delivered nothing (for example the servers' own logs, which live "
                      "in your SIEM, not in Dolos). Check those rules in your SIEM."]
        if any(c.verdict == "no network trace" for c in report.coverage):
            lines += ["", "*No network trace*: " + "; ".join(
                f"{a}: {why}" for a, why in NO_NETWORK_TRACE.items()) + ". No rule can see "
                "these; they are not counted as blind spots."]
    if run:
        lines += [""] + _drive_markdown(run)
    return "\n".join(lines) + "\n"
