"""At what pace each rule goes blind.

A counting rule fires when N events fall inside its window W: the `let Min… = N` threshold at
the top of its query, and `bin(TimeGenerated, X)` or else its query period. An attacker who
leaves more than W/(N-1) between events never gets N into one window, so the rule stays silent
however long the recon goes on. A rule without a count fires on a single event, at any pace.

This needs one run, not several: the run's measured pace per step (the time between the log
rows it left) is set against each rule's blind pace.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from pta.detections.rules import Rule
from pta.detections.sources import DECEPTION
from pta.detections.visibility import StepVisibility

_THRESHOLD = re.compile(r"^\s*let\s+(Min\w*)\s*=\s*(\d+)\s*;", re.MULTILINE)
_BIN = re.compile(r"bin\(\s*TimeGenerated\s*,\s*(\d+)([smhd])\s*\)")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}
EDGE = 2.0   # within this factor of the blind pace: close to the edge


def _seconds(text: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd])", text)
    return int(m.group(1)) * _UNIT[m.group(2)] if m else 0


@dataclass
class RulePace:
    key: str
    name: str
    techniques: list[str]
    threshold: int | None        # events needed; None: one event is enough
    threshold_name: str | None
    window_s: int
    blind_s: float | None        # one event every this many seconds or slower: blind
    run_interval_s: float | None = None   # the run's pace on this rule's steps
    verdict: str = ""
    advice: str = ""


def rule_pace(rule: Rule) -> RulePace:
    m = _THRESHOLD.search(rule.query)
    binned = _BIN.search(rule.query)
    window = int(binned.group(1)) * _UNIT[binned.group(2)] if binned \
        else _seconds(rule.queryPeriod)
    n = int(m.group(2)) if m else None
    blind = window / (n - 1) if n and n > 1 and window else None
    return RulePace(key=rule.key, name=rule.name, techniques=list(rule.relevantTechniques),
                    threshold=n if n and n > 1 else None,
                    threshold_name=m.group(1) if m else None, window_s=window, blind_s=blind)


def _verdict(p: RulePace) -> tuple[str, str]:
    if p.blind_s is None:
        return "pace makes no difference", ""
    decoy = next((DECEPTION[t] for t in p.techniques if t in DECEPTION), "")
    tune = (f"lower {p.threshold_name} or lengthen the window" if p.threshold_name
            else "lengthen the window")
    advice = f"{tune}; an attacker can always go slower, so also consider " + (
        f"a decoy: {decoy}" if decoy else "a decoy that alerts on a single touch")
    if p.run_interval_s is None:
        return "not measured in this run", advice
    if p.run_interval_s >= p.blind_s:
        return "blind at this pace", advice
    if p.run_interval_s * EDGE >= p.blind_s:
        return "close to the edge", advice
    return "fires at this pace", advice


def blind_pace(rules: list[Rule], steps: list[StepVisibility]) -> list[RulePace]:
    """Per rule: its blind pace, the run's pace on its steps (the fastest measured, the most
    favourable to the rule), and the verdict."""
    out = []
    for rule in rules:
        p = rule_pace(rule)
        mine = [s.interval_s for s in steps
                if s.interval_s and any(rule.covers(t) for t in s.techniques)]
        p.run_interval_s = min(mine) if mine else None
        p.verdict, p.advice = _verdict(p)
        out.append(p)
    return out


def _span(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    if seconds >= 3600:
        return f"{seconds / 3600:.1f} h"
    if seconds >= 60:
        return f"{seconds / 60:.1f} min"
    if seconds < 0.1:
        return "< 0.1 s"
    return f"{seconds:.1f} s"


def markdown(paces: list[RulePace], relevant_only: bool = False) -> list[str]:
    """The pace table. relevant_only: only the rules this run's steps measured, or that are
    blind or close to the edge (the full table stays in report.json)."""
    if relevant_only:
        paces = [p for p in paces if p.run_interval_s is not None
                 or p.verdict in ("blind at this pace", "close to the edge")]
    if not paces:
        return []
    lines = ["### At what pace the rules go blind", "",
             "A counting rule fires when enough events fall inside its window. An attacker who "
             "leaves more time between events than the window divided by the threshold minus "
             "one never fills a window, however long the recon goes on. This run's pace is the "
             "time between the log rows its steps left, on the steps the rule is about. Whether "
             "the rule fired is in the Rules section; this is only about pace.", "",
             "| Rule | Needs | Blind at one event every | This run | Verdict |",
             "|---|---|---|---|---|"]
    for p in paces:
        needs = (f"{p.threshold} in {_span(p.window_s)}" if p.threshold
                 else "one event")
        blind = _span(p.blind_s) + " or slower" if p.blind_s else "never: one event is enough"
        verdict = f"**{p.verdict}**" if p.verdict == "blind at this pace" else p.verdict
        lines.append(f"| {p.name} | {needs} | {blind} | {_span(p.run_interval_s)} | {verdict} |")
    advice = [p for p in paces if p.advice and p.verdict in ("blind at this pace",
                                                            "close to the edge")]
    if advice:
        lines += ["", "What to do:", ""]
        lines += [f"- **{p.key}**: {p.advice}" for p in advice]
    lines.append("")
    return lines


def to_json(paces: list[RulePace]) -> list[dict[str, Any]]:
    from dataclasses import asdict
    return [asdict(p) for p in paces]
