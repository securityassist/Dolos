"""Run a planner against the cage: propose, execute, observe, pause like an agent, repeat.

Between the scan phase and the follow-ups the loop records the results, and, if a gate is
given, waits for the operator's approval. A stop (operator or Ctrl-C) ends the run cleanly:
the running tool is killed by the executor's runner, and the audit log gets its `run_end`.
"""

from __future__ import annotations

import math
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pta.cage.executor import CageExecutor
from pta.planner import breach, marker
from pta.planner.subnet_recon import Proposal, SubnetReconPlanner


class StopRequested(BaseException):  # noqa: N818 - a signal, like KeyboardInterrupt
    """Raised (from a signal handler) when the operator stops a run."""


@dataclass
class Approval:
    by: str                                   # "operator", or "auto" when no approval is needed
    skip_hosts: list[str] = field(default_factory=list)


# Called with the scan results and the seconds left; returns the approval, or None when the
# time ran out first.
Gate = Callable[[dict[str, Any], float], "Approval | None"]


class Pacer:
    """Agent-like timing: quick bursts of tool calls, pauses to "think" after findings.

    Delays come from the planner's seeded RNG, so a replayed run has the same rhythm.
    `speed` divides every delay (2.0 = twice as fast; tests use a fake sleep instead).
    """

    def __init__(self, rng: random.Random, speed: float = 1.0):
        if speed <= 0:
            raise ValueError("speed must be positive")
        self.rng = rng
        self.speed = speed

    def delay(self, found_something: bool) -> float:
        if found_something:
            base = self.rng.lognormvariate(math.log(4.0), 0.5)   # ~4 s to digest a finding
        else:
            base = self.rng.uniform(0.2, 1.2)                   # straight on to the next call
        if self.rng.random() < 0.1:
            base += self.rng.uniform(8.0, 20.0)                 # now and then a long deliberation
        return base / self.speed

    def scan_delay(self) -> float:
        """Between nmap runs in the scan phase: no deliberation, straight on."""
        return self.rng.uniform(0.2, 1.0) / self.speed


@dataclass
class Step:
    n: int
    t: float                 # seconds since the start of the run
    phase: str
    proposal: Proposal
    allowed: bool
    reason: str
    found: bool
    pause: float


@dataclass
class RunSummary:
    seed: int
    steps: list[Step] = field(default_factory=list)
    stopped: str = "no more leads"
    duration_s: float = 0.0
    results: dict[str, Any] | None = None
    approval: Approval | None = None
    marker: dict[str, Any] | None = None    # what the log marker did (planner/marker.py)
    breach: dict[str, Any] | None = None    # the assumed-breach reads (planner/breach.py)


def run_scenario(
    executor: CageExecutor,
    planner: SubnetReconPlanner,
    pacer: Pacer,
    *,
    seed: int,
    max_duration_s: float,
    approval_wait_s: float = 8 * 3600,
    max_steps: int = 60,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    on_step: Callable[[Step], None] | None = None,
    on_results: Callable[[dict[str, Any]], None] | None = None,
    gate: Gate | None = None,
    meta: dict[str, Any] | None = None,
    attack_paths: bool = True,
    log_marker: bool = True,
) -> RunSummary:
    summary = RunSummary(seed=seed)
    start = clock()
    paused = 0.0   # time spent waiting for the operator: not the run's time
    executor.start_run(mode="scenario", scenario=planner.name, seed=seed, speed=pacer.speed,
                       **(meta or {}))

    def left() -> float:
        return max(0.0, max_duration_s - (clock() - start - paused))

    executor.time_left = left
    try:
        while True:
            _flush_events(executor, planner)
            if len(summary.steps) >= max_steps:
                summary.stopped = f"step limit ({max_steps})"
                break
            if left() <= 0:
                summary.stopped = f"time limit ({max_duration_s:.0f}s)"
                break
            blocked = executor.policy.blocked()
            if blocked:   # the scan window closed or the authorization ran out mid-run
                summary.stopped = blocked
                break
            if planner.scan_complete():
                waiting = clock()
                approved = _results_and_approval(executor, planner, summary, gate,
                                                 approval_wait_s, on_results)
                paused += clock() - waiting
                if not approved:
                    summary.stopped = (f"no approval within {_span(approval_wait_s)}; the "
                                       "follow-ups did not run")
                    break
                continue
            phase = planner.phase
            asked = clock()
            proposal = planner.next()
            thought_s = clock() - asked     # a model's time to choose; near zero for the script
            if proposal is None:
                if getattr(planner, "budget_spent", False):
                    summary.stopped = f"step limit ({len(summary.steps)})"
                break
            # A model may think for minutes: check the deadline again before acting on it.
            if left() <= 0:
                summary.stopped = f"time limit ({max_duration_s:.0f}s)"
                break
            outcome = executor.execute(proposal.action, proposal.params, note=proposal.note,
                                       thought=proposal.thought, explain=proposal.explain)
            found = planner.observe(proposal, outcome)
            if outcome.fragile_hosts:   # the cage already refuses them; stop planning for them
                planner.skip_hosts(outcome.fragile_hosts)
            by_model = getattr(planner, "paced_by_model", False)
            if by_model and pacer.speed >= 1:
                # An LLM agent at normal or fast: the time the model took to choose this step
                # was the real pause, so only a short jitter is added.
                delay = pacer.scan_delay()
            else:
                delay = pacer.delay(found) if phase == "followup" else pacer.scan_delay()
                if by_model:
                    # At slow and crawl the pace wants longer pauses: wait out what the
                    # model's thinking did not already cover.
                    delay = max(pacer.scan_delay(), delay - thought_s)
            pause = min(delay, left())   # never sleep past the deadline
            step = Step(len(summary.steps) + 1, clock() - start, phase, proposal,
                        outcome.allowed, outcome.reason, found, pause)
            summary.steps.append(step)
            if on_step:
                on_step(step)
            sleep(pause)
        # The log marker: after the last step, outside the run's time (it is not recon), and
        # only when the run ended on its own.
        _flush_events(executor, planner)
        # Assumed-breach mode: the credentialed reads run here, before the marker, so their
        # telemetry falls inside the report's window (which ends where the marker starts). Same
        # gate as the marker: only after a run that ended on its own.
        if getattr(executor, "credential", None) is not None and marker.may_send(summary.stopped):
            summary.breach = breach.run(executor, planner)
        if marker.may_send(summary.stopped):
            summary.marker = marker.send(executor, planner, enabled=log_marker,
                                         stopped=summary.stopped)
        else:
            executor.audit.record("marker_result", marker=None, stopped=summary.stopped,
                                  web=[], dns=[], reason="the run did not end on its own: "
                                  "no marker after a stop, a closed window or no approval")
        if attack_paths:
            _rank_paths(executor, planner, summary)
    except (StopRequested, KeyboardInterrupt):
        summary.stopped = "operator"
    finally:
        _flush_events(executor, planner)
        summary.duration_s = clock() - start
        paths = {"paths": planner.attack_paths(summary.breach)} if attack_paths else {}
        if summary.results is not None:
            summary.results.update(paths)
        executor.end_run(steps=len(summary.steps), stopped=summary.stopped,
                         hosts=sorted(planner.hosts), planner=planner.planner_info(),
                         findings=planner.findings(), network=planner.network_map(), **paths)
    return summary


def _flush_events(executor: CageExecutor, planner: SubnetReconPlanner) -> None:
    """An LLM agent's turns that did not become a step go to the audit log too."""
    for event in getattr(planner, "drain_events", list)():
        executor.audit.record("agent_event", **event)
    for item in getattr(planner, "drain_learned", list)():
        executor.audit.record("step_learned", **item)


def _finished(summary: RunSummary) -> bool:
    """Out of leads or out of steps; not out of time, and not stopped."""
    return summary.stopped == "no more leads" or summary.stopped.startswith("step limit")


def _rank_paths(executor: CageExecutor, planner: SubnetReconPlanner,
                summary: RunSummary) -> None:
    """An LLM agent says which of the possible attack paths to close first. It can only choose
    from the paths the rules found; without an answer the report has the paths alone."""
    rank = getattr(planner, "rank_paths", None)
    if rank is None or not _finished(summary):
        return
    choices = rank(planner.attack_paths(summary.breach))
    if choices:
        executor.audit.record("agent_paths", model=planner.planner_info().get("model"),
                              choices=choices)


def _span(seconds: float) -> str:
    return f"{seconds / 3600:g}h" if seconds >= 3600 else f"{seconds / 60:g} min" \
        if seconds >= 60 else f"{seconds:g}s"


def _results_and_approval(
    executor: CageExecutor,
    planner: SubnetReconPlanner,
    summary: RunSummary,
    gate: Gate | None,
    wait_s: float,
    on_results: Callable[[dict[str, Any]], None] | None,
) -> bool:
    """Phase 2. Returns False if no approval came within `wait_s`. The wait does not count
    as the run's time; the scan window and the authorization still hold afterwards."""
    results = planner.plan_followups()
    summary.results = results
    executor.audit.record(
        "scan_results",
        hosts=[{"ip": h["ip"], "open_ports": [p["port"] for p in h["ports"]]}
               for h in results["hosts"]],
        planned_followups=len(results["followups"]),
        network=results["network"],
        **({"planner": results["planner"]} if "planner" in results else {}),
    )
    if on_results:
        on_results(results)
    if gate is None or not results["followups"]:
        approval: Approval | None = Approval(by="auto")
    else:
        approval = gate(results, wait_s)
    if approval is None:
        executor.audit.record("approval", approved=False,
                              reason=f"no approval within {_span(wait_s)}")
        return False
    known = {h["ip"] for h in results["hosts"]}
    skip = sorted(set(approval.skip_hosts) & known)
    planner.skip_hosts(skip)
    executor.exclude_hosts(skip)   # the cage enforces the skip, whatever the planner does
    summary.approval = Approval(by=approval.by, skip_hosts=skip)
    executor.audit.record("approval", approved=True, by=approval.by, skip_hosts=skip)
    summary.results = planner.results()
    return True
