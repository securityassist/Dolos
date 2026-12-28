"""Repeat the recon of an earlier run, so that only part 2 (the leads) needs the model.

The recorded steps run again through the same cage, against the live lab, exactly as they were
chosen. Then the model takes over at the start of part 2. For tuning: a run that starts here is
no full run, and its score says nothing about the model's own recon.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from pta.cage.audit import read_records
from pta.planner.llm import _STAGE, LLM_ACTIONS, LlmError, LlmPlanner, _same_step
from pta.planner.subnet_recon import Proposal

READY = {"type": "object", "properties": {"ready": {"type": "boolean"}}, "required": ["ready"]}


def recon_steps(audit: str | Path, scope: list[str],
                run_id: str | None = None, whole: bool = False) -> list[dict[str, Any]]:
    """The recon steps of a run: the last one whose recon ended, or the one asked for. With
    `whole` also the steps its model took in part 2, so that a round can go on from there."""
    runs: dict[str, list[dict[str, Any]]] = {}
    for rec in read_records(audit):
        runs.setdefault(str(rec.get("run_id")), []).append(rec)
    if run_id and run_id not in runs:
        raise ValueError(f"no run {run_id} in {audit}")
    for name in [run_id] if run_id else reversed(runs):
        records = runs[name]
        # A model that got stuck during recon handed over to the script: its recon ends there.
        gave_up = next((r for r in records if r.get("kind") == "fallback"), None)
        ended = next((r for r in records if r.get("kind") == "recon_ended"), gave_up)
        if ended is None:
            continue
        start = next((r for r in records if r.get("event") == "run_start"), {})
        if sorted(start.get("scope") or []) != sorted(scope):
            raise ValueError(f"run {name} had another scope than this config")
        # The planner's own steps only: a log marker is no recon and belongs to its own run.
        steps = [r for r in records if r.get("event") == "action" and r["action"] in LLM_ACTIONS]
        if gave_up is not None:
            steps = steps[:gave_up["at_step"]]        # the rest was the script's
        return [{"action": r["action"], "params": r["params"], "thought": r.get("thought"),
                 "part": 1 if n < ended["at_step"] else 2}
                for n, r in enumerate(steps) if whole or n < ended["at_step"]]
    raise ValueError(f"no run in {audit} whose recon ended")


class ReplayPlanner(LlmPlanner):
    def __init__(self, *args: Any, recorded: list[dict[str, Any]], readings: int = 0,
                 model_s: float | None = None, warm_up: bool = False, **options: Any):
        super().__init__(*args, **options)
        self.recorded = list(recorded)
        self._recon_steps = sum(s.get("part", 1) == 1 for s in recorded)
        self.readings = readings                            # 0: go on with the run
        self.model_s = model_s      # the time for part 2; the replay itself does not count
        self._part_2_at: float | None = None
        self.warm_up = warm_up      # load the model and its instructions before that time starts
        self.read: list[tuple[list[str], float]] = []       # per reading: leads, seconds

    def _peek(self) -> Proposal | None:
        if self.pending is None and self.recorded:
            step = self.recorded.pop(0)
            action, params = step["action"], step["params"]
            target = params.get("target")
            self.pending = Proposal(
                action, params, "(replayed)", "llm:" + _same_step(action, params),
                host=target if isinstance(target, str) else None,
                stage=_STAGE.get(action, "followup"), thought=step.get("thought"))
        if self.pending is not None:
            return self.pending
        if self.part == 1:
            self._start_leads("the recorded recon was replayed")
            if self.step_no > self._recon_steps:
                # That model read its results after recon and checked what it listed: go on from
                # there, with the next reading when a run would have it.
                self._read_at, self._found_leads = self._recon_steps, True
            if self.warm_up and not self.readings:
                self._read_instructions()
            self._part_2_at = self._clock()
            if self.readings:
                self._only_read()
        return super()._peek()

    def _time_up(self) -> bool:
        return self.model_s is not None and self._part_2_at is not None \
            and self._clock() - self._part_2_at >= self.model_s

    def _reading_due(self) -> bool:
        return not self._time_up() and super()._reading_due()

    def _ask(self) -> None:
        """Checked before every question, also after an unusable answer. An answer that is under
        way is never cut off."""
        if self._time_up():
            self.finished = True
        else:
            super()._ask()

    def _read_instructions(self) -> None:
        """In a whole run the model has long read these when part 2 starts: Ollama keeps them."""
        try:
            self.client.chat([{"role": "system", "content": self._system},
                              {"role": "user", "content": "Answer ready: true."}],
                             READY, seed=self.seed)
        except LlmError as exc:
            self._event("warm_up_failed", problem=str(exc)[:200])

    def _only_read(self) -> None:
        """The same results, read several times: how often does the model see each lead?"""
        first = self.seed
        for n in range(self.readings):
            self.seed, self.leads = first + n, []
            began = time.monotonic()
            self._read_results()
            self.read.append(([str(lead) for lead in self.leads], time.monotonic() - began))
        self.seed, self.finished = first, True
