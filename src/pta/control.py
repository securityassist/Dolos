"""Start, watch, approve and stop a run in the background: `dolos start|status|approve|stop`.

A run directory (default out/run/) holds everything about the current run:

  state.json     phase, steps so far, hosts, pid; rewritten atomically as the run goes
  results.json   the scan results (phase 2): hosts, open ports, versions, planned follow-ups
  approve.json   written by `dolos approve`; the run waits for it if approval is required
  run.log        the run's own output

`stop` is an emergency stop. It sends SIGTERM; the run turns that into StopRequested, the
executor's runner kills the tool that is running (its whole process group), the audit log
gets `run_end stopped=operator`, and the run exits.
"""

from __future__ import annotations

import ipaddress
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pta.planner.run import Approval, Gate, StopRequested

DEFAULT_RUN_DIR = "out/run"
ACTIVE = {"starting", "running", "awaiting_approval", "reporting"}
KEEP_STEPS = 25


class ControlError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class RunDir:
    def __init__(self, path: str | Path = DEFAULT_RUN_DIR):
        self.path = Path(path)
        self.state_file = self.path / "state.json"
        self.results_file = self.path / "results.json"
        self.approve_file = self.path / "approve.json"
        self.log_file = self.path / "run.log"

    def read_state(self) -> dict[str, Any]:
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _write_json(self, path: Path, data: dict[str, Any]) -> None:
        self.path.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        os.replace(tmp, path)   # readers never see a half-written file

    def update_state(self, **changes: Any) -> dict[str, Any]:
        state = {**self.read_state(), **changes, "updated": now_iso()}
        self._write_json(self.state_file, state)
        return state

    def write_results(self, results: dict[str, Any]) -> None:
        self._write_json(self.results_file, results)

    def read_results(self) -> dict[str, Any]:
        try:
            return json.loads(self.results_file.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}


def is_alive(pid: int | None) -> bool:
    """True if `pid` is a running Dolos run (not a zombie, not a recycled pid)."""
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"pta.cli" in cmdline   # empty for a zombie


def active_run(run_dir: RunDir) -> dict[str, Any] | None:
    state = run_dir.read_state()
    if state.get("status") in ACTIVE and is_alive(state.get("pid")):
        return state
    return None


# --- the commands -------------------------------------------------------------------


def start(config: str, run_dir: RunDir, run_args: list[str]) -> int:
    """Start `pta run` in the background. Returns its pid."""
    if active_run(run_dir):
        raise ControlError("a run is already active; see `dolos status`, or `dolos stop` it")
    run_dir.path.mkdir(parents=True, exist_ok=True)
    for f in (run_dir.approve_file, run_dir.results_file, run_dir.state_file):
        f.unlink(missing_ok=True)
    log = run_dir.log_file.open("w", encoding="utf-8")
    argv = [sys.executable, "-m", "pta.cli", "run", config, "--run-dir", str(run_dir.path),
            *run_args]
    proc = subprocess.Popen(  # noqa: S603 - fixed argv: our own CLI
        argv, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        start_new_session=True,   # survives the shell (or `docker exec`) that started it
    )
    log.close()
    run_dir.update_state(status="starting", pid=proc.pid, config=config, started=now_iso())
    return proc.pid


def start_checked(
    config: str, run_dir: RunDir, *, seed: int | None = None, speed: float = 1.0,
    report: str | None = None, planner: str | None = None, pace: str | None = None,
    assumed_breach: bool = False,
) -> tuple[int, Any]:
    """Validate the config, then start. Shared by `dolos start` and the dashboard."""
    from pta.config import load_config

    try:
        cfg = load_config(config)
    except FileNotFoundError as exc:
        raise ControlError(f"no config at {config}: run `dolos init` first") from exc
    except ValueError as exc:   # pydantic's ValidationError is a ValueError
        raise ControlError(f"invalid config {config}: {exc}") from exc
    if cfg.authorization is None:
        raise ControlError("the config has no `authorization:`; run `dolos init`, or add who "
                           "authorized this scan (by, date)")
    blocked = cfg.build_policy().blocked()
    if blocked:
        raise ControlError(f"not starting: {blocked}")
    from pta.cage.audit import AuditError, continue_from
    try:
        continue_from(cfg.audit_path)
    except AuditError as exc:
        raise ControlError(str(exc)) from exc
    if not 0.1 <= speed <= 20:
        raise ControlError("speed must be between 0.1 and 20")
    run_args = ["--speed", str(speed)]
    if seed is not None:
        run_args += ["--seed", str(int(seed))]
    if report:
        if report not in {"none", "lab", "field"}:
            raise ControlError(f"unknown report source set {report!r}")
        run_args += ["--report", report]
    if planner:
        if planner not in {"scripted", "llm"}:
            raise ControlError("planner must be scripted or llm")
        run_args += ["--planner", planner]
    if pace:
        from pta.cage.policy import PACES
        if pace not in PACES:
            raise ControlError(f"pace must be one of {', '.join(PACES)}")
        try:   # the config must still be valid with this pace
            type(cfg).model_validate({**cfg.model_dump(), "pace": pace})
        except ValueError as exc:
            raise ControlError(f"pace {pace}: {exc}") from exc
        run_args += ["--pace", pace]
    if assumed_breach:
        if cfg.assumed_breach is None:
            raise ControlError("assumed-breach mode needs an `assumed_breach:` block in the "
                               "config (see docs/features/assumed-breach.md)")
        problem = cfg.build_credential().file_problem()
        if problem:
            raise ControlError(f"assumed-breach mode: {problem}")
        run_args += ["--assumed-breach"]
    return start(config, run_dir, run_args), cfg


def approve(run_dir: RunDir, skip_hosts: list[str], by: str = "operator") -> None:
    state = active_run(run_dir)
    if not state:
        raise ControlError("no active run")
    if state.get("status") != "awaiting_approval":
        raise ControlError(f"the run is not waiting for approval (status: {state.get('status')})")
    for host in skip_hosts:
        ipaddress.IPv4Address(host)   # raises on anything but an IPv4 address
    run_dir._write_json(run_dir.approve_file,
                        {"by": by, "skip_hosts": skip_hosts, "at": now_iso()})


def stop(run_dir: RunDir, wait_s: float = 15.0) -> str:
    state = run_dir.read_state()
    pid = state.get("pid")
    if not is_alive(pid):
        return "no active run"
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        if not is_alive(pid):
            return f"stopped run {pid}"
        time.sleep(0.2)
    # Did not wind down in time: kill its process group (the run; tools have their own).
    os.killpg(pid, signal.SIGKILL)
    run_dir.update_state(status="stopped", stopped="operator (killed)")
    return f"killed run {pid}"


# --- inside the run process ---------------------------------------------------------


def install_stop_handler() -> None:
    """Turn SIGTERM into StopRequested, once; the cleanup that follows is not interrupted."""

    def handler(signum: int, frame: Any) -> None:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise StopRequested

    signal.signal(signal.SIGTERM, handler)


def file_gate(
    run_dir: RunDir, sleep: Callable[[float], None] = time.sleep, poll_s: float = 1.0,
) -> Gate:
    """Wait for approve.json; give up after `seconds_left`."""

    def gate(results: dict[str, Any], seconds_left: float) -> Approval | None:
        run_dir.update_state(status="awaiting_approval", awaiting_since=now_iso(),
                             awaiting_until_s=seconds_left)
        waited = 0.0
        while waited < seconds_left:
            if run_dir.approve_file.is_file():
                data = json.loads(run_dir.approve_file.read_text(encoding="utf-8"))
                run_dir.update_state(status="running")
                return Approval(by=str(data.get("by", "operator")),
                                skip_hosts=[str(h) for h in data.get("skip_hosts", [])])
            sleep(poll_s)
            waited += poll_s
        return None

    return gate


# --- status -------------------------------------------------------------------------


def format_status(run_dir: RunDir) -> str:
    state = run_dir.read_state()
    if not state:
        return "no run yet: start one with `dolos start`"
    status = state.get("status", "?")
    if status in ACTIVE and not is_alive(state.get("pid")):
        status = f"{status} (process gone: it crashed or was killed; see {run_dir.log_file})"
    lines = [
        f"status:   {status}",
        f"phase:    {state.get('phase', '-')}",
        f"started:  {state.get('started', '-')}   seed {state.get('seed', '-')}",
        f"scope:    {', '.join(state.get('scope', [])) or '-'}"
        + (f"   excluding {', '.join(state['exclude'])}" if state.get("exclude") else ""),
        f"steps:    {state.get('step_count', 0)}",
    ]
    if state.get("stopped"):
        lines.append(f"ended:    {state['stopped']}")
    for step in state.get("steps", [])[-8:]:
        lines.append(f"  [{step['t']:6.1f}s] {step['n']:>2}. {step['action']:<16} {step['note']}"
                     + ("" if step["allowed"] else f"  DENIED: {step['reason']}"))
    results = run_dir.read_results()
    if results:
        lines += ["", format_results(results)]
    if state.get("status") == "awaiting_approval":
        since = str(state.get("awaiting_since") or "")
        lines += ["", "WAITING FOR APPROVAL" + (f" since {since[11:16]} UTC" if since else "")
                  + "; the run's own time stands still meanwhile.",
                  "  Continue with:    dolos approve",
                  "  or skip hosts:   dolos approve --skip-host 10.0.0.5 [...]",
                  "  or end the run:  dolos stop"]
    if state.get("report"):
        lines += ["", f"report:   {state['report']}"]
    if state.get("report_error"):
        lines += ["", f"report failed: {state['report_error']}"]
    return "\n".join(lines)


def format_segments(network: dict[str, Any] | None) -> list[str]:
    """A short block on the network segments seen from Dolos's position."""
    if not network or not network.get("segments"):
        return []
    from pta.planner.netmap import where

    lines = [f"network segments seen from here (traceroute "
             f"{'on' if network.get('traceroute') else 'off'}):"]
    for seg in network["segments"]:
        roles = ", ".join(f"{r} {n}" for r, n in seg["roles"].items()) or "no open ports"
        lines.append(f"  {seg['network']:<18} {where(seg)}; {len(seg['hosts'])} host(s): {roles}")
    seen = network.get("seen_not_scanned") or []
    if seen:
        lines.append("  seen outside the scope, not scanned: "
                     + ", ".join(s["network"] for s in seen[:8])
                     + (f" and {len(seen) - 8} more" if len(seen) > 8 else ""))
    return lines


def format_paths(paths: list[dict[str, Any]] | None) -> list[str]:
    """A short list of the possible attack paths; the report holds the evidence for each."""
    if not paths:
        return []
    lines = ["close these routes, most impact first (not tested; evidence in the report):"]
    for n, p in enumerate(paths, 1):
        hosts = ", ".join(p["hosts"][:4]) + (f" and {len(p['hosts']) - 4} more"
                                            if len(p["hosts"]) > 4 else "")
        lines.append(f"  {n}. {str(p.get('impact', '')).upper():<6} {p['title']}: {hosts}")
        for a in (p.get("actions") or [])[:2]:
            do = a["do"] if len(a["do"]) <= 110 else a["do"][:109] + "…"
            lines.append(f"       {a['host']}: {do}")
    return lines


def format_results(results: dict[str, Any]) -> str:
    hosts = results.get("hosts", [])
    lines = [f"scan results: {len(hosts)} live host(s)"]
    for h in hosts:
        skipped = "  (skipped)" if h["ip"] in results.get("skipped", []) else ""
        vendor = f"  ({h['vendor']})" if h.get("vendor") else ""
        lines.append(f"  {h['ip']}{vendor}{skipped}")
        empty = "not port-scanned" if h.get("port_scanned") is False else "no open ports"
        for p in h["ports"] or [{"port": "-", "service": empty, "product": "",
                                 "version": ""}]:
            what = " ".join(x for x in (p["service"], p["product"], p["version"]) if x)
            lines.append(f"      {str(p['port']):>5}  {what}")
    if any(str(p["service"]).endswith("?") for h in hosts for p in h["ports"]):
        lines.append("  (? = guessed from the port number, not confirmed)")
    lines += format_segments(results.get("network"))
    lines += format_paths(results.get("paths"))
    followups = results.get("followups", [])
    planner = results.get("planner") or {}
    if planner.get("kind") == "llm":
        if planner.get("fallback"):
            lines.append(f"planner: local LLM agent {planner.get('model')} unavailable after "
                         f"step {planner.get('fallback_at_step')}; scripted (no AI) instead: "
                         f"{planner['fallback']}")
            lines.append(f"planned follow-ups: {len(followups)}")
        else:
            lines.append(f"planner: local LLM agent {planner.get('model')}; it chooses one "
                         "step at a time")
            lines.append(f"its next step: {len(followups)}")
    else:
        lines.append(f"planner: scripted (no AI); planned follow-ups: {len(followups)}")
    for f in followups:
        lines.append(f"  {f['host']:<15} {f['action']:<16} {f['note']}")
    return "\n".join(lines)
