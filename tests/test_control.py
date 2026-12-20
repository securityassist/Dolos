"""Start / status / approve / stop, and the emergency stop that kills the running tool."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pta import control
from pta.cage.executor import interruptible_runner
from pta.control import ControlError, RunDir, approve, file_gate, format_status, stop
from pta.planner.run import StopRequested


def _procs_with(needle: bytes) -> list[int]:
    found = []
    for d in Path("/proc").iterdir():
        if d.name.isdigit():
            try:
                if (d / "cmdline").read_bytes() == needle:
                    found.append(int(d.name))
            except OSError:
                pass
    return found


def test_an_interrupted_tool_is_killed_with_its_process_group():
    def interrupt(signum, frame):
        raise StopRequested

    old = signal.signal(signal.SIGALRM, interrupt)
    signal.setitimer(signal.ITIMER_REAL, 0.3)
    try:
        with pytest.raises(StopRequested):
            interruptible_runner(["sleep", "37.25"], 60)
    finally:
        signal.signal(signal.SIGALRM, old)
    assert _procs_with(b"/usr/bin/sleep\x0037.25\x00") == []
    assert _procs_with(b"/bin/sleep\x0037.25\x00") == []


def test_interruptible_runner_returns_output_and_times_out():
    res = interruptible_runner(["sleep", "0"], 5)
    assert res.returncode == 0
    res = interruptible_runner(["sleep", "5"], 0.2)
    assert res.returncode == -1 and "timeout" in res.stderr


STOPPABLE = """
import os, sys
from pta.cage.executor import interruptible_runner
from pta.control import RunDir, install_stop_handler
from pta.planner.run import StopRequested
run_dir = RunDir(sys.argv[1])
install_stop_handler()
run_dir.update_state(status="running", pid=os.getpid())
try:
    interruptible_runner(["sleep", "41.75"], 60)
except StopRequested:
    run_dir.update_state(status="stopped", stopped="operator")
"""


def test_stop_ends_a_background_run_and_its_tool(tmp_path):
    run_dir = RunDir(tmp_path / "run")
    # "pta.cli" in the command line: is_alive only signals processes that are Dolos runs.
    proc = subprocess.Popen([sys.executable, "-c", STOPPABLE, str(run_dir.path), "pta.cli"],
                            start_new_session=True)
    deadline = time.monotonic() + 10
    while not _procs_with(b"/usr/bin/sleep\x0041.75\x00") + _procs_with(
            b"/bin/sleep\x0041.75\x00"):
        assert time.monotonic() < deadline, "the test run did not start its tool"
        time.sleep(0.05)
    assert control.active_run(run_dir)

    assert stop(run_dir).startswith("stopped run")
    proc.wait(5)
    assert run_dir.read_state()["status"] == "stopped"
    assert _procs_with(b"/usr/bin/sleep\x0041.75\x00") == []
    assert _procs_with(b"/bin/sleep\x0041.75\x00") == []
    assert stop(run_dir) == "no active run"


def test_is_alive_ignores_other_processes():
    assert not control.is_alive(os.getpid())     # pytest, not a Dolos run
    assert not control.is_alive(None)
    assert not control.is_alive(2**22 + 12345)


def test_file_gate_waits_for_approval(tmp_path):
    run_dir = RunDir(tmp_path)
    slept = []

    def sleep(s):
        slept.append(s)
        if len(slept) == 3:
            run_dir.approve_file.write_text(json.dumps(
                {"by": "operator", "skip_hosts": ["10.0.0.5"]}))

    approval = file_gate(run_dir, sleep=sleep)({}, 60)
    assert approval.by == "operator" and approval.skip_hosts == ["10.0.0.5"]
    assert run_dir.read_state()["status"] == "running"
    assert file_gate(RunDir(tmp_path / "other"), sleep=lambda s: None)({}, 3) is None


def test_approve_needs_a_waiting_run_and_ip_addresses(tmp_path, monkeypatch):
    run_dir = RunDir(tmp_path)
    with pytest.raises(ControlError, match="no active run"):
        approve(run_dir, [])
    monkeypatch.setattr(control, "is_alive", lambda pid: True)
    run_dir.update_state(status="running", pid=1)
    with pytest.raises(ControlError, match="not waiting"):
        approve(run_dir, [])
    run_dir.update_state(status="awaiting_approval")
    with pytest.raises(ValueError):
        approve(run_dir, ["10.0.0.5; rm -rf /"])
    approve(run_dir, ["10.0.0.5"])
    assert json.loads(run_dir.approve_file.read_text())["skip_hosts"] == ["10.0.0.5"]


def test_status_shows_results_and_how_to_continue(tmp_path, monkeypatch):
    run_dir = RunDir(tmp_path)
    assert "no run yet" in format_status(run_dir)
    monkeypatch.setattr(control, "is_alive", lambda pid: True)
    run_dir.update_state(status="awaiting_approval", pid=1, phase="results", step_count=7,
                         scope=["10.66.2.8/29"], exclude=["10.66.2.12"])
    run_dir.write_results({
        "hosts": [{"ip": "10.66.2.10", "ports": [
            {"port": 80, "service": "http", "product": "nginx", "version": "1.27.3"}]}],
        "followups": [{"host": "10.66.2.10", "action": "http_probe", "note": "look"}],
        "skipped": [],
    })
    text = format_status(run_dir)
    assert "10.66.2.10" in text and "nginx 1.27.3" in text
    assert "dolos approve" in text and "excluding 10.66.2.12" in text


def test_start_refuses_a_second_run(tmp_path, monkeypatch):
    run_dir = RunDir(tmp_path)
    monkeypatch.setattr(control, "is_alive", lambda pid: True)
    run_dir.update_state(status="running", pid=1)
    with pytest.raises(ControlError, match="already active"):
        control.start("config/lab.yaml", run_dir, [])
