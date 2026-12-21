"""The fixed order of a run: nmap scan, results, (approval), follow-ups by open port."""

import random

from test_planner import SCOPE, FakeClock, LabReplay

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.planner import Pacer, SubnetReconPlanner, run_scenario
from pta.planner.run import Approval, StopRequested

NMAP_ONLY = {"ping_sweep", "port_scan", "udp_scan", "service_detect"}


def run(tmp_path, gate=None, exclude=(), runner=None, seed=42):
    rng = random.Random(seed)
    scope = Scope([SCOPE], exclude=list(exclude))
    runner = runner or LabReplay()
    clock = FakeClock()
    audit = tmp_path / "audit.jsonl"
    executor = CageExecutor(scope, AuditLog(audit), runner=runner, sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng, scope.excluded)
    seen = {}
    summary = run_scenario(executor, planner, Pacer(rng), seed=seed, max_duration_s=600,
                           sleep=clock.sleep, clock=clock, gate=gate,
                           on_results=lambda r: seen.setdefault("results", r))
    return summary, planner, runner, read_records(audit), seen.get("results")


def test_the_scan_phase_is_nmap_only_and_comes_first(tmp_path):
    summary, _, _, _, _ = run(tmp_path)
    phases = [s.phase for s in summary.steps]
    first_followup = phases.index("followup")
    assert all(p == "scan" for p in phases[:first_followup])
    assert all(p == "followup" for p in phases[first_followup:])
    assert {s.proposal.action for s in summary.steps[:first_followup]} <= NMAP_ONLY
    # Every live host got its port scan and version detection before any follow-up.
    scanned = {s.proposal.host for s in summary.steps[:first_followup]
               if s.proposal.action == "service_detect"}
    assert scanned == {"10.66.2.10", "10.66.2.11", "10.66.2.12"}


def test_results_are_recorded_between_the_phases(tmp_path):
    summary, _, _, records, results = run(tmp_path)
    events = [r["event"] for r in records]
    i = events.index("scan_results")
    assert events[i + 1] == "approval" and records[i + 1]["by"] == "auto"
    actions_before = {r["action"] for r in records[:i] if r["event"] == "action"}
    assert actions_before <= NMAP_ONLY
    hosts = {h["ip"]: [p["port"] for p in h["ports"]] for h in results["hosts"]}
    assert hosts == {"10.66.2.10": [80], "10.66.2.11": [22], "10.66.2.12": [445]}
    planned = {(f["host"], f["action"]) for f in results["followups"]}
    assert ("10.66.2.12", "smb_list_shares") in planned
    assert ("10.66.2.10", "http_probe") in planned


def test_the_gate_waits_and_skipped_hosts_get_no_followups(tmp_path):
    calls = []

    def gate(results, seconds_left):
        calls.append(seconds_left)
        return Approval(by="operator", skip_hosts=["10.66.2.11", "10.66.2.99"])

    summary, planner, _, records, _ = run(tmp_path, gate=gate)
    assert len(calls) == 1 and calls[0] > 0
    followups = [s.proposal for s in summary.steps if s.phase == "followup"]
    assert followups and all(p.host != "10.66.2.11" for p in followups)
    approval = next(r for r in records if r["event"] == "approval")
    assert approval["by"] == "operator"
    assert approval["skip_hosts"] == ["10.66.2.11"]       # unknown hosts are dropped
    assert summary.results["skipped"] == ["10.66.2.11"]


def test_no_approval_in_time_ends_the_run_without_followups(tmp_path):
    summary, _, _, records, _ = run(tmp_path, gate=lambda results, left: None)
    assert summary.stopped == "no approval within 8h; the follow-ups did not run"
    assert all(s.phase == "scan" for s in summary.steps)
    assert records[-1]["event"] == "run_end"


def test_excluded_hosts_are_skipped_by_the_sweep(tmp_path):
    summary, _, runner, _, _ = run(tmp_path, exclude=["10.66.2.12"])
    sweep = runner.calls[0]
    assert sweep[sweep.index("--exclude") + 1] == "10.66.2.12"
    # The captured sweep output still lists .12; the planner ignores it as a lead.
    assert all(s.allowed for s in summary.steps)
    assert "10.66.2.12" not in summary.results["hosts"].__repr__()
    assert not any(c[-1].endswith("10.66.2.12") or "//10.66.2.12" in c[-1]
                   for c in runner.calls[1:])


def test_an_operator_stop_ends_the_run_cleanly(tmp_path):
    class StopDuringPortScan(LabReplay):
        def __call__(self, argv, timeout_s):
            if "--top-ports" in argv:
                raise StopRequested
            return super().__call__(argv, timeout_s)

    summary, _, _, records, _ = run(tmp_path, runner=StopDuringPortScan())
    assert summary.stopped == "operator"
    interrupted = [r for r in records if r.get("interrupted")]
    assert len(interrupted) == 1 and interrupted[0]["action"] == "port_scan"
    assert records[-1]["event"] == "run_end" and records[-1]["stopped"] == "operator"


def test_waiting_for_approval_is_not_the_runs_time(tmp_path):
    """An operator who approves after an hour still gets the follow-ups of a 600 s run."""
    rng, scope, clock = random.Random(42), Scope([SCOPE]), FakeClock()
    executor = CageExecutor(scope, AuditLog(tmp_path / "a.jsonl"), runner=LabReplay(),
                            sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng, scope.excluded)
    offered = []

    def slow_operator(results, wait_s):
        offered.append(wait_s)
        clock.sleep(3600)
        return Approval(by="operator")

    summary = run_scenario(executor, planner, Pacer(rng), seed=42, max_duration_s=600,
                           approval_wait_s=7200, sleep=clock.sleep, clock=clock,
                           gate=slow_operator)
    assert offered == [7200]
    assert any(s.phase == "followup" for s in summary.steps)
    assert "time limit" not in (summary.stopped or "")
