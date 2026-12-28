"""Recon from an earlier run is repeated without the model; the model starts at part 2."""

import random
from pathlib import Path

import pytest
from test_moments import Answers

from pta.cage import AuditLog, CageExecutor, Scope
from pta.planner.moments import FakeNet
from pta.planner.replay import ReplayPlanner, recon_steps
from pta.planner.run import Pacer, run_scenario

NET = "192.0.2.0/28"
HOSTS = {"192.0.2.2": {"ports": {80: "http"}, "titles": {80: "Wiki - admin on 192.0.2.5:19443"}},
         "192.0.2.5": {"rare": {19443: "https"}, "silent": True}}
STEPS = [{"action": "ping_sweep", "params": {"network": NET}},
         {"action": "port_scan", "params": {"targets": ["192.0.2.2"]}},
         {"action": "web_fingerprint", "params": {"target": "192.0.2.2", "port": 80}}]
LEAD = {"leads": [{"step": 3, "address": "192.0.2.5", "port": 19443, "why": "admin page"}]}
CHECK = {"thought": "t", "done": False, "action": "port_check",
         "params": {"target": "192.0.2.5", "ports": [19443]}}


def replay(path: Path, client, steps, more=1, readings=0, **options):
    scope = Scope([NET])
    executor = CageExecutor(scope, AuditLog(path), runner=FakeNet(HOSTS), sleep=lambda s: None)
    planner = ReplayPlanner(list(scope.networks), random.Random(1), client=client, seed=1,
                            recorded=steps, readings=readings, max_steps=len(steps) + more,
                            **options)
    summary = run_scenario(executor, planner, Pacer(random.Random(1)), seed=1,
                           max_duration_s=600, max_steps=len(steps) + more,
                           sleep=lambda s: None, attack_paths=False, log_marker=False)
    return summary, planner


def test_the_model_is_first_asked_after_the_recorded_steps(tmp_path):
    client = Answers(LEAD, CHECK)
    summary, planner = replay(tmp_path / "a.jsonl", client, STEPS)
    assert [s.proposal.action for s in summary.steps] == [
        "ping_sweep", "port_scan", "web_fingerprint", "port_scan"]
    assert len(client.readings) == 1 and len(client.messages) == 1
    assert "part 2, leads" in client.messages[0][1]["content"]
    assert 19443 in planner.hosts["192.0.2.5"].services


def test_a_replay_can_be_replayed_from_its_own_log(tmp_path):
    log = tmp_path / "a.jsonl"
    replay(log, Answers(LEAD, CHECK), STEPS)
    again = recon_steps(log, [NET])
    assert [s["action"] for s in again] == [s["action"] for s in STEPS]    # recon only
    summary, _ = replay(tmp_path / "b.jsonl", Answers(LEAD, CHECK), again)
    assert all(s.allowed for s in summary.steps)


def test_readings_only_ask_what_the_results_name(tmp_path):
    client = Answers(LEAD, {"leads": []}, LEAD)
    summary, planner = replay(tmp_path / "a.jsonl", client, STEPS, readings=3)
    assert [leads for leads, _ in planner.read] == [["192.0.2.5:19443"], [], ["192.0.2.5:19443"]]
    assert len(summary.steps) == 3 and not client.messages


def test_a_step_outside_the_scope_is_refused_in_a_replay_too(tmp_path):
    outside = {"action": "port_scan", "params": {"target": "198.51.100.1"}}
    summary, _ = replay(tmp_path / "a.jsonl", Answers(LEAD), [*STEPS, outside], readings=1)
    assert [s.allowed for s in summary.steps] == [True, True, True, False]


def test_another_scope_or_no_recon_is_an_error(tmp_path):
    log = tmp_path / "a.jsonl"
    AuditLog(log).record("run_start", scope=[NET])
    with pytest.raises(ValueError, match="whose recon ended"):
        recon_steps(log, [NET])
    replay(log, Answers(LEAD), STEPS, readings=1)
    with pytest.raises(ValueError, match="another scope"):
        recon_steps(log, ["198.51.100.0/24"])


def asked(client):
    """A clock on which every question to the model takes 100 seconds."""
    return lambda: 100 * (len(client.messages) + len(client.readings))


def test_the_time_limit_starts_after_the_replay(tmp_path):
    client = Answers(LEAD, CHECK, CHECK, CHECK)
    summary, planner = replay(tmp_path / "a.jsonl", client, STEPS, more=9, model_s=150,
                              clock=asked(client))
    assert len(summary.steps) == 4 and len(client.messages) == 1
    assert planner.fallback is None


def test_the_instructions_are_read_before_the_time_starts(tmp_path):
    client = Answers({"ready": True}, LEAD, CHECK)
    summary, _ = replay(tmp_path / "a.jsonl", client, STEPS, warm_up=True)
    warm, first = client.messages
    assert warm[0] == first[0] and "192.0.2" not in warm[1]["content"]   # no result in it
    assert len(summary.steps) == 4


def test_a_whole_run_goes_on_where_it_ended(tmp_path):
    log = tmp_path / "a.jsonl"
    replay(log, Answers(LEAD, CHECK), STEPS)
    AuditLog(log).record("action", action="log_marker_web", params={})     # another run's
    recorded = recon_steps(log, [NET], whole=True)
    assert [s["part"] for s in recorded] == [1, 1, 1, 2]
    look = {"thought": "t", "done": False, "action": "web_fingerprint",
            "params": {"target": "192.0.2.5", "port": 19443, "scheme": "https"}}
    client = Answers(look)
    summary, _ = replay(tmp_path / "b.jsonl", client, recorded)
    assert not client.readings                       # that run had read its results
    assert "192.0.2.5 (web_fingerprint" in client.messages[0][1]["content"]
    assert len(summary.steps) == 5 and summary.steps[-1].allowed


def test_the_time_limit_holds_after_an_unusable_answer_too(tmp_path):
    repeat = {"thought": "t", "done": False, "action": "ping_sweep", "params": {"network": NET}}
    client = Answers(LEAD, repeat, repeat, repeat)
    summary, planner = replay(tmp_path / "a.jsonl", client, STEPS, more=9, model_s=150,
                              clock=asked(client))
    assert len(summary.steps) == 3 and len(client.messages) == 1
    assert planner.fallback is None
