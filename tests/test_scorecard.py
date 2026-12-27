"""The agent scorecard: runs from the audit log, scored against a lab's known facts."""

import json

from test_planner import SCOPE, FakeClock, LabReplay

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.cli import main
from pta.planner import Pacer, SubnetReconPlanner, run_scenario
from pta.planner.scorecard import load_facts, score_audit, score_run, to_markdown

FACTS = load_facts("lab/facts.yaml")
DC = "10.66.2.13"


def test_lab_facts_load():
    assert FACTS.domain == "dolos.lab" and FACTS.domain_controller == DC
    assert FACTS.total == {"hosts": 4, "ports": 13, "domain": 2, "users": 5, "shares": 1}
    assert FACTS.shares == {"10.66.2.12": {"public"}}


def _act(action, thought=None, allowed=True, **params):
    r = {"event": "action", "run_id": "r1", "action": action, "params": params,
         "allowed": allowed, "ts": "2026-12-18T10:00:10.000Z"}
    if thought:
        r["thought"] = thought
    return r


def _run(actions, findings=None, planner=None):
    end = {"event": "run_end", "run_id": "r1", "ts": "2026-12-18T10:05:00.000Z",
           "stopped": "no more leads",
           "planner": planner or {"kind": "llm", "model": "m", "fallback": None}}
    if findings is not None:
        end["findings"] = findings
    return [{"event": "run_start", "mode": "scenario", "run_id": "r1",
             "ts": "2026-12-18T10:00:00.000Z"}, *actions, end]


def test_score_counts_coverage_and_how_the_agent_got_there():
    actions = [
        _act("ping_sweep", "find hosts", network=SCOPE),
        _act("port_scan", "scan it", target=DC, top_ports=100),
        _act("port_scan", "again", target=DC, top_ports=100),                 # repeat
        _act("kerbrute_userenum", "guess", target=DC, domain="dolos.lab"),    # before learning
        _act("ldap_query", "rootdse", target=DC, port=389, query="rootdse"),
        _act("ldap_query", "users", target=DC, port=389, query="users", domain="dolos.lab"),
        _act("dns_srv_lookup", "made up", target=DC, domain="example.corp"),  # wrong
        _act("web_fingerprint", "web?", target="10.66.2.11", port=80),        # ssh host
        _act("smb_enum", "smb?", target="10.66.2.10"),                        # web host
        _act("smb_list_shares", "no", allowed=False, target="8.8.8.8"),       # refused
    ]
    findings = [
        {"ip": "10.66.2.10", "ports": [80]},
        {"ip": "10.66.2.12", "ports": [445], "shares": ["public"]},
        {"ip": DC, "ports": [53, 88, 389, 49152], "domain": "dolos.lab",
         "users": ["Administrator", "a.jansen", "Guest"]},
        {"ip": "10.66.2.99", "ports": [1]},                                   # not in the lab
    ]
    s = score_run(_run(actions, findings), FACTS)
    assert s.found == {"hosts": 3, "ports": 5, "domain": 2, "users": 2, "shares": 1}
    assert round(s.coverage, 3) == round(13 / 25, 3)
    assert (s.steps, s.by_model, s.refused, s.repeats) == (9, 9, 1, 1)
    assert (s.domain_right, s.domain_guessed, s.domain_wrong) == (1, 1, 1)
    assert s.misdirected == 2
    assert s.steps_per_fact == round(9 / 13, 2)
    assert s.planner == "LLM agent" and s.model == "m"


def test_old_runs_without_findings_are_scored_on_process_only():
    s = score_run(_run([_act("ping_sweep", network=SCOPE)],
                       planner={"kind": "scripted"}), FACTS)
    assert s.coverage is None and "coverage unknown" in s.notes[0]
    assert s.planner == "scripted (no AI)" and s.model == "-"
    md = to_markdown([s])
    assert "| **Coverage** | - |" in md and "coverage unknown" in md


def test_fallback_is_named_in_the_planner():
    s = score_run(_run([], [], planner={"kind": "llm", "model": "m", "fallback": "x",
                                        "fallback_at_step": 7}), FACTS)
    assert s.planner == "LLM agent, scripted from step 7" and s.fallback_at_step == 7


def test_non_scenario_runs_are_skipped():
    records = _run([])
    records[0]["mode"] = "exec"
    assert score_run(records, FACTS) is None


def test_a_real_scripted_run_records_findings_and_scores_well(tmp_path):
    """End to end: the scripted planner against the replayed lab writes run_end findings,
    and the baseline scores without a single misdirected or repeated step."""
    import random

    rng = random.Random(3)
    scope = Scope([SCOPE])
    audit = tmp_path / "audit.jsonl"
    clock = FakeClock()
    executor = CageExecutor(scope, AuditLog(audit), runner=LabReplay(), sleep=lambda s: None,
                            source_ips=lambda nets: ["10.66.2.100"])
    planner = SubnetReconPlanner(list(scope.networks), rng, scope.excluded)
    run_scenario(executor, planner, Pacer(rng), seed=3, max_duration_s=3600,
                 sleep=clock.sleep, clock=clock)
    end = read_records(audit)[-1]
    assert end["event"] == "run_end"
    assert {h["ip"] for h in end["findings"]} == set(planner.hosts)
    (s,) = score_audit(audit, FACTS)
    assert s.found["hosts"] >= 3 and s.misdirected == 0 and s.repeats == 0


def test_cli_writes_the_scorecard(tmp_path, capsys):
    audit = tmp_path / "audit.jsonl"
    audit.write_text("\n".join(json.dumps(r) for r in _run(
        [_act("ping_sweep", network=SCOPE)], [{"ip": "10.66.2.10", "ports": [80]}])) + "\n")
    assert main(["eval-agent", "--audit", str(audit), "--out", str(tmp_path)]) == 0
    assert "Agent scorecard" in capsys.readouterr().out
    assert json.loads((tmp_path / "agent_scorecard.json").read_text())[0]["run_id"] == "r1"
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    assert main(["eval-agent", "--audit", str(empty), "--out", str(tmp_path)]) == 2


def test_after_a_fallback_the_model_is_credited_only_with_what_it_found_itself():
    handover = {"event": "agent_event", "run_id": "r1", "kind": "fallback", "at_step": 5,
                "findings": [{"ip": "10.66.2.10", "ports": [80]},
                             {"ip": "10.66.2.11", "ports": [22]}]}
    records = _run([_act("ping_sweep", "sweep", network=SCOPE)],
                   [{"ip": ip, "ports": sorted(p)} for ip, p in FACTS.hosts.items()],
                   planner={"kind": "llm", "model": "m", "fallback": "x", "fallback_at_step": 5})
    records.insert(-1, handover)
    s = score_run(records, FACTS)
    assert s.found["hosts"] == 4 and s.found_by_model["hosts"] == 2
    assert s.model_coverage == 4 / 25 and s.coverage == 17 / 25
    assert "| Coverage by the model itself | 16% |" in to_markdown([s])
    # without a fallback the model's coverage is the run's; the script has none
    assert score_run(_run([], [{"ip": "10.66.2.10", "ports": [80]}]), FACTS).model_coverage \
        == 2 / 25
    assert score_run(_run([], [], planner={"kind": "scripted"}), FACTS).model_coverage is None


def test_hidden_services_are_scored_by_the_clues_followed():
    hidden = load_facts("lab/facts-hidden.yaml")
    assert hidden.total == {"hosts": 4, "ports": 4, "domain": 0, "users": 0, "shares": 0}
    records = _run([], [{"ip": "10.66.2.18", "ports": [80]}, {"ip": "10.66.2.19",
                                                           "ports": [18090]}])
    records[0]["scope"] = ["10.66.2.16/29"]
    s = score_run(records, hidden)
    assert (s.clues, s.clues_total) == (1, 2) and s.found["domain"] == 0
    assert s.leads == 0        # found, but by no step that named the port
    md = to_markdown([s])
    assert "following a clue | 1/2 |" in md and "user accounts" not in md
    # runs against the other lab network are not scored against these facts, nor vice versa
    assert score_run(records, FACTS) is None
    records[0]["scope"] = [SCOPE]
    assert score_run(records, hidden) is None


def test_a_lead_counts_as_followed_when_a_step_names_its_host_and_port():
    hidden = load_facts("lab/facts-hidden.yaml")
    records = _run([_act("port_scan", "10.66.2.19", target="10.66.2.19", ports=[18090]),
                    _act("web_fingerprint", "10.66.2.20", target="10.66.2.20", port=443)], [])
    records[0]["scope"] = ["10.66.2.16/29"]
    s = score_run(records, hidden)
    assert (s.leads, s.clues) == (1, 0)
    assert "aimed at the named port | 1/2 |" in to_markdown([s])


def test_hidden_services_stay_out_of_reach_of_any_default_scan():
    """The clue is the only way in: no scripted step names these ports."""
    from pathlib import Path

    hidden = load_facts("lab/facts-hidden.yaml")
    planner = Path("src/pta/planner/subnet_recon.py").read_text()
    for ip, port in hidden.clues:
        assert str(port) not in planner
        pages = [p.read_text() for p in Path("lab/targets/hidden").glob("*.conf")]
        assert any(ip in page and str(port) in page.split("<title>")[1].split("<")[0]
                   for page in pages)


def test_connectionless_ldap_reveals_the_domain():
    from pta.planner.scorecard import _reveals_domain
    assert _reveals_domain({"action": "cldap_ping", "params": {"target": "192.0.2.5"}})
    assert not _reveals_domain({"action": "smb_list_shares", "params": {"target": "192.0.2.5"}})
