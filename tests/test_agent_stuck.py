"""One odd host must not cost the run: the web check tries both schemes, a repeated step goes off
the list for one question, and a model that is stuck in recon goes on to the leads."""

import json
import random

from test_llm_planner import DONE, SCAN_ALL, SWEEP, FakeModel, run, step

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.executor import ProcResult
from pta.planner.observe import Service
from pta.planner.replay import recon_steps
from pta.planner.subnet_recon import HostState, Proposal, SubnetReconPlanner, _is_tls

SHARES = step("smb_list_shares", "shares", target="10.66.2.12")
IP = "192.0.2.5"


def offered(question):
    return {a["properties"]["action"]["enum"][0] for a in question["schema"]["anyOf"]}


def look(tmp_path, answers, scheme="https", port=8443):
    """One web_fingerprint through the cage, at a server that answers over these schemes."""
    asked = []

    def runner(argv, timeout_s):
        url = argv[argv.index("-u") + 1]
        asked.append(url)
        page = {"title": "Sign in", "status_code": 200, "scheme": url.split(":")[0]}
        return ProcResult(argv, 0, json.dumps(page) if page["scheme"] in answers else "", "", 0.1)

    executor = CageExecutor(Scope(["192.0.2.0/28"]), AuditLog(tmp_path / "a.jsonl"),
                            runner=runner)
    ask = {"target": IP, "port": port, "scheme": scheme}
    outcome = executor.execute("web_fingerprint", ask)
    return Proposal("web_fingerprint", ask, "", "k"), outcome, asked


def test_the_other_scheme_is_asked_only_without_an_answer(tmp_path):
    assert look(tmp_path, {"https", "http"})[2] == [f"https://{IP}:8443"]
    assert look(tmp_path, {"http"})[2] == [f"https://{IP}:8443", f"http://{IP}:8443"]
    assert look(tmp_path, {"https"}, "http")[2] == [f"http://{IP}:8443", f"https://{IP}:8443"]


def test_the_scheme_that_answered_is_used_from_then_on(tmp_path):
    planner = SubnetReconPlanner(list(Scope(["192.0.2.0/28"]).networks), random.Random(1))
    svc = Service(8443, "https-alt", guessed=True)
    planner.hosts[IP] = HostState(IP, services={8443: svc})
    assert _is_tls(svc)
    planner.observe(*look(tmp_path, {"http"})[:2])
    assert not _is_tls(svc) and planner.hosts[IP].titles == {8443: "Sign in"}


def test_a_repeated_step_is_off_the_list_for_one_question(tmp_path):
    other = step("nse_safe", "banner", target="10.66.2.11", ports=[22], scripts=["banner"])
    model = FakeModel(SWEEP, SCAN_ALL, SHARES, SHARES, other, DONE)
    _, planner, records = run(tmp_path, model)
    asked = model.step_questions()
    assert "smb_list_shares" in offered(asked[3])
    assert offered(asked[3]) - offered(asked[4]) == {"smb_list_shares"}
    assert "smb_list_shares is not available" in asked[4]["messages"][1]["content"]
    assert "smb_list_shares" in offered(asked[5])
    assert planner.fallback is None


def test_a_scan_the_scope_still_needs_stays_on_the_list(tmp_path):
    one = step("port_scan", "one", target="10.66.2.10", top_ports=100)
    model = FakeModel(SWEEP, one, one, SCAN_ALL)
    run(tmp_path, model)
    assert "port_scan" in offered(model.step_questions()[3])


def test_stuck_in_recon_goes_on_to_the_leads_and_then_to_the_script(tmp_path):
    model = FakeModel(SWEEP, SCAN_ALL, SHARES, *[SHARES] * 6)
    _, planner, records = run(tmp_path, model)
    kinds = [r["kind"] for r in records if r["event"] == "agent_event"]
    assert kinds.index("recon_ended") < kinds.index("fallback")
    assert next(r for r in records if r.get("kind") == "recon_ended")["problem"] \
        == "the model got stuck"
    assert planner.fallback_at_step == 3


def test_the_recon_of_a_run_that_fell_back_can_be_replayed(tmp_path):
    junk = {"thought": "hmm", "done": False, "action": "rm_rf", "params": {}}
    model = FakeModel(SWEEP, step("port_scan", "one", target="10.66.2.10", top_ports=100),
                      junk, junk, junk)
    summary, _, records = run(tmp_path, model)
    scope = next(r for r in records if r["event"] == "run_start")["scope"]
    for whole in (False, True):
        steps = recon_steps(tmp_path / "audit.jsonl", scope, whole=whole)
        assert [s["action"] for s in steps] == ["ping_sweep", "port_scan"] < [
            s.proposal.action for s in summary.steps]
