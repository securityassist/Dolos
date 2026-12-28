"""A run in two parts: recon goes broad, then the model reads its results for leads and follows
them. The leads are the model's own: Dolos drops impossible ones and crosses off checked ones."""

from pathlib import Path

import pytest
from test_llm_planner import DONE, SCAN_ALL, SWEEP, FakeModel, run, step
from test_moments import Answers

from pta.cage.actions import REGISTRY
from pta.cage.executor import Outcome, ProcResult
from pta.planner.leads import LEADS_PROMPT, Lead, read_answer
from pta.planner.llm import LlmError, action_catalog
from pta.planner.moments import load_moments, prepare
from pta.planner.observe import Service
from pta.planner.subnet_recon import HostState, Proposal

TITLE = load_moments(Path(__file__).parent.parent / "lab/moments.yaml")[0]
STEP = {"thought": "t", "done": False, "action": "nse_safe",
        "params": {"target": "10.20.1.3", "ports": [22], "scripts": ["banner"]}}
FOUND = {"step": 4, "address": "10.20.2.5", "port": 19080, "why": "page title <b>"}
CHECK = {"thought": "t", "done": False, "action": "port_check",
         "params": {"target": "10.20.2.5", "ports": [19080]}}


def said(client, turn=-1):
    return client.messages[turn][1]["content"]


def take(executor, planner):
    p = planner.next()
    planner.observe(p, executor.execute(p.action, p.params))
    return p


def test_the_reading_gets_the_results_and_no_actions(tmp_path):
    client = Answers({"leads": [FOUND]}, CHECK)
    _, planner = prepare(TITLE, client, tmp_path)
    planner.next()
    system, user = (m["content"] for m in client.readings[0])
    assert "port_check" not in system + user and "tickets moved to 10.20.2.5:19080" in user
    assert "- 10.20.2.5:19080 (step 4: page title (b))\n" in said(client)
    assert [e["leads"] for e in planner.drain_events()] == [["10.20.2.5:19080"]]


def test_a_lead_the_model_does_not_see_is_not_handed_to_it(tmp_path):
    client = Answers({"leads": []}, STEP)
    _, planner = prepare(TITLE, client, tmp_path)
    planner.next()
    assert planner.leads == [] and "No lead is open" in said(client)


def test_a_checked_lead_is_crossed_off_and_the_results_are_read_again(tmp_path):
    client = Answers({"leads": [FOUND]}, CHECK, STEP, {"leads": [FOUND]}, STEP)
    executor, planner = prepare(TITLE, client, tmp_path)
    take(executor, planner)
    assert planner._open_leads() == []
    planner.step_no += 5
    planner.next()
    assert len(client.readings) == 2
    assert "leave these out: 10.20.2.5:19080" in client.readings[1][1]["content"]
    assert planner.leads == planner.leads[:1]            # listed once, not again


def test_a_failed_reading_does_not_end_the_model_s_run(tmp_path):
    class Failing(Answers):
        def chat(self, messages, schema, seed, temperature=0.4):
            if "leads" in schema.get("properties", {}):
                raise LlmError("the model's answer is not JSON")
            return super().chat(messages, schema, seed, temperature)

    _, planner = prepare(TITLE, Failing(STEP), tmp_path)
    assert planner.next().action == "nse_safe" and planner.fallback is None
    assert planner.drain_events()[0]["kind"] == "reading_failed"


RESULTS = ["step 4: title moved to 10.0.0.7:9443", "step 5: share old-10.0.0.8, sync_10.0.0.9",
           "step 6: 110.0.0.61 and 10.0.0.60 and 10.0.0.5.1"]


@pytest.mark.parametrize(("item", "lead"), [
    ({"address": "10.0.0.7", "port": 9443}, "10.0.0.7:9443"),
    ({"address": "10.0.0.7", "port": 443}, "10.0.0.7"),       # 443 is only part of 9443
    ({"address": "10.0.0.8", "port": None}, "10.0.0.8"),
    ({"address": "10.0.0.9", "port": 99999}, "10.0.0.9"),
    ({"address": "10.0.0.6", "port": None}, None),            # part of a longer number
    ({"address": "10.0.0.61", "port": None}, None),
    ({"address": "10.0.0.5", "port": None}, None),
    ({"address": "10.0.0.77", "port": None}, None),           # in no result: made up
    ({"address": "files.example", "port": None}, None),
    ("10.0.0.7", None),
])
def test_only_what_a_result_names_can_be_a_lead(item, lead):
    leads, _ = read_answer({"leads": [item]}, RESULTS, lambda ip: True)
    assert [str(x) for x in leads] == ([lead] if lead else [])


def test_an_address_outside_the_scope_is_never_a_lead():
    leads, dropped = read_answer({"leads": [{"address": "10.0.0.7", "port": 9443}]}, RESULTS,
                                 lambda ip: False)
    assert leads == [] and dropped == ["10.0.0.7"]
    assert read_answer({"leads": "none"}, RESULTS, lambda ip: True) == ([], [])


def test_a_scope_or_an_exclusion_decides_what_may_be_looked_at(tmp_path):
    _, planner = prepare(TITLE, Answers(), tmp_path)
    assert planner._may_look_at("10.20.2.5") and not planner._may_look_at("10.20.9.9")
    planner.skipped.add("10.20.2.5")
    assert not planner._may_look_at("10.20.2.5")


def test_a_lead_without_a_port_needs_a_scan_of_the_top_1000(tmp_path):
    executor, planner = prepare(TITLE, Answers(), tmp_path)
    planner.leads = [Lead("10.20.2.5")]
    for top_ports, open_leads in ((100, 1), (1000, 0)):
        client = planner.client
        client.answers = [step("port_scan", target="10.20.2.5", top_ports=top_ports)]
        take(executor, planner)
        assert len(planner._open_leads()) == open_leads


def test_recon_ends_when_every_host_had_its_first_look(tmp_path):
    looks = [step("web_fingerprint", target="10.66.2.10", port=80, scheme="http"),
             step("nse_safe", target="10.66.2.11", ports=[22], scripts=["banner"]),
             step("smb_list_shares", target="10.66.2.12")]
    model = FakeModel(SWEEP, SCAN_ALL, *looks)
    _, planner, records = run(tmp_path, model)
    ended = [r for r in records if r.get("kind") == "recon_ended"]
    assert [(e["problem"], e["at_step"]) for e in ended] == [("every host had its first look", 5)]
    asked = [q["messages"][1]["content"] for q in model.step_questions()]
    assert ("first look is not finished: 10.66.2.10 (web_fingerprint), 10.66.2.11 (nse_safe), "
            "10.66.2.12 (smb_list_shares)") in asked[2]
    assert "part 1, recon" in asked[4] and "part 2, leads" in asked[5]


def test_recon_stops_at_its_time_or_its_share_of_the_steps(tmp_path):
    now = [0.0]
    _, planner = prepare(TITLE, Answers(STEP, STEP), tmp_path, recon_s=1800,
                         clock=lambda: now[0])
    planner.part = 1
    planner._next_part()
    assert planner.part == 1
    now[0] = 1800
    planner._next_part()
    assert planner.part == 2
    planner.part, now[0], planner.proposed = 1, 0, 20
    planner._next_part()
    assert planner.part == 2


def test_done_in_recon_starts_part_2_and_the_last_results_are_still_read(tmp_path):
    model = FakeModel(SWEEP, SCAN_ALL, DONE, DONE, DONE)
    _, planner, records = run(tmp_path, model)
    kinds = [r["kind"] for r in records if r.get("event") == "agent_event"]
    assert kinds == ["done_challenged", "recon_ended", "read_results", "done"]


def test_the_question_for_leads_holds_nothing_of_a_lab():
    assert not any(c.isdigit() for c in LEADS_PROMPT)


@pytest.mark.parametrize("known", [True, False])
def test_an_ldap_query_gets_the_domain_only_if_its_host_gave_it(tmp_path, known):
    _, planner = prepare(TITLE, Answers(), tmp_path)
    host = planner.hosts["10.20.1.4"]
    host.domain = "orchard.test" if known else None
    fixed = planner._repair("ldap_query", {"target": host.ip, "query": "users"})
    assert fixed.get("domain") == host.domain


def test_a_named_port_has_its_own_action_that_runs_as_a_port_scan(tmp_path):
    client = Answers({"thought": "t", "done": False, "action": "port_check",
                      "params": {"target": "10.20.2.5", "ports": [19080]}})
    executor, planner = prepare(TITLE, client, tmp_path)
    step = planner.next()
    assert step.action == "port_scan" and step.params["ports"] == [19080]
    planner.observe(step, executor.execute(step.action, step.params))
    assert planner.history[-1].startswith('step 7: port_check {"ports": [19080]')   # its own words
    offered = {a["action"]: a["params"] for a in action_catalog()}
    assert set(offered["port_check"]) == {"target", "ports"}
    assert "ports" not in offered["port_scan"] and "top_ports" in offered["port_scan"]
    assert "port_check" not in REGISTRY              # the cage knows one action: port_scan


def test_one_scan_checks_every_lead_without_a_port(tmp_path):
    scan = {"thought": "t", "done": False, "action": "port_scan",
            "params": {"targets": ["10.20.2.5", "10.20.2.6"], "top_ports": 1000}}
    client = Answers(scan)
    executor, planner = prepare(TITLE, client, tmp_path)
    planner.leads = [Lead(ip, step=4, why="a list") for ip in ("10.20.2.5", "10.20.2.6")]
    p = planner.next()
    assert ('port_scan with {"targets": ["10.20.2.5", "10.20.2.6"], "top_ports": 1000}'
            in said(client))
    planner.observe(p, executor.execute(p.action, p.params))
    assert planner._open_leads() == []


def known(planner, ip, *services, swept=True):
    planner.hosts[ip] = HostState(ip, services={s.port: s for s in services})
    planner.port_scanned.add(ip)
    if swept:
        planner._swept_up.add(ip)


def test_a_guessed_name_on_an_unusual_port_gets_a_web_look(tmp_path):
    _, planner = prepare(TITLE, Answers(), tmp_path)
    planner.hosts.clear()
    known(planner, "10.20.1.10", Service(8081, "blackice-icecap", guessed=True))
    known(planner, "10.20.1.11", Service(8081, "ajp13"))                 # nmap identified it
    known(planner, "10.20.1.12", Service(22, "ssh", guessed=True))
    known(planner, "10.20.1.13", Service(3306, "mysql", guessed=True))   # has its own check
    assert planner._first_looks() == {"10.20.1.10": ["web_fingerprint"],
                                      **{f"10.20.1.{n}": ["nse_safe"] for n in (11, 12, 13)}}


def test_hosts_that_a_result_named_get_their_first_look_first(tmp_path):
    _, planner = prepare(TITLE, Answers(), tmp_path)
    planner.hosts.clear()
    known(planner, "10.20.1.10")
    known(planner, "10.20.1.11", Service(80, "http"))
    known(planner, "10.20.2.5", Service(19080, ""), swept=False)
    assert list(planner._first_looks()) == ["10.20.2.5", "10.20.1.11", "10.20.1.10"]


def test_a_sweep_marks_its_hosts_and_a_scan_does_not(tmp_path):
    executor, planner = prepare(TITLE, Answers({"leads": [FOUND]}, CHECK), tmp_path)
    take(executor, planner)
    assert "10.20.2.5" in planner.hosts and "10.20.2.5" not in planner._swept_up
    assert "10.20.1.3" in planner._swept_up


def test_a_web_look_is_done_when_a_page_came_back_or_both_schemes_were_tried(tmp_path):
    _, planner = prepare(TITLE, Answers(), tmp_path)
    planner.hosts.clear()
    known(planner, "10.20.1.10", Service(18443, ""))

    def look(scheme, out):
        ask = {"target": "10.20.1.10", "port": 18443, "scheme": scheme}
        planner.observe(Proposal("web_fingerprint", ask, "", scheme),
                        Outcome("web_fingerprint", True, results=[ProcResult([], 0, out, "", 0.0)]))
        return planner._first_looks()

    page = '{"title": "Wiki", "status_code": 200}'
    assert look("https", "") == {"10.20.1.10": ["web_fingerprint on port 18443 over http"]}
    assert look("http", page) == {}
    planner._web_tried.clear()
    planner._web_answered.clear()
    look("https", "")
    assert look("http", "") == {}              # no page either way: not asked for again
    planner._web_tried.clear()
    assert look("https", page) == {}


def test_a_later_reading_shows_the_new_results_apart(tmp_path):
    client = Answers({"leads": [FOUND]}, CHECK, STEP, {"leads": []}, STEP)
    executor, planner = prepare(TITLE, client, tmp_path)
    take(executor, planner)
    take(executor, planner)
    planner._read_results()
    first, second = (reading[1]["content"] for reading in client.readings[:2])
    assert "new_results" not in first
    old, new = second.split("New since your last reading:")
    assert "step 6:" in old and "step 7:" not in old
    assert "step 7: port_check" in new and "step 6:" not in new


def test_a_few_ports_do_not_check_a_lead_without_a_port(tmp_path):
    narrow = {**CHECK, "params": {"target": "10.20.2.5", "ports": [80, 443]}}
    client = Answers(narrow, STEP)
    executor, planner = prepare(TITLE, client, tmp_path)
    planner.leads = [Lead("10.20.2.5", step=4, why="a list"), Lead("10.20.2.6", 9000)]
    planner._read_at = planner.step_no
    take(executor, planner)
    assert "only port" not in said(client, 0) and "Leads with a port first" in said(client, 0)
    planner.next()
    assert "10.20.2.5 (step 4: a list); only port 80, 443 checked so far" in said(client)
