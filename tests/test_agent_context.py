"""The model's standing instructions are general, and Dolos repairs or turns away wasted turns."""

import json
import random
import re
from pathlib import Path

from test_llm_planner import SCAN_ALL, SWEEP, FakeModel, run, step

from pta.cage import Scope
from pta.cage.executor import Outcome, ProcResult
from pta.planner.llm import LLM_ACTIONS, SYSTEM_PROMPT, TOOL_NOTES, LlmPlanner
from pta.planner.observe import Service
from pta.planner.subnet_recon import HostState, Proposal

ROOT = Path(__file__).parent.parent
IP = "192.0.2.5"


def planner_with(*ports, product=""):
    planner = LlmPlanner(list(Scope(["192.0.2.0/24"]).networks), random.Random(1),
                         client=FakeModel(), seed=1, max_steps=30)
    planner.hosts[IP] = HostState(IP, services={p: Service(p, "http", product, "") for p in ports})
    planner.port_scanned.add(IP)
    return planner


def test_the_instructions_hold_nothing_of_any_practice_lab():
    text = SYSTEM_PROMPT.lower()
    assert not re.findall(r"\d+\.\d+\.\d+\.\d+", text)
    for facts in (ROOT / "lab").glob("facts*.yaml"):
        for port in re.findall(r"\b\d{5}\b", facts.read_text()):    # the labs' hidden ports
            assert port not in text, (facts.name, port)
    for word in ("dolos.lab", "backup console", "config archive", "finance", "intranet", "nas"):
        assert not re.search(rf"\b{re.escape(word)}\b", text), word


def test_a_page_title_stays_known_but_dolos_does_not_point_at_it():
    planner = planner_with(80)
    out = json.dumps({"title": "Wiki - admin on 192.0.2.77:9443", "status_code": 200})
    planner.observe(Proposal("web_fingerprint", {"target": IP, "port": 80}, "", "k"),
                    Outcome("web_fingerprint", True, results=[ProcResult([], 0, out, "", 0.0)]))
    planner.history.clear()                       # many steps later
    before, rest = planner._user_message().split("<scan_data>")
    known, after = rest.split("</scan_data>")
    assert "admin on 192.0.2.77:9443" in known
    assert "192.0.2.77" not in before + after     # noticing the lead is up to the model


def test_two_port_selectors_are_repaired_instead_of_refused(tmp_path):
    both = step("port_scan", "check", target="10.66.2.10", ports=[8443], top_ports=100)
    summary, _, records = run(tmp_path, FakeModel(SWEEP, SCAN_ALL, both))
    done = next(s for s in summary.steps if s.proposal.params.get("ports") == [8443])
    assert done.allowed and "top_ports" not in done.proposal.params
    assert [r["kind"] for r in records if r.get("kind") == "repaired"] == ["repaired"]


def test_a_repair_never_widens_what_was_asked():
    planner = planner_with()
    ask = {"target": IP, "targets": ["192.0.2.6"], "ports": [], "top_ports": 100}
    assert planner._repair("port_scan", ask) == {"targets": [IP, "192.0.2.6"], "top_ports": 100}
    other = {"target": IP, "ports": [80], "top_ports": 5}
    assert planner._repair("nse_safe", other) == other


def test_the_same_version_scan_in_other_words_is_a_repeat():
    planner = planner_with(80, 8080, product="nginx")
    planner.version_scanned.update({(IP, 80), (IP, 8080)})
    ask = {"target": IP, "ports": [80]}
    assert "already identified" in planner._versions_known("service_detect", ask)
    assert planner._versions_known("vuln_scan", ask) is None       # that adds the KEV check
    planner.hosts[IP].services[80] = Service(80, "http", "", "")
    assert planner._versions_known("service_detect", ask) is None  # still unknown: try again


def test_a_placeholder_from_the_examples_never_runs(tmp_path):
    """A small model may copy an example as it stands; the cage refuses it."""
    copied = step("ping_sweep", "copied", network="<range>")
    summary, _, _ = run(tmp_path, FakeModel(SWEEP, SCAN_ALL, copied))
    assert [s.allowed for s in summary.steps if s.proposal.thought == "copied"] == [False]


def test_every_action_the_instructions_name_is_one_the_model_can_choose():
    text = SYSTEM_PROMPT.split("Answer with JSON only")[0]
    named = set(re.findall(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b", text)) - {
        "top_ports", "port_scanned", "scan_data", "step_results", "open_leads"}
    assert {"vuln_scan", "udp_scan", "adcs_endpoint_discovery"} <= named
    assert named <= {*LLM_ACTIONS, "port_check"}, named - set(LLM_ACTIONS)
    assert "smb2-security-mode" in TOOL_NOTES["nse_safe"]


def test_the_model_still_sees_its_first_steps_late_in_a_full_run():
    planner = planner_with(80)
    planner.history = [f"step {n}: tls_cert_inspect: names host{n}.example " + "x" * 400
                       for n in range(1, 31)]
    results = planner._user_message().split("<step_results>")[1].split("</step_results>")[0]
    lines = results.strip().splitlines()
    assert len(lines) == 30 and "host1.example" in lines[0]
    assert len(lines[0]) < 280 and len(lines[-1]) > 400       # older results are cut shorter


def test_each_message_ends_with_the_same_general_questions():
    end = planner_with(80)._user_message().split("Before you choose")[1]
    assert end.endswith("or answer done: true.")
    assert IP not in end                                      # a question, not a pointer


def test_a_network_that_was_never_swept_is_named_until_it_is():
    planner = LlmPlanner(list(Scope(["192.0.2.0/25", "198.51.100.0/28"]).networks),
                         random.Random(1), client=FakeModel(), seed=1, max_steps=30)

    def sweep(network):
        planner.observe(Proposal("ping_sweep", {"network": network}, "", network),
                        Outcome("ping_sweep", True,
                                results=[ProcResult([], 0, "<nmaprun/>", "", 0.0)]))

    sweep("192.0.2.0/26")
    assert "never swept: 192.0.2.0/25, 198.51.100.0/28" in planner._open_objectives()
    sweep("192.0.2.64/26")                        # two halves make the whole
    assert "never swept: 198.51.100.0/28" in planner._open_objectives()
    sweep("198.51.100.0/28")
    assert "never swept" not in planner._open_objectives()


def test_nothing_in_a_message_asks_for_versions():
    """Such a line once outweighed the instructions and cost a run half its steps."""
    planner = planner_with(80, 445)
    planner._swept = list(planner.networks)
    assert planner._open_objectives() == ""
    message = planner._user_message()
    assert "never identified" not in message and "software" not in message


def test_a_scan_result_is_not_repeated_once_the_hosts_list_has_it():
    planner = planner_with(80)
    scan = 'step {}: port_scan {{"target": "192.0.2.5"}}: '
    planner.history = [scan.format(1) + "open 80 http?", scan.format(2) + "nothing open",
                       scan.format(3) + "192.0.2.5 not scanned (the scan was cut off)",
                       "step 4: nse_safe {}: 80/banner: open door", scan.format(5) + "open 81",
                       scan.format(6) + "open 82", scan.format(7) + "open 83"]
    text = planner._user_message()
    assert "step 1: port_scan" in text and "open 80 http?" not in text
    for kept in ("nothing open", "cut off", "open door", "open 81", "open 83"):
        assert kept in text


def nmap_xml(*ports):
    found = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/></port>'
                    for p in ports)
    return (f'<nmaprun><host><status state="up"/><address addr="{IP}" addrtype="ipv4"/>'
            f'<ports>{found}</ports></host>'
            '<runstats><finished exit="success"/></runstats></nmaprun>')


def learned(planner, action, out, **params):
    planner.observe(Proposal(action, {"target": IP, **params}, "", str(len(planner.history))),
                    Outcome(action, True, results=[ProcResult([], 0, out, "", 0.0)]))
    return planner.history[-1]


def test_nothing_open_says_which_ports_were_checked():
    planner = planner_with()
    wide = learned(planner, "port_scan", nmap_xml(), top_ports=1000)
    assert wide.endswith("nothing open among the 1000 most common TCP ports; "
                         "other ports were not checked")
    assert "100 most common TCP" in learned(planner, "port_scan", nmap_xml())
    assert "the TCP ports asked for" in learned(planner, "port_scan", nmap_xml(), ports=[8443])
    assert "20 most common UDP" in learned(planner, "udp_scan", nmap_xml())
    assert "not checked" not in learned(planner, "port_scan", nmap_xml(81), ports=[81])
    several = learned(planner, "port_scan", nmap_xml(), target=None, targets=[IP, "192.0.2.6"])
    assert several.count("other ports were not checked") == 1      # said once, not per host


def test_no_response_names_the_other_scheme_until_it_was_tried():
    planner = planner_with(8443)
    first = learned(planner, "web_fingerprint", "", port=8443, scheme="https")
    assert first.endswith("no response over https; http was not tried")
    assert learned(planner, "web_fingerprint", "", port=8443).endswith("no response over http")
    # a port that no scan saw open: the other scheme is no advice there
    closed = learned(planner, "web_fingerprint", "", port=81)
    assert closed.endswith("no response over http; no scan showed port 81 open on this host")
