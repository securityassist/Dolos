"""The model's standing instructions are general, and Dolos repairs or turns away wasted turns."""

import json
import random
import re
from pathlib import Path

from test_llm_planner import SCAN_ALL, SWEEP, FakeModel, run, step

from pta.cage import Scope
from pta.cage.executor import Outcome, ProcResult
from pta.planner.llm import SYSTEM_PROMPT, LlmPlanner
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
