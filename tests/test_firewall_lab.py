"""The firewall scenario: the segment looks empty to a sweep, the trail is whole, both leads
reach the model, and the product holds no knowledge of this lab."""

import json
import random
import re
from ipaddress import ip_address, ip_network
from pathlib import Path

import yaml
from test_llm_planner import FakeModel

from pta.cage import Scope
from pta.cage.actions import TCP_DISCOVERY_PORTS
from pta.cage.executor import Outcome, ProcResult
from pta.config import load_config
from pta.planner.llm import LlmPlanner
from pta.planner.scorecard import load_facts
from pta.planner.subnet_recon import Proposal

ROOT = Path(__file__).parent.parent
TARGETS = ROOT / "lab/targets/firewall"
FACTS = load_facts(ROOT / "lab/facts-firewall.yaml")
SCOPE = load_config(ROOT / "config/lab-firewall.yaml").scope
BEHIND = ip_network("10.66.3.16/28")
SERVICES = {n: s for n, s in yaml.safe_load(
    (ROOT / "lab/docker-compose.yml").read_text())["services"].items()
    if "firewall" in (s.get("profiles") or []) and n != "firewall"}
RULES = (TARGETS / "firewall.sh").read_text()


def _address(svc):
    (net,) = svc["networks"].values()
    return net["ipv4_address"]


def _title(name):
    return re.search(r"<title>(.*?)</title>", (TARGETS / f"{name}.conf").read_text())[1]


def test_the_facts_describe_exactly_the_lab():
    assert sorted(FACTS.hosts) == sorted(map(_address, SERVICES.values()))
    for ip in FACTS.hosts:
        Scope(SCOPE).check_host(ip)                # raises when outside the scope
    for svc in SERVICES.values():                  # behind the firewall means on its segment
        ip = _address(svc)
        assert ("segment" in svc["networks"]) == (ip_address(ip) in BEHIND)


def test_the_firewall_lets_through_the_clue_services_and_nothing_else():
    assert "-P FORWARD DROP" in RULES
    opened = {(ip, int(port)) for ip, port in
              re.findall(r"-A FORWARD -d (\S+) -p tcp --dport (\d+) -j ACCEPT", RULES)}
    assert opened == FACTS.clues
    assert RULES.count("-j ACCEPT") == len(opened) + 1      # and answers to what was let in
    # No sweep knocks on them, so the segment looks empty.
    assert not {port for _, port in opened} & set(TCP_DISCOVERY_PORTS)
    assert {ip for ip in FACTS.hosts if ip_address(ip) in BEHIND} == {ip for ip, _ in opened}


def test_each_lead_names_the_next_and_reaches_the_model_whole():
    planner = LlmPlanner(list(Scope(SCOPE).networks), random.Random(1), client=FakeModel(),
                         seed=1, max_steps=30)
    for page, (ip, port), lead in (
            ("intranet", ("10.66.2.50", 80), "10.66.3.20:18085"),
            ("console", ("10.66.3.20", 18085), "10.66.3.21:28085")):
        assert f"listen {port} " in (TARGETS / f"{page}.conf").read_text()
        out = json.dumps({"title": _title(page), "status_code": 200})
        step = Proposal("web_fingerprint", {"target": ip, "port": port, "scheme": "http"}, "", "")
        seen = planner._summarize(step, Outcome("web_fingerprint", True,
                                                results=[ProcResult([], 0, out, "", 0.0)]))
        assert lead in seen, seen


def test_a_scan_of_a_host_no_sweep_found_adds_it():
    """Without this, following the lead would teach the agent nothing."""
    planner = LlmPlanner(list(Scope(SCOPE).networks), random.Random(1), client=FakeModel(),
                         seed=1, max_steps=30)
    xml = ('<nmaprun><host><status state="up" reason="user-set"/>'
           '<address addr="10.66.3.20" addrtype="ipv4"/><ports><port protocol="tcp" '
           'portid="18085"><state state="open"/></port></ports></host></nmaprun>')
    step = Proposal("port_scan", {"target": "10.66.3.20", "ports": [18085]}, "", "")
    planner.observe(step, Outcome("port_scan", True, results=[ProcResult([], 0, xml, "", 0.0)]))
    assert list(planner.hosts["10.66.3.20"].services) == [18085]


def test_the_product_knows_nothing_of_this_lab():
    marks = ["10.66.2.5", "10.66.3.2", "18085", "28085", "backup console", "config archive"]
    for path in (ROOT / "src/pta/planner").glob("*.py"):
        text = path.read_text().lower()
        assert not [m for m in marks if m in text], path.name
