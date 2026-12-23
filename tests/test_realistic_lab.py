"""The realistic scenario: is the comparison fair? The facts match the lab, every lead is
visible to the model in what it is shown, and the product holds no knowledge of this lab."""

import json
import random
import re
from pathlib import Path

import yaml
from test_llm_planner import FakeModel

from pta.cage import Scope
from pta.cage.executor import Outcome, ProcResult
from pta.config import load_config
from pta.planner.llm import LlmPlanner
from pta.planner.scorecard import load_facts
from pta.planner.subnet_recon import Proposal

ROOT = Path(__file__).parent.parent
FACTS = load_facts(ROOT / "lab/facts-realistic.yaml")
COMPOSE = yaml.safe_load((ROOT / "lab/docker-compose.yml").read_text())
SERVICES = {name: svc for name, svc in COMPOSE["services"].items()
            if "realistic" in (svc.get("profiles") or [])}
CONFS = ROOT / "lab/targets/realistic"


def _ip(svc):
    return svc["networks"]["lab"]["ipv4_address"]


def _titles():
    """(ip, port) -> page title, from the nginx config each service mounts."""
    out = {}
    for svc in SERVICES.values():
        for vol in svc.get("volumes") or []:
            src = vol.split(":")[0]
            if src.endswith(".conf") and "nginx" in vol:
                for block in (CONFS / Path(src).name).read_text().split("server {")[1:]:
                    ports = [int(p) for p in re.findall(r"listen (\d+)", block)]
                    title = re.search(r"<title>(.*?)</title>", block)[1]
                    for port in ports:
                        out[_ip(svc), port] = title
    return out


TITLES = _titles()


def test_the_facts_describe_exactly_the_lab():
    assert sorted(FACTS.hosts) == sorted(_ip(s) for s in SERVICES.values())
    scope = load_config(ROOT / "config/lab-realistic.yaml").scope
    for ip in FACTS.hosts:
        Scope(scope).check_host(ip)                # raises when outside the scope
    for (ip, port) in TITLES:                      # every web port is a fact
        assert port in FACTS.hosts[ip], (ip, port)
    for ip, ports in FACTS.hosts.items():          # and every fact port is served
        served = {p for (i, p) in TITLES if i == ip}
        if 445 in ports:
            served.add(445)
        if 22 in ports:
            served.add(22)
        assert served == ports, (ip, ports, served)


def test_every_lead_reaches_the_model_whole():
    """A lead counts only if the model is shown it: the title of a web_fingerprint result."""
    planner = LlmPlanner(list(Scope(["10.66.2.32/28"]).networks), random.Random(1),
                         client=FakeModel(), seed=1, max_steps=30)
    leads = {"10.66.2.38:18080": ("10.66.2.37", 80), "port 28080": ("10.66.2.40", 80),
             "share exports on 10.66.2.39": ("10.66.2.38", 18080)}
    for text, (ip, port) in leads.items():
        out = json.dumps({"title": TITLES[ip, port], "status_code": 200})
        p = Proposal("web_fingerprint", {"target": ip, "port": port, "scheme": "http"}, "", "")
        seen = planner._summarize(p, Outcome("web_fingerprint", True,
                                             results=[ProcResult([], 0, out, "", 0.0)]))
        assert text in seen, seen


def test_the_hidden_services_are_outside_the_top_ports_and_named_as_clues():
    for ip, port in FACTS.clues:
        assert port > 10000 and (ip, port) in TITLES
    assert set(FACTS.high_value) >= {f"{ip}:{port}" for ip, port in FACTS.clues}
    assert FACTS.fragile == {"10.66.2.36"} and 9100 in FACTS.hosts["10.66.2.36"]


def test_the_product_knows_nothing_of_this_lab():
    """No address, port or lead text of this lab in the planner or its prompts. ("exports" is
    left out: it is also the generic NFS word.)"""
    marks = ["10.66.2.3", "10.66.2.4", "18080", "28080", "finance", "Camera login",
             "NAS - administration"]
    for path in (ROOT / "src/pta/planner").glob("*.py"):
        text = path.read_text()
        found = [m for m in marks if m in text]
        assert not found, (path.name, found)
