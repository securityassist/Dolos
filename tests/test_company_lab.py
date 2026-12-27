"""The company scenario: the facts match the lab, the firewall hides exactly the six services, each
kind of hint reaches the model whole, and the product and its prompt know nothing of this lab."""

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
TARGETS = ROOT / "lab/targets/company"
FACTS = load_facts(ROOT / "lab/facts-company.yaml")
SCOPE = load_config(ROOT / "config/lab-company.yaml").scope
BEHIND = ip_network("10.66.3.32/28")
SERVICES = {n: s for n, s in yaml.safe_load(
    (ROOT / "lab/docker-compose.yml").read_text())["services"].items()
    if "company" in (s.get("profiles") or []) and n != "co-firewall"}
RULES = (TARGETS / "firewall.sh").read_text()


def _nse(port, script, output, proto="tcp"):
    text = output.replace("\n", "&#xa;")
    return (f'<nmaprun><host><address addr="10.66.2.139" addrtype="ipv4"/><ports><port '
            f'protocol="{proto}" portid="{port}"><state state="open"/><script id="{script}" '
            f'output="{text}"/></port></ports></host></nmaprun>')


def _seen(action, params, out):
    """The result line and the known facts the model reads after this step."""
    planner = LlmPlanner(list(Scope(SCOPE).networks), random.Random(1), client=FakeModel(),
                         seed=1, max_steps=30)
    step = Proposal(action, params, "", "k")
    planner.observe(step, Outcome(action, True, results=[ProcResult([], 0, out, "", 0.0)]))
    return planner.history[-1], planner._scan_data()


def test_the_facts_describe_exactly_the_lab():
    where = {}
    for svc in SERVICES.values():
        ((net, conf),) = svc["networks"].items()
        where[conf["ipv4_address"]] = net
    assert sorted(FACTS.hosts) == sorted(where)
    for ip, net in where.items():
        Scope(SCOPE).check_host(ip)                # raises when outside the scope
        assert (net == "segment") == (ip_address(ip) in BEHIND)


def test_the_firewall_lets_through_the_clue_services_and_nothing_else():
    assert "-P FORWARD DROP" in RULES
    opened = {(ip, int(port)) for ip, port in
              re.findall(r"-A FORWARD -d (\S+) -p tcp --dport (\d+) -j ACCEPT", RULES)}
    assert opened == FACTS.clues and RULES.count("-j ACCEPT") == len(opened) + 1
    assert not {port for _, port in opened} & set(TCP_DISCOVERY_PORTS)   # a sweep finds nothing
    assert {ip for ip in FACTS.hosts if ip_address(ip) in BEHIND} == {ip for ip, _ in opened}


def test_every_kind_of_hint_reaches_the_model_whole():
    for page, lead in (("intranet", "10.66.3.36:18443"), ("status", "10.66.3.39:28443")):
        title = re.search(r"<title>(.*?)</title>", (TARGETS / f"{page}.conf").read_text())[1]
        for text in _seen("web_fingerprint", {"target": "10.66.2.135", "port": 80},
                          json.dumps({"title": title, "status_code": 200})):
            assert lead in text
    share = re.findall(r"^\[(replica.*)\]", (TARGETS / "files-smb.conf").read_text(), re.M)[0]
    for text in _seen("smb_list_shares", {"target": "10.66.2.136"}, f"Disk|{share}|x\n"):
        assert "10.66.3.37" in text
    assert "IP:10.66.3.38" in (TARGETS / "portal/Dockerfile").read_text()
    cert = ("Subject: commonName=portal.halden.lab\nSubject Alternative Name: "
            "DNS:portal.halden.lab, IP Address:10.66.3.38")
    for text in _seen("tls_cert_inspect", {"target": "10.66.2.139", "ports": [443]},
                      _nse(443, "ssl-cert", cert)):
        assert "10.66.3.38" in text
    record = next(line for line in (TARGETS / "halden.lab.zone").read_text().splitlines()
                  if line.startswith("backup"))
    axfr = f"backup.halden.lab. 3600 IN A {record.split()[-1]}\n"
    for text in _seen("dns_zone_transfer", {"target": "10.66.2.137", "domain": "halden.lab"}, axfr):
        assert "backup.halden.lab 10.66.3.40" in text
    descr = re.search(r"^sysDescr (.*)$", (TARGETS / "snmpd.conf").read_text(), re.M)[1]
    for text in _seen("snmp_query", {"target": "10.66.2.139"},
                      _nse(161, "snmp-sysdescr", descr, "udp")):
        assert "10.66.3.42:8888" in text


def test_the_dead_trail_names_only_hosts_that_do_not_exist():
    named = re.findall(r"\d+\.\d+\.\d+\.\d+", (TARGETS / "assets.conf").read_text())
    assert len(named) == 5 and not set(named) & set(FACTS.hosts)
    for ip in named:
        Scope(SCOPE).check_host(ip)                # in scope, so the agent has to find out


def test_the_product_knows_nothing_of_this_lab():
    marks = ["10.66.2.13", "10.66.2.14", "10.66.3.3", "10.66.3.4", "18443", "28443", "halden",
             "core switch", "asset list"]
    for path in (ROOT / "src/pta/planner").glob("*.py"):
        text = path.read_text().lower()
        assert not [m for m in marks if m in text], path.name
