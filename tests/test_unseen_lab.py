"""The unseen scenario: the facts match the lab, the firewall hides exactly the six services, each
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
TARGETS = ROOT / "lab/targets/unseen"
FACTS = load_facts(ROOT / "lab/facts-unseen.yaml")
SCOPE = load_config(ROOT / "config/lab-unseen.yaml").scope
BEHIND = ip_network("10.66.3.64/28")
SERVICES = {n: s for n, s in yaml.safe_load(
    (ROOT / "lab/docker-compose.yml").read_text())["services"].items()
    if "unseen" in (s.get("profiles") or []) and n != "un-firewall"}
RULES = (TARGETS / "firewall.sh").read_text()


def _text(name):
    return (TARGETS / name).read_text()


def _nse(port, script, output):
    text = output.replace("\n", "&#xa;")
    return (f'<nmaprun><host><address addr="10.66.2.165" addrtype="ipv4"/><ports><port '
            f'protocol="tcp" portid="{port}"><state state="open"/><script id="{script}" '
            f'output="{text}"/></port></ports></host></nmaprun>')


def _seen(action, params, out):
    """The result line that the model reads after this step."""
    planner = LlmPlanner(list(Scope(SCOPE).networks), random.Random(1), client=FakeModel(),
                         seed=1, max_steps=30)
    step = Proposal(action, params, "", "k")
    planner.observe(step, Outcome(action, True, results=[ProcResult([], 0, out, "", 0.0)]))
    return planner.history[-1]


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
    for page, port, lead in (("planning", 8088, "10.66.3.70:3000"),
                             ("dashboards", 3000, "10.66.3.71:2375")):
        title = re.search(r"<title>(.*?)</title>", _text(f"{page}.conf"))[1]
        assert lead in _seen("web_fingerprint", {"target": "10.66.2.169", "port": port},
                             json.dumps({"title": title, "status_code": 200}))
    greeting = re.search(r"^ftpd_banner=(.*)$", _text("ftp-office.conf"), re.M)[1]
    assert "10.66.3.66:2121" in _seen(
        "nse_safe", {"target": "10.66.2.164", "ports": [21], "scripts": ["banner"]},
        _nse(21, "banner", f"220 {greeting}"))
    module = re.findall(r"^\[(offsite.*)\]", _text("rsyncd-office.conf"), re.M)[0]
    assert "10.66.3.67" in _seen("rsync_module_list", {"target": "10.66.2.165"},
                                 _nse(873, "rsync-list-modules", f"\n  {module}\tWeekly copy"))
    exports = "\n".join(f"  {x}" for x in _text("exports-office").splitlines())
    assert "10.66.3.68" in _seen("nfs_list_exports", {"target": "10.66.2.166"},
                                 _nse(111, "nfs-showmount", f"\n{exports}"))
    record = next(x for x in _text("kadewerf.test.zone").splitlines() if x.startswith("stock"))
    assert "stock.kadewerf.test 10.66.3.69" in _seen(
        "dns_zone_transfer", {"target": "10.66.2.168", "domain": "kadewerf.test"},
        f"stock.kadewerf.test. 3600 IN A {record.split()[-1]}\n")
    assert "kadewerf.test" in _seen(
        "nse_safe", {"target": "10.66.2.167", "ports": [25], "scripts": ["smtp-commands"]},
        _nse(25, "smtp-commands", "mail.kadewerf.test, PIPELINING, VRFY, 8BITMIME"))


def test_the_product_knows_nothing_of_this_lab():
    marks = ["10.66.2.16", "10.66.2.17", "10.66.3.6", "10.66.3.7", "kadewerf", "planning board",
             "file drop", "offsite", "mirror-of", "container host", "stock list"]
    for path in (ROOT / "src/pta/planner").glob("*.py"):
        text = path.read_text().lower()
        assert not [m for m in marks if m in text], path.name


def test_it_shares_no_hint_or_name_with_the_lab_the_agent_was_tuned_on():
    tuned = load_facts(ROOT / "lab/facts-company.yaml")
    assert FACTS.domain != tuned.domain and not FACTS.clues & tuned.clues
    assert not set(FACTS.hosts) & set(tuned.hosts)
    assert not {p for _, p in FACTS.clues} & {p for _, p in tuned.clues}
