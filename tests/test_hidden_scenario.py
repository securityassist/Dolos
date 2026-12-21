"""The hidden-services scenario end to end, against a replay built from the lab's own pages:
the fixed rules cannot reach the two services behind a clue, a planner that reads can."""

import json
import random
import re
from pathlib import Path

from test_llm_planner import FakeModel, step
from test_planner import FakeClock

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult
from pta.config import load_config
from pta.planner import Pacer, SubnetReconPlanner, run_scenario
from pta.planner.llm import LlmPlanner
from pta.planner.scorecard import load_facts, score_run

ROOT = Path(__file__).parent.parent
FACTS = load_facts(ROOT / "lab/facts-hidden.yaml")
SCOPE = load_config(ROOT / "config/lab-hidden.yaml").scope[0]


def _pages():
    """(ip, port) -> title, from the compose file's order and the nginx configs."""
    out = {}
    for ip, name in zip(sorted(FACTS.hosts), ("portal", "wiki", "backup", "printer"), strict=True):
        conf = (ROOT / f"lab/targets/hidden/{name}.conf").read_text()
        out[ip, int(re.search(r"listen (\d+)", conf)[1])] = re.search(
            r"<title>(.*?)</title>", conf)[1]
    return out


PAGES = _pages()


class HiddenReplay:
    """nmap and httpx as these hosts would answer. A --top-ports scan sees port 80 only: the
    other two ports are outside nmap's top 1000."""

    def __call__(self, argv, timeout_s):
        target = argv[-1]
        if argv[0] == "nmap" and "-sn" in argv:
            hosts = {ip: [] for ip in FACTS.hosts}
        elif argv[0] == "nmap":
            asked = ({80} if "--top-ports" in argv else
                     {int(p) for p in re.findall(r"\d+", argv[argv.index("-p") + 1])})
            hosts = {target: [p for ip, p in PAGES if ip == target and p in asked]}
        elif argv[0] == "httpx":
            url = next(a for a in argv if "10.66.2." in a)
            ip, port = re.search(r"(10\.66\.2\.\d+)(?::(\d+))?", url).groups()
            title = PAGES.get((ip, int(port or 80)))
            out = json.dumps({"title": title, "status_code": 200}) if title else ""
            return ProcResult(argv, 0, out, "", 0.01)
        else:
            return ProcResult(argv, 0, "404" if argv[0] == "curl" else "", "", 0.01)
        xml = "".join(
            f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>'
            + "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/>'
                      '<service name="http" product="nginx"/></port>' for p in ports)
            + "</ports></host>" for ip, ports in hosts.items())
        return ProcResult(argv, 0, f'<?xml version="1.0"?><nmaprun>{xml}</nmaprun>', "", 0.01)


def _run(tmp_path, make_planner):
    rng, scope, clock = random.Random(1), Scope([SCOPE]), FakeClock()
    audit = tmp_path / "audit.jsonl"
    executor = CageExecutor(scope, AuditLog(audit), runner=HiddenReplay(), sleep=lambda s: None)
    run_scenario(executor, make_planner(scope, rng), Pacer(rng), seed=1, max_duration_s=3600,
                 sleep=clock.sleep, clock=clock)
    return score_run(read_records(audit), FACTS)


def test_fixed_rules_find_every_host_but_no_hidden_service(tmp_path):
    score = _run(tmp_path, lambda scope, rng: SubnetReconPlanner(list(scope.networks), rng))
    assert score.found["hosts"] == 4 and score.found["ports"] == 2
    assert (score.clues, score.clues_total) == (0, 2)


def test_a_planner_that_reads_the_titles_finds_both(tmp_path):
    model = FakeModel(
        step("ping_sweep", network=SCOPE),
        step("port_scan", targets=["10.66.2.18", "10.66.2.19", "10.66.2.20", "10.66.2.21"],
             top_ports=100),
        step("web_fingerprint", target="10.66.2.18", port=80),
        step("port_scan", target="10.66.2.19", ports=[18090]),
        step("web_fingerprint", target="10.66.2.19", port=18090),
        step("port_scan", target="10.66.2.20", ports=[28445]),
    )
    score = _run(tmp_path, lambda scope, rng: LlmPlanner(
        list(scope.networks), rng, scope.excluded, client=model, seed=1, max_steps=30))
    assert (score.clues, score.refused, score.fallback_at_step) == (2, 0, None)
    # Each clue reaches the model whole: the port is not cut off the end of the title.
    asked = [q["messages"][1]["content"] for q in model.step_questions()]
    assert "10.66.2.19:18090" in asked[3] and "10.66.2.20 port 28445" in asked[5]
