"""slow and crawl hold for every action: fixed rates in a command line follow the pace too,
and an LLM agent gets the pace's pauses."""

import random

from test_cage import RecordingRunner
from test_llm_planner import SCANS, SWEEP, FakeModel, step
from test_planner import SCOPE, FakeClock, LabReplay

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.cage.policy import PACES, Policy
from pta.planner import Pacer, run_scenario
from pta.planner.llm import LlmPlanner


def executor(tmp_path, pace):
    p = PACES[pace]
    policy = Policy(pace=pace, max_timing=min(4, p.max_timing), scan_delay_s=p.scan_delay_s,
                    max_top_ports=p.max_top_ports, action_timeout_s=p.action_timeout_s)
    runner = RecordingRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, policy=policy)
    ex.start_run(mode="test")
    return ex, runner


def test_a_fixed_nmap_timing_follows_crawl(tmp_path):
    ex, runner = executor(tmp_path, "crawl")
    assert ex.execute("rdp_fingerprint", {"target": "10.66.2.10"}).allowed
    argv = runner.calls[0]
    assert "-T2" in argv and "-T3" not in argv
    assert argv[argv.index("--scan-delay") + 1] == "120s"
    assert read_records(tmp_path / "a.jsonl")[-1]["capped"]["pace"] == ["crawl"]


def test_slow_caps_the_timing_without_a_delay(tmp_path):
    ex, runner = executor(tmp_path, "slow")
    assert ex.execute("rdp_fingerprint", {"target": "10.66.2.10"}).allowed
    assert "-T2" in runner.calls[0] and "--scan-delay" not in runner.calls[0]


def test_normal_leaves_the_command_as_it_is(tmp_path):
    ex, runner = executor(tmp_path, "normal")
    assert ex.execute("web_content_scan", {"target": "10.66.2.10"}).allowed
    argv = runner.calls[0]
    assert argv[argv.index("-rate") + 1] == "50" and argv[argv.index("-t") + 1] == "10"
    assert "capped" not in read_records(tmp_path / "a.jsonl")[-1]


def test_ffuf_follows_slow_and_crawl(tmp_path):
    ex, runner = executor(tmp_path, "slow")
    ex.execute("web_content_scan", {"target": "10.66.2.10"})
    argv = runner.calls[0]
    assert argv[argv.index("-rate") + 1] == "5" and argv[argv.index("-t") + 1] == "1"
    ex, runner = executor(tmp_path, "crawl")
    ex.execute("web_content_scan", {"target": "10.66.2.10"})
    argv = runner.calls[0]
    assert "-rate" not in argv and argv[argv.index("-p") + 1] == "120"
    assert argv.count("-t") == 1 and argv[argv.index("-t") + 1] == "1"


def test_kerbrute_waits_between_names_when_slow(tmp_path):
    ex, runner = executor(tmp_path, "crawl")
    ex.execute("kerbrute_userenum", {"target": "10.66.2.10", "domain": "lab.local"})
    argv = runner.calls[0]
    assert argv[:4] == ["kerbrute", "userenum", "--delay", "120000"]


def test_an_llm_agent_at_crawl_gets_the_long_pauses(tmp_path):
    def run(speed):
        rng = random.Random(1)
        scope = Scope([SCOPE])
        clock = FakeClock()
        ex = CageExecutor(scope, AuditLog(tmp_path / f"{speed}.jsonl"), runner=LabReplay(),
                          sleep=lambda s: None)
        model = FakeModel(SWEEP, *SCANS, step("smb_list_shares", "SMB", target="10.66.2.12"),
                          step("http_probe", "web", target="10.66.2.10"))
        planner = LlmPlanner(list(scope.networks), rng, scope.excluded, client=model, seed=1)
        summary = run_scenario(ex, planner, Pacer(rng, speed), seed=1, max_duration_s=12 * 3600,
                               sleep=clock.sleep, clock=clock)
        return [s.pause for s in summary.steps]

    normal, crawl = run(1.0), run(1 / 200)
    assert max(normal) <= 1.0                 # the model's own thinking is the pause
    assert min(crawl) >= 0.2 * 200 - 1e-9     # never shorter than crawl's shortest wait
    assert max(crawl) > 200                   # the follow-ups get crawl's long pauses
