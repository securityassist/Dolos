"""Pace: profiles the cage enforces, and the pace at which each rule goes blind."""

import pytest
from test_planner import SCOPE

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult
from pta.cage.policy import PACES
from pta.config import RunConfig
from pta.detections import load_rules
from pta.detections.pace import blind_pace, markdown, rule_pace
from pta.detections.visibility import StepVisibility
from pta.planner.llm import action_catalog, answer_schema

LAB = {"environment": "lab", "scope": ["10.66.2.0/24"]}
RULES = {r.key: r for r in load_rules()}


def _executor(tmp_path, cfg):
    calls = []
    executor = CageExecutor(
        Scope([SCOPE]), AuditLog(tmp_path / "audit.jsonl"),
        runner=lambda argv, t: calls.append(argv) or ProcResult(argv, 0, "", "", 0.0),
        policy=RunConfig(**cfg).build_policy())
    executor.start_run(mode="test")
    return executor, calls


def test_each_pace_sets_the_policy():
    for name, pace in PACES.items():
        policy = RunConfig(**LAB, pace=name).build_policy()
        assert policy.pace == name and policy.scan_delay_s == pace.scan_delay_s
        assert policy.max_timing == min(4, pace.max_timing)
    assert RunConfig(**LAB).pace == "normal"
    assert RunConfig(**LAB, pace="slow").build_policy().max_timing == 2


def test_a_crawl_spaces_every_probe_and_caps_the_ports(tmp_path):
    executor, calls = _executor(tmp_path, {**LAB, "pace": "crawl"})
    # the planner asks for no delay and 1000 ports; the cage applies the pace
    assert executor.execute("port_scan", {"target": "10.66.2.10", "top_ports": 1000,
                                          "scan_delay": 0, "timing": 4}).allowed
    argv = calls[0]
    assert argv[argv.index("--scan-delay") + 1] == "120s"
    assert argv[argv.index("--top-ports") + 1] == "100" and "-T2" in argv
    action = next(r for r in read_records(tmp_path / "audit.jsonl") if r["event"] == "action")
    assert action["capped"] == {"timing": [4, 2], "scan_delay": [0, 120],
                                "top_ports": [1000, 100]}
    start = read_records(tmp_path / "audit.jsonl")[0]
    assert start["policy"]["pace"] == "crawl" and start["policy"]["scan_delay_s"] == 120
    # an explicit list longer than the cap is refused, not silently cut
    out = executor.execute("port_scan", {"target": "10.66.2.10", "ports": list(range(1, 201))})
    assert not out.allowed and "at most 100 ports" in out.reason


def test_the_planner_cannot_slow_or_speed_the_probes_itself(tmp_path):
    executor, calls = _executor(tmp_path, LAB)
    assert executor.execute("ping_sweep", {"network": SCOPE, "scan_delay": 120}).allowed
    assert "--scan-delay" not in calls[0]
    for entry in action_catalog():
        assert "scan_delay" not in entry["params"]
    assert "scan_delay" not in str(answer_schema())


def test_every_pace_may_run_up_to_twelve_hours():
    # A big network needs hours at any pace; the pace only sets how the run moves.
    for pace in ("fast", "normal", "slow", "crawl"):
        assert RunConfig(**LAB, pace=pace, max_duration_s=12 * 3600).max_duration_s == 43200
        with pytest.raises(ValueError):
            RunConfig(**LAB, pace=pace, max_duration_s=13 * 3600)


def test_each_rule_knows_the_pace_at_which_it_goes_blind():
    tcp = rule_pace(RULES["tcp_port_scan"])
    assert tcp.threshold == 10 and tcp.window_s == 900 and tcp.blind_s == pytest.approx(100)
    ptr = rule_pace(RULES["reverse_dns_sweep"])          # counts per 5-minute bin
    assert ptr.threshold == 8 and ptr.window_s == 300 and ptr.blind_s == pytest.approx(300 / 7)
    axfr = rule_pace(RULES["dns_zone_transfer"])          # one request is enough
    assert axfr.threshold is None and axfr.blind_s is None
    # every counting rule keeps its threshold as a `let` at the top, where the analysis reads it
    for rule in RULES.values():
        if rule.key not in {"dns_zone_transfer", "smb_null_session", "ldap_simple_bind",
                            "adcs_endpoint_discovery",
                            "domain_trust_enum", "ldap_anonymous_rootdse",
                            "nfs_export_enumeration", "password_policy_discovery",
                            "snmp_default_community", "web_sensitive_file_probe"}:
            assert rule_pace(rule).threshold, rule.key


def test_the_run_pace_decides_the_verdict():
    rules = [RULES["tcp_port_scan"], RULES["dns_zone_transfer"], RULES["udp_port_scan"],
             RULES["kerberos_user_enumeration"], RULES["ad_srv_record_enumeration"]]
    steps = [StepVisibility(1, "port_scan", ["T1046"], ["10.66.2.10"], ["Zeek conn"],
                            rows=40, interval_s=150.0),
             StepVisibility(2, "port_scan", ["T1046"], ["10.66.2.11"], ["Zeek conn"],
                            rows=40, interval_s=60.0),
             StepVisibility(3, "dns_zone_transfer", ["T1590.002"], ["10.66.2.13"], ["Zeek dns"],
                            rows=1),
             # a name every 5 minutes: 5 names never fit one 15-minute window
             StepVisibility(4, "kerbrute_userenum", ["T1087.002"], ["10.66.2.13"],
                            ["Zeek kerberos"], rows=12, interval_s=300.0)]
    by = {p.key: p for p in blind_pace(rules, steps)}
    assert by["tcp_port_scan"].run_interval_s == 60.0            # the fastest step counts
    assert by["tcp_port_scan"].verdict == "close to the edge"   # 60 s against 100 s
    assert by["udp_port_scan"].verdict == "fires at this pace"  # 5 in 15 min: blind at 225 s
    assert by["dns_zone_transfer"].verdict == "pace makes no difference"
    assert by["kerberos_user_enumeration"].verdict == "blind at this pace"
    assert by["ad_srv_record_enumeration"].verdict == "not measured in this run"
    md = "\n".join(markdown(list(by.values())))
    assert "### At what pace the rules go blind" in md and "10 in 15.0 min" in md
    assert "lower MinPorts or lengthen the window" in md and "honeytoken" in md


def test_a_slow_action_may_run_long_but_never_past_the_window_or_the_run(tmp_path):
    import datetime as dt
    from zoneinfo import ZoneInfo

    from pta.cage.policy import Window

    timeouts = []
    policy = RunConfig(**LAB, pace="crawl").build_policy()
    executor = CageExecutor(
        Scope([SCOPE]), AuditLog(tmp_path / "audit.jsonl"),
        runner=lambda argv, t: timeouts.append(t) or ProcResult(argv, 0, "", "", 0.0),
        policy=policy)
    executor.start_run(mode="test")
    executor.execute("port_scan", {"target": "10.66.2.10", "top_ports": 100})
    assert timeouts[-1] == 4 * 3600                     # a 100-port crawl takes over 3 hours
    executor.time_left = lambda: 600.0                  # the run ends in ten minutes
    executor.execute("port_scan", {"target": "10.66.2.10", "top_ports": 100})
    assert timeouts[-1] == 600.0
    executor.time_left = None
    ams = ZoneInfo("Europe/Amsterdam")
    policy.window = Window(("mon",), dt.time(9), dt.time(17), ams)
    policy.clock = lambda: dt.datetime(2026, 12, 21, 16, 30, tzinfo=ams)   # a Monday
    executor.execute("port_scan", {"target": "10.66.2.10", "top_ports": 100})
    assert timeouts[-1] == 1800.0                       # the window closes at 17:00
    assert RunConfig(**LAB).build_policy().action_timeout_s == 300


def test_the_window_knows_when_it_closes():
    import datetime as dt
    from zoneinfo import ZoneInfo

    from pta.cage.policy import Window

    utc = ZoneInfo("UTC")
    night = Window(("mon",), dt.time(19), dt.time(7), utc)
    assert night.seconds_left(dt.datetime(2026, 12, 21, 23, 0, tzinfo=utc)) == 8 * 3600
    assert night.seconds_left(dt.datetime(2026, 12, 22, 6, 0, tzinfo=utc)) == 3600
    assert night.seconds_left(dt.datetime(2026, 12, 22, 12, 0, tzinfo=utc)) == 0
    all_day = Window(("mon",), dt.time(0), None, utc)
    assert all_day.seconds_left(dt.datetime(2026, 12, 21, 22, 0, tzinfo=utc)) == 2 * 3600


def test_the_report_shows_only_the_paces_that_matter():
    from pta.detections.pace import RulePace
    from pta.detections.pace import markdown as pace_markdown

    measured = RulePace("a", "Rule A", ["T1046"], 10, "Min", 900, 100.0, run_interval_s=1.0,
                        verdict="fires at this pace")
    unmeasured = RulePace("b", "Rule B", ["T1018"], 5, "Min", 900, 225.0,
                          verdict="not measured in this run")
    md = "\n".join(pace_markdown([measured, unmeasured], relevant_only=True))
    assert "Rule A" in md and "Rule B" not in md
    assert "Rule B" in "\n".join(pace_markdown([measured, unmeasured]))
    assert pace_markdown([unmeasured], relevant_only=True) == []
