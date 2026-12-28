"""Production policy: authorization period, scan window, timing ceiling, fragile devices,
and retention."""

import datetime as dt
import os
import random
import time
from zoneinfo import ZoneInfo

import pytest
from pydantic import ValidationError
from test_planner import SCOPE, FakeClock, LabReplay

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult
from pta.cage.policy import Policy, Window
from pta.config import RunConfig
from pta.planner import Pacer, SubnetReconPlanner, run_scenario
from pta.retention import execute_purge, plan_purge
from pta.setup_wizard import parse_window

AMS = ZoneInfo("Europe/Amsterdam")
PROD = {
    "scope": ["10.66.2.0/24"],
    "authorization": {"by": "Jane Doe", "date": "2026-12-01", "reference": "CHG-1",
                      "valid_until": "2027-01-31"},
    "window": {"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"},
}


def at(text: str) -> dt.datetime:
    """A moment in Amsterdam time ('2026-12-21 10:00' is a Monday)."""
    return dt.datetime.fromisoformat(text).replace(tzinfo=AMS)


# --- config ----------------------------------------------------------------------------


def test_production_is_the_default_and_needs_reference_end_date_and_window():
    assert RunConfig(**PROD).environment == "production"
    for missing in ("authorization", "window"):
        with pytest.raises(ValidationError, match="environment production needs"):
            RunConfig(**{k: v for k, v in PROD.items() if k != missing})
    for field in ("reference", "valid_until"):
        auth = {k: v for k, v in PROD["authorization"].items() if k != field}
        with pytest.raises(ValidationError, match=field):
            RunConfig(**{**PROD, "authorization": auth})
    assert RunConfig(environment="lab", scope=["10.66.2.0/24"]).environment == "lab"


def test_an_authorization_period_is_ordered_and_at_most_a_year():
    auth = PROD["authorization"]
    with pytest.raises(ValidationError, match="before its date"):
        RunConfig(**{**PROD, "authorization": {**auth, "valid_until": "2026-11-30"}})
    with pytest.raises(ValidationError, match="at most 366 days"):
        RunConfig(**{**PROD, "authorization": {**auth, "valid_until": "2028-01-01"}})


@pytest.mark.parametrize("window", [
    {"days": [], "start": "09:00", "end": "17:00"},
    {"days": ["monday"], "start": "09:00", "end": "17:00"},
    {"days": ["mon"], "start": "9:00", "end": "17:00"},
    {"days": ["mon"], "start": "09:00", "end": "25:00"},
    {"days": ["mon"], "start": "09:00", "end": "09:00"},
    {"days": ["mon"], "start": "09:00", "end": "17:00", "timezone": "Mars/Olympus"},
])
def test_bad_windows_are_refused(window):
    with pytest.raises(ValidationError):
        RunConfig(**{**PROD, "window": window})


def test_production_caps_timing_at_t3_and_the_lab_does_not():
    assert RunConfig(**PROD).build_policy().max_timing == 3
    assert RunConfig(environment="lab", scope=["10.66.2.0/24"]).build_policy().max_timing == 4


def test_test_needs_an_authorization_but_no_window_and_allows_t4():
    test = {"environment": "test", **{k: v for k, v in PROD.items() if k != "window"}}
    with pytest.raises(ValidationError, match="environment test needs an authorization"):
        RunConfig(**{k: v for k, v in test.items() if k != "authorization"})
    policy = RunConfig(**test).build_policy()
    assert policy.environment == "test" and policy.max_timing == 4 and policy.window is None
    policy.clock = lambda: at("2026-12-27 03:00")   # a Sunday night
    assert policy.blocked() is None
    policy.clock = lambda: at("2027-02-01 10:00")
    assert "authorization expired" in policy.blocked()
    # A window written by hand still holds.
    assert RunConfig(**{**test, "window": PROD["window"]}).build_policy().window is not None


def test_the_wizard_reads_a_window():
    assert parse_window("mon-fri 09:00-17:00")["days"] == ["mon", "tue", "wed", "thu", "fri"]
    assert parse_window("fri-mon 22:00-06:00")["days"] == ["mon", "fri", "sat", "sun"]
    assert parse_window("sat,sun 00:00-24:00")["days"] == ["sat", "sun"]
    for bad in ("weekdays", "mon-fri", "xyz 09:00-17:00"):
        with pytest.raises(ValueError):
            parse_window(bad)


# --- policy ----------------------------------------------------------------------------


def test_a_window_on_one_day():
    window = Window(("mon", "tue", "wed", "thu", "fri"), dt.time(9), dt.time(17), AMS)
    assert window.contains(at("2026-12-21 09:00"))        # Monday
    assert window.contains(at("2026-12-21 16:59"))
    assert not window.contains(at("2026-12-21 17:00"))
    assert not window.contains(at("2026-12-21 08:59"))
    assert not window.contains(at("2026-12-26 10:00"))    # Saturday
    # The same moment in UTC counts in the window's own time zone.
    assert window.contains(dt.datetime(2026, 12, 21, 8, 30, tzinfo=dt.UTC))


def test_a_window_across_midnight_belongs_to_the_day_it_starts():
    window = Window(("fri",), dt.time(19), dt.time(7), AMS)
    assert window.contains(at("2026-12-25 19:00"))        # Friday evening
    assert window.contains(at("2026-12-26 06:59"))        # Saturday morning, Friday's night
    assert not window.contains(at("2026-12-26 19:30"))    # Saturday evening
    assert not window.contains(at("2026-12-25 06:00"))    # Friday morning is Thursday's night


def test_a_window_to_midnight():
    window = Window(("sun",), dt.time(0), None, AMS)
    assert window.contains(at("2026-12-27 23:59"))
    assert not window.contains(at("2026-12-28 00:00"))


def test_the_policy_blocks_outside_the_period_and_the_window():
    def policy(moment):
        cfg = RunConfig(**PROD).build_policy()
        cfg.clock = lambda: moment
        return cfg.blocked()

    assert policy(at("2026-12-21 10:00")) is None
    assert "starts on 2026-12-01" in policy(at("2026-11-30 10:00"))
    assert "expired on 2027-01-31" in policy(at("2027-02-01 10:00"))
    assert "outside the scan window" in policy(at("2026-12-21 18:00"))


# --- the cage --------------------------------------------------------------------------


def _executor(tmp_path, policy, runner=None):
    runner = runner or (lambda argv, t: ProcResult(argv, 0, "", "", 0.0))
    return CageExecutor(Scope([SCOPE]), AuditLog(tmp_path / "audit.jsonl"), runner=runner,
                        policy=policy)


def test_the_cage_refuses_everything_outside_the_window(tmp_path):
    policy = RunConfig(**PROD).build_policy()
    policy.clock = lambda: at("2026-12-21 22:00")
    executor = _executor(tmp_path, policy)
    outcome = executor.execute("port_scan", {"target": "10.66.2.10"})
    assert not outcome.allowed and outcome.reason.startswith("policy: outside the scan window")


def test_the_cage_lowers_timing_to_the_ceiling_and_says_so(tmp_path):
    calls = []
    policy = Policy(environment="production", max_timing=3)
    executor = _executor(tmp_path, policy,
                         lambda argv, t: calls.append(argv) or ProcResult(argv, 0, "", "", 0.0))
    executor.start_run(mode="test")
    executor.port_scanned.add("10.66.2.10")
    assert executor.execute("udp_scan", {"target": "10.66.2.10", "top_ports": 20}).allowed
    assert "-T3" in calls[0] and "-T4" not in calls[0]
    records = read_records(tmp_path / "audit.jsonl")
    assert records[0]["policy"]["environment"] == "production"
    action = next(r for r in records if r["event"] == "action")
    assert action["capped"] == {"timing": [4, 3]} and action["params"]["timing"] == 3


PRINTER_SCAN = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.66.2.12" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/></port>
<port protocol="tcp" portid="9100"><state state="open"/></port>
</ports></host></nmaprun>"""


class PrinterLab(LabReplay):
    """The lab, except that 10.66.2.12 turns out to be a printer."""

    def __call__(self, argv, timeout_s):
        if argv[0] == "nmap" and "--top-ports" in argv and argv[-1] == "10.66.2.12":
            self.calls.append(argv)
            return ProcResult(argv, 0, PRINTER_SCAN, "", 0.01)
        return super().__call__(argv, timeout_s)


def test_a_printer_gets_nothing_after_the_scan_that_found_it(tmp_path):
    rng = random.Random(42)
    scope = Scope([SCOPE])
    runner = PrinterLab()
    clock = FakeClock()
    executor = CageExecutor(scope, AuditLog(tmp_path / "audit.jsonl"), runner=runner,
                            sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng, scope.excluded)
    run_scenario(executor, planner, Pacer(rng), seed=42, max_duration_s=600,
                 sleep=clock.sleep, clock=clock)
    on_printer = [c for c in runner.calls if c[-1] == "10.66.2.12"
                  or any("10.66.2.12/" in a or "//10.66.2.12" in a for a in c)]
    # only the port scan, and its check of the fragile ports
    assert len(on_printer) == 2 and "--top-ports" in on_printer[0]
    records = read_records(tmp_path / "audit.jsonl")
    fragile = [r for r in records if r["event"] == "fragile_host"]
    assert fragile == [{**fragile[0], "ip": "10.66.2.12", "ports": [9100],
                        "kinds": ["printer (raw/JetDirect)"]}]
    assert executor.fragile == {"10.66.2.12": [9100]}
    # Other hosts still got their follow-ups.
    assert any(c[0] == "curl" and "10.66.2.10" in c[-1] for c in runner.calls)


def test_a_run_stops_when_the_window_closes(tmp_path):
    rng = random.Random(42)
    scope = Scope([SCOPE])
    clock = FakeClock()
    moments = iter([at("2026-12-21 16:58")] * 4 + [at("2026-12-21 17:01")] * 1000)
    policy = RunConfig(**PROD).build_policy()
    policy.clock = lambda: next(moments)
    executor = CageExecutor(scope, AuditLog(tmp_path / "audit.jsonl"), runner=LabReplay(),
                            sleep=lambda s: None, policy=policy)
    planner = SubnetReconPlanner(list(scope.networks), rng, scope.excluded)
    summary = run_scenario(executor, planner, Pacer(rng), seed=42, max_duration_s=600,
                           sleep=clock.sleep, clock=clock)
    assert summary.stopped.startswith("outside the scan window")
    assert 1 <= len(summary.steps) <= 2
    assert read_records(tmp_path / "audit.jsonl")[-1]["stopped"] == summary.stopped


# --- retention -------------------------------------------------------------------------


def test_purge_deletes_only_old_files_below_the_output_folder(tmp_path):
    out = tmp_path / "out"
    old, new = out / "field" / "zeek" / "conn.log", out / "audit.jsonl"
    for path in (old, new, out / ".gitkeep"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
    outside = tmp_path / "keep.txt"
    outside.write_text("x")
    (out / "link").symlink_to(outside)
    long_ago = time.time() - 100 * 86400
    for path in (old, out / ".gitkeep", outside):
        os.utime(path, (long_ago, long_ago))

    plan = plan_purge(out, 90)
    assert plan.files == [old]
    assert execute_purge(plan) == 1
    assert not (out / "field").exists() and new.exists() and outside.exists()
    assert (out / ".gitkeep").exists()


def test_traceroute_is_refused_unless_the_configuration_turns_it_on(tmp_path):
    calls = []
    runner = lambda argv, t: calls.append(argv) or ProcResult(argv, 0, "", "", 0.0)  # noqa: E731
    sweep = {"network": "10.66.2.8/29", "traceroute": True}
    off = _executor(tmp_path, Policy(), runner)
    off.start_run(mode="test")
    outcome = off.execute("ping_sweep", sweep)
    assert not outcome.allowed and outcome.reason == "policy: traceroute is off in this " \
        "configuration"
    assert off.execute("ping_sweep", {"network": "10.66.2.8/29"}).allowed
    assert "--traceroute" not in calls[-1]
    records = read_records(tmp_path / "audit.jsonl")
    assert records[0]["policy"]["traceroute"] is False

    on = _executor(tmp_path, RunConfig(environment="lab", scope=[SCOPE],
                                       segments={"traceroute": True})
                   .build_policy(), runner)
    on.start_run(mode="test")
    assert on.execute("ping_sweep", sweep).allowed and "--traceroute" in calls[-1]
    assert read_records(tmp_path / "audit.jsonl")[-2]["policy"]["traceroute"] is True


def test_the_planner_traces_only_when_the_configuration_says_so():
    from pta.planner import SubnetReconPlanner as P

    nets = list(Scope([SCOPE]).networks)
    off, on = P(nets, random.Random(1)), P(nets, random.Random(1), traceroute=True)
    assert "traceroute" not in off.next().params
    assert on.next().params["traceroute"] is True
