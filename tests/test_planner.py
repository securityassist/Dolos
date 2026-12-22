"""The subnet_recon planner, driven by real nmap/smbclient output captured from the lab."""

import ipaddress
import random
import re
from pathlib import Path

import pytest

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult
from pta.planner import Pacer, SubnetReconPlanner, run_scenario
from pta.planner.observe import parse_http_status, parse_nmap_xml, parse_smb_shares

FIX = Path("tests/fixtures/nmap")
WEB = Path("tests/fixtures/web")
SCOPE = "10.66.2.8/29"
EMPTY_SCAN = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
              '<address addr="{ip}" addrtype="ipv4"/><ports/></host></nmaprun>')
HTTP_CODES = {"/": 200, "/robots.txt": 200, "/login": 200, "/api": 200, "/admin": 403,
              "/server-status": 403}


class LabReplay:
    """Answers each command the way the practice lab did."""

    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout_s):
        self.calls.append(argv)
        target = argv[-1]
        if argv[0] == "nmap" and "-sn" in argv:
            out = (FIX / "ping_sweep.xml").read_text()
        elif argv[0] == "nmap" and "--top-ports" in argv:
            # One nmap for several hosts: one <host> per target, in one report.
            targets = argv[argv.index("-oX") + 2:]
            hosts = "".join(re.search(r"<host[ >].*</host>", (
                FIX / f"port_scan_{ip.rsplit('.', 1)[1]}.xml").read_text(), re.S).group(0)
                for ip in targets)
            out = f'<?xml version="1.0"?><nmaprun>{hosts}</nmaprun>'
        elif argv[0] == "nmap" and "-sV" in argv and target == "10.66.2.11":
            out = (FIX / "service_detect_11.xml").read_text()
        elif argv[0] == "nmap":
            out = EMPTY_SCAN.format(ip=target)
        elif argv[0] == "curl":
            path = "/" + target.split("/", 3)[3]
            out = str(HTTP_CODES.get(path, 404))
        elif argv[0] == "httpx":
            out = (WEB / "httpx_web.json").read_text()
        elif argv[0] == "ffuf":
            out = (WEB / "ffuf_web.jsonl").read_text()
        else:  # smbclient
            out = (FIX / "smb_list_shares.txt").read_text()
        return ProcResult(argv, 0, out, "", 0.01)


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, s):
        self.now += s


def run(tmp_path, seed=42, max_duration_s=600, max_steps=60):
    rng = random.Random(seed)
    scope = Scope([SCOPE])
    runner = LabReplay()
    clock = FakeClock()
    audit = tmp_path / f"audit-{seed}.jsonl"
    executor = CageExecutor(scope, AuditLog(audit), runner=runner, sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng)
    summary = run_scenario(executor, planner, Pacer(rng), seed=seed,
                           max_duration_s=max_duration_s, max_steps=max_steps,
                           sleep=clock.sleep, clock=clock)
    return summary, planner, runner, audit


# --- parsing real tool output --------------------------------------------------------


def test_parse_real_nmap_output():
    sweep = parse_nmap_xml((FIX / "ping_sweep.xml").read_text())
    assert sorted(h.ip for h in sweep if h.up) == ["10.66.2.10", "10.66.2.11", "10.66.2.12"]
    (web,) = parse_nmap_xml((FIX / "port_scan_10.xml").read_text())
    assert list(web.open_ports) == [80]
    (ssh,) = parse_nmap_xml((FIX / "service_detect_11.xml").read_text())
    assert ssh.open_ports[22].product == "OpenSSH" and ssh.open_ports[22].version == "9.7"


@pytest.mark.parametrize("text", [
    "", "<nmaprun><host>", "not xml at all",
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><x>&b;</x>',
])
def test_broken_or_hostile_xml_teaches_nothing(text):
    assert parse_nmap_xml(text) == []


def test_parse_smb_and_http():
    assert ("Disk", "public") in parse_smb_shares((FIX / "smb_list_shares.txt").read_text())
    assert parse_http_status("404") == 404
    assert parse_http_status("000") is None and parse_http_status("") is None


# --- planning ------------------------------------------------------------------------


def test_run_follows_every_lead_and_stays_in_the_cage(tmp_path):
    summary, planner, _, audit = run(tmp_path)
    steps = [s.proposal for s in summary.steps]
    assert steps[0].action == "ping_sweep"
    assert sorted(planner.hosts) == ["10.66.2.10", "10.66.2.11", "10.66.2.12"]
    assert all(s.allowed for s in summary.steps), [s.reason for s in summary.steps]
    did = {(p.action, p.host) for p in steps}
    for host in planner.hosts:
        assert ("port_scan", host) in did
    assert ("http_probe", "10.66.2.10") in did       # web server -> web paths
    assert ("web_fingerprint", "10.66.2.10") in did  # web server -> httpx fingerprint
    assert ("nse_safe", "10.66.2.11") in did         # SSH -> host keys
    assert ("smb_list_shares", "10.66.2.12") in did  # SMB -> shares
    assert summary.stopped == "no more leads"
    assert len({p.key for p in steps}) == len(steps)  # nothing proposed twice
    assert ("Disk", "public") in planner.hosts["10.66.2.12"].shares


def test_robots_txt_leads_to_digging_further(tmp_path):
    _, planner, _, _ = run(tmp_path)
    seen = planner.hosts["10.66.2.10"].http_seen
    if seen.get("/robots.txt") == 200:
        assert len(seen) > 4   # the first probe has at most 6 paths; the dig added more


def test_reasons_are_written_to_the_audit_log(tmp_path):
    _, _, _, audit = run(tmp_path)
    actions = [r for r in read_records(audit) if r["event"] == "action"]
    assert actions and all(r.get("planner_note") for r in actions)
    start = read_records(audit)[0]
    assert start["scenario"] == "subnet_recon" and start["seed"] == 42


def test_same_seed_replays_different_seed_varies(tmp_path):
    def trace(seed):
        summary, *_ = run(tmp_path, seed=seed)
        return [(s.proposal.action, s.proposal.params, round(s.pause, 6)) for s in summary.steps]

    assert trace(7) == trace(7)
    assert len({str(trace(s)) for s in (1, 2, 3, 4)}) > 1


def test_limits_stop_the_run(tmp_path):
    summary, *_ = run(tmp_path, max_steps=3)
    assert len(summary.steps) == 3 and summary.stopped.startswith("step limit")
    summary, *_ = run(tmp_path, seed=3, max_duration_s=5)
    assert summary.stopped.startswith("time limit") or summary.duration_s <= 5
    assert summary.duration_s <= 5 + 1e-9   # pauses are cut off at the deadline


def test_a_step_chosen_after_the_deadline_is_not_run(tmp_path):
    """A model may think for minutes: a step it picks once the time is up does not run."""
    rng = random.Random(1)
    scope = Scope([SCOPE])
    runner = LabReplay()
    clock = FakeClock()
    executor = CageExecutor(scope, AuditLog(tmp_path / "audit.jsonl"), runner=runner,
                            sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng)
    choose = planner.next

    def slow_next():
        clock.now += 400    # the model thinks past the 300 s deadline
        return choose()

    planner.next = slow_next
    summary = run_scenario(executor, planner, Pacer(rng), seed=1, max_duration_s=300,
                           sleep=clock.sleep, clock=clock)
    assert summary.stopped == "time limit (300s)"
    assert summary.steps == [] and runner.calls == []


def test_large_scope_is_swept_in_capped_chunks():
    planner = SubnetReconPlanner([ipaddress.ip_network("10.0.0.0/16")], random.Random(1))
    sweeps = []
    while (p := planner.next()) is not None:
        sweeps.append(p.params["network"])
    assert len(sweeps) == 16 and all(s.endswith("/24") for s in sweeps)


# --- pacing --------------------------------------------------------------------------


def test_pacer_thinks_longer_after_findings_and_speed_scales():
    rng = random.Random(0)
    found = [Pacer(rng).delay(True) for _ in range(300)]
    nothing = [Pacer(rng).delay(False) for _ in range(300)]
    assert sum(found) / 300 > 2 * sum(nothing) / 300
    assert Pacer(random.Random(5), speed=4).delay(True) == pytest.approx(
        Pacer(random.Random(5)).delay(True) / 4)
    with pytest.raises(ValueError):
        Pacer(rng, speed=0)
