"""A port scan stopped at its time limit: what nmap finished counts, the rest is not scanned."""

import ipaddress
import random

from pta.cage.executor import Outcome, ProcResult
from pta.cage.nmapxml import finished, salvage
from pta.cage.policy import Policy
from pta.detections.evaluate import _hosts_markdown
from pta.planner.observe import parse_nmap_xml
from pta.planner.subnet_recon import HostState, Proposal, SubnetReconPlanner

NET = ipaddress.ip_network("10.66.2.0/24")
HEAD = '<?xml version="1.0"?>\n<nmaprun scanner="nmap" args="nmap">\n'


def host(ip: str, *ports: int) -> str:
    rows = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/>'
                   f'<service name="x"/></port>' for p in ports)
    return (f'<host><status state="up" reason="user-set"/><address addr="{ip}" '
            f'addrtype="ipv4"/><ports>{rows}</ports></host>\n')


# .10 and .11 finished; nmap was killed while it was on .12 and .13.
CUT = HEAD + host("10.66.2.10", 80) + host("10.66.2.11", 502) + "<host><status state="
FULL = HEAD + host("10.66.2.10", 80) + host("10.66.2.11") + "</nmaprun>\n"


def scan(out: str, returncode: int) -> tuple[SubnetReconPlanner, Outcome]:
    planner = SubnetReconPlanner([NET], random.Random(1))
    targets = ["10.66.2.10", "10.66.2.11", "10.66.2.12", "10.66.2.13"]
    p = Proposal("port_scan", {"targets": targets}, "scan", "ports", stage="scan")
    outcome = Outcome("port_scan", True, results=[
        ProcResult(["nmap"], returncode, out, "timeout after 300s" if returncode else "", 1.0)])
    planner.observe(p, outcome)
    return planner, outcome


def test_salvage_keeps_the_finished_hosts():
    assert not finished(CUT) and finished(FULL)
    assert [h.ip for h in parse_nmap_xml(CUT)] == ["10.66.2.10", "10.66.2.11"]
    assert salvage(FULL) == FULL
    assert salvage(HEAD + "<host><status") == ""
    assert parse_nmap_xml("") == []


def test_a_cut_off_scan_marks_only_the_finished_hosts_as_scanned():
    planner, _ = scan(CUT, -1)
    assert planner.port_scanned == {"10.66.2.10", "10.66.2.11"}
    assert 80 in planner.hosts["10.66.2.10"].services


def test_a_finished_scan_marks_every_target_as_scanned():
    planner, _ = scan(FULL, 0)
    assert planner.port_scanned == {"10.66.2.10", "10.66.2.11", "10.66.2.12", "10.66.2.13"}


def test_the_fragile_guard_reads_a_cut_off_scan():
    assert Policy().fragile_in(CUT) == {"10.66.2.11": [502]}


def test_the_report_does_not_call_an_unscanned_host_quiet():
    planner, _ = scan(CUT, -1)
    for ip in ("10.66.2.12", "10.66.2.13"):    # live from the sweep, never port-scanned
        planner.hosts.setdefault(ip, HostState(ip))
    text = "\n".join(_hosts_markdown(planner.findings()))
    assert "**Not port-scanned**" in text and "10.66.2.12, 10.66.2.13" in text
    assert "No open ports found on: 10.66.2.12" not in text


def test_a_plc_outside_the_top_ports_is_recognized(tmp_path):
    from pta.cage import AuditLog, CageExecutor, Scope

    def runner(argv, timeout_s):
        # The top-100 scan finds nothing; the cage's fragile-port check finds Modbus.
        plc = "-p" in argv and "502" in argv[argv.index("-p") + 1].split(",")
        out = HEAD + (host("10.66.2.20", 502) if plc else host("10.66.2.20")) + "</nmaprun>"
        return ProcResult(argv, 0, out, "", 0.1)

    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None)
    ex.start_run(mode="test")
    out = ex.execute("port_scan", {"target": "10.66.2.20"})
    assert out.fragile_hosts == ["10.66.2.20"]
    follow = ex.execute("service_detect", {"target": "10.66.2.20", "ports": [502]})
    assert not follow.allowed and "excluded" in follow.reason


def two_scans(main: tuple[str, int], fragile: tuple[str, int]) -> SubnetReconPlanner:
    """What the cage really returns: the scan asked for, then its fragile-port check."""
    planner = SubnetReconPlanner([NET], random.Random(1))
    p = Proposal("port_scan", {"targets": ["10.66.2.10", "10.66.2.11", "10.66.2.12"]},
                 "scan", "ports", stage="scan")
    planner.observe(p, Outcome("port_scan", True, results=[
        ProcResult(["nmap"], code, out, "", 1.0) for out, code in (main, fragile)]))
    return planner


ALL = HEAD + host("10.66.2.10") + host("10.66.2.11") + host("10.66.2.12") + "</nmaprun>\n"
FIRST = HEAD + host("10.66.2.10", 80) + "<host><status state="


def test_a_finished_fragile_check_does_not_complete_a_cut_off_scan():
    planner = two_scans((FIRST, -1), (ALL, 0))
    assert planner.port_scanned == {"10.66.2.10"}
    assert 80 in planner.hosts["10.66.2.10"].services


def test_a_scan_that_gave_nothing_covers_no_host():
    assert two_scans(("", -1), (ALL, 0)).port_scanned == set()


def test_a_cut_off_fragile_check_leaves_the_rest_unscanned_too():
    assert two_scans((ALL, 0), (FIRST, -1)).port_scanned == {"10.66.2.10"}


def test_two_finished_scans_cover_every_host():
    assert len(two_scans((ALL, 0), (ALL, 0)).port_scanned) == 3


def cage(tmp_path, out: str, code: int = 0):
    from pta.cage import AuditLog, CageExecutor, Scope

    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"),
                      runner=lambda argv, t: ProcResult(argv, code, out, "", 0.1),
                      sleep=lambda s: None)
    ex.start_run(mode="test")
    return ex


def udp(ex, ip: str):
    return ex.execute("udp_scan", {"target": ip, "ports": [161]})


def test_no_udp_scan_before_a_finished_port_scan(tmp_path):
    ex = cage(tmp_path, FULL)
    first = udp(ex, "10.66.2.10")
    assert not first.allowed and "no finished port_scan" in first.reason
    assert ex.execute("port_scan", {"target": "10.66.2.10"}).allowed
    assert udp(ex, "10.66.2.10").allowed
    assert not udp(ex, "10.66.2.99").allowed        # another host's scan does not count


def test_a_cut_off_port_scan_opens_udp_only_for_the_hosts_it_finished(tmp_path):
    ex = cage(tmp_path, CUT, -1)
    ex.execute("port_scan", {"targets": ["10.66.2.10", "10.66.2.12"]})
    assert udp(ex, "10.66.2.10").allowed and not udp(ex, "10.66.2.12").allowed


def test_a_printer_never_gets_a_udp_scan(tmp_path):
    ex = cage(tmp_path, HEAD + host("10.66.2.20", 9100) + "</nmaprun>")
    ex.execute("port_scan", {"target": "10.66.2.20"})
    refused = udp(ex, "10.66.2.20")
    assert not refused.allowed and "excluded" in refused.reason
