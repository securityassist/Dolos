"""The network segment overview: built from what the run collected, without sending anything."""

import ipaddress
import random

from test_planner import SCOPE, run

from pta.control import format_results
from pta.detections.evaluate import RunTrace, _run_markdown
from pta.planner import SubnetReconPlanner
from pta.planner.netmap import hops_from_ttl, network_map
from pta.planner.observe import Service, parse_nmap_xml
from pta.planner.subnet_recon import HostState

NETS = [ipaddress.ip_network(SCOPE), ipaddress.ip_network("10.66.3.0/28")]


def host(ip, ttl=64, reason="echo-reply", trace=(), ports=(), filtered=0, closed=99, **kw):
    h = HostState(ip, ttl=ttl, reason=reason, trace=list(trace), filtered=filtered,
                  closed=closed, **kw)
    h.services = {p: Service(p) for p in ports}
    return h


def test_ttl_gives_the_hops_in_between():
    assert [hops_from_ttl(t) for t in (64, 63, 128, 126, 255, 250, None, 0)] == \
        [0, 1, 0, 2, 0, 5, None, None]


def test_the_flat_lab_is_one_segment_on_dolos_own(tmp_path):
    _, planner, _, _ = run(tmp_path)
    net = planner.network_map()
    (seg,) = net["segments"]
    assert seg["network"] == "10.66.2.0/24" and seg["hops"] == 0 and seg["via"] == []
    assert seg["scanned"] == [SCOPE]
    assert seg["hosts"] == sorted(planner.hosts, key=ipaddress.ip_address)
    assert seg["roles"]["web"] == 1 and seg["roles"]["remote management"] == 1
    assert seg["filtered"] == 0 and seg["port_scanned"] == 3
    assert net["traceroute"] is False and net["routers"] == []
    assert any("no filtering seen" in o for o in net["observations"])
    # The planner's ping sweep answers carry the TTL the map is built from.
    assert all(h.ttl == 64 and h.reason == "echo-reply" for h in planner.hosts.values())


def test_a_routed_segment_with_a_filter_shows_up_as_such():
    hosts = {
        "10.66.2.10": host("10.66.2.10", trace=[(1, "10.66.2.10")], ports=[80]),
        "10.66.3.5": host("10.66.3.5", ttl=63, reason="syn-ack",
                          trace=[(1, "10.66.2.254"), (2, "10.66.3.5")],
                          ports=[445, 3389], filtered=2, closed=97),
        "10.66.3.6": host("10.66.3.6", ttl=63, reason="syn-ack",
                          trace=[(1, "10.66.2.254"), (2, "10.66.3.6")], ports=[80]),
    }
    net = network_map(hosts, NETS, traceroute=True)
    own, routed = net["segments"]
    assert own["network"] == "10.66.2.0/24" and own["hops"] == 0
    assert routed["network"] == "10.66.3.0/24" and routed["via"] == ["10.66.2.254"]
    assert routed["hops"] == 1 and routed["measured_by"] == "traceroute"
    assert routed["filtered"] == 1 and routed["tcp_only"] == 2 and routed["icmp"] == 0
    assert net["routers"] == [{"ip": "10.66.2.254", "in_scope": False,
                               "segments": ["10.66.3.0/24"]}]
    assert {"network": "10.66.2.254", "sources": ["router on the way (traceroute)"]} \
        in net["seen_not_scanned"]
    obs = " | ".join(net["observations"])
    assert "remote management reachable from Dolos's position on 1 host in 10.66.3.0/24" in obs
    assert "ports were filtered (no answer at all) on 1 of 2 scanned hosts" in obs
    assert "none over ICMP" in obs


def test_without_traceroute_a_routed_segment_is_estimated_from_the_ttl():
    hosts = {"10.66.2.10": host("10.66.2.10"),
             "10.66.3.5": host("10.66.3.5", ttl=126, reason="syn-ack", ports=[3389])}
    net = network_map(hosts, NETS)
    routed = net["segments"][1]
    assert routed["hops"] == 2 and routed["measured_by"] == "TTL" and routed["via"] == []
    assert any("traceroute was off" in o for o in net["observations"])


def test_snmp_names_a_segment_and_out_of_scope_networks_are_only_listed():
    router = host("10.66.2.12", snmp_nets=["10.66.2.12/27", "172.20.5.1/24"],
                  zone_addrs=[("intranet.dolos.lab", "192.168.40.7"),
                              ("web.dolos.lab", "10.66.2.10"),
                              ("old.dolos.lab", "10.66.2.50")])
    net = network_map({"10.66.2.12": router, "10.66.2.10": host("10.66.2.10")},
                      [ipaddress.ip_network(SCOPE)])
    (seg,) = net["segments"]
    assert seg["network"] == "10.66.2.0/27" and seg["named_by"] == "SNMP"
    seen = {s["network"]: s["sources"] for s in net["seen_not_scanned"]}
    assert seen == {"172.20.5.0/24": ["SNMP interfaces of 10.66.2.12"],
                    "192.168.40.0/24": ["DNS zone from 10.66.2.12"],
                    "10.66.2.50": ["DNS zone from 10.66.2.12"]}


def test_seen_networks_never_become_targets(tmp_path):
    summary, planner, runner, _ = run(tmp_path)
    scope = ipaddress.ip_network(SCOPE)
    for argv in runner.calls:
        target = argv[-1]
        if target[0].isdigit():
            assert ipaddress.ip_network(target, strict=False).subnet_of(scope), argv


def test_real_sweep_output_feeds_the_map():
    (h,) = [x for x in parse_nmap_xml(open("tests/fixtures/nmap/ping_sweep.xml").read())
            if x.ip == "10.66.2.10"]
    assert (h.reason, h.ttl, h.trace) == ("echo-reply", 64, [])
    (dc,) = parse_nmap_xml(open("tests/fixtures/nmap/port_scan_top100_13.xml").read())
    assert dc.reason is None and dc.closed > 0 and dc.filtered == 0   # -Pn: no TTL


def test_results_and_report_show_the_segments(tmp_path):
    _, planner, _, _ = run(tmp_path)
    results = planner.results()
    text = format_results(results)
    assert "network segments seen from here (traceroute off):" in text
    assert "10.66.2.0/24" in text and "same segment as Dolos" in text
    md = "\n".join(_run_markdown(RunTrace("r1", {"kind": "scripted"}, [], [],
                                          network=results["network"])))
    assert "## Network segments" in md and "| 10.66.2.0/24 (by address); scanned: " in md
    assert "whether that is intended is for you to judge" in md


def test_the_map_is_the_same_whoever_drives(tmp_path):
    from test_llm_planner import SCANS, SWEEP, FakeModel
    from test_llm_planner import run as llm_run

    _, llm, _ = llm_run(tmp_path, FakeModel(SWEEP, *SCANS))
    scripted = SubnetReconPlanner(NETS[:1], random.Random(1))
    assert llm.network_map()["segments"][0]["hosts"] == ["10.66.2.10", "10.66.2.11",
                                                        "10.66.2.12"]
    assert scripted.network_map()["segments"] == []   # nothing found, nothing claimed


class SegmentReplay:
    """The routed lab segment as it answered: a traced sweep and a port scan of 10.66.3.10."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout_s):
        from pta.cage.executor import ProcResult

        self.calls.append(argv)
        fix = "tests/fixtures/nmap/"
        if argv[0] == "nmap" and "-sn" in argv:
            out = open(fix + "ping_sweep_traceroute_seg.xml").read()
        elif argv[0] == "nmap" and "--top-ports" in argv and argv[-1] == "10.66.3.10":
            out = open(fix + "port_scan_seg_10.xml").read()
        else:
            out = ""
        return ProcResult(argv, 0, out, "", 0.01)


def test_a_real_traced_run_through_the_lab_router(tmp_path):
    from test_planner import FakeClock

    from pta.cage import AuditLog, CageExecutor, Scope
    from pta.cage.audit import read_records
    from pta.cage.policy import Policy
    from pta.planner import Pacer, run_scenario

    scope = Scope(["10.66.3.8/29"])
    runner = SegmentReplay()
    executor = CageExecutor(scope, AuditLog(tmp_path / "a.jsonl"), runner=runner,
                            sleep=lambda s: None, policy=Policy(traceroute=True))
    rng = random.Random(3)
    planner = SubnetReconPlanner(list(scope.networks), rng, traceroute=True)
    clock = FakeClock()
    run_scenario(executor, planner, Pacer(rng), seed=3, max_duration_s=600, max_steps=8,
                 sleep=clock.sleep, clock=clock)
    assert "--traceroute" in runner.calls[0]
    net = next(r for r in read_records(tmp_path / "a.jsonl") if r["event"] == "run_end")["network"]
    (seg,) = net["segments"]
    assert seg["network"] == "10.66.3.0/24" and seg["via"] == ["10.66.2.254"]
    assert seg["hosts"] == ["10.66.3.10", "10.66.3.11"] and seg["icmp"] == 0
    assert seg["filtered"] == 1 and seg["roles"] == {"web": 1}
    assert net["routers"][0]["ip"] == "10.66.2.254" and not net["routers"][0]["in_scope"]
