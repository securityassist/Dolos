"""The attack graph: what the dashboard draws, built from the routes and the CVE outcomes."""

import ipaddress

from test_paths import DC, EVIDENCE, FILES, NET, host

from pta.detections.evaluate import Report, RunTrace
from pta.planner.graph import GOALS, MAX_HOSTS, attack_graph, markdown
from pta.planner.netmap import network_map
from pta.planner.paths import attack_paths


def graph_of(*hosts, findings=None):
    by_ip = {h.ip: h for h in hosts}
    paths = attack_paths(by_ip, network_map(by_ip, NET))
    return attack_graph(paths, findings or [{"ip": h.ip} for h in hosts])


def test_every_route_gives_a_weakness_and_a_goal():
    for route, h in EVIDENCE.items():
        g = graph_of(h)
        kinds = {e["kind"] for e in g["edges"]}
        assert kinds == {"weakness", "route"}, route
        assert {n["kind"] for n in g["nodes"]} == {"start", "host", "goal"}
        assert all(n["label"] in GOALS.values() for n in g["nodes"] if n["kind"] == "goal")


def test_a_misconfiguration_is_labelled_and_leads_to_its_goal():
    g = graph_of(EVIDENCE["smb-relay"])
    weak = next(e for e in g["edges"] if e["kind"] == "weakness")
    route = next(e for e in g["edges"] if e["kind"] == "route")
    assert (weak["from"], weak["to"], weak["label"]) == ("start", FILES, "SMB signing not required")
    assert weak["outcome"] == "misconfiguration" and "signing" in weak["close"]
    assert (route["to"], route["impact"], route["label"]) == ("accounts", "high", "T1557.001")
    assert markdown(g) == [f"- Dolos → {FILES} (SMB signing not required) → Accounts / domain "
                           "(T1557.001)"]


def test_a_known_exploited_cve_is_the_label_and_possibly_vulnerable_has_no_route():
    vulns = [{"port": 80, "outcome": "vulnerable", "banner": "lighttpd 1.4.35",
              "reason": "in range", "cves": [{"id": "CVE-2099-0001"}]}]
    maybe = [{"port": 22, "outcome": "possibly vulnerable", "banner": "OpenSSH 8.2p1 Ubuntu",
              "reason": "distribution package", "cves": [{"id": "CVE-2099-0002"}]}]
    findings = [{"ip": FILES, "vulns": vulns}, {"ip": DC, "vulns": maybe}]
    g = graph_of(EVIDENCE["known-exploited"], host(DC, [22]), findings=findings)
    by_to = {(e["kind"], e["to"]): e for e in g["edges"]}
    assert by_to[("weakness", FILES)]["label"] == "CVE-2099-0001"
    assert by_to[("weakness", FILES)]["outcome"] == "vulnerable"
    assert by_to[("route", "foothold")]["from"] == FILES
    possible = by_to[("weakness", DC)]
    assert possible["outcome"] == "possibly vulnerable" and possible["route"] is None
    assert not [e for e in g["edges"] if e["kind"] == "route" and e["from"] == DC]
    assert [n["id"] for n in g["nodes"] if n["kind"] == "host"] == [FILES, DC]   # worst first


def test_no_free_text_from_a_host_reaches_a_label():
    vulns = [{"port": 80, "outcome": "possibly vulnerable", "banner": "<script>x</script>`rm`",
              "reason": "r", "cves": [{"id": "CVE-2099-0001\"><img>"}]}]
    g = attack_graph([], [{"ip": FILES, "vendor": "Evil<b>\"Corp", "vulns": vulns}])
    values = [g["nodes"][1]["detail"], *(v for e in g["edges"]
                                         for v in (e["label"], *e["evidence"]))]
    assert values and not [v for v in values if set(v) & set("<>\"`")]


def test_at_most_forty_hosts_are_drawn_and_the_rest_counted():
    net = ipaddress.ip_network("10.66.4.0/24")
    hosts = [host(str(ip), [445], smb_signing=False) for ip in list(net.hosts())[:45]]
    g = graph_of(*hosts)
    assert len([n for n in g["nodes"] if n["kind"] == "host"]) == MAX_HOSTS
    assert g["more_hosts"] == 5
    drawn = {n["id"] for n in g["nodes"]}
    assert all(e["from"] in drawn and e["to"] in drawn for e in g["edges"])


def test_no_route_gives_an_empty_graph_and_the_report_carries_it():
    assert attack_graph([], [{"ip": FILES}]) == {
        "nodes": [{"id": "start", "kind": "start", "label": "Dolos",
                   "detail": "an attacker on this network, without an account"}],
        "edges": [], "more_hosts": 0, "without_route": 1}
    run = RunTrace("r1", {"kind": "scripted"}, [], [], paths=[], findings=[{"ip": FILES}])
    data = Report(window=None, rules=[], coverage=[], run=run).to_json()
    assert '"graph"' in data and '"without_route": 1' in data
    turned_off = RunTrace("r1", {"kind": "scripted"}, [], [], paths=None)
    assert '"graph": null' in Report(window=None, rules=[], coverage=[], run=turned_off).to_json()
