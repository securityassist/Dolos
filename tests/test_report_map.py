"""What the network map says next to the ports: labels, named addresses, the steps that hit."""
from __future__ import annotations

from types import SimpleNamespace

from pta.detections import netmap


def _step(n, action, targets, learned, status="ok"):
    return {"n": n, "action": action, "targets": targets, "learned": learned, "status": status}


STEPS = [
    _step(1, "ping_sweep", ["10.0.0.0/24", "10.0.1.0/24"], "hosts up 10.0.0.5"),
    _step(2, "web_fingerprint", ["10.0.0.5"],
          "status 200, title 'Staff wiki - build status on 10.0.1.7:8081', server x"),
    _step(3, "dns_zone_transfer", ["10.0.0.6"], "refused (no transfer)"),
    _step(4, "dns_zone_transfer", ["10.0.0.6"],
          "zone transferred, 2 records: old.example.test 10.0.0.77, vpn.example.test 10.0.1.9"),
    _step(5, "smb_list_shares", ["10.0.0.8"], "shares Disk public"),
]
SEGMENTS = [{"network": "10.0.0.0/24", "hops": 0}, {"network": "10.0.1.0/24", "hops": None}]


def _host(ip, kind="unknown", ports=(80,)):
    return {"ip": ip, "kind": kind, "ports": list(ports), "udp_ports": []}


def test_a_host_is_called_what_its_ports_or_its_own_answer_say():
    def label(host, **finding):
        return netmap.label(host, finding, STEPS, {"10.0.0.9": "mail"})

    assert label(_host("10.0.0.5")) == "Staff wiki"
    assert label(_host("10.0.0.4", "domain controller")) == "Domain controller"
    assert label(_host("10.0.0.3"), snmp="Core switch, rack 2") == "Core switch"
    assert label(_host("10.0.0.9")) == "mail"
    assert label(_host("10.0.0.2", ports=())) == "No open ports"


def test_addresses_that_were_only_named_say_where_and_whether_they_were_tried():
    run = SimpleNamespace(
        exclude=["10.0.1.200/32"], source=["10.0.0.2"], scope=[],
        findings=[{"ip": "10.0.0.8", "shares": ["copy-10.0.1.8", "x-10.0.1.200"], "certificates": {
            "443": {"subject": "shop.example.test", "addresses": ["10.0.1.10", "10.0.0.5"]}}}])
    out = {x["ip"]: x for x in netmap.named(run, STEPS, {"10.0.0.5", "10.0.0.8"}, SEGMENTS)}
    assert {ip: (x["label"], x["source"]) for ip, x in out.items()} == {
        "10.0.0.77": ("old", "In the DNS zone"), "10.0.1.7": ("Build status", "In a page title"),
        "10.0.1.8": ("Copy", "In a share name"), "10.0.1.9": ("vpn", "In the DNS zone"),
        "10.0.1.10": ("shop.example.test", "In a certificate")}   # not live, not excluded
    assert out["10.0.0.77"]["tried"]            # the sweep of Dolos's own segment misses nobody
    assert not out["10.0.1.7"]["tried"]         # an empty sweep through a filter proves nothing


def test_only_the_step_that_found_a_route_is_marked():
    paths = [{"id": "zone-transfer", "hosts": ["10.0.0.6"]},
             {"id": "file-shares", "hosts": ["10.0.0.8"]}]
    assert netmap.route_steps(paths, STEPS) == [{"n": 4, "what": "DNS zone copied"},
                                                {"n": 5, "what": "File shares listed"}]
    assert netmap.badges(_host("10.0.0.8"), {"shares": ["public"]}, paths) == ["1 share listed"]
