"""The actions added in 1.1: what the planner learns from their real output (captured from the
lab's Samba AD domain controller, 10.66.2.13) and when it proposes them."""

import random
from pathlib import Path

from pta.cage.executor import Outcome, ProcResult
from pta.planner import SubnetReconPlanner
from pta.planner.observe import (
    Service,
    parse_cert,
    parse_epm,
    parse_nse_output,
    parse_password_policy,
    parse_ptr_names,
    parse_trusts,
)
from pta.planner.subnet_recon import HostState, Proposal

FIX = Path("tests/fixtures/actions")
NET = "10.66.2.8/29"
DC = "10.66.2.13"


def _out(action, *stdouts):
    return Outcome(action, True, results=[ProcResult(["x"], 0, s, "", 0.1) for s in stdouts])


def _planner(**kw):
    import ipaddress
    return SubnetReconPlanner([ipaddress.ip_network(NET)], random.Random(1), **kw)


def _dc(planner):
    host = planner.hosts.setdefault(DC, HostState(DC))
    for port, name in ((53, "domain"), (88, "kerberos-sec"), (389, "ldap"), (445, "microsoft-ds"),
                       (636, "ldapssl"), (3268, "globalcatLDAP")):
        host.services[port] = Service(port, name)
    planner.port_scanned.add(DC)
    return host


def _keys(planner):
    return {c.key for c in planner._candidates}


# --- parsers on the lab's real output ---------------------------------------------------


def test_parsers_read_the_lab_output():
    (_, _, rootdse), = [x for x in parse_nse_output((FIX / "cldap_ping.xml").read_text())
                        if x[1] == "ldap-rootdse"]
    assert "dolos" in rootdse.lower()
    certs = [parse_cert(text) for _, sid, text in
             parse_nse_output((FIX / "tls_cert_inspect.xml").read_text()) if sid == "ssl-cert"]
    assert certs and certs[0]["subject"] == "dc.dolos.lab"
    assert parse_ptr_names((FIX / "reverse_dns_sweep.xml").read_text()) == []   # no reverse zone
    endpoints = parse_epm((FIX / "rpc_endpoint_enum.txt").read_text())
    assert {"drsuapi", "dnsserver"} <= set(endpoints)
    policy = parse_password_policy((FIX / "password_policy_rpc.txt").read_text(), "")
    assert policy["min_length"] == 7 and policy["complexity"] is True
    assert parse_trusts("", (FIX / "domain_trusts_rpc.txt").read_text(), "dolos.lab") == []


# --- what the planner learns and proposes -----------------------------------------------


def test_a_domain_controller_gets_the_domain_actions():
    planner = _planner()
    _dc(planner)
    planner.plan_followups()
    keys = _keys(planner)
    assert {f"cldap:{DC}", f"epm:{DC}", f"cert:{DC}:636", f"ptr:{NET}"} <= keys
    planner.hosts[DC].domain = "dolos.lab"
    planner._on_domain_found(DC, "dolos.lab")
    assert {f"pwpolicy:{DC}", f"trusts:{DC}"} <= _keys(planner)


def test_the_planner_records_policy_trusts_endpoints_and_certificates():
    planner = _planner()
    host = _dc(planner)
    planner.observe(Proposal("password_policy_discovery", {"target": DC, "domain": "dolos.lab"},
                             "", "p"),
                    _out("password_policy_discovery",
                         (FIX / "password_policy_rpc.txt").read_text(), ""))
    planner.observe(Proposal("domain_trust_enum", {"target": DC, "domain": "dolos.lab"}, "", "t"),
                    _out("domain_trust_enum", "", (FIX / "domain_trusts_rpc.txt").read_text()))
    planner.observe(Proposal("rpc_endpoint_enum", {"target": DC}, "", "e"),
                    _out("rpc_endpoint_enum", (FIX / "rpc_endpoint_enum.txt").read_text()))
    planner.observe(Proposal("tls_cert_inspect", {"target": DC, "ports": [636]}, "", "c"),
                    _out("tls_cert_inspect", (FIX / "tls_cert_inspect.xml").read_text()))
    assert host.password_policy["min_length"] == 7
    assert host.trusts == []                       # asked, none besides its own domain
    assert "drsuapi" in host.rpc_endpoints
    assert "dc.dolos.lab" in host.names and "certificate" in host.names["dc.dolos.lab"]
    entry = next(h for h in planner.findings() if h["ip"] == DC)
    assert entry["password_policy"]["min_length"] == 7 and entry["trusts"] == []
    assert "dc.dolos.lab" in entry["names"]


def test_ports_lead_to_their_fingerprints():
    planner = _planner()
    host = planner.hosts.setdefault("10.66.2.10", HostState("10.66.2.10"))
    for port in (443, 3306, 3389, 873, 6443):
        host.services[port] = Service(port, "x")
    host.udp[500] = Service(500, "isakmp")
    host.udp[69] = Service(69, "tftp")
    planner.port_scanned.add("10.66.2.10")
    planner.plan_followups()
    planner._after_udp_scan(Proposal("udp_scan", {"target": "10.66.2.10"}, "", "u"),
                            _out("udp_scan", ""))
    keys = _keys(planner)
    ip = "10.66.2.10"
    assert {f"cert:{ip}:443", f"db:{ip}:3306", f"rdp:{ip}", f"rsync:{ip}",
            f"container:{ip}", f"adcs:{ip}"} <= keys


def test_passive_and_ipv6_only_when_switched_on():
    import ipaddress

    off = _planner()
    assert not any(c.action in ("passive_discovery", "ipv6_discovery") for c in off._candidates)
    on = _planner(passive=True, ipv6_interface="ens33")
    assert any(c.action == "ipv6_discovery" and c.params == {"interface": "ens33"}
               for c in on._candidates)
    sweep = next(c for c in on._candidates if c.action == "ping_sweep")
    xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
           '<address addr="10.66.2.10" addrtype="ipv4"/></host></nmaprun>')
    on.observe(sweep, _out("ping_sweep", xml))
    passive = next(c for c in on._candidates if c.action == "passive_discovery")
    assert ipaddress.ip_network(passive.params["network"]) == ipaddress.ip_network(NET)
    assert passive.stage == "scan"


def test_passive_names_go_on_their_hosts_and_never_outside_the_scope():
    planner = _planner(passive=True)
    planner.hosts["10.66.2.10"] = HostState("10.66.2.10")
    out = "\n".join([
        '{"ip": "10.66.2.10", "name": "web01", "protocol": "NBT-NS"}',
        '{"ip": "10.66.2.9", "name": "ghost.local", "protocol": "mDNS"}',   # in scope, not live
        '{"heard": 12, "names": 2}'])
    planner.observe(Proposal("passive_discovery", {"network": NET}, "", "p"),
                    _out("passive_discovery", out))
    assert planner.hosts["10.66.2.10"].names == {"web01": {"NBT-NS"}}
    assert planner.seen_names == {}
    assert planner.results()["passive_heard"] == 12


def test_ipv6_answers_are_listed_and_never_scanned():
    planner = _planner(ipv6_interface="ens33")
    xml = ('<?xml version="1.0"?><nmaprun><prescript><script id="targets-ipv6-multicast-echo" '
           'output="&#xa;  IP: fe80::1  MAC: 00:11:22:33:44:55  IFACE: ens33&#xa;'
           '  IP: fe80::2  MAC: 00:11:22:33:44:66  IFACE: ens33&#xa;"/></prescript></nmaprun>')
    before = len(planner._candidates)
    planner.observe(Proposal("ipv6_discovery", {"interface": "ens33"}, "", "ipv6"),
                    _out("ipv6_discovery", xml))
    assert planner.ipv6_seen == ["fe80::1", "fe80::2"]
    assert len(planner._candidates) == before        # nothing proposed for them
    assert planner.results()["ipv6_seen"] == ["fe80::1", "fe80::2"]
