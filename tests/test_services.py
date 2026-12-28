"""The services around a domain: WordPress, NFS, SMTP, UDP and SNMP, DNS zone transfers.

The actions' command lines (read-only, no secret, nothing leaves the target network), the
parsers on real output captured from the services lab (lab/targets/services), and the scripted
planner following each service up.
"""

import random
from ipaddress import ip_network
from pathlib import Path

import pytest
from pydantic import ValidationError

from pta.cage.actions import REGISTRY
from pta.cage.executor import Outcome, ProcResult
from pta.planner.observe import (
    domain_of_host,
    hostname_from_smtp,
    parse_axfr,
    parse_nfs_exports,
    parse_nmap_xml,
    parse_nse_output,
    parse_smtp_users,
    parse_snmp_sysdescr,
    parse_wordpress,
    parse_wordpress_users,
)
from pta.planner.subnet_recon import Proposal, SubnetReconPlanner

F = Path("tests/fixtures/services")


def _argv(action: str, **params) -> list[str]:
    spec = REGISTRY[action]
    (argv,) = spec.build(spec.params.model_validate(params))
    return argv


def _script_args(argv: list[str]) -> str:
    return next((a for a in argv if a.startswith("--script-args=")), "")


# --- command lines -------------------------------------------------------------------


def test_wordpress_enum_reads_only_and_never_asks_wordpress_org():
    argv = _argv("wordpress_enum", target="10.66.2.25", port=8080)
    assert argv[:2] == ["nmap", "-sT"] and "8080" in argv
    assert "--script=http-wordpress-enum,http-wordpress-users" in argv
    assert "check-latest" not in " ".join(argv)       # would contact wordpress.org
    assert "brute" not in " ".join(argv)


def test_nfs_list_exports_only_lists():
    argv = _argv("nfs_list_exports", target="10.66.2.27")
    assert "--script=nfs-showmount" in argv and argv[-1] == "10.66.2.27"


def test_smtp_user_enum_uses_the_bundled_mail_list_and_no_brute_force():
    argv = _argv("smtp_user_enum", target="10.66.2.26", domain="branch.lab")
    assert "--script=smtp-enum-users" in argv
    args = _script_args(argv)
    assert args.split("userdb=", 1)[1].split(",", 1)[0].endswith("arsenal/users/mail.txt")
    assert "smtp-enum-users.domain=branch.lab" in args
    first = Path(args.split("userdb=", 1)[1].split(",", 1)[0]).read_text().split()[0]
    assert first == "postmaster"     # always valid: keeps nmap's RCPT method going


def test_smtp_user_enum_without_a_domain_only_asks_vrfy_and_expn():
    args = _script_args(_argv("smtp_user_enum", target="10.66.2.26"))
    assert "methods={VRFY,EXPN}" in args and "domain" not in args


@pytest.mark.parametrize("bad", [{"domain": "Branch.LAB"}, {"domain": "a.b@evil"},
                                 {"userlist": "common"}, {"userlist": "/etc/passwd"},
                                 {"port": 2525}])
def test_smtp_user_enum_refuses_anything_off_its_list(bad):
    with pytest.raises(ValidationError):
        REGISTRY["smtp_user_enum"].params.model_validate({"target": "10.66.2.26", **bad})


def test_snmp_query_only_ever_uses_the_default_read_community():
    argv = _argv("snmp_query", target="10.66.2.28")
    assert argv[:2] == ["nmap", "-sU"]
    assert _script_args(argv) == "--script-args=snmpcommunity=public"
    assert "brute" not in " ".join(argv) and "set" not in " ".join(argv).lower().split()
    for community in ("private", "secret", "public,private"):
        with pytest.raises(ValidationError):
            REGISTRY["snmp_query"].params.model_validate(
                {"target": "10.66.2.28", "community": community})


def test_udp_scan_is_bounded():
    assert _argv("udp_scan", target="10.66.2.28", top_ports=100)[:2] == ["nmap", "-sU"]
    for bad in ({"top_ports": 101}, {"ports": list(range(1, 102))},
                {"ports": [53], "top_ports": 10}, {"timing": 5}):
        with pytest.raises(ValidationError):
            REGISTRY["udp_scan"].params.model_validate({"target": "10.66.2.28", **bad})


def test_dns_zone_transfer_is_one_axfr_to_the_target():
    argv = _argv("dns_zone_transfer", target="10.66.2.28", domain="branch.lab")
    assert argv[:4] == ["dig", "axfr", "@10.66.2.28", "branch.lab"]
    for bad in ("branch.lab @8.8.8.8", "-f/etc/passwd", "BRANCH.lab", "lab"):
        with pytest.raises(ValidationError):
            REGISTRY["dns_zone_transfer"].params.model_validate(
                {"target": "10.66.2.28", "domain": bad})


@pytest.mark.parametrize("script", ["smtp-brute", "snmp-brute", "http-wordpress-brute",
                                    "smtp-enum-users", "dns-zone-transfer", "smtp-open-relay"])
def test_nse_safe_refuses_scripts_off_its_list(script):
    with pytest.raises(ValidationError):
        REGISTRY["nse_safe"].params.model_validate(
            {"target": "10.66.2.26", "ports": [25], "scripts": [script]})


# --- parsers on real output ------------------------------------------------------------


def _nse(name: str) -> dict[str, str]:
    return {sid: text for _port, sid, text in parse_nse_output((F / name).read_text())}


def test_parse_wordpress():
    out = _nse("wordpress_enum_25.xml")
    assert parse_wordpress(out["http-wordpress-enum"]) == [
        ("theme", "twentytwelve", "3.1"), ("plugin", "contact-form-7", "5.3.1"),
        ("plugin", "wordfence", "7.4.6")]
    assert parse_wordpress_users(out["http-wordpress-users"]) == ["admin", "editor", "j.smith"]


def test_parse_nfs_smtp_snmp():
    assert parse_nfs_exports(_nse("nfs_list_exports_27.xml")["nfs-showmount"]) == ["/srv/backup"]
    users = parse_smtp_users(_nse("smtp_user_enum_26.xml")["smtp-enum-users"])
    assert {"postmaster", "info", "j.smith"} <= set(users) and "admin" not in users
    assert parse_smtp_users("\n  Method RCPT returned a unhandled status code.\n") == []
    name = hostname_from_smtp(_nse("nse_smtp_commands_26.xml")["smtp-commands"])
    assert name == "mail.branch.lab" and domain_of_host(name) == "branch.lab"
    assert domain_of_host("localhost") is None and domain_of_host("mail.lab") is None
    assert parse_snmp_sysdescr(_nse("snmp_query_28.xml")["snmp-sysdescr"]).startswith(
        "Linux ns1 ")


def test_parse_udp_scan_keeps_only_answered_ports():
    (host,) = parse_nmap_xml((F / "udp_scan_28.xml").read_text())
    assert set(host.udp_ports) == {53, 161} and host.open_ports == {}


def test_parse_axfr_allowed_and_refused():
    records = parse_axfr((F / "dns_zone_transfer_28.txt").read_text())
    names = {name for name, _t, _v in records}
    assert {"intranet.branch.lab", "vpn.branch.lab", "mail.branch.lab"} <= names
    assert parse_axfr((F / "dns_zone_transfer_13.txt").read_text()) == []   # Samba refuses


# --- the scripted planner follows each service up --------------------------------------


def _outcome(action: str, stdout: str) -> Outcome:
    return Outcome(action, True, results=[ProcResult([], 0, stdout, "", 0.1)])


def _planner() -> SubnetReconPlanner:
    return SubnetReconPlanner([ip_network("10.66.2.24/29")], random.Random(1))


def _queued(planner: SubnetReconPlanner) -> dict[str, dict]:
    return {c.key: c.params for c in planner._candidates}


def test_every_host_gets_a_udp_scan_and_snmp_follows_an_open_161():
    planner = _planner()
    planner._propose_port_scan("10.66.2.28")
    assert "udpscan:10.66.2.28" not in _queued(planner)     # only after its port scan
    planner.observe(Proposal("port_scan", {"target": "10.66.2.28"}, "", "ps", host="10.66.2.28"),
                    _outcome("port_scan", "<nmaprun><runstats><finished/></runstats></nmaprun>"))
    assert "udpscan:10.66.2.28" in _queued(planner)
    p = Proposal("udp_scan", {"target": "10.66.2.28"}, "", "k", host="10.66.2.28")
    assert planner.observe(p, _outcome("udp_scan", (F / "udp_scan_28.xml").read_text()))
    assert "snmp:10.66.2.28" in _queued(planner)


def test_smtp_names_the_domain_which_leads_to_user_enum_and_zone_transfers():
    planner = _planner()
    for ip, ports in (("10.66.2.26", [25]), ("10.66.2.28", [53])):
        p = Proposal("port_scan", {"target": ip}, "", f"ps:{ip}", host=ip)
        xml = (f'<nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
               "<ports>" + "".join(f'<port protocol="tcp" portid="{n}"><state state="open"/>'
                                   "</port>" for n in ports) + "</ports></host></nmaprun>")
        planner.observe(p, _outcome("port_scan", xml))
    planner.plan_followups()
    assert "nse-smtp:10.66.2.26:25" in _queued(planner)
    p = Proposal("nse_safe", {"target": "10.66.2.26", "ports": [25]}, "", "n", host="10.66.2.26")
    planner.observe(p, _outcome("nse_safe", (F / "nse_smtp_commands_26.xml").read_text()))
    queued = _queued(planner)
    assert queued["smtpusers:10.66.2.26"] == {"target": "10.66.2.26", "port": 25,
                                              "domain": "branch.lab"}
    assert queued["axfr:10.66.2.28:branch.lab"] == {"target": "10.66.2.28",
                                                    "domain": "branch.lab"}


def test_wordpress_nfs_and_zone_results_end_up_in_the_findings():
    planner = _planner()
    runs = [("wordpress_enum", "10.66.2.25", "wordpress_enum_25.xml"),
            ("nfs_list_exports", "10.66.2.27", "nfs_list_exports_27.xml"),
            ("smtp_user_enum", "10.66.2.26", "smtp_user_enum_26.xml"),
            ("snmp_query", "10.66.2.28", "snmp_query_28.xml"),
            ("dns_zone_transfer", "10.66.2.28", "dns_zone_transfer_28.txt")]
    for action, ip, fixture in runs:
        p = Proposal(action, {"target": ip}, "", f"{action}:{ip}", host=ip)
        assert planner.observe(p, _outcome(action, (F / fixture).read_text())), action
    found = {f["ip"]: f for f in planner.findings()}
    assert found["10.66.2.25"]["wordpress"] == [
        "theme twentytwelve 3.1", "plugin contact-form-7 5.3.1", "plugin wordfence 7.4.6"]
    assert {"admin", "editor", "j.smith"} <= set(found["10.66.2.25"]["users"])
    assert found["10.66.2.27"]["shares"] == ["/srv/backup"]
    assert "postmaster" in found["10.66.2.26"]["users"]
    assert found["10.66.2.28"]["snmp"].startswith("Linux ns1")
    assert "vpn.branch.lab" in found["10.66.2.28"]["zone"]


def test_a_login_page_or_wordpress_fingerprint_leads_to_wordpress_enum():
    planner = _planner()
    p = Proposal("http_probe", {"target": "10.66.2.25", "port": 80,
                                "paths": ["/", "/wp-login.php"]}, "", "h", host="10.66.2.25")
    outcome = Outcome("http_probe", True, results=[ProcResult([], 0, "200", "", 0.1),
                                                   ProcResult([], 0, "200", "", 0.1)])
    planner.observe(p, outcome)
    assert "wp:10.66.2.25:80" in _queued(planner)


def test_findings_name_the_software_maker_and_skipped_hosts_for_the_report():
    from pta.planner.observe import Service
    from pta.planner.subnet_recon import HostState

    planner = _planner()
    planner.hosts["10.66.2.25"] = HostState("10.66.2.25", vendor="Cam Inc", services={
        88: Service(88, "kerberos-sec", guessed=True), 443: Service(443, "http", "lighttpd", "1.4"),
        554: Service(554)})
    planner.hosts["10.66.2.26"] = HostState("10.66.2.26", services={9100: Service(9100)})
    planner.skip_hosts(["10.66.2.26"])
    found = {f["ip"]: f for f in planner.findings()}
    assert found["10.66.2.25"]["services"] == {"88": "kerberos-sec?", "443": "http lighttpd 1.4"}
    assert found["10.66.2.25"]["vendor"] == "Cam Inc" and found["10.66.2.25"]["ports"] == [
        88, 443, 554]
    assert found["10.66.2.26"]["skipped"] is True and "services" not in found["10.66.2.26"]


def test_a_maker_name_nmap_wrote_byte_by_byte_is_read_back_whole():
    from pta.planner.observe import parse_nmap_xml
    xml = """<nmaprun><host><status state="up" reason="arp-response"/>
      <address addr="10.0.0.25" addrtype="ipv4"/>
      <address addr="00:11:22:33:44:55" addrtype="mac" vendor="BSH Hausger&#xC3;&#xA4;te GmbH"/>
      </host><host><status state="up" reason="arp-response"/>
      <address addr="10.0.0.7" addrtype="ipv4"/>
      <address addr="00:11:22:33:44:66" addrtype="mac"
        vendor="Shenzhen Bilian Electronic&#xEF;&#xBC;&#x88;LTD&#xEF;&#xBC;&#x89;"/>
      </host><host><status state="up" reason="arp-response"/>
      <address addr="10.0.0.8" addrtype="ipv4"/>
      <address addr="00:11:22:33:44:77" addrtype="mac" vendor="Caf&#xE9; Devices"/>
      </host></nmaprun>"""
    vendors = {h.ip: h.vendor for h in parse_nmap_xml(xml)}
    assert vendors["10.0.0.25"] == "BSH Hausgeräte GmbH"
    assert vendors["10.0.0.7"] == "Shenzhen Bilian Electronic(LTD)"
    assert vendors["10.0.0.8"] == "Café Devices"   # real Latin-1 stays as it is
