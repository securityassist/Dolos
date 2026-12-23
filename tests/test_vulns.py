"""Known exploited vulnerabilities from scanned versions: the four outcomes, strictly."""

import json

import pytest

from pta.planner import vulns
from pta.planner.observe import parse_nmap_xml

NVD = [{"resultsPerPage": 4, "totalResults": 4, "vulnerabilities": [
    {"cve": {"id": "CVE-2099-0001", "configurations": [{"nodes": [{"operator": "OR",
        "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:lighttpd:lighttpd:*:*:*:*:*:*:*:*",
                      "versionStartIncluding": "1.4.0", "versionEndExcluding": "1.4.36"}]}]}]}},
    {"cve": {"id": "CVE-2099-0002", "configurations": [{"nodes": [{"operator": "OR",
        "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                      "versionEndExcluding": "9.3"}]}]}]}},
    {"cve": {"id": "CVE-2099-0003", "configurations": [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [{"vulnerable": True,
         "criteria": "cpe:2.3:a:acme:gateway:5.0:*:*:*:*:*:*:*"}]},
        {"operator": "OR", "cpeMatch": [{"vulnerable": False,
         "criteria": "cpe:2.3:h:acme:box_100:-:*:*:*:*:*:*:*"}]}]}]}},
    {"cve": {"id": "CVE-2099-0004", "configurations": [{"nodes": [{"operator": "OR",
        "cpeMatch": [{"vulnerable": True,
                      "criteria": "cpe:2.3:a:microsoft:internet_information_services:"
                                  "*:*:*:*:*:*:*:*",
                      "versionEndIncluding": "10.0"}]}]}]}},
]}]
KEV = {"vulnerabilities": [
    {"cveID": "CVE-2099-0001", "vulnerabilityName": "lighttpd overflow", "dateAdded": "2099-01-02",
     "dueDate": "2099-01-23", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2099-0002", "vulnerabilityName": "OpenSSH flaw", "dateAdded": "2099-02-01"},
]}


@pytest.fixture
def kev(tmp_path):
    path = tmp_path / "kev.json"
    path.write_text(json.dumps(vulns.build(NVD, KEV, fetched="2099-03-01T00:00:00Z")))
    return vulns.load(path)


def svc(port, product="", version="", cpe=(), extrainfo="", guessed=False, name="http"):
    return {"port": port, "name": name, "product": product, "version": version,
            "extrainfo": extrainfo, "cpe": list(cpe), "guessed": guessed}


@pytest.mark.parametrize("a,b,expected", [
    ("1.4.35", "1.4.36", -1), ("1.4.36", "1.4.36", 0), ("1.4.40", "1.4.36", 1),
    ("1.4", "1.4.36", None), ("1.4", "1.4.0", 0), ("8.2p1", "9.3", -1), ("1.0", "1.0p1", -1),
    ("1.0rc1", "1.0.1", -1), ("10.0", "10.0", 0), ("2.4.10", "2.4.9", 1),
])
def test_versions_compare_segment_by_segment(a, b, expected):
    assert vulns.compare(a, b) == expected


def test_the_list_is_built_from_nvd_and_cisa(kev):
    assert kev.fetched == "2099-03-01T00:00:00Z" and len(kev.cves) == 4 and len(kev.sha256) == 64
    first = kev.cves[0]
    assert first.name == "lighttpd overflow" and first.ransomware and first.due == "2099-01-23"
    assert ("a", "lighttpd", "lighttpd") in kev.index


def test_an_exact_version_in_range_is_vulnerable(kev):
    v = vulns.assess("10.0.0.7", svc(80, "lighttpd", "1.4.35",
                                     ["cpe:/a:lighttpd:lighttpd:1.4.35"]), kev)
    assert v.outcome == vulns.VULNERABLE and v.cves[0]["id"] == "CVE-2099-0001"
    assert v.cves[0]["affected"] == ">= 1.4.0 and < 1.4.36" and v.banner == "lighttpd 1.4.35"


def test_a_version_just_outside_the_range_is_no_match(kev):
    v = vulns.assess("10.0.0.7", svc(80, "lighttpd", "1.4.36",
                                     ["cpe:/a:lighttpd:lighttpd:1.4.36"]), kev)
    assert v.outcome == vulns.NO_MATCH and "outside every affected range" in v.reason


def test_a_coarse_version_is_only_possibly_vulnerable(kev):
    v = vulns.assess("10.0.0.7", svc(80, "lighttpd", "1.4", ["cpe:/a:lighttpd:lighttpd:1.4"]), kev)
    assert v.outcome == vulns.POSSIBLY and "too coarse" in v.reason


def test_a_distribution_package_is_only_possibly_vulnerable(kev):
    v = vulns.assess("10.0.0.9", svc(22, "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5",
                                     ["cpe:/a:openbsd:openssh:8.2p1"],
                                     "Ubuntu Linux; protocol 2.0", name="ssh"), kev)
    assert v.outcome == vulns.POSSIBLY and "backported fix" in v.reason
    assert v.cves[0]["id"] == "CVE-2099-0002"


def test_a_cve_that_needs_a_platform_the_host_did_not_show_is_possible(kev):
    alone = vulns.assess("10.0.0.5", svc(443, "Acme Gateway", "5.0", ["cpe:/a:acme:gateway:5.0"]),
                         kev)
    assert alone.outcome == vulns.POSSIBLY and "acme:box_100" in alone.reason
    gateway = svc(443, "Acme Gateway", "5.0", ["cpe:/a:acme:gateway:5.0", "cpe:/h:acme:box_100"])
    assert vulns.assess("10.0.0.5", gateway, kev).outcome == vulns.VULNERABLE


def test_no_version_for_a_listed_product_is_possible_not_vulnerable(kev):
    v = vulns.assess("10.0.0.3", svc(80, "Microsoft IIS httpd", "",
                                     ["cpe:/a:microsoft:internet_information_services"]), kev)
    assert v.outcome == vulns.POSSIBLY and "no version" in v.reason


@pytest.mark.parametrize("service,why", [
    (svc(88, name="kerberos-sec", guessed=True), "guessed"),
    (svc(554, name="rtsp"), "no product"),
    (svc(9000, "Weird httpd", "2.0"), "no CPE name"),
])
def test_what_nmap_did_not_identify_is_unknown(kev, service, why):
    v = vulns.assess("10.0.0.1", service, kev)
    assert v.outcome == vulns.UNKNOWN and why in v.reason


def test_a_product_the_list_does_not_name_is_no_match(kev):
    v = vulns.assess("10.0.0.1", svc(80, "nginx", "1.25.3", ["cpe:/a:igor_sysoev:nginx:1.25.3"]),
                     kev)
    assert v.outcome == vulns.NO_MATCH and "no known exploited" in v.reason


def test_the_parser_keeps_cpe_and_extra_info_from_real_nmap_xml():
    xml = """<?xml version="1.0"?><nmaprun><host><status state="up" reason="user-set"/>
    <address addr="10.0.0.9" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"
      version="8.2p1 Ubuntu 4ubuntu0.5" extrainfo="Ubuntu Linux; protocol 2.0" method="probed">
      <cpe>cpe:/a:openbsd:openssh:8.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe>
      <cpe>not a cpe; rm -rf</cpe></service></port></ports></host></nmaprun>"""
    (host,) = parse_nmap_xml(xml)
    ssh = host.open_ports[22]
    assert ssh.cpe == ["cpe:/a:openbsd:openssh:8.2p1", "cpe:/o:linux:linux_kernel"]
    assert ssh.extrainfo == "Ubuntu Linux; protocol 2.0"


def test_no_list_or_an_old_list_gives_a_warning(tmp_path):
    assert "run ./dolos update-cve" in vulns.status(tmp_path / "missing.json")
    old = tmp_path / "old.json"
    old.write_text(json.dumps(vulns.build(NVD, KEV, fetched="2020-01-01T00:00:00Z")))
    assert "days old" in vulns.status(old)
    fresh = tmp_path / "fresh.json"
    fresh.write_text(json.dumps(vulns.build(NVD, KEV)))
    assert vulns.status(fresh) is None
    (tmp_path / "bad.json").write_text('{"format": 99}')
    assert vulns.load(tmp_path / "bad.json") is None


def test_a_service_keeps_the_ten_newest_cves():
    many = [{"id": f"CVE-2099-{n:04d}", "added": f"2099-01-{n:02d}"} for n in range(1, 16)]
    v = vulns.ServiceVuln("10.0.0.1", 80, "x", "cpe:/a:x:y", vulns.POSSIBLY, "no version", many)
    assert len(v.cves) == 10 and v.more == 5 and v.cves[0]["id"] == "CVE-2099-0015"


# --- the action, the planner and the report -------------------------------------------------

XML = """<?xml version="1.0"?><nmaprun><host><status state="up" reason="syn-ack"/>
<address addr="10.66.2.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="lighttpd"
  version="1.4.35" method="probed"><cpe>cpe:/a:lighttpd:lighttpd:1.4.35</cpe></service></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"
  version="8.2p1 Ubuntu 4ubuntu0.5" extrainfo="Ubuntu Linux; protocol 2.0" method="probed">
  <cpe>cpe:/a:openbsd:openssh:8.2p1</cpe></service></port>
<port protocol="tcp" portid="8081"><state state="open"/><service name="http" method="table"/>
</port></ports></host></nmaprun>"""


def _cage(tmp_path, kev):
    from pta.cage import AuditLog, CageExecutor, Scope
    from pta.cage.executor import ProcResult

    calls = []

    def runner(argv, timeout_s):
        calls.append(argv)
        return ProcResult(argv, 0, XML, "", 0.0)

    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "audit.jsonl"),
                      runner=runner, sleep=lambda s: None, kev=kev)
    ex.start_run(mode="test")
    return ex, calls


def test_vuln_scan_sends_what_service_detect_sends_and_matches_locally(tmp_path, kev):
    from pta.cage.audit import read_records

    ex, calls = _cage(tmp_path, kev)
    params = {"target": "10.66.2.10", "ports": [22, 80, 8081]}
    out = ex.execute("vuln_scan", params)
    ex.execute("service_detect", {**params, "intensity": 7})   # vuln_scan's default: exact versions
    assert out.allowed and calls[0] == calls[1]
    by_port = {v["port"]: v for v in out.vulns}
    assert by_port[80]["outcome"] == vulns.VULNERABLE
    assert by_port[22]["outcome"] == vulns.POSSIBLY          # Ubuntu package: backport
    assert by_port[8081]["outcome"] == vulns.UNKNOWN         # nmap only guessed
    records = read_records(tmp_path / "audit.jsonl")
    assert records[0]["cve_list"]["cves"] == 4
    assert [v["outcome"] for v in records[1]["vulns"]] == [v["outcome"] for v in out.vulns]
    assert "vulns" not in records[2]


def test_vuln_scan_without_a_list_still_runs_and_says_so(tmp_path):
    from pta.cage.audit import read_records

    ex, _ = _cage(tmp_path, None)
    out = ex.execute("vuln_scan", {"target": "10.66.2.10", "ports": [80]})
    assert out.allowed and out.vulns == []
    assert "update-cve" in read_records(tmp_path / "audit.jsonl")[1]["vulns_skipped"]


def test_the_planner_keeps_the_outcomes_and_reports_them(tmp_path, kev):
    import ipaddress
    import random

    from pta.planner import SubnetReconPlanner
    from pta.planner.paths import attack_paths
    from pta.planner.subnet_recon import HostState, Proposal

    ex, _ = _cage(tmp_path, kev)
    p = Proposal("vuln_scan", {"target": "10.66.2.10", "ports": [22, 80, 8081]}, "why",
                 "vuln:10.66.2.10", host="10.66.2.10")
    planner = SubnetReconPlanner([ipaddress.ip_network("10.66.2.0/24")], random.Random(1))
    planner.hosts["10.66.2.10"] = HostState("10.66.2.10")
    planner._after_vuln_scan(p, ex.execute("vuln_scan", p.params))
    h = planner.hosts["10.66.2.10"]
    assert h.services[80].product == "lighttpd" and h.vulns[80]["outcome"] == "vulnerable"
    (finding,) = [f for f in planner.findings() if f["ip"] == "10.66.2.10"]
    assert finding["cpe"]["80"] == ["cpe:/a:lighttpd:lighttpd:1.4.35"]
    assert {v["port"]: v["outcome"] for v in finding["vulns"]} == {
        22: "possibly vulnerable", 80: "vulnerable", 8081: "unknown"}
    assert [p["id"] for p in attack_paths(planner.hosts, {})] == ["known-exploited"]


def test_the_report_lists_every_outcome_with_its_reason():
    from pta.detections.evaluate import Report, RunTrace, _overview_markdown, _vulns_markdown

    findings = [{"ip": "10.66.2.10", "ports": [22, 80], "vulns": [
        {"port": 80, "outcome": "vulnerable", "banner": "lighttpd 1.4.35", "reason": "in range",
         "cves": [{"id": "CVE-2099-0001", "affected": "< 1.4.36", "added": "2099-01-02",
                   "ransomware": True}]},
        {"port": 22, "outcome": "possibly vulnerable", "banner": "OpenSSH 8.2p1 Ubuntu",
         "reason": "distribution package", "cves": [{"id": "CVE-2099-0002"}]},
        {"port": 8081, "outcome": "unknown", "banner": "", "reason": "nmap only guessed"},
        {"port": 443, "outcome": "no match", "banner": "nginx 1.25.3", "reason": "not listed"},
    ]}]
    run = RunTrace("r1", {"kind": "scripted"}, [], [], findings=findings,
                   cve_list={"fetched": "2099-03-01", "cves": 2})
    text = "\n".join(_vulns_markdown(run))
    assert "1 vulnerable, 1 possibly vulnerable, 1 unknown, 1 no match" in text
    assert "CVE-2099-0001 (< 1.4.36; KEV 2099-01-02, ransomware)" in text
    assert "distribution package" in text and "nmap only guessed" in text
    assert "nginx" not in text                         # no match: in the appendix only
    summary = "\n".join(_overview_markdown(Report(window=None, rules=[], coverage=[], run=run)))
    assert "**Known exploited:** 1 vulnerable" in summary


def test_the_report_says_when_there_was_no_list():
    from pta.detections.evaluate import RunTrace, _vulns_markdown

    steps = [{"n": 1, "action": "vuln_scan", "allowed": True}]
    run = RunTrace("r1", {"kind": "scripted"}, steps, [], findings=[{"ip": "10.66.2.10"}])
    assert "./dolos update-cve" in "\n".join(_vulns_markdown(run))
    assert _vulns_markdown(RunTrace("r1", {"kind": "scripted"}, [], [])) == []
