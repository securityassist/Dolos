"""Possible attack paths: fixed rules on what a run saw. Analysis only, never a step."""

import ipaddress
import random
import re

import pytest
from test_planner import SCOPE, run

from pta.cage.actions import REGISTRY
from pta.cage.audit import read_records
from pta.cage.executor import Outcome, ProcResult
from pta.config import RunConfig
from pta.control import format_paths, format_results
from pta.detections.evaluate import RunTrace, _run_markdown, run_trace
from pta.planner import SubnetReconPlanner
from pta.planner.netmap import network_map
from pta.planner.observe import Service, parse_smb_signing, parse_smbv1
from pta.planner.paths import RULES, attack_paths
from pta.planner.subnet_recon import HostState, Proposal

NET = [ipaddress.ip_network("10.66.0.0/16")]
DC, FILES, FAR = "10.66.2.13", "10.66.2.12", "10.66.3.9"


def host(ip, ports=(), **kw):
    h = HostState(ip, **{"ttl": 64, "reason": "echo-reply", **kw})
    h.services = {p: Service(p) for p in ports}
    return h


def found(*hosts):
    by_ip = {h.ip: h for h in hosts}
    return {p["id"]: p for p in attack_paths(by_ip, network_map(by_ip, NET))}


EVIDENCE = {
    "password-spraying": host(DC, [88, 389], users_by={"Kerberos": {"a", "b"}}),
    "smb-relay": host(FILES, [445], smb_signing=False),
    "smbv1": host(FILES, [445], smbv1=True),
    "file-shares": host(FILES, [445], shares=[("Disk", "public"), ("IPC", "IPC$")]),
    "nfs-exports": host(FILES, [2049], exports=["/srv/backup"]),
    "snmp-public": host(FILES, snmp="Linux ns1"),
    "zone-transfer": host(FILES, [53], zone=["vpn.branch.lab", "backup.branch.lab"]),
    "wordpress": host(FILES, [80], wordpress=["plugin contact-form-7 5.3.1"]),
    "phishing": host(FILES, [25], users_by={"SMTP": {"info"}}),
    "remote-management": host(FAR, [22, 3389], ttl=63),
    "adcs-web-enrollment": host(DC, [80], adcs=True),
    "domain-trusts": host(DC, [], trusts=["partner.example"]),
    "known-exploited": host(FILES, [80], vulns={80: {
        "outcome": "vulnerable", "cpe": "cpe:/a:lighttpd:lighttpd:1.4.35", "reason": "in range",
        "cves": [{"id": "CVE-2099-0001", "affected": ">= 1.4.0 and < 1.4.36"}]}}),
}


def test_only_a_vulnerable_outcome_gives_the_known_exploited_route():
    path = found(EVIDENCE["known-exploited"])["known-exploited"]
    assert path["impact"] == "high"
    assert [s["technique"] for s in path["steps"]] == ["T1190"]       # port 80: public-facing
    assert "CVE-2099-0001" in path["evidence"][0] and "lighttpd 1.4.35" in path["evidence"][0]
    assert "CVE-2099-0001" in path["actions"][0]["do"]
    for outcome in ("possibly vulnerable", "unknown", "no match"):
        h = host(FILES, [445], vulns={445: {"outcome": outcome, "cpe": "cpe:/a:samba:samba",
                                            "cves": [{"id": "CVE-2099-0009"}]}})
        assert found(h) == {}


@pytest.mark.parametrize("path", EVIDENCE)
def test_each_rule_fires_on_its_own_evidence_only(path):
    paths = found(EVIDENCE[path])
    assert list(paths) == [path]
    assert paths[path]["hosts"] == [EVIDENCE[path].ip] and paths[path]["evidence"]


def test_every_rule_is_covered_above():
    assert len(EVIDENCE) + 1 == len(RULES)      # and kerberoasting: assumed breach only


def test_what_was_not_measured_or_is_in_order_gives_no_path():
    assert found(host(FILES, [22, 80, 445])) == {}          # signing and SMBv1 not measured
    assert found(host(FILES, [445], smb_signing=True, smbv1=False)) == {}
    assert found(host(DC, [445], shares=[("Disk", "SYSVOL"), ("Disk", "NETLOGON")])) == {}
    assert found(host(FAR, [22], ttl=None)) == {}           # distance unknown: no claim
    assert found(host(DC, [], users_by={"Kerberos": {"a"}})) == {}   # nowhere to log on
    assert found() == {}


def test_a_path_chains_what_several_hosts_showed():
    path = found(EVIDENCE["password-spraying"], EVIDENCE["file-shares"])["password-spraying"]
    assert [s["technique"] for s in path["steps"]] == ["T1110.003", "T1078.002", "T1039"]
    assert any("lists shares: public" in e for e in path["evidence"])
    listed = found(host(DC, [389], users_by={"anonymous LDAP": {"a"}}))["password-spraying"]
    assert "Turn off account listing over anonymous LDAP" in listed["close"]


def test_impact_first_then_fewest_assumptions():
    paths = attack_paths({h.ip: h for h in (
        host(FILES, [25, 445], smb_signing=False, snmp="Linux", users_by={"SMTP": {"x"}}),)},
        {"segments": []})
    # smb-relay is high impact; of the two low ones, SNMP needs no assumption, mail two.
    assert [p["id"] for p in paths] == ["smb-relay", "snmp-public", "phishing"]


def test_no_path_tells_how_to_attack():
    """Analysis, not a manual: no command, tool, link or vulnerability number, and every path
    says what it assumes, how to close it and where it would show."""
    tools = {spec.build.__name__ for spec in REGISTRY.values()} | {
        "nmap", "hydra", "metasploit", "responder", "ntlmrelayx", "crackmapexec", "kerbrute",
        "smbclient", "wpscan", "mimikatz", "hashcat"}
    for path, h in EVIDENCE.items():
        p = found(h)[path]
        fixed = " ".join([p["title"], p["close"], p["detect"], *p["assumptions"],
                          *[s["what"] for s in p["steps"]]])
        assert not re.search(r"https?://|CVE-|`|\$ |--\w", fixed), fixed
        assert not [t for t in tools if re.search(rf"\b{t}\b", fixed.lower())], fixed
        assert 1 <= len(p["steps"]) <= 3 and p["close"] and p["detect"]
        assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", s["technique"]) for s in p["steps"])


def test_names_from_a_host_cannot_shape_the_report():
    bad = host(FILES, [445], shares=[("Disk", "x|<img src=a>\n## [c](http://e)")])
    md = "\n".join(_run_markdown(RunTrace("r", {}, [], [], paths=list(found(bad).values()))))
    assert "<img" not in md and "](http" not in md and "\n## [" not in md


def test_smb_answers_are_recorded_from_real_output():
    for last, required in (("12", False), ("13", True)):
        out = open(f"tests/fixtures/nmap/nse_smb_modes_{last}.xml").read()
        planner = SubnetReconPlanner(NET, random.Random(1))
        ip = f"10.66.2.{last}"
        step = Proposal("nse_safe", {"target": ip}, "", "k")
        assert planner.observe(step, Outcome("nse_safe", True, results=[
            ProcResult([], 0, out, "", 0.1)]))
        assert planner.hosts[ip].smb_signing is required and planner.hosts[ip].smbv1 is False
        assert planner.findings()[0]["smb_signing_required"] is required
    assert parse_smb_signing("garbage") is None and parse_smbv1("garbage") is None
    assert parse_smbv1("\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]") is True


def test_a_run_records_and_reports_its_paths(tmp_path):
    summary, _, runner, audit = run(tmp_path)
    end = next(r for r in read_records(audit) if r["event"] == "run_end")
    assert "file-shares" in {p["id"] for p in end["paths"]}
    assert "close these routes, most impact first" in format_results(summary.results)
    md = "\n".join(_run_markdown(run_trace(audit, None)))
    assert "## Close these routes" in md and "## Evidence per route (not tested)" in md
    assert "Dolos tested none" in md
    assert "**Only works if:**" in md and "**Close it:**" in md
    # It is analysis after the fact: every command was a normal step, or the log marker
    # (its own audit event) at the end.
    actions = [r for r in read_records(audit) if r["event"] in ("action", "marker")]
    assert sum(len(a.get("invocations") or []) for a in actions) == len(runner.calls)


def test_it_can_be_left_out():
    base = {"environment": "lab", "scope": [SCOPE]}
    assert RunConfig(**base).attack_paths is True
    assert RunConfig(**base, attack_paths=False).attack_paths is False
    off = "\n".join(_run_markdown(RunTrace("r", {}, [], [], paths=None)))
    none = "\n".join(_run_markdown(RunTrace("r", {}, [], [], paths=[])))
    assert "attack paths" not in off and "does not prove there is none" in none
    assert format_paths(None) == []


def test_left_out_means_left_out_of_the_audit_log_too(tmp_path):
    from test_planner import FakeClock, LabReplay

    from pta.cage import AuditLog, CageExecutor, Scope
    from pta.planner import Pacer, run_scenario

    scope, rng, clock = Scope([SCOPE]), random.Random(1), FakeClock()
    executor = CageExecutor(scope, AuditLog(tmp_path / "a.jsonl"), runner=LabReplay(),
                            sleep=lambda s: None)
    summary = run_scenario(executor, SubnetReconPlanner(list(scope.networks), rng), Pacer(rng),
                           seed=1, max_duration_s=600, sleep=clock.sleep, clock=clock,
                           attack_paths=False)
    assert "paths" not in summary.results
    assert all("paths" not in r for r in read_records(tmp_path / "a.jsonl"))


def test_one_account_in_two_spellings_is_listed_once():
    planner = SubnetReconPlanner([ipaddress.ip_network(SCOPE)], random.Random(1))
    assert planner._record_users(DC, ["Administrator", "a.jansen"], "SMB null session")
    assert not planner._record_users(DC, ["administrator"], "Kerberos")
    assert planner.hosts[DC].users == ["Administrator", "a.jansen"]


# --- the evidence and paths of the actions added in 1.1 ---------------------------------


def test_the_measured_password_policy_is_evidence_for_the_account_path():
    from pta.planner.observe import Service
    from pta.planner.paths import attack_paths
    from pta.planner.subnet_recon import HostState

    dc = HostState("10.66.2.13")
    dc.services[88] = Service(88, "kerberos-sec")
    dc.users_by["Kerberos"] = {"administrator"}
    dc.password_policy = {"min_length": 7, "complexity": True, "lockout_threshold": 0}
    (path,) = [p for p in attack_paths({"10.66.2.13": dc}, {})
               if p["id"] == "password-spraying"]
    line = next(e for e in path["evidence"] if "password policy" in e)
    assert "minimum length 7" in line and "no account lockout" in line


def test_web_enrollment_and_trusts_become_paths_only_when_seen():
    from pta.planner.paths import attack_paths
    from pta.planner.subnet_recon import HostState

    dc = HostState("10.66.2.13")
    dc.trusts = []           # asked, none: no path
    dc.adcs = False
    assert attack_paths({"10.66.2.13": dc}, {}) == []
    dc.trusts, dc.adcs = ["partner.example"], True
    ids = {p["id"] for p in attack_paths({"10.66.2.13": dc}, {})}
    assert ids == {"adcs-web-enrollment", "domain-trusts"}


# --- the work list ----------------------------------------------------------------------


@pytest.mark.parametrize("path", EVIDENCE)
def test_every_path_has_an_impact_class_and_an_action_per_host(path):
    from pta.planner.paths import IMPACT

    (p,) = found(EVIDENCE[path]).values()
    assert p["impact"] == IMPACT[path] in ("high", "medium", "low")
    assert [a["host"] for a in p["actions"]] == p["hosts"]
    assert all(a["do"] and len(a["do"]) < 300 for a in p["actions"])


def test_the_work_list_puts_high_impact_first():
    paths = list(found(host("10.66.2.30", [53], zone=["a.lab", "b.lab"]), EVIDENCE["smb-relay"],
                       host("10.66.2.20", [2049], exports=["/srv"])))
    assert paths == ["smb-relay", "nfs-exports", "zone-transfer"]


def test_account_actions_follow_the_measured_policy():
    dc = host(DC, [88, 389, 445], users_by={"SMB null session": {"a"}},
              password_policy={"min_length": 7, "lockout_threshold": 0})
    (p,) = [x for x in found(dc).values() if x["id"] == "password-spraying"]
    do = p["actions"][0]["do"]
    assert "from 7 to 12" in do and "lockout threshold" in do and "SMB null session" in do


def test_every_route_cites_maintained_standards():
    import re

    from pta.planner.paths import IMPACT, MITIGATIONS, REFERENCES, references

    assert set(REFERENCES) == set(IMPACT)
    for path_id, ref in REFERENCES.items():
        assert ref["mitre"] or ref["cis"], path_id
        assert all(re.fullmatch(r"M1\d{3}", m) and m in MITIGATIONS for m in ref["mitre"])
        assert all(re.fullmatch(r"\d+\.\d+", c) for c in ref["cis"])
        shown = references(path_id)
        assert all(" " in m for m in shown["mitre"])           # id and name
    assert "Microsoft network server: Digitally sign communications (always)" in \
        REFERENCES["smb-relay"]["microsoft"]


def test_a_model_sentence_may_only_use_the_routes_own_facts():
    from pta.planner.summary import grounded, summary

    path = {"id": "file-shares", "title": "File shares visible without a logon",
            "hosts": ["10.66.2.12"], "impact": "medium",
            "evidence": ["10.66.2.12 lists 1 share without credentials: public"],
            "assumptions": [], "steps": [{"what": "read the files", "technique": "T1039"}]}
    assert grounded("Anyone can read the share on 10.66.2.12, e.g. public files.", path)
    assert grounded("One host lists 1 share to anyone (T1039).", path)
    assert not grounded("10.66.2.13 also shares data.", path)          # another host
    assert not grounded("It leads to dc01.dolos.lab.", path)            # a name not seen
    assert not grounded("All 40 hosts are exposed.", path)              # a number not seen

    high = {**path, "id": "smb-relay", "title": "Relay", "impact": "high"}
    rules = summary([path, high], [])
    assert not rules["by_model"] and [ln["id"] for ln in rules["lines"]] == ["smb-relay",
                                                                            "file-shares"]
    model = summary([path, high], [{"id": "file-shares", "reason": "Open to anyone."}])
    assert model["by_model"] and model["lines"][0]["reason"] == "Open to anyone."
    assert model["lines"][0]["facts"] == "MEDIUM, 1 host: 10.66.2.12"


BREACH = {"admins": [{"dc": DC, "group": "Domain Admins", "members": ["Administrator", "SVC-sql"]},
                     {"dc": DC, "group": "Backup Operators", "members": []}],
          "spn_accounts": [{"dc": DC, "account": "svc-sql", "spns": ["MSSQLSvc/dc:1433"]},
                           {"dc": DC, "account": "svc-web", "spns": ["HTTP/web"]}]}


@pytest.mark.parametrize("hosts", [{}, {DC: host(DC, [88, 389])}])   # found by the run or not
def test_service_accounts_read_in_assumed_breach_are_a_route(hosts):
    from pta.planner.graph import attack_graph

    (p,) = attack_paths(hosts, {}, BREACH)
    assert (p["id"], p["impact"], p["hosts"]) == ("kerberoasting", "high", [DC])
    assert p["steps"][0]["technique"] == "T1558.003"
    assert "svc-sql, svc-web" in p["evidence"][0]
    assert p["evidence"][1:] == [f"{DC} lists svc-sql as a member of Domain Admins"]
    (do,) = p["actions"]
    assert do["host"] == DC and "take svc-sql out of Domain Admins" in do["do"]
    assert "svc-web out of" not in do["do"]
    graph = attack_graph([p], [{"ip": DC}])
    assert {e["to"] for e in graph["edges"]} == {DC, "accounts"}
    assert "needs one" in graph["nodes"][0]["detail"]


@pytest.mark.parametrize("breach", [None, {}, {"admins": BREACH["admins"], "spn_accounts": []}])
def test_without_service_accounts_there_is_no_such_route(breach):
    assert attack_paths({DC: host(DC, [88, 389])}, {}, breach) == []
