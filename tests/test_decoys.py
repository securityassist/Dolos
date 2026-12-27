"""Where to place a decoy: at most three places, only where the run went, never on a fragile
or excluded host, ranked by what the SOC missed and how early the intruder came there."""
from __future__ import annotations

from pta.detections import decoys
from pta.detections.evaluate import Report, RunTrace, TechniqueCoverage, to_markdown

SCOPE = ["10.0.0.0/28"]
NETWORK = {"segments": [{"network": "10.0.0.0/24", "roles": {}, "hops": 0, "filtered": 0,
                         "hosts": ["10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]}]}
FINDINGS = [
    {"ip": "10.0.0.2", "ports": [80], "services": {"80": "http nginx"}},
    {"ip": "10.0.0.3", "ports": [445], "shares": ["public"]},
    {"ip": "10.0.0.4", "ports": [445], "shares": ["exports"]},
    {"ip": "10.0.0.5", "ports": [80, 9100], "skipped": True},       # a fragile printer
    {"ip": "10.0.0.6", "ports": [53], "domain": "corp.example"},
]


def step(n: int, action: str, target: str) -> dict:
    return {"n": n, "action": action, "target": target, "allowed": True, "by": "model",
            "reasoning": "", "reason": None, "goal": 1, "based_on": [], "expect": "",
            "learned": ""}


STEPS = [
    step(1, "ping_sweep", "10.0.0.0/28"),
    step(2, "port_scan", "10.0.0.2, 10.0.0.3, 10.0.0.4, 10.0.0.5, 10.0.0.6"),
    step(3, "web_fingerprint", "10.0.0.2"),
    step(4, "smb_list_shares", "10.0.0.3"),
    step(5, "smb_list_shares", "10.0.0.4"),
    step(6, "web_fingerprint", "10.0.0.5"),
    step(7, "reverse_dns_sweep", "10.0.0.0/28"),
    step(8, "ldap_query", "10.0.0.6 (domain corp.example)"),
]


def run(steps=STEPS, findings=FINDINGS, exclude=()) -> RunTrace:
    return RunTrace(run_id="r1", planner={"kind": "llm"}, steps=list(steps), events=[],
                    network=NETWORK, paths=[], scope=SCOPE, exclude=list(exclude),
                    findings=list(findings))


def test_at_most_three_and_each_a_different_place():
    top = decoys.place(run(), set())
    assert len(top) == 3
    assert len({d["where"] for d in top}) == 3
    assert [d["rank"] for d in top] == [1, 2, 3]


def test_what_the_soc_missed_comes_first():
    top = decoys.place(run(), {"T1590.002"})
    assert top[0]["kind"] == "dns" and top[0]["missed"] == ["T1590.002"]
    top = decoys.place(run(), {"T1087.002"})
    assert top[0]["kind"] == "account" and "corp.example" in top[0]["where"]


def test_two_file_servers_do_not_take_two_places_while_more_is_uncovered():
    top = decoys.place(run(), {"T1135"})
    assert [d["kind"] for d in top].count("share") == 1
    assert top[0]["kind"] == "share" and top[0]["where"] == "10.0.0.3"   # the earlier step


def test_never_on_a_fragile_host():
    found = decoys.candidates(STEPS, FINDINGS, NETWORK, [], SCOPE, [])
    assert not any(d.where.startswith("10.0.0.5") for d in found)


def test_a_decoy_host_gets_an_address_that_did_not_answer_in_scope_and_not_excluded():
    found = decoys.candidates(STEPS, FINDINGS, NETWORK, [], SCOPE, ["10.0.0.7/32"])
    device = next(d for d in found if d.kind == "device")
    addr = device.where.split()[0]
    assert addr not in {f["ip"] for f in FINDINGS} and addr != "10.0.0.7"
    assert addr.startswith("10.0.0.") and int(addr.rsplit(".", 1)[1]) <= 15
    assert device.catches == {"T1018", "T1046"}      # what it offers is not counted


def test_no_decoy_host_when_every_address_in_scope_answered():
    findings = [{"ip": f"10.0.0.{i}", "ports": []} for i in range(1, 16)]   # .15: a host in /24
    found = decoys.candidates(STEPS[:1], findings, NETWORK, [], SCOPE, [])
    assert not [d for d in found if d.kind == "device"]


def test_only_where_the_run_went():
    found = decoys.candidates([step(1, "ping_sweep", "10.0.0.0/28")], FINDINGS, NETWORK, [],
                              SCOPE, [])
    assert {d.kind for d in found} == {"device"}
    assert decoys.place(run(steps=[]), set()) == []


def test_a_refused_step_counts_for_nothing():
    refused = [{**step(1, "smb_list_shares", "10.0.0.3"), "allowed": False}]
    assert decoys.candidates(refused, FINDINGS, NETWORK, [], SCOPE, []) == []


def test_a_domain_from_a_scanned_host_is_not_trusted_as_text():
    findings = [{"ip": "10.0.0.6", "ports": [389], "domain": "evil|`<b>`"}]
    found = decoys.candidates([step(1, "ldap_query", "10.0.0.6")], findings, NETWORK, [],
                              SCOPE, [])
    assert not [d for d in found if d.kind == "account"]


def test_the_report_names_its_basis_and_says_dolos_placed_nothing():
    cov = [TechniqueCoverage(technique="T1135", actions=["smb_list_shares"], rules_fired=[],
                             rules_silent=["smb_share_enum"])]
    report = Report(window=None, rules=[], coverage=cov, run=run())
    text = to_markdown(report)
    assert "## Where to place a decoy" in text and "Dolos placed nothing" in text
    # Nothing is "missed" before the user's own SIEM was asked.
    assert "missed: T1135" not in text and "to rank them by what your SIEM missed" in text
    report.soc = {"missed": ["T1135"], "techniques": []}
    text = to_markdown(report)
    assert "missed: T1135" in text and "a gap in your SIEM's detection" in text
    assert '"decoys"' in report.to_json()
