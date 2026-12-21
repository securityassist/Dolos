"""The detections for the actions added in 1.1, run for real in the Kusto emulator on the
Zeek logs those actions left against the lab's domain controller (10.66.2.13) and web server
(tests/fixtures/actions/zeek): dce_rpc, dns, ldap_search, http and conn.

Skipped when no emulator answers, like tests/test_detections_kusto.py.
"""

import json
import os

import pytest

from pta.detections import evaluate, load_rules
from pta.telemetry import normalize
from pta.telemetry.kusto import Kusto, load

URL = os.environ.get("PTA_KUSTO_URL", "http://127.0.0.1:8080")
DB = "DolosActionsTest"
NEW_RULES = {"password_policy_discovery", "domain_trust_enum", "rpc_endpoint_enum",
             "reverse_dns_sweep", "adcs_endpoint_discovery"}
ATTACKER, DC = "10.66.2.100", "10.66.2.13"


@pytest.fixture(scope="module")
def kusto():
    admin = Kusto(URL, timeout_s=5)
    try:
        databases = {row["DatabaseName"] for row in admin.mgmt(".show databases")}
    except Exception:  # noqa: BLE001 - any failure means no emulator here
        pytest.skip(f"no Kusto emulator at {URL}")
    if DB not in databases:
        admin.mgmt(f".create database {DB} volatile")
    k = Kusto(URL, db=DB)
    load(k, normalize("tests/fixtures/actions").tables)
    return k


# The run behind the fixtures: each step with its targets and how long it took (an action
# record is written when the step ends).
STEPS = [("password_policy_discovery", [DC], "18:02:38", 1.0),
         ("domain_trust_enum", [DC], "18:02:39", 1.0),
         ("reverse_dns_sweep", ["10.66.2.8/29", DC], "18:02:49", 9.0),
         ("adcs_endpoint_discovery", ["10.66.2.10"], "18:02:40", 1.0),
         ("rpc_endpoint_enum", [DC], "18:03:05", 1.5),
         ("tls_cert_inspect", ["10.66.2.11"], "18:03:06", 0.5),
         ("passive_discovery", ["10.66.2.8/29"], "18:03:07", 0.0),
         ("cldap_ping", [DC], "18:03:08", 0.5)]


@pytest.fixture
def audit(tmp_path):
    from pta.cage.actions import REGISTRY
    rows = [{"event": "run_start", "run_id": "r1", "mode": "scenario",
             "source_ips": [ATTACKER], "ts": "2026-12-21T18:02:30.000Z"}]
    for action, targets, end, took in STEPS:
        rows.append({"event": "action", "run_id": "r1", "action": action, "allowed": True,
                     "mitre": list(REGISTRY[action].mitre), "targets": targets,
                     "invocations": [{"argv": ["x"], "returncode": 0, "duration_s": took}],
                     "ts": f"2026-12-21T{end}.000Z"})
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows))
    return path


def test_every_new_rule_runs_and_fires(kusto, audit):
    report = evaluate(kusto, load_rules("detections"), audit)
    errors = {r.key: r.error for r in report.rules if r.error}
    assert not errors, errors
    fired = {r.key for r in report.rules if r.fired}
    assert NEW_RULES <= fired, NEW_RULES - fired
    verdicts = {c.technique: c.verdict for c in report.coverage}
    assert verdicts["T1201"] == verdicts["T1482"] == verdicts["T1590.002"] == "detected"
    # Passive listening and reading a certificate leave nothing for a rule to see.
    assert verdicts["T1040"] == verdicts["T1590"] == "no network trace"
    assert not report.blind_spots


def _rows(kusto, key):
    rule = next(r for r in load_rules("detections") if r.key == key)
    return kusto.query(rule.query)


def test_what_the_new_rules_report(kusto):
    (policy,) = _rows(kusto, "password_policy_discovery")
    assert (policy["SrcIpAddr"], policy["DstIpAddr"]) == (ATTACKER, DC)
    assert "SamrGetDomainPasswordInformation" in policy["Operations"]
    (trusts,) = _rows(kusto, "domain_trust_enum")
    assert set(trusts["How"]) == {"dce_rpc", "ldap_search"}
    (epm,) = _rows(kusto, "rpc_endpoint_enum")
    assert epm["Lookups"] >= 3
    (ptr,) = _rows(kusto, "reverse_dns_sweep")
    assert ptr["Names"] == 8 and ptr["DstIpAddr"] == DC
    (adcs,) = _rows(kusto, "adcs_endpoint_discovery")
    assert adcs["SrcIpAddr"] == ATTACKER and "404" in adcs["Statuses"]


def test_visibility_is_measured_apart_from_detection(kusto, audit):
    report = evaluate(kusto, load_rules("detections"), audit)
    seen = {s.action: s for s in report.steps}
    assert "Zeek dce_rpc" in seen["password_policy_discovery"].seen_by
    assert "Zeek dns" in " ".join(seen["reverse_dns_sweep"].seen_by) \
        or seen["reverse_dns_sweep"].seen_by
    assert seen["adcs_endpoint_discovery"].visible
    # passive listening sends nothing, so nothing records it
    assert seen["passive_discovery"].sends_nothing and not seen["passive_discovery"].visible
    cov = {c.technique: c for c in report.coverage}
    assert cov["T1201"].visible is True and cov["T1201"].gap is None
