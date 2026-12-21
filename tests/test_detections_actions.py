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


@pytest.fixture
def audit(tmp_path):
    from pta.cage.actions import REGISTRY
    actions = ["cldap_ping", "password_policy_discovery", "domain_trust_enum",
               "reverse_dns_sweep", "rpc_endpoint_enum", "adcs_endpoint_discovery",
               "tls_cert_inspect", "passive_discovery"]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(
        json.dumps({"event": "action", "action": a, "allowed": True,
                    "mitre": list(REGISTRY[a].mitre), "ts": f"2026-12-21T18:02:{40 + i:02d}.000Z"})
        for i, a in enumerate(actions)))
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
