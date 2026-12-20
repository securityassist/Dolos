"""The detections for the services around a domain, run for real in the Kusto emulator on the
telemetry of a scripted run against the services lab (profile services): Zeek's conn, http,
dns, smtp and snmp logs, and the rpc log the Dolos Zeek script writes.

Skipped when no emulator answers, like tests/test_detections_kusto.py.
"""

import json
import os

import pytest

from pta.detections import evaluate, load_rules
from pta.telemetry import normalize
from pta.telemetry.kusto import Kusto, load

URL = os.environ.get("PTA_KUSTO_URL", "http://127.0.0.1:8080")
DB = "DolosServicesTest"
NEW_RULES = {"udp_port_scan", "snmp_default_community", "dns_zone_transfer",
             "smtp_address_probing", "nfs_export_enumeration", "wordpress_enumeration"}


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
    load(k, normalize("tests/fixtures/services").tables)
    return k


@pytest.fixture
def audit(tmp_path):
    """The actions of the run the fixtures were captured from."""
    from pta.cage.actions import REGISTRY
    actions = ["ping_sweep", "port_scan", "udp_scan", "service_detect", "nfs_list_exports",
               "snmp_query", "nse_safe", "http_probe", "wordpress_enum", "dns_zone_transfer",
               "smtp_user_enum", "web_fingerprint"]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(
        json.dumps({"event": "action", "action": a, "allowed": True,
                    "mitre": list(REGISTRY[a].mitre), "ts": f"2026-12-19T13:59:{10 + i:02d}.000Z"})
        for i, a in enumerate(actions)))
    return path


def test_every_new_rule_runs_and_fires_on_the_services_run(kusto, audit):
    report = evaluate(kusto, load_rules("detections"), audit)
    errors = {r.key: r.error for r in report.rules if r.error}
    assert not errors, errors
    fired = {r.key for r in report.rules if r.fired}
    assert NEW_RULES <= fired, NEW_RULES - fired
    new_techniques = {"T1589.002", "T1589.003", "T1590.002", "T1602.001", "T1135"}
    assert not new_techniques & set(report.blind_spots)


def _rows(kusto, key):
    rule = next(r for r in load_rules("detections") if r.key == key)
    return kusto.query(rule.query)


def test_what_the_new_rules_report(kusto):
    (zone,) = _rows(kusto, "dns_zone_transfer")
    assert zone["DstIpAddr"] == "10.66.2.28" and zone["Transferred"] is True
    (smtp,) = _rows(kusto, "smtp_address_probing")
    assert smtp["Recipients"] >= 20 and smtp["DstIpAddr"] == "10.66.2.26"
    (nfs,) = _rows(kusto, "nfs_export_enumeration")
    assert "EXPORT" in nfs["Procedures"]
    (wp,) = _rows(kusto, "wordpress_enumeration")
    assert wp["Components"] >= 50 and wp["Authors"] >= 3
    udp = {r["DstIpAddr"]: r["Ports"] for r in _rows(kusto, "udp_port_scan")}
    assert udp["10.66.2.28"] == 9
    (snmp,) = _rows(kusto, "snmp_default_community")
    assert snmp["Requests"] > 10
