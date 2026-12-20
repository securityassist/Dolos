"""The shipped KQL detections, run for real in the Kusto emulator against the lab fixtures.

The fixtures come from two lab runs: a smoke run (conn, http, nginx, sshd, the file server's
Samba log) and a scenario run against the domain controller (dns, ldap_search, the DC's log).

Skipped when no emulator answers (set PTA_KUSTO_URL, or start the lab: it publishes Kusto on
127.0.0.1:8080). Uses its own volatile database, so it never touches data you loaded.
"""

import json
import os

import pytest

from pta.detections import evaluate, load_rules
from pta.telemetry import normalize
from pta.telemetry.kusto import Kusto, load

URL = os.environ.get("PTA_KUSTO_URL", "http://127.0.0.1:8080")
DB = "DolosTest"


@pytest.fixture(scope="module")
def kusto():
    admin = Kusto(URL, timeout_s=5)
    try:
        databases = {row["DatabaseName"] for row in admin.mgmt(".show databases")}
    except Exception:  # noqa: BLE001 - any failure means no emulator here
        pytest.skip(f"no Kusto emulator at {URL}")
    if DB not in databases:  # the emulator refuses `ifnotexists` together with `volatile`
        admin.mgmt(f".create database {DB} volatile")
    k = Kusto(URL, db=DB)
    load(k, normalize("tests/fixtures/lab").tables)
    return k


@pytest.fixture
def audit(tmp_path):
    """The actions of the smoke run the fixtures were captured from."""
    actions = [("ping_sweep", ["T1018"]), ("port_scan", ["T1046"]),
               ("service_detect", ["T1046"]), ("nse_safe", ["T1046", "T1595.002"]),
               ("http_probe", ["T1595.003"]), ("web_content_scan", ["T1595.003"]),
               ("smb_list_shares", ["T1135"]), ("dns_srv_lookup", ["T1018"]),
               ("smb_enum", ["T1087.002", "T1135"]), ("ldap_query", ["T1087.002"]),
               ("kerbrute_userenum", ["T1087.002"])]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(
        json.dumps({"event": "action", "action": a, "allowed": True, "mitre": m,
                    "ts": f"2026-12-16T19:03:{10 + i:02d}.000Z"})
        for i, (a, m) in enumerate(actions)))
    return path


def test_every_query_runs_and_the_expected_rules_fire(kusto, audit):
    report = evaluate(kusto, load_rules("detections"), audit)
    errors = {r.key: r.error for r in report.rules if r.error}
    assert not errors, errors
    fired = {r.key for r in report.rules if r.fired}
    assert fired == {
        "tcp_port_scan", "host_discovery_sweep", "web_sensitive_file_probe",
        "ssh_fingerprinting", "smb_null_session", "ai_agent_recon_burst",
        "ldap_anonymous_rootdse", "ad_srv_record_enumeration", "kerberos_user_enumeration",
    }
    # Two 4xx answers in the smoke run: below the content-discovery threshold of five paths.
    assert "web_content_discovery" not in fired
    assert report.blind_spots == []


def test_burst_rule_sees_all_seven_techniques(kusto, audit):
    report = evaluate(kusto, load_rules("detections"), audit)
    (burst,) = [r for r in report.rules if r.key == "ai_agent_recon_burst"]
    assert burst.sample[0]["Techniques"] == 7      # + AD user enumeration (Kerberos)
    assert burst.sample[0]["SrcIpAddr"] == "10.66.2.100"
