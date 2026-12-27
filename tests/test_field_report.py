"""A run's own report comes from the audit log and the sensor's rows, without a database."""

import json

import pytest
from test_detections_kusto import DB, URL

from pta.detections import field_report, to_markdown
from pta.detections.visibility import match, query
from pta.telemetry.kusto import Kusto, load

SRC = "192.0.2.10"


def _row(when, dst, src=SRC, product="Zeek", **kw):
    return {"TimeGenerated": f"2026-12-20T10:{when}Z", "SrcIpAddr": src, "DstIpAddr": dst,
            "EventProduct": product, **kw}


TABLES = {
    "ASimNetworkSessionLogs": [
        _row("00:01.000000", "192.0.2.7"), _row("00:02.000000", "192.0.2.8"),
        _row("00:02.500000", "192.0.2.7", src="192.0.2.99"),       # another machine
        _row("00:03.000000", "198.51.100.1"),                       # outside the swept network
        _row("05:01.000000", "192.0.2.7", EventOriginalType="snmp"),
        _row("30:00.000000", "192.0.2.7")],                         # after the step
    "ASimWebSessionLogs": [_row("05:02.000000", "192.0.2.7")],
    "ASimAuthenticationEventLogs": [
        {**_row("05:03.000000", None, product="Samba"), "TargetIpAddr": "192.0.2.7"}],
}


def _audit(tmp_path):
    def action(n, minute, name, mitre, targets):
        return {"event": "action", "run_id": "r1", "seq": n, "ts": f"2026-12-20T10:{minute}:04Z",
                "action": name, "allowed": True, "mitre": mitre, "targets": targets,
                "invocations": [{"argv": ["nmap"], "duration_s": 4.0, "returncode": 0}]}

    records = [
        {"event": "run_start", "run_id": "r0", "mode": "scenario", "ts": "2026-12-20T09:00:00Z",
         "source_ips": [SRC]},
        {**action(1, "00", "snmp_query", ["T1602.001"], ["192.0.2.7"]), "run_id": "r0"},
        {"event": "run_start", "run_id": "r1", "mode": "scenario", "ts": "2026-12-20T09:59:00Z",
         "source_ips": [SRC]},
        action(1, "00", "ping_sweep", ["T1018"], ["192.0.2.0/24"]),
        action(2, "05", "port_scan", ["T1046"], ["192.0.2.7"]),
        action(3, "10", "smb_list_shares", ["T1135"], ["192.0.2.8"]),
        {"event": "run_end", "run_id": "r1", "ts": "2026-12-20T10:31:00Z", "findings": []}]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in records))
    return path


def test_the_report_says_what_the_sensor_recorded_and_runs_no_rules(tmp_path):
    report = field_report(TABLES, _audit(tmp_path))
    assert report.run.run_id == "r1" and report.rules == []
    seen = {c.technique: (c.visible, c.seen_by) for c in report.coverage}
    assert seen == {                                    # nothing of the earlier run r0
        "T1018": (True, ["Zeek conn"]),
        "T1046": (True, ["Samba", "Zeek http", "Zeek snmp"]),
        "T1135": (False, [])}
    assert report.steps[0].rows == 2 and report.steps[0].first_s == 1.0
    md = to_markdown(report)
    assert "rule pack" not in md and "caught" not in md
    assert "Your SOC's detection has not been checked yet" in md
    assert json.loads(report.to_json())["blind_spots"] == []    # not tested is not a blind spot


def test_an_empty_sensor_says_so(tmp_path):
    report = field_report({}, _audit(tmp_path))
    assert report.window is None and all(c.visible is None for c in report.coverage)
    assert "cannot say what was visible on the network" in to_markdown(report)


def test_the_direct_check_equals_the_query_in_kusto(tmp_path):
    from pta.detections.visibility import run_steps

    admin = Kusto(URL, timeout_s=5)
    try:
        databases = {r["DatabaseName"] for r in admin.mgmt(".show databases")}
    except Exception:  # noqa: BLE001 - any failure means no emulator here
        pytest.skip(f"no Kusto emulator at {URL}")
    name = f"{DB}Match"
    if name not in databases:
        admin.mgmt(f".create database {name} volatile")
    kusto = Kusto(URL, db=name)
    load(kusto, TABLES)
    sources, steps = run_steps(_audit(tmp_path), "r1")
    direct = match(TABLES, sources, steps)
    asked = {int(r["N"]): r for r in kusto.query(query(sources, steps))}
    assert direct.keys() == asked.keys() == {1, 2}
    for n, row in direct.items():
        assert row["Rows"] == asked[n]["Rows"] and row["SeenBy"] == sorted(asked[n]["SeenBy"])
