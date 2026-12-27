"""Matching a run against the user's own SIEM: the correlation queries and the comparison.

The query itself runs for real in the Kusto emulator, against SecurityAlert and
SecurityIncident tables shaped like Sentinel's (skipped when no emulator answers).
"""

import json
import os

import pytest

from pta.cli import main
from pta.detections import load_rules
from pta.detections.siem import (
    SiemError,
    compare,
    correlation_query,
    load_alerts,
    load_run,
    to_markdown,
)
from pta.telemetry.kusto import Kusto

DOLOS = "10.66.2.100"


def _audit(tmp_path, source_ips=(DOLOS,)):
    records = [
        {"event": "run_start", "run_id": "old1", "mode": "scenario", "scope": ["10.66.2.0/24"],
         "source_ips": ["10.9.9.9"], "ts": "2026-12-17T08:00:00.000Z"},
        {"event": "run_end", "run_id": "old1", "ts": "2026-12-17T08:05:00.000Z"},
        {"event": "run_start", "run_id": "r42", "mode": "scenario", "scope": ["10.66.2.8/29"],
         "source_ips": list(source_ips), "ts": "2026-12-18T10:00:00.000Z"},
        {"event": "action", "run_id": "r42", "action": "ping_sweep", "allowed": True,
         "params": {"network": "10.66.2.8/29"}, "mitre": ["T1018"],
         "ts": "2026-12-18T10:00:05.000Z"},
        {"event": "action", "run_id": "r42", "action": "port_scan", "allowed": True,
         "params": {"target": "10.66.2.10"}, "mitre": ["T1046"], "ts": "2026-12-18T10:01:00.000Z"},
        {"event": "action", "run_id": "r42", "action": "rm_rf", "allowed": False,
         "reason": "unknown action", "ts": "2026-12-18T10:01:30.000Z"},
        {"event": "action", "run_id": "r42", "action": "web_content_scan", "allowed": True,
         "params": {"target": "10.66.2.10"}, "mitre": ["T1595.003"],
         "ts": "2026-12-18T10:02:00.000Z"},
        {"event": "action", "run_id": "r42", "action": "kerbrute_userenum", "allowed": True,
         "params": {"target": "10.66.2.13", "domain": "dolos.lab"}, "mitre": ["T1087.002"],
         "ts": "2026-12-18T10:03:00.000Z"},
        {"event": "action", "run_id": "r42", "action": "smb_enum", "allowed": True,
         "params": {"target": "10.66.2.12"}, "mitre": ["T1087.002", "T1135"],
         "ts": "2026-12-18T10:03:20.000Z"},
        {"event": "run_end", "run_id": "r42", "ts": "2026-12-18T10:04:00.000Z"},
    ]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    return path


def test_load_run_takes_the_last_run_and_only_allowed_steps(tmp_path):
    run = load_run(_audit(tmp_path))
    assert run.run_id == "r42"
    assert run.source_ips == [DOLOS]
    assert [s.action for s in run.steps] == ["ping_sweep", "port_scan", "web_content_scan",
                                             "kerbrute_userenum", "smb_enum"]
    assert run.steps[0].target == "10.66.2.8/29"
    assert run.end == "2026-12-18T10:04:00.000Z"
    assert load_run(_audit(tmp_path), "old1").source_ips == ["10.9.9.9"]
    with pytest.raises(SiemError, match="nope"):
        load_run(_audit(tmp_path), "nope")


def test_query_names_the_dolos_host_and_the_run_window(tmp_path):
    kql = correlation_query(load_run(_audit(tmp_path)))
    assert 'dynamic(["10.66.2.100"])' in kql
    assert "datetime(2026-12-18T10:00:00Z)" in kql and "datetime(2026-12-18T10:04:00Z)" in kql
    assert "SecurityAlert" in kql and "SecurityIncident" in kql
    assert "pta compare" in kql and "r42" in kql


def test_query_needs_a_source_ip(tmp_path):
    run = load_run(_audit(tmp_path, source_ips=()))
    with pytest.raises(SiemError, match="--source-ip"):
        correlation_query(run)
    assert '"192.168.1.5"' in correlation_query(run, ["192.168.1.5"])


CSV_HEADER = ("AlertStartUtc,AlertEndUtc,AlertName,AlertSeverity,ProductName,ProviderName,"
              "Tactics,Techniques,IncidentNumber,IncidentTitle,IncidentStatus,SystemAlertId\n")


def _export(tmp_path, rows):
    path = tmp_path / "alerts.csv"
    path.write_text(CSV_HEADER + "".join(r + "\n" for r in rows), encoding="utf-8-sig")
    return path


def test_compare_ties_alerts_to_steps_by_technique_and_time(tmp_path):
    export = _export(tmp_path, [
        # an imported Dolos rule without Techniques: its techniques come from the rule file
        '2026-12-18T10:00:30Z,2026-12-18T10:02:00Z,Dolos - TCP port scan against a single '
        'host,Medium,Azure Sentinel,ASI Scheduled Alerts,Discovery,,7,Port scan,New,a1',
        # Defender for Identity with only the parent technique of the step's T1087.002
        '2026-12-18T10:03:10Z,2026-12-18T10:03:40Z,Account enumeration reconnaissance,'
        'Medium,Microsoft Defender for Identity,MDI,Discovery,"[""T1087""]",,,,a2',
        # names the Dolos IP, but no technique at all: listed, never counted as a detection
        '2026-12-18T10:02:00Z,2026-12-18T10:02:00Z,Suspicious traffic,Low,Firewall,FW,,,,,,a3',
        # the right technique, but an hour after the run: not this run's step
        '2026-12-18T11:30:00Z,2026-12-18T11:31:00Z,Late scan,Low,Firewall,FW,Discovery,'
        '"[""T1046""]",,,,a4',
    ])
    result = compare(load_run(_audit(tmp_path)), load_alerts(export, load_rules()))
    verdicts = {t.technique: t.verdict for t in result.techniques}
    # T1135: smb_enum's Kerberos-side alert names T1087 only, so the shares stay missed
    assert verdicts == {"T1018": "missed", "T1046": "detected", "T1087.002": "detected",
                        "T1135": "missed", "T1595.003": "missed"}
    assert result.missed == ["T1018", "T1135", "T1595.003"]
    by_action = {m.step.action: m.alerts for m in result.steps}
    assert by_action["port_scan"] == ["Dolos - TCP port scan against a single host"]
    assert by_action["kerbrute_userenum"] == ["Account enumeration reconnaissance"]
    assert {a.name for a in result.unmatched} == {"Suspicious traffic", "Late scan"}
    alerts = {a.name: a for a in result.alerts}
    assert alerts["Dolos - TCP port scan against a single host"].dolos_rule == "tcp_port_scan"
    assert alerts["Dolos - TCP port scan against a single host"].incident == "7"
    md = to_markdown(result)
    assert "**missed**" in md and "fit no step" in md and "Suspicious traffic" in md
    assert json.loads(result.to_json())["missed"] == ["T1018", "T1135", "T1595.003"]

    from pta.detections.siem import add_advice
    add_advice(result, load_rules(), {"T1135": {"visible": True, "seen_by": ["Zeek conn"]},
                                      "T1018": {"visible": False}})
    todo = {t.technique: t.todo for t in result.techniques}
    assert "reaches your SIEM" in todo["T1135"] and "Zeek conn" in todo["T1135"]
    assert "smb_null_session" in todo["T1135"]
    assert "not even Dolos's own sensor" in todo["T1018"]
    assert todo["T1046"] is None                      # detected: nothing to do
    assert "## Missed by your SIEM: what to do" in to_markdown(result)


def test_a_defender_for_identity_alert_counts_without_a_technique_column(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps([{
        "StartTime": "2026-12-18T10:03:05Z", "EndTime": "2026-12-18T10:03:30Z",
        "AlertName": "Account enumeration reconnaissance",
        "ProductName": "Microsoft Defender for Identity"}]))
    alerts = load_alerts(path, load_rules())
    assert alerts[0].techniques == ["T1087.002"]
    result = compare(load_run(_audit(tmp_path)), alerts)
    (kerberos,) = [t for t in result.techniques if t.technique == "T1087.002"]
    assert kerberos.verdict == "detected"
    assert kerberos.alerts == ["Account enumeration reconnaissance "
                               "(Microsoft Defender for Identity)"]

    from pta.detections.siem import add_advice
    add_advice(result, load_rules())
    todo = {t.technique: t.todo for t in result.techniques}
    assert "detections/sensor/" in todo["T1595.003"] and "canary" in todo["T1595.003"]


def test_load_alerts_reads_the_logs_api_json_shape(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps({"tables": [{
        "columns": [{"name": "AlertStartUtc"}, {"name": "AlertName"}, {"name": "Techniques"}],
        "rows": [["2026-12-18T10:01:00Z", "Port scan", "[\"T1046\"]"]]}]}))
    (alert,) = load_alerts(path)
    assert alert.techniques == ["T1046"] and alert.end == alert.start


def test_load_alerts_refuses_an_export_of_something_else(tmp_path):
    path = tmp_path / "other.csv"
    path.write_text("Computer,Account\nDC01,bob\n")
    with pytest.raises(SiemError, match="siem-query"):
        load_alerts(path)


def test_cli_writes_query_and_comparison(tmp_path, capsys):
    audit = _audit(tmp_path)
    out = tmp_path / "q.kql"
    assert main(["sentinel-query", "--audit", str(audit), "--out", str(out)]) == 0
    assert "10.66.2.100" in out.read_text()
    export = _export(tmp_path, [
        '2026-12-18T10:00:30Z,2026-12-18T10:02:00Z,Port scan,Medium,X,X,,"[""T1046""]",,,,a1'])
    assert main(["compare", str(export), "--audit", str(audit), "--out", str(tmp_path)]) == 0
    assert (tmp_path / "compare.md").is_file()
    printed = capsys.readouterr().out
    assert "T1046" in printed and "DETECTED" in printed and "MISSED" in printed
    assert main(["sentinel-query", "--audit", str(tmp_path / "missing.jsonl")]) == 2


def test_splunk_and_elastic_queries_name_the_host_and_window(tmp_path):
    run = load_run(_audit(tmp_path))
    spl = correlation_query(run, siem="splunk")
    assert "index=notable" in spl and '"10.66.2.100"' in spl
    assert "earliest=1797587100" in spl          # run start - 15 min, epoch seconds
    assert "info_min_time" in spl and "annotations.mitre_attack" in spl
    esql = correlation_query(run, siem="elastic")
    assert esql.startswith("// Dolos run r42") and ".alerts-security.alerts-*" in esql
    assert 'TO_IP("10.66.2.100")' in esql and 'TO_DATETIME("2026-12-18T09:45:00Z")' in esql
    with pytest.raises(SiemError, match="unknown SIEM"):
        correlation_query(run, siem="qradar")


def test_splunk_notables_use_the_search_window_as_activity_time(tmp_path):
    path = tmp_path / "notables.csv"
    # info_min_time/info_max_time in epoch seconds; _time (when it was written) is later
    path.write_text(
        "_time,info_min_time,info_max_time,search_name,severity,techniques,src\n"
        "2026-12-18T10:20:00.000+00:00,1797588000,1797588240,"
        "Network - Port Scan - Rule,medium,\"T1046,T1595\",10.66.2.100\n")
    (alert,) = load_alerts(path)
    assert alert.name == "Network - Port Scan - Rule" and alert.severity == "medium"
    assert alert.techniques == ["T1046", "T1595"]
    assert alert.start.startswith("2026-12-18T10:00:00") and alert.end.startswith(
        "2026-12-18T10:04:00")


def test_elastic_documents_and_esql_results_are_read(tmp_path):
    docs = tmp_path / "alerts.ndjson"
    docs.write_text(json.dumps({"@timestamp": "2026-12-18T10:09:00Z", "kibana": {"alert": {
        "original_time": "2026-12-18T10:01:00Z", "severity": "high",
        "rule": {"name": "Port scan", "threat": {"technique": {"id": ["T1046"]}}}}}}) + "\n")
    (alert,) = load_alerts(docs)
    assert (alert.name, alert.techniques, alert.severity) == ("Port scan", ["T1046"], "high")
    assert alert.start.startswith("2026-12-18T10:01:00")
    esql = tmp_path / "esql.json"
    esql.write_text(json.dumps({
        "columns": [{"name": "@timestamp"}, {"name": "kibana.alert.rule.name"},
                    {"name": "kibana.alert.rule.threat.technique.subtechnique.id"}],
        "values": [["2026-12-18T10:02:00Z", "Web content scan", "T1595.003"]]}))
    (alert,) = load_alerts(esql)
    assert alert.techniques == ["T1595.003"]


def test_any_other_siem_via_column_mapping(tmp_path):
    path = tmp_path / "qradar.csv"
    path.write_text("Offense,EventTime,Tags\n"
                    "Recon from inside,\"12/18/2026, 10:01:00 AM\",attack.t1046 discovery\n")
    with pytest.raises(SiemError, match="--map start="):
        load_alerts(path)
    (alert,) = load_alerts(path, mapping={"start": "EventTime", "name": "Offense",
                                          "techniques": "Tags"})
    assert alert.name == "Recon from inside" and alert.techniques == ["T1046"]
    assert alert.start == "2026-12-18T10:01:00+00:00"
    with pytest.raises(SiemError, match="unknown column role"):
        load_alerts(path, mapping={"when": "EventTime"})


def test_cli_compare_takes_a_mapping(tmp_path, capsys):
    audit = _audit(tmp_path)
    path = tmp_path / "other.csv"
    path.write_text("When,What,Mitre\n2026-12-18T10:01:00Z,Scan,T1046\n")
    assert main(["compare", str(path), "--audit", str(audit), "--out", str(tmp_path),
                 "--map", "start=When", "name=What", "techniques=Mitre"]) == 0
    assert "DETECTED" in capsys.readouterr().out
    assert main(["compare", str(path), "--audit", str(audit), "--map", "nonsense"]) == 2
    assert main(["siem-query", "--siem", "splunk", "--audit", str(audit)]) == 0
    assert "index=notable" in capsys.readouterr().out


# --- the query, run for real -----------------------------------------------------------------

URL = os.environ.get("PTA_KUSTO_URL", "http://127.0.0.1:8080")
DB = "DolosSentinelTest"


@pytest.fixture(scope="module")
def sentinel():
    admin = Kusto(URL, timeout_s=5)
    try:
        databases = {row["DatabaseName"] for row in admin.mgmt(".show databases")}
    except Exception:  # noqa: BLE001 - any failure means no emulator here
        pytest.skip(f"no Kusto emulator at {URL}")
    if DB not in databases:
        admin.mgmt(f".create database {DB} volatile")
    k = Kusto(URL, db=DB)
    k.mgmt(".create-merge table SecurityAlert (TimeGenerated:datetime, StartTime:datetime, "
           "EndTime:datetime, AlertName:string, AlertSeverity:string, ProductName:string, "
           "ProviderName:string, Tactics:string, Techniques:string, Entities:string, "
           "ExtendedProperties:string, CompromisedEntity:string, SystemAlertId:string)")
    k.mgmt(".create-merge table SecurityIncident (TimeGenerated:datetime, IncidentName:string, "
           "IncidentNumber:int, Title:string, Status:string, AlertIds:dynamic, "
           "CreatedTime:datetime)")
    # Defender for Endpoint's network events: where the chain finds the Dolos host
    k.mgmt(".create-merge table DeviceNetworkEvents (TimeGenerated:datetime, RemoteIP:string, "
           "LocalIP:string, ActionType:string)")
    for table in ("SecurityAlert", "SecurityIncident", "DeviceNetworkEvents"):
        k.mgmt(f".clear table {table} data")
    ent = '[{"$id":"2","Address":"10.66.2.100","Type":"ip"}]'
    other = '[{"$id":"2","Address":"10.66.2.101","Type":"ip"}]'
    alerts = [
        # first version of the alert, then an update: the query keeps only the last
        ("2026-12-18T10:05:00Z", "10:00:30", "10:02:00", "Port scan", "New", ent, "a1"),
        ("2026-12-18T10:20:00Z", "10:00:30", "10:02:00", "Port scan", "Updated", ent, "a1"),
        ("2026-12-18T10:06:00Z", "10:03:10", "10:03:40", "Kerberos enum", "", ent, "a2"),
        # another host: not the Dolos IP (10.66.2.101 must not match 10.66.2.100)
        ("2026-12-18T10:06:00Z", "10:01:00", "10:01:30", "Other host", "", other, "a3"),
        # the Dolos host, but a day earlier
        ("2026-12-17T10:06:00Z", "2026-12-17T10:01:00", "2026-12-17T10:02:00", "Yesterday",
         "", ent, "a4"),
    ]
    rows = []
    for tg, st, en, name, sev, entities, aid in alerts:
        st = st if "T" in st else f"2026-12-18T{st}Z"
        en = en if "T" in en else f"2026-12-18T{en}Z"
        techniques = '["T1046"]' if name == "Port scan" else "[]"
        rows.append(",".join([tg, st, en, f'"{name}"', sev or "Medium", "MDI", "MDI",
                              "Discovery", '"' + techniques.replace('"', '""') + '"',
                              '"' + entities.replace('"', '""') + '"', "{}", "", aid]))
    k.mgmt(".ingest inline into table SecurityAlert with (format='csv') <|\n" + "\n".join(rows))
    k.mgmt(".ingest inline into table SecurityIncident with (format='csv') <|\n"
           '2026-12-18T10:21:00Z,inc-1,7,Recon from 10.66.2.100,New,"[""a1""]",'
           '2026-12-18T10:21:00Z')
    k.mgmt(".ingest inline into table DeviceNetworkEvents with (format='csv') <|\n"
           "2026-12-18T10:00:40Z,10.66.2.100,10.66.2.10,InboundConnectionAccepted\n"
           "2026-12-18T10:00:50Z,10.66.2.100,10.66.2.10,InboundConnectionAccepted\n"
           "2026-12-18T10:00:45Z,10.66.2.101,10.66.2.10,InboundConnectionAccepted")
    return k


def test_correlation_query_runs_and_finds_only_this_runs_alerts(tmp_path, sentinel):
    everything = sentinel.query(correlation_query(load_run(_audit(tmp_path))))
    rows = [r for r in everything if r["Kind"] == "alert"]
    assert [r["AlertName"] for r in rows] == ["Port scan", "Kerberos enum"]
    assert rows[0]["AlertCreatedUtc"].startswith("2026-12-18T10:20:00")
    assert rows[0]["IncidentCreatedUtc"].startswith("2026-12-18T10:21:00")
    (tel,) = [r for r in everything if r["Kind"] == "telemetry"]   # only the Dolos host
    assert tel["Table"] == "DeviceNetworkEvents" and tel["Rows"] == 2
    assert tel["FirstGeneratedUtc"].startswith("2026-12-18T10:00:40")
    assert tel["FirstIngestedUtc"]   # the emulator keeps ingestion time, as Sentinel does
    scan = rows[0]
    assert scan["AlertSeverity"] == "Updated"           # the latest version of the alert
    assert scan["IncidentNumber"] == 7 and scan["IncidentStatus"] == "New"
    assert scan["Techniques"] == '["T1046"]'
    assert rows[1]["IncidentNumber"] is None
    # the projected columns are exactly what `pta compare` reads back
    path = tmp_path / "export.json"
    path.write_text(json.dumps(rows))
    alerts = load_alerts(path)
    assert alerts[0].techniques == ["T1046"] and alerts[0].incident == "7"


def test_compare_measures_logged_ingested_and_alerted_per_step(tmp_path):
    export = tmp_path / "export.json"
    export.write_text(json.dumps([
        {"Kind": "alert", "AlertStartUtc": "2026-12-18T10:00:50Z",
         "AlertEndUtc": "2026-12-18T10:01:00Z", "AlertCreatedUtc": "2026-12-18T10:09:00Z",
         "AlertName": "Port scan", "Techniques": '["T1046"]'},
        {"Kind": "telemetry", "Table": "DeviceNetworkEvents",
         "FirstGeneratedUtc": "2026-12-18T10:01:02Z", "FirstIngestedUtc": "2026-12-18T10:03:02Z",
         "MaxIngestDelaySec": 150, "Rows": 12},
        # a second export without ingestion times: logged only
        {"Kind": "telemetry", "Table": "Syslog", "FirstGeneratedUtc": "2026-12-18T10:03:01Z",
         "Rows": 3},
    ]))
    alerts = load_alerts(export, load_rules())
    assert [a.name for a in alerts] == ["Port scan"]            # telemetry rows are not alerts
    assert alerts[0].created.startswith("2026-12-18T10:09:00")
    from pta.detections.siem import load_rows
    result = compare(load_run(_audit(tmp_path)), alerts, load_rows(export))
    by = {c.action: c for c in result.chain}
    scan = by["port_scan"]                       # ended 10:01:00, took no time in the audit
    assert scan.logged_s == 2.0 and scan.ingested_s == 120.0 and scan.max_ingest_s == 150
    assert scan.alerted_s == 480.0 and scan.alert == "Port scan"
    kerb = by["kerbrute_userenum"]
    assert kerb.logged_s == 1.0 and kerb.ingested_s is None and kerb.alerted_s is None
    md = to_markdown(result)
    assert "## The chain, step by step" in md and "| 2 | port_scan | 2 s | 2.0 min | 8.0 min" in md
    assert json.loads(result.to_json())["chain"][1]["alerted_s"] == 480.0


def test_the_splunk_and_elastic_queries_ask_for_the_chain(tmp_path):
    run = load_run(_audit(tmp_path))
    spl = correlation_query(run, siem="splunk")
    assert "_indextime" in spl and 'Kind="telemetry"' in spl
    esql = correlation_query(run, siem="elastic")
    assert "event.ingested" in esql and "<telemetry.csv>" in esql


def test_compare_fills_in_part_2_of_the_same_runs_report(tmp_path, capsys):
    from pta.detections.evaluate import Report, RunTrace, TechniqueCoverage
    from pta.detections.evaluate import to_markdown as report_markdown

    audit = _audit(tmp_path)
    cov = [TechniqueCoverage("T1046", ["port_scan"], [], [], tested=False, visible=True)]
    report = Report(window=("a", "b"), rules=[], coverage=cov,
                    run=RunTrace("r42", {"kind": "scripted"}, [], [], paths=[]))
    (tmp_path / "report.json").write_text(report.to_json())
    (tmp_path / "report.md").write_text(report_markdown(report))
    assert "has not been checked yet" in (tmp_path / "report.md").read_text()
    export = _export(tmp_path, [
        '2026-12-18T10:00:30Z,2026-12-18T10:02:00Z,Port scan,Medium,X,X,,"[""T1046""]",,,,a1'])
    assert main(["compare", str(export), "--audit", str(audit), "--out", str(tmp_path)]) == 0
    assert "part 2 now shows what your SIEM saw" in capsys.readouterr().out
    md = (tmp_path / "report.md").read_text()
    assert "has not been checked yet" not in md and "Your SIEM saw **1 of" in md
    assert "(T1046) | seen | seen: Port scan | Nothing: your SIEM saw it. |" in md
    assert json.loads((tmp_path / "report.json").read_text())["soc"]["run"]["run_id"] == "r42"


def test_compare_leaves_another_runs_report_alone(tmp_path):
    from pta.detections.evaluate import Report, RunTrace

    audit = _audit(tmp_path)
    report = Report(window=None, rules=[], coverage=[],
                    run=RunTrace("old1", {"kind": "scripted"}, [], []))
    (tmp_path / "report.json").write_text(report.to_json())
    (tmp_path / "report.md").write_text("untouched\n")
    export = _export(tmp_path, [
        '2026-12-18T10:00:30Z,2026-12-18T10:02:00Z,Port scan,Medium,X,X,,"[""T1046""]",,,,a1'])
    assert main(["compare", str(export), "--audit", str(audit), "--out", str(tmp_path)]) == 0
    assert (tmp_path / "report.md").read_text() == "untouched\n"


def test_a_sibling_technique_is_no_detection():
    from pta.detections.siem import _related
    assert _related("T1595.002", "T1595.002")
    assert _related("T1595.002", "T1595")       # the alert carries only the parent
    assert _related("T1595", "T1595.002")
    assert not _related("T1595.002", "T1595.003")   # wordlist scanning is not vuln scanning
    assert not _related("T1087.002", "T1087.001")
    assert not _related("T1046", "T1018")
