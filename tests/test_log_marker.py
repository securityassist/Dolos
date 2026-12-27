"""The log marker: one harmless, unique string at the end of a run, so a SOC can see which of
its logs arrive. Not reconnaissance: the cage only sends it for the run that owns it, no
planner can choose it, and nothing that measures the run counts it."""
from __future__ import annotations

import json
import os
import random
import re
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_planner import SCOPE, FakeClock, LabReplay

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.actions import MARKER_ACTION, REGISTRY, LogMarker, build_log_marker, tool_schemas
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult
from pta.cage.policy import Policy
from pta.config import RunConfig
from pta.detections.evaluate import Report, executed_actions, run_trace, to_markdown
from pta.detections.siem import (
    Alert,
    compare,
    correlation_query,
    load_alerts,
    load_rows,
    load_run,
    marker_query,
)
from pta.detections.siem import to_markdown as compare_markdown
from pta.detections.visibility import run_steps
from pta.planner import Pacer, SubnetReconPlanner, marker, run_scenario
from pta.planner.llm import action_catalog, llm_actions
from pta.planner.observe import Service
from pta.planner.scorecard import load_facts, score_audit

MARK = "dolos0123456789ab"


class Recorder:
    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout_s):
        self.calls.append(argv)
        return ProcResult(argv, 0, "404", "", 0.01)


def cage(tmp_path, scope="10.66.2.0/24", exclude=(), run_id="0123456789ab", policy=None):
    runner = Recorder()
    ex = CageExecutor(Scope([scope], list(exclude)), AuditLog(tmp_path / "a.jsonl", run_id),
                      runner=runner, sleep=lambda s: None, policy=policy)
    return ex, runner


# --- the action -------------------------------------------------------------------------

def test_the_exact_command_lines():
    web = LogMarker(kind="web", target="10.66.2.10", marker=MARK)
    tls = LogMarker(kind="web", target="10.66.2.10", marker=MARK, port=8443, scheme="https")
    dns = LogMarker(kind="dns", target="10.66.2.53", marker=MARK, domain="corp.example")
    assert build_log_marker(web) == [["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                                      "--max-time", "5", f"http://10.66.2.10:80/{MARK}"]]
    assert build_log_marker(tls)[0][-2:] == ["-k", f"https://10.66.2.10:8443/{MARK}"]
    assert build_log_marker(dns) == [["dig", "@10.66.2.53", "+norecurse", "+tries=1",
                                      "+time=3", "+nocookie", "A", f"{MARK}.corp.example"]]


@pytest.mark.parametrize("params", [
    {"kind": "web", "target": "10.66.2.10", "marker": "dolos0123"},              # too short
    {"kind": "web", "target": "10.66.2.10", "marker": "DOLOS0123456789AB"},      # not lower hex
    {"kind": "web", "target": "10.66.2.10", "marker": MARK + "; id"},
    {"kind": "dns", "target": "10.66.2.53", "marker": MARK},                     # no domain
    {"kind": "dns", "target": "10.66.2.53", "marker": MARK, "domain": "evil.com;"},
    {"kind": "web", "target": "10.66.2.10", "marker": MARK, "domain": "corp.example"},
    {"kind": "web", "target": "example.com", "marker": MARK},
])
def test_anything_but_a_well_formed_marker_is_invalid(params):
    with pytest.raises(ValueError):
        LogMarker(**params)


def test_the_cage_sends_it_through_every_check(tmp_path):
    ex, runner = cage(tmp_path, exclude=["10.66.2.66"])
    assert ex.send_marker("web", "10.66.2.10", port=80, scheme="http").allowed
    assert runner.calls[-1][-1] == "http://10.66.2.10:80/dolos0123456789ab"
    out = ex.send_marker("web", "10.66.3.10", port=80, scheme="http")
    assert not out.allowed and out.reason.startswith("scope")
    out = ex.send_marker("dns", "10.66.2.66", domain="corp.example")
    assert not out.allowed and out.reason.startswith("scope")
    ex.fragile["10.66.2.9"] = [9100]
    ex.exclude_hosts(["10.66.2.9"])          # what the fragile guard does
    assert not ex.send_marker("web", "10.66.2.9", port=80, scheme="http").allowed
    assert len(runner.calls) == 1


def test_the_cage_refuses_another_runs_marker_and_any_planner(tmp_path):
    ex, runner = cage(tmp_path)
    params = {"kind": "web", "target": "10.66.2.10", "marker": MARK}
    out = ex.execute(MARKER_ACTION, params)          # a proposal, even with the right value
    assert not out.allowed and out.reason == "not a planner action"
    ex._marker = True                                # past that gate, a value of another run
    out = ex.execute(MARKER_ACTION, {**params, "marker": "dolosffffffffffff"})
    ex._marker = False
    assert not out.allowed and out.reason == "not this run's marker"
    assert runner.calls == []
    records = read_records(tmp_path / "a.jsonl")
    assert {r["event"] for r in records} == {"marker"}   # never an "action" record


def test_a_closed_window_stops_it_too(tmp_path):
    ex, runner = cage(tmp_path, policy=Policy(environment="lab"))
    ex.policy.blocked = lambda: "outside the scan window"   # the window just closed
    out = ex.send_marker("web", "10.66.2.10", port=80, scheme="http")
    assert not out.allowed and "window" in out.reason and runner.calls == []


def test_no_planner_is_ever_offered_it():
    assert MARKER_ACTION not in llm_actions(passive=True, ipv6=True)
    assert MARKER_ACTION not in {a["action"] for a in action_catalog(True)}
    assert MARKER_ACTION not in {s["name"] for s in tool_schemas()}
    assert REGISTRY[MARKER_ACTION].mitre == ()
    src = Path("src/pta/planner/subnet_recon.py").read_text() + \
        Path("src/pta/planner/llm.py").read_text()
    assert MARKER_ACTION not in src and "send_marker" not in src


# --- what gets sent, and when --------------------------------------------------------------

def fake_planner(web=0, dns=0, domain="corp.example", skipped=()):
    hosts = {}
    for i in range(web):
        hosts[f"10.66.2.{10 + i}"] = SimpleNamespace(
            services={443 if i == 0 else 80: Service(443 if i == 0 else 80, "https" if i == 0
                                                     else "http")}, udp=set(),
            domain=None, dns_domain=None)
    for i in range(dns):
        hosts[f"10.66.2.{50 + i}"] = SimpleNamespace(services={53: Service(53, "domain")},
                                                     udp=set(), domain=domain, dns_domain=None)
    return SimpleNamespace(hosts=hosts, skipped=set(skipped))


def test_at_most_five_web_servers_and_two_dns_servers():
    web, dns, domain = marker.targets(fake_planner(web=7, dns=3, skipped=["10.66.2.11"]))
    assert len(web) == 5 and "10.66.2.11" not in {w[0] for w in web}
    assert web[0] == ("10.66.2.10", 443, "https") and web[1] == ("10.66.2.12", 80, "http")
    assert dns == ["10.66.2.50", "10.66.2.51"] and domain == "corp.example"


def test_dns_only_for_a_domain_the_run_found(tmp_path):
    ex, runner = cage(tmp_path)
    result = marker.send(ex, fake_planner(dns=2, domain=None), enabled=True,
                         stopped="no more leads")
    assert runner.calls == [] and "no web, DNS, LDAP or SMB server" in result["reason"]
    assert "no domain" in result["note"]


def test_nothing_found_or_turned_off_sends_nothing(tmp_path):
    ex, runner = cage(tmp_path)
    assert "no web, DNS, LDAP or SMB server" in marker.send(ex, fake_planner(), enabled=True,
                                                 stopped="no more leads")["reason"]
    assert "log_marker: false" in marker.send(ex, fake_planner(web=3), enabled=False,
                                              stopped="no more leads")["reason"]
    assert runner.calls == []
    assert RunConfig(environment="lab", scope=[SCOPE]).log_marker is True
    assert RunConfig(environment="lab", scope=[SCOPE], log_marker=False).log_marker is False


def test_only_after_a_run_that_ended_on_its_own():
    for ended in ("no more leads", "step limit (30)", "time limit (3600s)"):
        assert marker.may_send(ended), ended
    for ended in ("operator", "outside the scan window", "authorization expired",
                  "no approval within 8h; the follow-ups did not run"):
        assert not marker.may_send(ended), ended


def lab_run(tmp_path, name, **kw):
    rng = random.Random(42)
    scope = Scope([SCOPE])
    runner = LabReplay()
    clock = FakeClock()
    audit = tmp_path / f"{name}.jsonl"
    executor = CageExecutor(scope, AuditLog(audit), runner=runner, sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng)
    summary = run_scenario(executor, planner, Pacer(rng), seed=42, max_duration_s=600,
                           sleep=clock.sleep, clock=clock, **kw)
    return summary, runner, audit


def test_a_lab_run_sends_it_last_and_outside_its_time(tmp_path):
    summary, runner, audit = lab_run(tmp_path, "on")
    assert summary.stopped == "no more leads"
    records = read_records(audit)
    events = [r["event"] for r in records]
    sent = [r for r in records if r["event"] == "marker"]
    assert sent and all(r["allowed"] for r in sent)
    # After the last step, before run_end.
    assert events.index("marker") > max(i for i, e in enumerate(events) if e == "action")
    assert events.index("run_end") > events.index("marker_result")
    run_id = records[0]["run_id"]
    assert runner.calls[-1][-1].endswith(f"/dolos{run_id}")


def test_a_time_limit_still_sends_it_a_stop_does_not(tmp_path):
    summary, _, _ = lab_run(tmp_path, "short", max_steps=3)
    assert summary.stopped.startswith("step limit") and summary.marker
    rng = random.Random(1)
    scope = Scope([SCOPE])
    runner = LabReplay()
    clock = FakeClock()
    audit = tmp_path / "time.jsonl"
    executor = CageExecutor(scope, AuditLog(audit), runner=runner, sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng)

    def slow(argv, timeout_s):        # every tool takes a minute of the run's time
        clock.now += 60
        return runner(argv, timeout_s)

    executor.runner = slow
    summary = run_scenario(executor, planner, Pacer(rng), seed=1, max_duration_s=150,
                           sleep=clock.sleep, clock=clock)
    assert summary.stopped.startswith("time limit")
    result = next(r for r in read_records(audit) if r["event"] == "marker_result")
    assert result["marker"] and result["reason"] in (
        "", "no web, DNS, LDAP or SMB server found in this run: nothing sent")


def test_after_an_operator_stop_nothing_is_sent(tmp_path):
    from pta.planner.run import StopRequested
    rng = random.Random(2)
    scope = Scope([SCOPE])
    runner = LabReplay()
    audit = tmp_path / "stop.jsonl"
    executor = CageExecutor(scope, AuditLog(audit), runner=runner, sleep=lambda s: None)
    planner = SubnetReconPlanner(list(scope.networks), rng)
    clock = FakeClock()
    calls = {"n": 0}

    def sleep(s):
        calls["n"] += 1
        if calls["n"] == 4:
            raise StopRequested
        clock.sleep(s)

    summary = run_scenario(executor, planner, Pacer(rng), seed=2, max_duration_s=600,
                           sleep=sleep, clock=clock)
    assert summary.stopped == "operator"
    assert not [r for r in read_records(audit) if r["event"] in ("marker", "marker_result")]
    assert not any(str(a[-1]).rsplit("/", 1)[-1].startswith("dolos") for a in runner.calls)


# --- it measures nothing -------------------------------------------------------------------

def test_coverage_steps_and_scorecard_are_the_same_with_and_without_it(tmp_path):
    _, _, on = lab_run(tmp_path, "on")
    _, _, off = lab_run(tmp_path, "off", log_marker=False)
    assert any(r["event"] == "marker" for r in read_records(on))
    assert not any(r["event"] == "marker" for r in read_records(off))

    def strip(items):
        drop = {"ts", "run_id", "begin", "start", "end", "seq", "prev_hash"}
        return [{k: v for k, v in i.items() if k not in drop} for i in items]
    ids = [read_records(p)[0]["run_id"] for p in (on, off)]
    assert strip(executed_actions(on, None, ids[0])) == strip(executed_actions(off, None, ids[1]))
    assert strip(run_steps(on, ids[0])[1]) == strip(run_steps(off, ids[1])[1])
    assert [s["action"] for s in run_trace(on, None).steps] == \
        [s["action"] for s in run_trace(off, None).steps]
    facts = load_facts("lab/facts.yaml")
    a, b = (asdict(score_audit(p, facts)[0]) for p in (on, off))
    for key in ("run_id", "duration_s", "seconds", "started", "ended"):
        a.pop(key, None)
        b.pop(key, None)
    assert a == b
    assert load_run(on).steps == load_run(on).steps and \
        [s.action for s in load_run(on).steps] == [s.action for s in load_run(off).steps]


def test_no_shipped_rule_or_exclusion_matches_a_marker():
    for path in Path("detections").rglob("*"):
        if path.is_file():
            assert not re.search(r"dolos[0-9a-f]{6,}", path.read_text(errors="replace"),
                                 re.I), path


# --- the report and the SIEM ---------------------------------------------------------------

def test_the_report_says_what_was_sent_and_why_it_proves_little(tmp_path):
    _, _, audit = lab_run(tmp_path, "on")
    md = to_markdown(Report(window=None, rules=[], coverage=[], run=run_trace(audit, None)))
    section = md.split("## Log marker", 1)[1].split("\n## ", 1)[0]
    assert "one GET each" in section and "Never allowlist" in section
    assert "does not show that SMB, LDAP or Windows logs arrive" in section
    _, _, off = lab_run(tmp_path, "off", log_marker=False)
    md = to_markdown(Report(window=None, rules=[], coverage=[], run=run_trace(off, None)))
    assert "Nothing sent: turned off in the configuration" in md


def test_the_sentinel_queries_search_for_it_and_say_what_that_costs(tmp_path):
    _, _, audit = lab_run(tmp_path, "on")
    run = load_run(audit)
    assert run.marker == f"dolos{run.run_id}" and run.marker_sent
    assert all(s.action != MARKER_ACTION for s in run.steps)
    query = correlation_query(run, ["10.66.2.100"])
    assert f'search "{run.marker}"' in query and 'Kind = "marker"' in query
    assert "union Alerts, Telemetry, Markers" in query
    search = marker_query(run)
    assert "cost money" in search and "$table" in search and "between" in search
    _, _, off = lab_run(tmp_path, "off", log_marker=False)
    assert marker_query(load_run(off)) is None
    assert "Markers" not in correlation_query(load_run(off), ["10.66.2.100"])


def _export(tmp_path, rows, name="export.json"):
    path = tmp_path / name
    path.write_text(json.dumps(rows))
    return path


def test_compare_gives_all_three_answers_and_keeps_the_marker_out(tmp_path):
    from pta.detections.siem import Run, Step
    steps = [Step(1, "2026-12-26T10:00:10Z", "ping_sweep", "10.66.2.0/24", ["T1018"], 5.0),
             Step(2, "2026-12-26T10:20:00Z", "smb_list_shares", "10.66.2.12", ["T1135"], 2.0),
             Step(3, "2026-12-26T10:40:00Z", "port_scan", "10.66.2.12", ["T1046"], 9.0)]
    late = "2026-12-26T10:50:00Z"
    run = Run("0123456789ab", "2026-12-26T10:00:00Z", "2026-12-26T10:40:00Z", ["10.66.2.100"],
              ["10.66.2.0/24"], steps, marker=MARK, marker_at=late,
              marker_sent=[{"kind": "web", "target": "10.66.2.10", "ts": late}])
    rows = [
        # telemetry around step 1 only
        {"Kind": "telemetry", "Table": "ASimNetworkSessionLogs",
         "FirstGeneratedUtc": "2026-12-26T10:00:07Z", "Rows": 4},
        {"Kind": "marker", "Table": "W3CIISLog", "Rows": 1, "FirstGeneratedUtc": late},
        {"Kind": "alert", "AlertStartUtc": late, "AlertEndUtc": late,
         "AlertName": "Web probing", "Techniques": "T1046"},
    ]
    alerts = load_alerts(_export(tmp_path, rows))
    assert [a.name for a in alerts] == ["Web probing"]     # marker rows are no alerts
    c = compare(run, alerts, load_rows(_export(tmp_path, rows)))
    # The alert began once the marker went out: it counts for no step, not even step 3's T1046.
    assert [a.name for a in c.after_marker] == ["Web probing"] and not c.unmatched
    logs = {t.technique: t.logs for t in c.techniques}
    assert logs == {"T1018": "rows", "T1135": "no rows", "T1046": "no rows"}
    assert c.markers == [{"table": "W3CIISLog", "rows": 1, "first": late}]
    md = compare_markdown(c)
    assert "log rows seen, no alert: check the rule" in md
    assert "no log rows seen: check log collection" in md
    assert "W3CIISLog" in md and "does not show that SMB, LDAP or Windows logs arrive" in md
    assert "Alerts that began after the log marker" in md
    # No telemetry in the export at all: cannot tell.
    bare = compare(run, [], [])
    assert {t.logs for t in bare.techniques} == {"unknown"}
    assert "cannot tell: no telemetry in the export" in compare_markdown(bare)
    # Searched with this run's query, not found: a hint, not proof.
    none = compare(run, [], [{"Kind": "telemetry", "Table": "Syslog",
                              "FirstGeneratedUtc": "2026-12-26T10:00:07Z", "Rows": 1}])
    assert none.marker_searched and not none.markers
    assert "A hint, not proof" in compare_markdown(none)


def test_an_older_export_without_marker_rows_still_works(tmp_path):
    _, _, audit = lab_run(tmp_path, "on")
    run = load_run(audit)
    old = [{"AlertStartUtc": run.steps[0].ts, "AlertEndUtc": run.steps[0].ts,
            "AlertName": "Host discovery sweep", "Techniques": "T1018"}]
    alerts = load_alerts(_export(tmp_path, old, "old.json"))
    c = compare(run, alerts, load_rows(_export(tmp_path, old, "old.json")))
    assert any(t.verdict == "detected" for t in c.techniques)
    assert not c.markers and not c.marker_searched
    assert "Run `marker_search.kql` in Sentinel" in compare_markdown(c)
    assert isinstance(alerts[0], Alert)


# --- no shipped rule fires on the marker alone (Kusto emulator) ----------------------------

URL = os.environ.get("PTA_KUSTO_URL", "http://127.0.0.1:8080")


@pytest.fixture(scope="module")
def kusto():
    from pta.telemetry.kusto import Kusto
    admin = Kusto(URL, timeout_s=5)
    try:
        databases = {row["DatabaseName"] for row in admin.mgmt(".show databases")}
    except Exception:  # noqa: BLE001 - any failure means no emulator here
        pytest.skip(f"no Kusto emulator at {URL}")
    if "DolosMarkerTest" not in databases:
        admin.mgmt(".create database DolosMarkerTest volatile")
    return Kusto(URL, db="DolosMarkerTest")


def test_no_shipped_rule_fires_on_the_marker_traffic(kusto, tmp_path):
    from pta.detections import evaluate, load_rules
    from pta.telemetry import normalize
    from pta.telemetry.kusto import load
    zeek = tmp_path / "zeek"
    zeek.mkdir()
    src, t = "10.66.2.100", 1797688800.0
    http, dns, conn = [], [], []
    for i, ip in enumerate(f"10.66.2.{n}" for n in (10, 11, 12, 13, 14)):
        uid = f"Cweb{i}"
        conn.append({"ts": t + i, "uid": uid, "id.orig_h": src, "id.orig_p": 40000 + i,
                     "id.resp_h": ip, "id.resp_p": 80, "proto": "tcp", "service": "http",
                     "duration": 0.01, "conn_state": "SF", "orig_pkts": 5, "resp_pkts": 5})
        http.append({"ts": t + i, "uid": uid, "id.orig_h": src, "id.orig_p": 40000 + i,
                     "id.resp_h": ip, "id.resp_p": 80, "trans_depth": 1, "method": "GET",
                     "host": ip, "uri": f"/{MARK}", "version": "1.1",
                     "user_agent": "curl/8.14.1", "status_code": 404,
                     "status_msg": "Not Found"})
    for i, ip in enumerate(("10.66.2.50", "10.66.2.51")):
        uid = f"Cdns{i}"
        conn.append({"ts": t + 10 + i, "uid": uid, "id.orig_h": src, "id.orig_p": 50000 + i,
                     "id.resp_h": ip, "id.resp_p": 53, "proto": "udp", "service": "dns",
                     "duration": 0.001, "conn_state": "SF", "orig_pkts": 1, "resp_pkts": 1})
        dns.append({"ts": t + 10 + i, "uid": uid, "id.orig_h": src, "id.orig_p": 50000 + i,
                    "id.resp_h": ip, "id.resp_p": 53, "proto": "udp", "trans_id": 7,
                    "query": f"{MARK}.corp.example", "qclass": 1, "qclass_name": "C_INTERNET",
                    "qtype": 1, "qtype_name": "A", "rcode": 3, "rcode_name": "NXDOMAIN",
                    "AA": True, "TC": False, "RD": False, "RA": False, "Z": 0,
                    "rejected": False})
    for name, rows in (("http", http), ("dns", dns), ("conn", conn)):
        (zeek / f"{name}.log").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    load(kusto, normalize(tmp_path).tables)
    # The rules really see it: five web requests and two DNS queries in the ASIM views.
    assert len(kusto.query(f"_Im_WebSession() | where UrlOriginal has '{MARK}'")) == 5
    assert len(kusto.query(f"_Im_Dns() | where DnsQuery has '{MARK}'")) == 2
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    report = evaluate(kusto, load_rules("detections"), audit)
    errors = {r.key: r.error for r in report.rules if r.error}
    assert not errors, errors
    assert not [r.key for r in report.rules if r.fired]


def test_the_reports_telemetry_ends_where_the_marker_began(tmp_path):
    from pta.telemetry import normalize
    zeek = tmp_path / "zeek"
    zeek.mkdir()
    rows = [{"ts": t, "uid": f"C{i}", "id.orig_h": "10.66.2.100", "id.orig_p": 40000 + i,
             "id.resp_h": "10.66.2.10", "id.resp_p": 80, "proto": "tcp", "conn_state": "SF"}
            for i, t in enumerate((1797688800.0, 1797688900.0))]
    (zeek / "conn.log").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    whole = normalize(tmp_path)
    cut = normalize(tmp_path, until="2026-12-19T14:01:00.000000Z")
    count = lambda r: sum(len(v) for v in r.tables.values())  # noqa: E731
    assert count(whole) == 2 and count(cut) == 1


def test_a_refused_step_keeps_its_number(tmp_path):
    log = tmp_path / "a.jsonl"
    base = {"run_id": "r1", "ts": "2026-12-27T10:00:00Z", "event": "action", "mitre": [],
            "targets": ["10.66.2.13"], "invocations": []}
    log.write_text("\n".join(json.dumps({**base, "action": a, "allowed": ok}) for a, ok in
                             (("ping_sweep", True), ("port_scan", False), ("smb_enum", True))))
    assert [(s["n"], s["action"]) for s in run_steps(log, "r1")[1]] == [
        (1, "ping_sweep"), (3, "smb_enum")]
