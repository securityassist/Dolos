"""The dashboard's run view: what sits where, what ran when, and what to do, from one run."""
from __future__ import annotations

from pta.detections import runview
from pta.detections.evaluate import Report, RunTrace, TechniqueCoverage, to_markdown
from pta.detections.visibility import StepVisibility


def _step(n, action, target, ts, took, mitre, allowed=True, rc=(0,), **kw):
    return {"n": n, "action": action, "target": target, "by": "model", "reasoning": f"why {n}",
            "allowed": allowed, "reason": kw.get("reason", ""), "ts": ts, "took_s": took,
            "argv": [f"nmap {target}"] if allowed else [], "rc": list(rc) if allowed else [],
            "mitre": mitre, "learned": kw.get("learned", f"learned {n}")}


def _run(**kw):
    steps = [
        _step(1, "ping_sweep", "10.0.0.0/24", "2026-12-23T10:05:00.000Z", 300.0, ["T1018"],
              rc=(-1,), learned="timed out"),
        _step(2, "port_scan", "10.0.0.5", "2026-12-23T10:07:00.000Z", 20.0, ["T1046"]),
        _step(3, "udp_scan", "10.0.0.0/24", "2026-12-23T10:08:00.000Z", 0, [], allowed=False,
              reason="invalid parameters", learned="REFUSED by the guard invalid target"),
        _step(4, "passive_discovery", "10.0.0.0/24", "2026-12-23T10:09:00.000Z", 0.2, ["T1040"]),
    ]
    findings = [
        {"ip": "10.0.0.5", "vendor": "BSH HausgerÃ¤te GmbH", "ports": [22, 445, 554],
         "services": {"22": "ssh OpenSSH 9.0"}},
        {"ip": "10.0.0.9", "vendor": "Espressif Inc.", "ports": []},
        {"ip": "10.0.0.7", "vendor": "HP", "ports": [9100], "skipped": True},
        {"ip": "10.0.0.8", "vendor": "Athom B.V.", "ports": [80]},
        {"ip": "10.0.0.10", "vendor": "Amazon Technologies Inc.", "ports": []},
    ]
    network = {"segments": [{"network": "10.0.0.0/24", "hops": 0, "roles": {}, "filtered": 0,
                             "hosts": [f["ip"] for f in findings]}]}
    base = dict(run_id="r1", planner={"kind": "llm", "model": "m"}, steps=steps, events=[],
                network=network, scope=["10.0.0.0/24"], exclude=["10.0.0.2/32"],
                started="2026-12-23T10:00:00Z", ended="2026-12-23T11:00:00Z",
                stopped="time limit (3600s)", findings=findings, source=["10.0.0.2"])
    return RunTrace(**{**base, **kw})


VIS = [StepVisibility(1, "ping_sweep", ["T1018"], ["10.0.0.0/24"], ["Zeek conn"], rows=40,
                      first_s=0.3),
       StepVisibility(2, "port_scan", ["T1046"], ["10.0.0.5"], [], rows=0),
       StepVisibility(3, "passive_discovery", ["T1040"], ["10.0.0.0/24"], sends_nothing=True)]


def test_a_host_is_grouped_by_its_ports_first_then_its_maker():
    assert runview.classify({"ports": [9100]}) == ("Printers", "printer")
    assert runview.classify({"ports": [53, 80]})[0] == "Network"
    assert runview.classify({"ports": [88, 389, 445]}) == ("Servers", "domain controller")
    assert runview.classify({"ports": [53, 88, 389, 445]}) == ("Servers", "domain controller")
    assert runview.classify({"ports": [445]})[0] == "Storage"
    assert runview.classify({"ports": [554]}) == ("Cameras", "IP camera")
    assert runview.classify({"ports": [], "vendor": "Athom B.V."})[1] == "smart-home hub (Homey)"
    assert runview.classify({"ports": []}) == ("Unknown", "unknown")


def test_steps_join_the_sensor_in_order_and_skip_refused_ones():
    steps = runview.steps(_run(), VIS)
    assert [s["status"] for s in steps] == ["timeout", "not logged", "refused", "no trace"]
    assert steps[0]["start"] == "2026-12-23T10:00:00.000Z"   # end minus what the tool took
    assert steps[0]["seen_by"] == ["Zeek conn"] and steps[0]["first_s"] == 0.3
    assert steps[1]["think_s"] == 100.0   # quiet between step 1's end and step 2's start
    assert steps[2]["argv"] == [] and steps[2]["seen_by"] == []
    assert steps[0]["tactic"] == "TA0007" and steps[2]["tactic"] == ""


def test_where_the_time_went_adds_up_to_the_run():
    run = _run()
    split = runview.time_split(run, runview.steps(run, VIS))
    assert split["run_s"] == 3600.0 and split["timeout_s"] == 300.0
    assert split["tools_s"] == 20.2
    assert split["tools_s"] + split["timeout_s"] + split["idle_s"] == split["run_s"]


def _covered(technique, action, **kw):
    return TechniqueCoverage(technique, [action], [], [], tested=False, **kw)


def test_the_soc_table_says_where_it_went_wrong_and_puts_missed_first():
    run = _run()
    run.steps = [{**run.steps[0], "mitre": ["T1018", "T1046", "T1590"]}]
    cov = [_covered("T1018", "ping_sweep", visible=True, seen_by=["Zeek conn"]),
           _covered("T1046", "port_scan", visible=False),
           _covered("T1590", "tls_cert_inspect", visible=True, no_trace=True)]
    report = Report(window=("a", "b"), rules=[], coverage=cov, run=run, steps=VIS)
    before = runview.soc_rows(report)
    assert {r["id"]: (r["network"], r["siem"]) for r in before} == {
        "T1018": ("seen", "unchecked"), "T1046": ("not seen", "unchecked"),
        "T1590": ("silent", "silent")}
    assert all("your SIEM" in r["todo"] for r in before if r["siem"] == "unchecked")

    report.soc = {"missed": ["T1046"], "techniques": [
        {"technique": "T1018", "verdict": "detected", "alerts": ["Sweep rule"]},
        {"technique": "T1046", "verdict": "missed", "todo": "import tcp_port_scan"}]}
    after = runview.soc_rows(report)
    assert [(r["id"], r["siem"]) for r in after] == [
        ("T1046", "missed"), ("T1018", "seen"), ("T1590", "silent")]
    assert after[0]["todo"] == "Import tcp_port_scan" and after[1]["alerts"] == ["Sweep rule"]
    md = to_markdown(report)
    assert "Scanned for open ports and services (T1046) | **not seen** | **missed** |" in md


def test_every_technique_dolos_can_run_is_said_in_plain_words():
    assert set(runview.DID) == set(runview.TECHNIQUES)


def test_a_run_without_sensor_logs_does_not_call_anything_unseen():
    report = Report(window=None, rules=[], coverage=[_covered("T1018", "ping_sweep")],
                    run=_run(), steps=[])
    assert runview.soc_rows(report)[0]["network"] == "not measured"
    assert "recorded nothing during the run" in to_markdown(report)


def test_the_fix_list_puts_the_serious_ones_first_and_names_the_fragile_device():
    run = _run()
    steps = runview.steps(run, VIS)
    host_list = runview.hosts(run, steps)
    levels = [f["level"] for f in runview.fixes(host_list, run.network["segments"])]
    assert levels == sorted(levels, key=["critical", "serious", "warning", "note"].index)
    titles = " ".join(f["title"] for f in runview.fixes(host_list, run.network["segments"]))
    assert "remote login on 10.0.0.5" in titles and "10.0.0.7" in titles
    # Three smart devices in one flat segment: separate them.
    assert "Separate the 3 smart devices" in titles


def test_port_49152_is_upnp_on_a_device_and_rpc_on_windows():
    def titles(ports):
        host = {"ip": "10.0.0.9", "kind": "unknown", "group": "Unknown", "ports": ports,
                "udp_ports": [], "vulns": [], "skipped": False}
        return " ".join(f["title"] for f in runview.fixes([host], []))

    assert "UPnP" in titles([80, 49152]) and "UPnP" in titles([135, 5000])
    assert "UPnP" not in titles([88, 135, 389, 445, 49152])
    assert runview.port_class(49152, [135, 49152]) == "other"


def test_a_maker_name_mangled_by_nmap_is_shown_whole():
    run = _run()
    host = runview.hosts(run, runview.steps(run, VIS))[0]
    assert host["vendor"] == "BSH Hausgeräte GmbH"
    assert host["steps"] == [2]   # refused steps do not count as a visit


def test_the_view_and_the_hunt_table_come_with_the_report():
    run = _run()
    cov = [TechniqueCoverage("T1018", ["ping_sweep"], ["sweep"], [], seen_by=["Zeek conn"])]
    report = Report(window=("2026-12-23T10:00:00Z", "2026-12-23T11:00:00Z"), rules=[],
                    coverage=cov, run=run, steps=VIS)
    view = runview.build(report, set())
    assert view["time"]["run_s"] == 3600.0 and len(view["steps"]) == 4
    t1018 = next(t for t in view["techniques"] if t["id"] == "T1018")
    assert t1018["seen_by"] == ["Zeek conn"] and t1018["steps"] == [1]
    assert next(t for t in view["techniques"] if t["id"] == "T1135")["steps"] == []
    assert [r["id"] for r in view["soc_rows"]] == ["T1018"]
    md = to_markdown(report)
    assert "## Find each step in your SIEM" in md
    assert "| 1 | 10:00:00 | 300 s | T1018 | `nmap 10.0.0.0/24` |" in md
    assert "| 3 | 10:08:00 | 0 s | - | `none: invalid parameters` |" in md


def test_a_run_without_a_trace_has_no_view():
    assert runview.build(Report(window=None, rules=[], coverage=[]), set()) is None
