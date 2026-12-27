"""The report says who drove the run, and shows an LLM agent's trace."""

import json

from test_llm_planner import DONE, SCAN_ALL, SCANS, SWEEP, FakeModel, run, step

from pta.detections.evaluate import Report, run_trace, to_markdown
from pta.planner.llm import LlmError


def report_for(tmp_path):
    trace = run_trace(tmp_path / "audit.jsonl", None)
    return trace, to_markdown(Report(window=None, rules=[], coverage=[], run=trace))


def test_an_agent_run_shows_every_step_with_the_models_reasoning(tmp_path):
    model = FakeModel(SWEEP, DONE, SCAN_ALL,
                      step("smb_list_shares", "SMB is open", target="10.66.2.12"),
                      step("http_probe", "outside", target="8.8.8.8", paths=["/"]))
    run(tmp_path, model)
    trace, md = report_for(tmp_path)
    assert trace.label == "local LLM agent (fake-model): it chose every step"
    assert [st["by"] for st in trace.steps] == ["model"] * 4
    assert "| 1 | ping_sweep | 10.66.2.8/29 | model | - | - | find the live hosts | - | " \
        "hosts up 10.66.2.10, 10.66.2.11, 10.66.2.12 | allowed |" in md
    assert "| 4 | http_probe | 8.8.8.8 | model | - | - | outside | - | " in md
    assert "**refused**: scope" in md
    assert "## Agent assessment" not in md   # the model writes no free text any more
    assert "said it was done while objectives were open" in md   # its turns, not only steps


def test_an_older_runs_free_text_assessment_still_shows_labelled(tmp_path):
    run(tmp_path, FakeModel(SWEEP, SCAN_ALL))
    audit = tmp_path / "audit.jsonl"
    records = [json.loads(line) for line in audit.read_text().splitlines()]
    run_id = records[-1]["run_id"]
    end = records.pop()
    records += [{"event": "agent_assessment", "run_id": run_id, "model": "old",
                 "text": "Web on .10 and SMB on .12 are the way in."}, end]
    audit.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    _, md = report_for(tmp_path)
    assert "## Agent assessment (older run)" in md and "Web on .10 and SMB on .12" in md


def test_a_fallback_is_named_with_the_step_and_the_reason(tmp_path):
    run(tmp_path, FakeModel(SWEEP, SCANS[0], LlmError("model crashed")))
    trace, md = report_for(tmp_path)
    assert trace.label == ("local LLM agent (fake-model) chose steps 1 to 2; then the "
                           "scripted planner (no AI) took over. Reason: model crashed")
    by = [st["by"] for st in trace.steps]
    assert by[:2] == ["model", "model"] and set(by[2:]) == {"scripted"}
    trace_md = md.split("## Agent trace", 1)[1]
    third = next(line for line in trace_md.splitlines() if line.startswith("| 3 |"))
    assert ("| port_scan |" in third or "| udp_scan |" in third) and "| scripted (no AI) |" in third
    assert "handed over to the scripted planner" in md


def test_a_scripted_run_is_labelled_no_ai_without_an_agent_trace(tmp_path):
    from test_planner import run as scripted_run
    _, _, _, audit = scripted_run(tmp_path)
    trace = run_trace(audit, None)
    md = to_markdown(Report(window=None, rules=[], coverage=[], run=trace))
    assert trace.label == "scripted planner (no AI)"
    assert "Planner: scripted planner (no AI)" in md and "## Agent trace" not in md
    data = json.loads(Report(window=None, rules=[], coverage=[], run=trace).to_json())
    assert data["run"]["label"] == "scripted planner (no AI)"


def test_the_trace_is_from_the_run_inside_the_window(tmp_path):
    run(tmp_path, FakeModel(SWEEP))
    records = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    start = next(r for r in records if r["event"] == "run_start")["ts"]
    assert run_trace(tmp_path / "audit.jsonl", ("2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z")) \
        is None                                     # the run started after that window
    assert run_trace(tmp_path / "audit.jsonl", (start, start)) is not None


def test_each_step_says_its_goal_what_it_builds_on_and_what_it_learned(tmp_path):
    sweep = {**SWEEP, "objective": 1, "expect": "the live hosts"}
    # step 2 builds on step 1; 7 never ran and 0 is not a step: both are dropped
    scan = {**SCAN_ALL, "objective": 2, "based_on": [1, 7, 0], "expect": "open ports"}
    bad = {**step("smb_list_shares", "shares", target="10.66.2.12"), "objective": 9}
    model = FakeModel(sweep, scan, bad)
    run(tmp_path, model)
    trace, md = report_for(tmp_path)
    by_n = {st["n"]: st for st in trace.steps}
    assert by_n[1]["goal"] == 1 and by_n[1]["expect"] == "the live hosts"
    assert by_n[2]["goal"] == 2 and by_n[2]["based_on"] == [1]
    assert by_n[3]["goal"] is None                      # 9 is not an objective
    assert "hosts up 10.66.2.10" in by_n[1]["learned"]  # read from the output, not the model
    assert "| 2 | port_scan |" in md and "| 2 | 1 | scan them all at once | open ports |" in md
    # the model is offered only steps that ran, as numbers it can build on
    schemas = [q["schema"] for q in model.step_questions()]
    third = schemas[2]["anyOf"][0]["properties"]["based_on"]["items"]["enum"]
    assert third == [1, 2] and "based_on" not in schemas[0]["anyOf"][0]["properties"]


def test_the_report_lists_hosts_and_services_from_the_run(tmp_path):
    records = [
        {"event": "run_start", "run_id": "h1", "mode": "scenario", "scope": ["10.0.0.0/24"],
         "exclude": ["10.0.0.1/32"], "ts": "2026-12-22T10:00:00.000Z"},
        {"event": "run_end", "run_id": "h1", "ts": "2026-12-22T11:00:00.000Z",
         "stopped": "time limit (3600s)", "findings": [
             {"ip": "10.0.0.7", "ports": [88, 554], "vendor": "Cam Inc",
              "services": {"88": "http lighttpd", "554": "rtsp?"}},
             {"ip": "10.0.0.8", "ports": [80, 515, 9100], "skipped": True},
             {"ip": "10.0.0.9", "ports": []}]},
    ]
    audit = tmp_path / "audit.jsonl"
    audit.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    report = Report(window=None, rules=[], coverage=[], run=run_trace(audit, None))
    md = to_markdown(report)
    assert "- **Scope:** 10.0.0.0/24, excluding 10.0.0.1" in md
    assert "ended by: time limit (3600s)" in md
    assert "- **Found:** 3 live hosts, 2 with open ports" in md
    assert md.index("| 10.0.0.8 |") < md.index("| 10.0.0.7 |")   # most open ports first
    assert "| 10.0.0.7 | Cam Inc | 88 http lighttpd; 554 rtsp? | - |" in md
    assert "fragile device" in md and "No open ports found on: 10.0.0.9." in md
    assert "Your SOC:** not checked yet" in md and "./dolos compare export.csv" in md
    again = Report.from_json(report.to_json())
    assert to_markdown(again) == md
