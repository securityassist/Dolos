"""Detection rules and the evaluator, without a Kusto engine."""

import json
import uuid

import pytest
from pydantic import ValidationError

from pta.detections import load_rules, to_markdown
from pta.detections.evaluate import (
    Report,
    RuleResult,
    coverage,
    evaluate,
    executed_actions,
)
from pta.detections.rules import Rule
from pta.telemetry.kusto import KustoError

RULES = load_rules("detections")


def _rule(**over):
    base = {
        "key": "x", "id": str(uuid.uuid4()), "name": "x", "description": "x",
        "severity": "Low", "query": "ASimWebSessionLogs | take 1", "queryFrequency": "5m",
        "queryPeriod": "15m", "triggerOperator": "gt", "triggerThreshold": 0,
        "tactics": ["Discovery"], "relevantTechniques": ["T1046"], "kind": "Scheduled",
        "version": "1.0.0",
    }
    return Rule.model_validate({**base, **over})


# --- the shipped rules ---------------------------------------------------------------


def test_shipped_rules_load_and_cover_every_registry_technique():
    from pta.cage.actions import NO_NETWORK_TRACE, REGISTRY

    assert len(RULES) >= 7
    claimed = {t for r in RULES for t in r.relevantTechniques}
    # Actions that leave no network trace (passive listening, a plain TLS handshake) have no
    # rule by design; every other action's techniques must be claimed.
    executed = {t for name, spec in REGISTRY.items() if name not in NO_NETWORK_TRACE
                for t in spec.mitre}
    assert executed <= claimed, f"no rule claims {executed - claimed}"
    untraceable = {t for name in NO_NETWORK_TRACE for t in REGISTRY[name].mitre}
    assert untraceable == {"T1040", "T1590"}


def test_actions_without_a_network_trace_are_not_blind_spots():
    actions = [{"action": "passive_discovery", "mitre": ["T1040"]},
               {"action": "tls_cert_inspect", "mitre": ["T1590"]},
               {"action": "port_scan", "mitre": ["T1046"]}]
    verdicts = {c.technique: c.verdict for c in coverage(RULES, [], actions)}
    assert verdicts["T1040"] == verdicts["T1590"] == "no network trace"
    assert verdicts["T1046"] == "blind spot"


def test_shipped_rules_are_named_and_entity_mapped_for_sentinel():
    for r in RULES:
        assert r.name.startswith("Dolos - ")
        assert r.model_extra.get("entityMappings"), f"{r.key} has no entityMappings"
        assert "SrcIpAddr" in r.query


# --- validation ----------------------------------------------------------------------


@pytest.mark.parametrize("over", [
    {"relevantTechniques": ["Discovery"]},
    {"tactics": ["Recon"]},
    {"query": "SecurityEvent | take 1"},
    {"query": "ASimProcessEventLogs | take 1"},
    {"queryPeriod": "15 minutes"},
    {"severity": "Critical"},
])
def test_invalid_rules_are_rejected(over):
    with pytest.raises(ValidationError):
        _rule(**over)


def test_duplicate_ids_are_rejected(tmp_path):
    text = open("detections/tcp_port_scan.yaml").read()
    (tmp_path / "a.yaml").write_text(text)
    (tmp_path / "b.yaml").write_text(text)
    with pytest.raises(ValueError, match="share an id"):
        load_rules(tmp_path)


def test_trigger_operators():
    assert _rule(triggerOperator="gt", triggerThreshold=0).fires(1)
    assert not _rule(triggerOperator="gt", triggerThreshold=0).fires(0)
    assert _rule(triggerOperator="eq", triggerThreshold=2).fires(2)
    assert _rule(triggerOperator="lt", triggerThreshold=1).fires(0)


def test_a_parent_technique_does_not_cover_its_sub_techniques():
    broad = _rule(relevantTechniques=["T1595"])
    assert broad.covers("T1595") and not broad.covers("T1595.002")


# --- coverage and the audit window ---------------------------------------------------


def _result(key, fired):
    return RuleResult(key=key, name=key, severity="Low", techniques=[], fired=fired,
                      rows=int(fired))


def test_executed_technique_without_a_firing_rule_is_a_blind_spot():
    rules = [_rule(key="scan", relevantTechniques=["T1046"]),
             _rule(key="shares", relevantTechniques=["T1135"])]
    actions = [{"action": "port_scan", "mitre": ["T1046"]},
               {"action": "smb_list_shares", "mitre": ["T1135"]}]
    cov = coverage(rules, [_result("scan", True), _result("shares", False)], actions)
    report = Report(window=("a", "b"), rules=[_result("scan", True)], coverage=cov)
    assert report.blind_spots == ["T1135"]
    assert cov[1].rules_silent == ["shares"]
    assert "**not caught**" in to_markdown(report)


def test_only_allowed_actions_inside_the_telemetry_window_count(tmp_path):
    audit = tmp_path / "audit.jsonl"
    entries = [
        {"event": "run_start", "ts": "2026-12-16T19:03:00.000Z"},
        {"event": "action", "action": "port_scan", "allowed": True, "mitre": ["T1046"],
         "ts": "2026-12-16T19:03:10.000Z"},
        {"event": "action", "action": "port_scan", "allowed": False,
         "ts": "2026-12-16T19:03:11.000Z"},
        {"event": "action", "action": "ping_sweep", "allowed": True, "mitre": ["T1018"],
         "ts": "2026-12-16T18:00:00.000Z"},   # an earlier run, long before this telemetry
    ]
    audit.write_text("\n".join(json.dumps(e) for e in entries))
    window = ("2026-12-16T19:03:05.000000Z", "2026-12-16T19:03:30.000000Z")
    assert [a["action"] for a in executed_actions(audit, window)] == ["port_scan"]
    assert executed_actions(tmp_path / "missing.jsonl", window) == []


class FakeKusto:
    def __init__(self, answers):
        self.answers = answers   # substring of the query -> rows or an exception

    def query(self, kql):
        for needle, rows in self.answers.items():
            if needle in kql:
                if isinstance(rows, Exception):
                    raise rows
                return rows
        return []


def test_evaluate_reports_rows_errors_and_coverage(tmp_path):
    rules = [_rule(key="scan", query="ASimNetworkSessionLogs | where A"),
             _rule(key="broken", query="ASimWebSessionLogs | where B")]
    kusto = FakeKusto({
        "summarize First": [{"First": "2026-12-16T19:03:00Z", "Last": "2026-12-16T19:04:00Z"}],
        "where A": [{"SrcIpAddr": "10.66.2.100"}],
        "where B": KustoError("syntax error"),
    })
    audit = tmp_path / "audit.jsonl"
    audit.write_text(json.dumps({"event": "action", "action": "port_scan", "allowed": True,
                                 "mitre": ["T1046"], "ts": "2026-12-16T19:03:30Z"}))
    report = evaluate(kusto, rules, audit)
    scan, broken = report.rules
    assert scan.fired and scan.rows == 1 and scan.sample == [{"SrcIpAddr": "10.66.2.100"}]
    assert not broken.fired and "syntax error" in broken.error
    assert report.blind_spots == []
    assert json.loads(report.to_json())["coverage"][0]["detected"] is True


RULE_BY_KEY = {r.key: r for r in RULES}


# --- data sources: "no telemetry" is not a blind spot --------------------------------


def test_rules_declare_their_data_sources():
    for rule in RULES:
        assert rule.requiredDataConnectors, f"{rule.key} declares no data source"
    zeek_only = {("ASimNetworkSessionLogs", "Zeek"), ("ASimWebSessionLogs", "Zeek")}
    have = {r.key for r in RULES if r.has_telemetry(zeek_only)}
    assert have == {"tcp_port_scan", "host_discovery_sweep", "web_sensitive_file_probe",
                    "web_content_discovery", "ai_agent_recon_burst", "ldap_anonymous_rootdse",
                    "udp_port_scan", "snmp_default_community", "smtp_address_probing",
                    "nfs_export_enumeration", "wordpress_enumeration",
                    "password_policy_discovery", "domain_trust_enum", "rpc_endpoint_enum",
                    "adcs_endpoint_discovery"}
    # The SRV rule needs Zeek's DNS log; it has no data until that table gets rows.
    assert not RULE_BY_KEY["ad_srv_record_enumeration"].has_telemetry(zeek_only)
    assert RULE_BY_KEY["ad_srv_record_enumeration"].has_telemetry(
        zeek_only | {("ASimDnsActivityLogs", "Zeek")})


def test_a_technique_whose_rules_got_no_data_is_not_a_blind_spot():
    rules = [_rule(key="scan", relevantTechniques=["T1046"]),
             _rule(key="shares", relevantTechniques=["T1135"]),
             _rule(key="ssh", relevantTechniques=["T1595.002"])]
    results = [_result("scan", True),
               RuleResult(key="shares", name="shares", severity="Low", techniques=[],
                          fired=False, rows=0, telemetry=False),
               _result("ssh", False)]
    actions = [{"action": "port_scan", "mitre": ["T1046"]},
               {"action": "smb_list_shares", "mitre": ["T1135"]},
               {"action": "nse_safe", "mitre": ["T1595.002"]}]
    report = Report(window=None, rules=results, coverage=coverage(rules, results, actions))
    assert [c.verdict for c in report.coverage] == ["detected", "no telemetry", "blind spot"]
    assert report.blind_spots == ["T1595.002"] and report.no_telemetry == ["T1135"]
    md = to_markdown(report)
    assert "no telemetry from its source" in md and "*No telemetry*" in md


def test_evaluate_checks_which_sources_delivered(tmp_path):
    rule = _rule(key="shares", query="ASimAuthenticationEventLogs | where S",
                 requiredDataConnectors=[{"connectorId": "Samba",
                                          "dataTypes": ["ASimAuthenticationEventLogs"]}])
    kusto = FakeKusto({"summarize Rows": [
        {"Table": "ASimNetworkSessionLogs", "EventProduct": "Zeek", "Rows": 40}]})
    assert evaluate(kusto, [rule], tmp_path / "none.jsonl").rules[0].telemetry is False
    with pytest.raises(ValidationError):
        _rule(requiredDataConnectors=[{"connectorId": "X", "dataTypes": ["Syslog"]}])


def test_shipped_rules_read_asim_through_sentinels_parsers():
    """In a real workspace the parsers union every source of a schema; a table holds only what
    Dolos ingested into it. A rule that reads a table directly would see nothing there."""
    for rule in load_rules():
        assert rule.portable, f"{rule.key} reads an ASim table directly; use _Im_..."
        assert "EventProduct ==" not in rule.query or rule.key == "smb_null_session", rule.key


def test_without_telemetry_only_this_runs_actions_count(tmp_path):
    """No window: the coverage table must not list what an earlier run did."""
    audit = tmp_path / "audit.jsonl"
    entries = [
        {"event": "action", "action": "nse_safe", "allowed": True, "mitre": ["T1595.002"],
         "run_id": "old", "ts": "2026-12-16T18:00:00.000Z"},
        {"event": "action", "action": "port_scan", "allowed": True, "mitre": ["T1046"],
         "run_id": "new", "ts": "2026-12-16T19:03:10.000Z"},
    ]
    audit.write_text("\n".join(json.dumps(e) for e in entries))
    assert [a["action"] for a in executed_actions(audit, None, "new")] == ["port_scan"]


def test_a_silent_sensor_is_said_plainly_not_hidden_in_every_rule():
    rules = [_result("scan", False)]
    rules[0].telemetry = False
    md = to_markdown(Report(window=None, rules=rules, coverage=[]))
    assert "Dolos's own sensor recorded nothing" in md and "docker compose logs zeek" in md
    md = to_markdown(Report(window=("a", "b"), rules=rules, coverage=[]))
    assert "recorded nothing" not in md


# --- visibility apart from detection: the negative list ------------------------------


def test_each_gap_says_why_and_what_closes_it():
    from pta.detections.evaluate import add_gaps
    from pta.detections.visibility import StepVisibility

    actions = [{"action": "port_scan", "mitre": ["T1046"]},
               {"action": "smb_list_shares", "mitre": ["T1135"]},
               {"action": "snmp_query", "mitre": ["T1602.001"]},
               {"action": "x_unclaimed", "mitre": ["T1999"]}]
    results = [RuleResult(key=r.key, name=r.name, severity=r.severity,
                          techniques=r.relevantTechniques, fired=False, rows=0)
               for r in RULES]
    cov = coverage(RULES, results, actions)
    steps = [StepVisibility(1, "port_scan", ["T1046"], ["10.66.2.10"], ["Zeek conn"]),
             StepVisibility(2, "smb_list_shares", ["T1135"], ["10.66.2.12"], []),
             StepVisibility(3, "x_unclaimed", ["T1999"], ["10.66.2.12"], ["Zeek conn"])]
    add_gaps(cov, RULES, steps)
    by = {c.technique: c for c in cov}
    assert by["T1046"].gap == "rule did not fire" and "tcp_port_scan" in by["T1046"].todo
    assert by["T1135"].gap == "not visible" and "Samba" in by["T1135"].todo
    assert by["T1999"].gap == "no rule" and "Zeek conn" in by["T1999"].todo
    assert by["T1602.001"].visible is None    # no step measured: visibility unknown
    assert "place a canary" in by["T1135"].todo and "decoy" in by["T1135"].todo


def test_default_set_runs_on_an_endpoint_heavy_sentinel_and_the_rest_is_the_sensor_set():
    from pta.detections.sources import DECEPTION, SENSOR_SOURCE, SENTINEL_SOURCE, sentinel_source

    sensor = {r.key for r in RULES if r.sensor}
    default = {r.key for r in RULES if not r.sensor}
    assert len(RULES) == 22 and len(sensor) == 12
    assert default == set(SENTINEL_SOURCE)          # every default rule names its source
    assert {r.key for r in load_rules("detections", sensor=False)} == default
    for r in RULES:
        assert sentinel_source(r.key, r.sensor) == (SENSOR_SOURCE if r.sensor
                                                   else SENTINEL_SOURCE[r.key])
        if r.sensor:   # where no sensor exists, there is decoy advice instead
            assert all(t in DECEPTION for t in r.relevantTechniques), r.key
    md = to_markdown(Report(window=("a", "b"), rules=[
        RuleResult(key=r.key, name=r.name, severity=r.severity, techniques=r.relevantTechniques,
                   fired=False, rows=0, sensor=r.sensor,
                   sentinel=sentinel_source(r.key, r.sensor)) for r in RULES], coverage=[]))
    assert "| In Sentinel |" in md and "*sensor set*" in md and "DC events 4768/4771" in md


def test_the_report_opens_with_the_work_list_then_the_gaps():
    from pta.detections.evaluate import Report, RunTrace, add_gaps, to_markdown
    from pta.detections.visibility import StepVisibility

    path = {"id": "smb-relay", "title": "Passing on a logon", "hosts": ["10.66.2.12"],
            "evidence": ["10.66.2.12 does not require SMB signing"],
            "steps": [{"what": "x", "technique": "T1557.001"}], "assumptions": [],
            "close": "Require SMB signing.", "detect": "4624", "impact": "high",
            "references": {"mitre": ["M1037 Filter Network Traffic"], "cis": ["CIS Controls 4.1"],
                           "microsoft": []},
            "actions": [{"host": "10.66.2.12", "do": "require SMB signing"}]}
    actions = [{"action": "port_scan", "mitre": ["T1046"]}]
    results = [RuleResult(key=r.key, name=r.name, severity=r.severity,
                          techniques=r.relevantTechniques, fired=False, rows=0)
               for r in RULES]
    cov = coverage(RULES, results, actions)
    add_gaps(cov, RULES, [StepVisibility(1, "port_scan", ["T1046"], ["10.66.2.10"], [])])
    report = Report(window=("a", "b"), rules=results, coverage=cov,
                    run=RunTrace("r", {"kind": "llm", "model": "m"}, [], [], paths=[path]))
    md = to_markdown(report)
    order = [md.index(h) for h in ("## Summary", "# Part 1", "## Close these routes",
                                   "# Part 2", "## What your SOC should have seen",
                                   "# Appendix", "## A. The Dolos rule pack", "### Rules",
                                   "## B. Evidence per route", "## Who drove the run")]
    assert "Where your detection falls short" not in md
    assert order == sorted(order)
    assert ("**References:** ATT&CK mitigations M1037 Filter Network Traffic. "
            "CIS Controls v8.1 safeguards 4.1.") in md
    assert "1. **HIGH: Passing on a logon**" in md and "10.66.2.12: require SMB signing" in md
    assert "| T1046 | not visible |" in md
    assert ("| Scanned for open ports and services (T1046) | **not seen** | "
            "not checked yet |") in md
