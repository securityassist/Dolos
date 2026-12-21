"""The Sigma versions of the detections: well-formed, tied to their Sentinel rule, and they fire
on the same lab data the Sentinel rules are tested on (and not on a quiet subset of it)."""

from pathlib import Path
from uuid import UUID

import pytest
import sigma_eval

from pta.detections import load_rules

SIGMA = sorted(Path("detections/sigma").rglob("*.yml"))
RULES = {r.key: r for r in load_rules()}
ATTACKER = "10.66.2.100"


def test_there_is_a_sigma_version_for_each_portable_rule():
    assert {p.stem for p in SIGMA} == {
        "tcp_port_scan", "host_discovery_sweep", "kerberos_user_enumeration",
        "web_sensitive_file_probe", "web_content_discovery", "ad_srv_record_enumeration",
        "ldap_anonymous_rootdse", "udp_port_scan", "snmp_default_community", "dns_zone_transfer",
        "nfs_export_enumeration", "wordpress_enumeration", "password_policy_discovery",
        "domain_trust_enum", "rpc_endpoint_enum", "reverse_dns_sweep", "adcs_endpoint_discovery"}


@pytest.mark.parametrize("path", SIGMA, ids=lambda p: p.stem)
def test_sigma_rule_is_well_formed_and_derived_from_its_sentinel_rule(path):
    docs = sigma_eval.load(path)
    alerting = docs[-1]                        # the correlation, or the only rule
    sentinel = RULES[path.stem]
    assert alerting["title"] == sentinel.name
    assert alerting["related"] == [{"id": str(sentinel.id), "type": "derived"}]
    tags = {t for t in alerting["tags"] if t.startswith("attack.t")}
    assert tags == {f"attack.{t.lower()}" for t in sentinel.relevantTechniques}
    assert alerting["level"] == sentinel.severity.lower()
    ids = [UUID(d["id"]) for d in docs]
    assert len(set(ids)) == len(ids) and sentinel.id not in ids
    for d in docs:
        assert d["status"] == "experimental" and d["author"] == "Security Assist"
        if "correlation" in d:
            c = d["correlation"]
            names = {b.get("name") for b in docs if "detection" in b}
            assert set(c["rules"]) <= names and c["type"] in {"value_count", "event_count"}
        else:
            assert "condition" in d["detection"] and d["logsource"]


# Same verdicts as the Sentinel rules on these fixtures (tests/test_detections_kusto.py): the
# smoke run got two 4xx answers, below web_content_discovery's threshold of five paths.
QUIET_ON_FIXTURES = {"web_content_discovery"}


@pytest.mark.parametrize("path", [p for p in SIGMA if p.stem not in QUIET_ON_FIXTURES],
                         ids=lambda p: p.stem)
def test_sigma_rule_fires_on_the_lab_run(path):
    results = sigma_eval.fire(sigma_eval.load(path))
    assert results, f"{path.stem} does not fire on the lab fixtures"
    # every result is about the attacker
    for r in results:
        src = r["group"][0] if "group" in r else (r.get("id.orig_h") or r.get("c-ip"))
        assert src == ATTACKER


def test_content_discovery_is_quiet_on_the_smoke_run_and_fires_on_a_burst(monkeypatch):
    docs = sigma_eval.load("detections/sigma/sensor/web_content_discovery.yml")
    assert sigma_eval.fire(docs) == []
    burst = [{"ts": 100.0 + i, "c-ip": ATTACKER, "cs-uri-stem": f"/dir{i}", "sc-status": 404}
             for i in range(6)] + [
            {"ts": 120.0, "c-ip": ATTACKER, "cs-uri-stem": "/oops", "sc-status": 502}]
    monkeypatch.setattr(sigma_eval, "events_for", lambda rule: burst)
    assert sigma_eval.fire(docs) == [{"group": (ATTACKER,), "count": 6}]


def test_correlations_stay_quiet_below_their_threshold(monkeypatch):
    """A handful of events is not a scan: keep only the first two matching events."""
    for path in SIGMA:
        docs = sigma_eval.load(path)
        if not any("correlation" in d for d in docs):
            continue
        base = next(d for d in docs if "detection" in d)
        few = [e for e in sigma_eval.events_for(base)
               if sigma_eval.matches(e, base["detection"])][:2]
        monkeypatch.setattr(sigma_eval, "events_for", lambda rule, few=few: few)
        assert sigma_eval.fire(docs) == [], path.stem
        monkeypatch.undo()


def test_the_evaluator_handles_modifiers_and_null():
    det = {"sel": {"path|endswith": [".env", ".git"], "code|gte": 400},
           "f": {"code|gte": 500}, "condition": "sel and not f"}
    assert sigma_eval.matches({"path": "/A/.ENV", "code": 404}, det)
    assert not sigma_eval.matches({"path": "/a/.env", "code": 503}, det)
    assert not sigma_eval.matches({"path": "/index", "code": 404}, det)
    assert sigma_eval.matches({}, {"s": {"x": None}, "condition": "s"})
    with pytest.raises(ValueError):
        sigma_eval.matches({}, {"s": {}, "condition": "s or __import__"})


# --- the official converter (pySigma) --------------------------------------------------------


def _collection(path):
    from sigma.collection import SigmaCollection

    return SigmaCollection.from_yaml(path.read_text())


@pytest.mark.parametrize("path", SIGMA, ids=lambda p: p.stem)
def test_pysigma_parses_and_converts_every_rule_to_splunk(path):
    pytest.importorskip("sigma.backends.splunk")
    from sigma.backends.splunk import SplunkBackend

    (query,) = SplunkBackend().convert(_collection(path))
    docs = sigma_eval.load(path)
    corr = next((d["correlation"] for d in docs if "correlation" in d), None)
    if corr:   # the count survives the conversion
        if corr["type"] == "value_count":
            field = corr["condition"]["field"]
            assert f"dc({field})" in query or f'dc("{field}")' in query
        assert f"{corr['type']} >= {corr['condition']['gte']}" in query
        assert f"bin _time span={corr['timespan']}" in query


def test_kusto_backend_converts_single_event_rules_but_not_correlations():
    """Why Sentinel users get the KQL rules in detections/ and not a Sigma conversion: the
    Kusto backend has no correlation support (as of pySigma-backend-kusto 0.4)."""
    pytest.importorskip("sigma.backends.kusto")
    from sigma.backends.kusto import KustoBackend
    from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

    for path in SIGMA:
        if any("correlation" in d for d in sigma_eval.load(path)):
            with pytest.raises(SigmaFeatureNotSupportedByBackendError):
                KustoBackend().convert(_collection(path))
        else:
            (query,) = KustoBackend().convert(_collection(path))
            assert query
