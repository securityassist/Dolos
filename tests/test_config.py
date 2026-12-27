import pytest
from pydantic import ValidationError

from pta.cage.scope import ScopeError
from pta.config import RunConfig, load_config


def test_example_config_loads():
    cfg = load_config("config/scope.example.yaml")
    assert cfg.scope == ["10.66.2.8/29"]


def test_lab_scope_covers_targets_but_not_the_docker_host():
    scope = load_config("config/lab.yaml").build_scope()
    for target in ("10.66.2.10", "10.66.2.11", "10.66.2.12"):
        scope.check(target)
    # 10.66.2.1 is the lab bridge gateway, i.e. the machine running Docker.
    for outside in ("10.66.2.1", "10.66.2.100", "10.66.2.0/24"):
        with pytest.raises(ScopeError):
            scope.check(outside)


@pytest.mark.parametrize(
    "extra",
    [
        {"allowed_tools": ["msfconsole"]},
        {"nmap_flags": "--script=vuln"},
        {"actions": {"shell": {}}},
    ],
)
def test_config_cannot_widen_capabilities(extra):
    with pytest.raises(ValidationError):
        RunConfig.model_validate({"scope": ["10.66.2.0/24"], **extra})


@pytest.mark.parametrize("scope", [["0.0.0.0/0"], ["10.0.0.0/8"], ["8.8.8.0/24"], []])
def test_config_rejects_bad_scope(scope):
    with pytest.raises(ValidationError):
        RunConfig.model_validate({"scope": scope})


def test_the_planned_sentinel_sink_is_refused():
    # Not built yet: accepting it would suggest telemetry goes to Sentinel.
    with pytest.raises(ValidationError, match="planned, not built"):
        RunConfig(scope=["10.66.2.0/24"], environment="lab", sink="sentinel")
    for sink in ("sensor", "none", "kusto"):
        assert RunConfig(scope=["10.66.2.0/24"], environment="lab", sink=sink).sink == sink


_PROD = {
    "scope": ["10.66.2.0/24"],
    "authorization": {"by": "Jane", "date": "2026-01-01", "reference": "ENG-1",
                      "valid_until": "2026-02-01"},
    "window": {"days": ["mon"], "start": "19:00", "end": "07:00"},
}
_BREACH = {"bind": "svc-recon@dolos.lab", "password_file": "config/recon.pw",
           "domain": "dolos.lab", "ca_file": "config/dc-ca.pem",
           "domain_controllers": [{"host": "dc.dolos.lab", "ip": "10.66.2.13"}]}


def test_assumed_breach_needs_an_acknowledgement_in_production():
    with pytest.raises(ValidationError, match="acknowledged"):
        RunConfig.model_validate({**_PROD, "assumed_breach": _BREACH})
    # With the engagement's acknowledgement it loads.
    cfg = RunConfig.model_validate({**_PROD, "assumed_breach": {**_BREACH, "acknowledged": True}})
    assert cfg.assumed_breach.bind == "svc-recon@dolos.lab"


def test_build_credential_is_none_by_default_and_set_in_the_mode():
    assert RunConfig(scope=["10.66.2.0/24"], environment="lab").build_credential() is None
    cfg = RunConfig.model_validate({"scope": ["10.66.2.0/24"], "environment": "lab",
                                    "assumed_breach": _BREACH})
    cred = cfg.build_credential()
    assert cred.bind_dn == "svc-recon@dolos.lab"
    assert cred.password_file == "config/recon.pw"


def test_lab_assumed_breach_needs_no_acknowledgement():
    cfg = RunConfig.model_validate({"scope": ["10.66.2.0/24"], "environment": "lab",
                                    "assumed_breach": _BREACH})
    assert cfg.assumed_breach.acknowledged is False   # not required in the lab


@pytest.mark.parametrize("missing", ["domain", "domain_controllers", "ca_file"])
def test_assumed_breach_needs_its_servers_and_their_ca(missing):
    block = {k: v for k, v in _BREACH.items() if k != missing}
    with pytest.raises(ValidationError, match=missing):
        RunConfig.model_validate({"scope": ["10.66.2.0/24"], "environment": "lab",
                                  "assumed_breach": block})


@pytest.mark.parametrize("dc", [{"host": "dc.dolos.lab", "ip": "10.66.3.13"},    # out of scope
                                {"host": "dc.dolos.lab", "ip": "10.66.2.20"},    # excluded
                                {"host": "10.66.2.13", "ip": "10.66.2.13"}])     # no name
def test_a_domain_controller_must_be_a_name_inside_the_scope(dc):
    with pytest.raises(ValidationError, match="scope|exclu|qualified"):
        RunConfig.model_validate({"scope": ["10.66.2.0/24"], "exclude": ["10.66.2.20"],
                                  "environment": "lab",
                                  "assumed_breach": {**_BREACH, "domain_controllers": [dc]}})
