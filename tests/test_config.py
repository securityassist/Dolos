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
    for sink in ("kusto", "none"):
        assert RunConfig(scope=["10.66.2.0/24"], environment="lab", sink=sink).sink == sink
