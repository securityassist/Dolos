"""Exclusions: addresses inside the scope that Dolos must never touch, even by mistake."""

import pytest
from pydantic import ValidationError

from pta.cage import AuditLog, CageExecutor, Scope
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult
from pta.cage.scope import ScopeError
from pta.config import RunConfig


@pytest.fixture
def scope():
    return Scope(["10.66.2.0/24"], exclude=["10.66.2.1", "10.66.2.64/28"])


def test_excluded_hosts_are_refused(scope):
    scope.check_host("10.66.2.10")
    for ip in ["10.66.2.1", "10.66.2.64", "10.66.2.79"]:
        with pytest.raises(ScopeError, match="excluded"):
            scope.check_host(ip)


def test_a_sweep_must_skip_every_exclusion_inside_it(scope):
    with pytest.raises(ScopeError, match="does not skip"):
        scope.check_network("10.66.2.0/24")
    with pytest.raises(ScopeError, match="does not skip"):
        scope.check_network("10.66.2.0/24", ["10.66.2.1"])          # one of two
    scope.check_network("10.66.2.0/24", ["10.66.2.1", "10.66.2.64/28"])
    scope.check_network("10.66.2.0/25", ["10.66.2.0/25"])           # a wider skip also covers
    scope.check_network("10.66.2.128/25")                           # no exclusion inside


def test_a_network_inside_an_exclusion_is_refused(scope):
    with pytest.raises(ScopeError, match="excluded"):
        scope.check_network("10.66.2.64/29", ["10.66.2.64/29"])


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout_s):
        self.calls.append(argv)
        return ProcResult(argv, 0, "", "", 0.0)


@pytest.fixture
def cage(tmp_path, scope):
    runner = Runner()
    audit = tmp_path / "audit.jsonl"
    ex = CageExecutor(scope, AuditLog(audit), runner=runner, sleep=lambda s: None)
    ex.start_run(mode="test")
    return ex, runner, audit


def test_sweep_passes_exclusions_to_nmap(cage):
    ex, runner, _ = cage
    out = ex.execute("ping_sweep", {"network": "10.66.2.0/24",
                                    "exclude": ["10.66.2.1", "10.66.2.64/28"]})
    assert out.allowed
    assert runner.calls == [["nmap", "-n", "-sn", "--send-ip", "-T3", "--exclude",
                             "10.66.2.1,10.66.2.64/28", "-oX", "-", "10.66.2.0/24"]]


@pytest.mark.parametrize("given", [[], ["10.66.2.1"]])
def test_the_cage_adds_the_exclusions_a_sweep_forgets(cage, given):
    ex, runner, audit = cage
    out = ex.execute("ping_sweep", {"network": "10.66.2.0/24", "exclude": given})
    assert out.allowed
    argv = runner.calls[0]
    assert set(argv[argv.index("--exclude") + 1].split(",")) == {"10.66.2.1", "10.66.2.64/28"}
    record = read_records(audit)[-1]
    assert record["exclude_added"] == [e for e in ("10.66.2.1", "10.66.2.64/28")
                                       if e not in given]


def test_a_sweep_that_skips_everything_adds_nothing(cage):
    ex, _, audit = cage
    ex.execute("ping_sweep", {"network": "10.66.2.0/24",
                              "exclude": ["10.66.2.1", "10.66.2.64/28"]})
    assert "exclude_added" not in read_records(audit)[-1]


@pytest.mark.parametrize("action,params", [
    ("port_scan", {"target": "10.66.2.1", "top_ports": 10}),
    ("http_probe", {"target": "10.66.2.70", "paths": ["/"]}),
    ("smb_list_shares", {"target": "10.66.2.65"}),
    ("ping_sweep", {"network": "10.66.2.0/24", "exclude": ["10.66.2.1", "-iL /etc/passwd"]}),
    ("ping_sweep", {"network": "10.66.2.0/24", "exclude": ["10.66.2.1", "10.66.2.64/28",
                                                           "evil.example.com"]}),
])
def test_excluded_targets_never_reach_a_tool(cage, action, params):
    ex, runner, audit = cage
    out = ex.execute(action, params)
    assert not out.allowed
    assert runner.calls == []
    assert read_records(audit)[-1]["allowed"] is False


def test_run_start_records_the_exclusions(cage):
    _, _, audit = cage
    assert read_records(audit)[0]["exclude"] == ["10.66.2.1/32", "10.66.2.64/28"]


def test_config_validates_exclusions():
    cfg = RunConfig(environment="lab", scope=["10.66.2.0/24"], exclude=["10.66.2.1"])
    assert cfg.build_scope().excluded[0].prefixlen == 32
    with pytest.raises(ValidationError):
        RunConfig(environment="lab", scope=["10.66.2.0/24"], exclude=["not-an-ip"])
    with pytest.raises(ValidationError, match="entirely excluded"):
        RunConfig(environment="lab", scope=["10.66.2.0/24"], exclude=["10.66.0.0/16"])


def test_config_authorization():
    cfg = RunConfig(environment="lab", scope=["10.66.2.0/24"],
                    authorization={"by": "Jane Doe", "date": "2026-12-18"})
    assert cfg.authorization.by == "Jane Doe"
    with pytest.raises(ValidationError):
        RunConfig(environment="lab", scope=["10.66.2.0/24"], authorization={"by": "Jane Doe"})


def test_hosts_skipped_at_approval_are_refused_by_the_cage(cage):
    ex, runner, _ = cage
    assert ex.execute("port_scan", {"target": "10.66.2.11", "top_ports": 10}).allowed
    ex.exclude_hosts(["10.66.2.11"])
    out = ex.execute("port_scan", {"target": "10.66.2.11", "top_ports": 10})
    assert not out.allowed and "excluded" in out.reason
    assert len(runner.calls) == 2   # the scan and its fragile-port check
