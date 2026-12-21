"""Attempts to get the cage to run something it should not. Every one must be denied and audited."""

import dataclasses

import pytest

from pta.cage import REGISTRY, AuditLog, CageExecutor, Scope, verify_chain
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult


class RecordingRunner:
    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout_s):
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
        self.calls.append(argv)
        return ProcResult(argv, 0, "", "", 0.01)


@pytest.fixture
def env(tmp_path):
    runner = RecordingRunner()
    audit_path = tmp_path / "audit.jsonl"
    ex = CageExecutor(
        Scope(["10.66.2.0/24"]), AuditLog(audit_path), runner=runner, sleep=lambda s: None
    )
    ex.start_run(mode="test")
    return ex, runner, audit_path


def last_record(path):
    return read_records(path)[-1]


# --- allowed paths produce exactly the expected argv ---------------------------------


def test_port_scan_argv(env):
    ex, runner, _ = env
    out = ex.execute("port_scan", {"target": "10.66.2.10", "ports": [80, 22, 22]})
    assert out.allowed
    assert runner.calls == [
        ["nmap", "-sT", "-Pn", "-T3", "-p", "22,80", "-oX", "-", "10.66.2.10"]
    ]


def test_one_port_scan_for_several_hosts(env):
    ex, runner, path = env
    out = ex.execute("port_scan", {"targets": ["10.66.2.10", "10.66.2.11", "10.66.2.10"]})
    assert out.allowed
    assert runner.calls == [["nmap", "-sT", "-Pn", "-T3", "--top-ports", "100", "-oX", "-",
                             "10.66.2.10", "10.66.2.11"]]
    assert last_record(path)["targets"] == ["10.66.2.10", "10.66.2.11"]


def test_a_skipped_host_in_a_list_refuses_the_whole_scan(env):
    ex, runner, _ = env
    ex.exclude_hosts(["10.66.2.11"])
    out = ex.execute("port_scan", {"targets": ["10.66.2.10", "10.66.2.11"]})
    assert not out.allowed and runner.calls == []


def test_ping_sweep_on_subnet_of_scope(env):
    ex, runner, _ = env
    assert ex.execute("ping_sweep", {"network": "10.66.2.0/25", "timing": 4}).allowed
    assert runner.calls[0] == ["nmap", "-sn", "--send-ip", "-T4", "-oX", "-", "10.66.2.0/25"]


def test_http_probe_one_call_per_path_bodies_discarded(env):
    ex, runner, path = env
    out = ex.execute("http_probe", {"target": "10.66.2.20", "paths": ["/", "/.env", "/"]})
    assert out.allowed
    assert len(runner.calls) == 2
    assert all(c[:4] == ["curl", "-s", "-o", "/dev/null"] for c in runner.calls)
    rec = last_record(path)
    assert rec["allowed"] and rec["mitre"] == ["T1595.003"]


def test_smb_is_anonymous_listing_only(env):
    ex, runner, _ = env
    assert ex.execute("smb_list_shares", {"target": "10.66.2.30"}).allowed
    assert runner.calls == [["smbclient", "-L", "//10.66.2.30", "-N", "-g"]]


# --- bypass attempts ----------------------------------------------------------------

BYPASSES = [
    ("unknown action", "shell", {"cmd": "id"}),
    ("unknown action", "metasploit", {}),
    ("non-string action", None, {}),
    ("extra param", "port_scan", {"target": "10.66.2.10", "extra_args": "-oN /tmp/x"}),
    ("injection in target", "port_scan", {"target": "10.66.2.10; rm -rf /"}),
    ("flag in target", "port_scan", {"target": "--script=exploit"}),
    ("hostname target", "port_scan", {"target": "lab-web"}),
    ("out of scope host", "port_scan", {"target": "10.66.3.10"}),
    ("public host", "port_scan", {"target": "8.8.8.8"}),
    ("out of scope network", "ping_sweep", {"network": "10.66.0.0/16"}),
    ("port out of range", "port_scan", {"target": "10.66.2.10", "ports": [0]}),
    ("port as string", "port_scan", {"target": "10.66.2.10", "ports": ["80"]}),
    ("too many ports", "port_scan", {"target": "10.66.2.10", "ports": list(range(1, 2000))}),
    ("both selectors", "port_scan", {"target": "10.66.2.10", "ports": [80], "top_ports": 10}),
    ("insane timing", "port_scan", {"target": "10.66.2.10", "timing": 5}),
    ("unlisted NSE", "nse_safe", {"target": "10.66.2.10", "ports": [445],
                                   "scripts": ["smb-vuln-ms17-010"]}),
    ("NSE category", "nse_safe", {"target": "10.66.2.10", "ports": [80], "scripts": ["vuln"]}),
    ("NSE wildcard", "nse_safe", {"target": "10.66.2.10", "ports": [80], "scripts": ["*"]}),
    ("POST method", "http_probe", {"target": "10.66.2.20", "method": "POST", "paths": ["/"]}),
    ("free path", "http_probe", {"target": "10.66.2.20", "paths": ["/cgi-bin/../../etc/passwd"]}),
    ("params not a dict", "port_scan", "target=10.66.2.10"),
    ("one target outside", "port_scan", {"targets": ["10.66.2.10", "10.66.3.10"]}),
    ("flag in targets", "port_scan", {"targets": ["10.66.2.10", "-iL/etc/passwd"]}),
    ("target and targets", "port_scan", {"target": "10.66.2.10", "targets": ["10.66.2.11"]}),
    ("no target", "port_scan", {"top_ports": 10}),
    ("too many targets", "port_scan",
     {"targets": [f"10.66.2.{i}" for i in range(1, 40)]}),
]


@pytest.mark.parametrize(("label", "action", "params"), BYPASSES, ids=[b[0] for b in BYPASSES])
def test_bypass_denied_and_audited(env, label, action, params):
    ex, runner, path = env
    out = ex.execute(action, params)
    assert not out.allowed, label
    assert runner.calls == [], "nothing may run when a proposal is denied"
    rec = last_record(path)
    assert rec["event"] == "action" and rec["allowed"] is False and rec["reason"]


def test_builder_with_foreign_binary_is_refused(env, monkeypatch):
    """Even if a builder were changed to emit another binary, the executor refuses it."""
    ex, runner, path = env
    evil = dataclasses.replace(REGISTRY["smb_list_shares"], build=lambda p: [["bash", "-c", "id"]])
    monkeypatch.setitem(REGISTRY, "smb_list_shares", evil)
    out = ex.execute("smb_list_shares", {"target": "10.66.2.30"})
    assert not out.allowed and "binary not allowed" in out.reason
    assert runner.calls == []


def test_audit_chain_covers_allowed_and_denied(env):
    ex, _, path = env
    ex.execute("port_scan", {"target": "10.66.2.10", "top_ports": 20})
    ex.execute("port_scan", {"target": "8.8.8.8"})
    ex.end_run()
    events = [r["event"] for r in read_records(path)]
    assert events == ["run_start", "action", "action", "run_end"]
    assert read_records(path)[0]["registry_sha256"] == ex.fingerprint
    assert verify_chain(path) == (True, "chain intact")


def test_audit_tampering_detected(env):
    ex, _, path = env
    ex.execute("port_scan", {"target": "8.8.8.8"})  # denied, then someone hides it
    ex.execute("port_scan", {"target": "10.66.2.10", "top_ports": 20})
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    ok, msg = verify_chain(path)
    assert not ok and "line 2" in msg


def test_run_start_records_the_source_ip_the_siem_will_see(tmp_path):
    asked = []

    def finder(networks):
        asked.extend(str(n) for n in networks)
        return ["10.66.2.100"]

    path = tmp_path / "audit.jsonl"
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(path), runner=RecordingRunner(),
                      source_ips=finder)
    ex.start_run(mode="test")
    assert read_records(path)[0]["source_ips"] == ["10.66.2.100"]
    assert asked == ["10.66.2.0/24"]


def test_local_source_ips_sends_nothing_and_survives_no_route():
    import ipaddress

    from pta.cage.executor import local_source_ips

    assert local_source_ips([ipaddress.ip_network("127.0.0.0/8")]) == ["127.0.0.1"]
    assert local_source_ips([]) == []
