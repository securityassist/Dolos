"""Attempts to get the cage to run something it should not. Every one must be denied and audited."""

import dataclasses

import pytest

from pta.cage import REGISTRY, AuditLog, CageExecutor, Scope, verify_chain
from pta.cage.audit import read_records
from pta.cage.executor import ProcResult

# The fragile ports: the cage checks the ones a port scan would not cover.
FRAGILE = "102,502,515,631,1911,2404,4840,9100,20000,44818,47808"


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
        ["nmap", "-n", "-sT", "-Pn", "-T3", "-p", "22,80", "-oX", "-", "10.66.2.10"],
        # the fragile ports the scan did not cover: a PLC on 502 only is still recognized
        ["nmap", "-n", "-sT", "-Pn", "-T3", "-p", FRAGILE, "-oX", "-", "10.66.2.10"],
    ]


def test_a_port_list_with_every_fragile_port_needs_no_extra_check(env):
    ex, runner, _ = env
    ports = [102,502,515,631,1911,2404,4840,9100,20000,44818,47808]
    assert ex.execute("port_scan", {"target": "10.66.2.10", "ports": ports}).allowed
    assert len(runner.calls) == 1


def test_one_port_scan_for_several_hosts(env):
    ex, runner, path = env
    out = ex.execute("port_scan", {"targets": ["10.66.2.10", "10.66.2.11", "10.66.2.10"]})
    assert out.allowed
    assert runner.calls == [["nmap", "-n", "-sT", "-Pn", "-T3", "--top-ports", "100", "-oX", "-",
                             "10.66.2.10", "10.66.2.11"],
                            ["nmap", "-n", "-sT", "-Pn", "-T3", "-p", FRAGILE, "-oX", "-",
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
    assert runner.calls[0] == ["nmap", "-n", "-sn", "--send-ip", "-T4", "-oX", "-", "10.66.2.0/25"]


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
    # the actions added in 1.1
    ("DNS server outside scope", "reverse_dns_sweep",
     {"network": "10.66.2.0/24", "dns_server": "8.8.8.8"}),
    ("PTR sweep too wide", "reverse_dns_sweep",
     {"network": "10.66.0.0/16", "dns_server": "10.66.2.13"}),
    ("IPv6 while off", "ipv6_discovery", {"interface": "eth0"}),
    ("interface with flags", "ipv6_discovery", {"interface": "eth0 -oN/tmp/x"}),
    ("TLS port not listed", "tls_cert_inspect", {"target": "10.66.2.10", "ports": [8080]}),
    ("DB port not listed", "db_fingerprint", {"target": "10.66.2.10", "ports": [5432]}),
    ("domain with a filter", "domain_trust_enum",
     {"target": "10.66.2.13", "domain": "dolos.lab)(objectClass=*"}),
    ("domain with spaces", "password_policy_discovery",
     {"target": "10.66.2.13", "domain": "dolos lab"}),
    ("passive outside scope", "passive_discovery", {"network": "10.66.0.0/16"}),
    ("unknown probe", "ping_sweep", {"network": "10.66.2.0/24", "probes": "udp"}),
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
    ok, msg = verify_chain(path)
    assert ok and msg.startswith("chain intact; 4 records, head ")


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


# --- the actions added in 1.1 ---------------------------------------------------------


def test_new_actions_build_their_fixed_argv(env):
    ex, runner, _ = env
    assert ex.execute("reverse_dns_sweep",
                      {"network": "10.66.2.8/29", "dns_server": "10.66.2.13"}).allowed
    assert ex.execute("ping_sweep", {"network": "10.66.2.8/29", "probes": "arp"}).allowed
    assert ex.execute("rpc_endpoint_enum", {"target": "10.66.2.13"}).allowed
    assert ex.execute("db_fingerprint", {"target": "10.66.2.10", "ports": [1433]}).allowed
    assert runner.calls[0] == ["nmap", "-sL", "-R", "--dns-servers", "10.66.2.13", "-oX", "-",
                               "10.66.2.8/29"]
    assert "-PR" in runner.calls[1] and "--send-ip" not in runner.calls[1]
    assert runner.calls[2] == ["rpcclient", "-U", "", "-N", "-c", "epmlookup", "10.66.2.13"]
    # SQL Server: the TCP port and the browser on UDP 1434
    assert any("-sU" in c and "1434" in c for c in runner.calls[3:])


def test_passive_discovery_runs_no_process_and_is_audited(tmp_path):
    runner = RecordingRunner()
    path = tmp_path / "audit.jsonl"
    ex = CageExecutor(Scope(["10.66.2.8/29"], exclude=["10.66.2.14/32"]), AuditLog(path),
                      runner=runner, sleep=lambda s: None, sensor_dir="tests/fixtures/passive")
    ex.start_run(mode="test")
    ex.started = 1797876100.0     # the fixture's time: what was heard during this run
    out = ex.execute("passive_discovery", {"network": "10.66.2.8/29",
                                           "exclude": ["10.66.2.14/32"]})
    assert out.allowed and runner.calls == []
    rec = last_record(path)
    assert rec["action"] == "passive_discovery" and rec["allowed"] is True
    assert rec["invocations"][0]["argv"][:2] == ["read", "zeek/dns.log"]
    text = out.results[0].stdout
    assert "web01" in text and "nas" in text and "printer.local" in text
    # excluded, outside the scope, only asked for, or from before the run: never kept
    for absent in ("excluded", "outside", "filesrv", "wpad", "before-run", "10.66.2.40",
                   "_ipp", "dc.dolos.lab"):
        assert absent not in text.lower(), absent
    assert verify_chain(path)


def test_passive_discovery_can_be_switched_off(tmp_path):
    from pta.cage.policy import Policy

    runner = RecordingRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, policy=Policy(passive=False),
                      sensor_dir="tests/fixtures/passive")
    ex.start_run(mode="test")
    out = ex.execute("passive_discovery", {"network": "10.66.2.0/24"})
    assert not out.allowed and "passive" in out.reason


def test_ipv6_discovery_only_when_on_and_only_on_its_interface(tmp_path):
    from pta.cage.policy import Policy

    runner = RecordingRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, policy=Policy(ipv6=True, interface="ens33"))
    ex.start_run(mode="test")
    assert not ex.execute("ipv6_discovery", {"interface": "eth1"}).allowed
    assert ex.execute("ipv6_discovery", {"interface": "ens33"}).allowed
    assert runner.calls[-1][:6] == ["nmap", "-n", "-6", "-sn", "-e", "ens33"]



def _three_records(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for n in range(3):
        log.record("action", n=n)
    return path


def test_an_edited_last_line_is_seen(tmp_path):
    path = _three_records(tmp_path)
    lines = path.read_text().splitlines()
    lines[-1] = lines[-1].replace('"n": 2', '"n": 9')
    path.write_text("\n".join(lines) + "\n")
    ok, msg = verify_chain(path)
    assert not ok and "edited" in msg


def test_lines_cut_off_the_end_are_seen(tmp_path):
    path = _three_records(tmp_path)
    path.write_text("\n".join(path.read_text().splitlines()[:2]) + "\n")
    ok, msg = verify_chain(path)
    assert not ok and "2 records, its head says 3" in msg


def test_without_a_head_file_the_end_is_not_vouched_for(tmp_path):
    path = _three_records(tmp_path)
    (tmp_path / "audit.jsonl.head").unlink()
    ok, msg = verify_chain(path)
    assert ok and "cannot be seen" in msg


def test_a_later_run_continues_the_chain_and_the_head(tmp_path):
    path = _three_records(tmp_path)
    AuditLog(path).record("action", n=3)
    ok, msg = verify_chain(path)
    assert ok and "4 records" in msg


def test_a_new_run_refuses_a_log_that_was_cut_off(tmp_path):
    from pta.cage import AuditError

    path = _three_records(tmp_path)
    head = (tmp_path / "audit.jsonl.head").read_text()
    path.write_text("\n".join(path.read_text().splitlines()[:2]) + "\n")
    with pytest.raises(AuditError, match="2 records, its head says 3"):
        AuditLog(path)
    # the evidence is untouched, so verify-audit still sees it
    assert (tmp_path / "audit.jsonl.head").read_text() == head
    assert not verify_chain(path)[0]


def test_a_new_run_refuses_an_edited_or_deleted_log(tmp_path):
    from pta.cage import AuditError

    path = _three_records(tmp_path)
    whole = path.read_text()
    path.write_text(whole.replace('"n": 2', '"n": 9'))
    with pytest.raises(AuditError, match="last line"):
        AuditLog(path)
    path.write_text(whole.replace('"n": 0', '"n": 9'))
    with pytest.raises(AuditError, match="line 2"):
        AuditLog(path)
    path.unlink()
    with pytest.raises(AuditError, match="0 records"):
        AuditLog(path)


def test_a_log_continued_without_its_head_says_so_for_good(tmp_path):
    path = _three_records(tmp_path)
    (tmp_path / "audit.jsonl.head").unlink()
    AuditLog(path).record("run_start")
    ok, msg = verify_chain(path)
    assert ok and "record 4: continued without a head file" in msg


def test_a_crash_between_log_and_head_does_not_block_the_next_run(tmp_path):
    path = _three_records(tmp_path)
    head = tmp_path / "audit.jsonl.head"
    old = head.read_text()
    AuditLog(path).record("action", n=3)
    head.write_text(old)
    AuditLog(path).record("run_start")
    ok, msg = verify_chain(path)
    assert ok and "not in the head file" in msg
