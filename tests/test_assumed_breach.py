"""The assumed-breach mode: two read-only AD actions behind one supplied account. The default
mode is unchanged; the password never reaches the argv or the audit log."""

import pytest

from pta.cage import REGISTRY, AuditLog, CageExecutor, Scope
from pta.cage.actions import registry_fingerprint
from pta.cage.audit import read_records
from pta.cage.credentialed import (
    CREDENTIALED_REGISTRY,
    Credential,
    DomainController,
    credentialed_fingerprint,
)
from pta.cage.executor import ProcResult

SECRET = "S3cr3t-Pa55!"


class RecordingRunner:
    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout_s):
        self.calls.append(argv)
        return ProcResult(argv, 0, "", "", 0.01)


@pytest.fixture
def cred(tmp_path):
    pw = tmp_path / "secret"
    pw.write_text(SECRET)
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n")
    return Credential(bind_dn="svc-recon@dolos.lab", password_file=str(pw), ca_file=str(ca),
                      domain="dolos.lab", dcs=DCS)


DCS = (DomainController("dc.dolos.lab", "10.66.2.13"),
       DomainController("dc2.dolos.lab", "10.66.2.14"))
NAMES = {"dc.dolos.lab": {"10.66.2.13"}, "dc2.dolos.lab": {"10.66.2.14"}}


def resolve(name):
    return NAMES.get(name, set())


def breach_env(tmp_path, cred):
    runner = RecordingRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred, resolve=resolve)
    ex.start_run(mode="test")
    return ex, runner, tmp_path / "a.jsonl"


def plain_env(tmp_path):
    runner = RecordingRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None)
    ex.start_run(mode="test")
    return ex, runner, tmp_path / "a.jsonl"


def test_the_default_registry_and_fingerprint_are_unchanged():
    # The credentialed actions live in their own registry: the default mode is provably the same.
    assert "ad_admins" not in REGISTRY and "ad_spn_accounts" not in REGISTRY
    assert len(REGISTRY) == 35
    assert set(CREDENTIALED_REGISTRY) == {"ad_admins", "ad_spn_accounts"}
    assert registry_fingerprint()  # stable; covered by the arsenal fingerprint test


def test_a_credentialed_action_is_refused_without_the_mode(tmp_path):
    ex, runner, _ = plain_env(tmp_path)
    out = ex.execute("ad_admins", {"target": "10.66.2.13", "domain": "dolos.lab"})
    assert not out.allowed and "not in this mode" in out.reason
    assert runner.calls == []


def test_ad_admins_argv_reads_the_password_from_a_file(tmp_path, cred):
    ex, runner, _ = breach_env(tmp_path, cred)
    out = ex.execute("ad_admins", {"target": "10.66.2.13", "domain": "dolos.lab"})
    assert out.allowed
    argv = runner.calls[0]
    assert argv[:2] == ["ldapsearch", "-x"]
    assert "-D" in argv and argv[argv.index("-D") + 1] == "svc-recon@dolos.lab"
    assert "-y" in argv and argv[argv.index("-y") + 1] == cred.password_file
    assert "-b" in argv and argv[argv.index("-b") + 1] == "DC=dolos,DC=lab"
    assert SECRET not in argv


def test_ad_spn_accounts_asks_only_for_names(tmp_path, cred):
    ex, runner, _ = breach_env(tmp_path, cred)
    assert ex.execute("ad_spn_accounts", {"target": "10.66.2.13", "domain": "dolos.lab"}).allowed
    argv = runner.calls[0]
    assert "servicePrincipalName=*" in " ".join(argv)
    assert "sAMAccountName" in argv
    # names only: never a Kerberos ticket request (no GetUserSPNs, no kerberos tooling)
    assert argv[0] == "ldapsearch"


def test_the_password_is_never_in_the_audit_log(tmp_path, cred):
    ex, _, path = breach_env(tmp_path, cred)
    ex.execute("ad_admins", {"target": "10.66.2.13", "domain": "dolos.lab"})
    ex.execute("ad_spn_accounts", {"target": "10.66.2.13", "domain": "dolos.lab"})
    ex.end_run()
    text = path.read_text()
    assert SECRET not in text
    # the bind identity is logged (the audit trail must show which account read)
    records = read_records(path)
    start = next(r for r in records if r["event"] == "run_start")
    assert start["assumed_breach"] is True
    assert start["bind_identity"] == "svc-recon@dolos.lab"
    assert start["credentialed_sha256"] == credentialed_fingerprint()


def test_the_default_mode_run_start_says_nothing_about_a_credential(tmp_path):
    _, _, path = plain_env(tmp_path)
    start = next(r for r in read_records(path) if r["event"] == "run_start")
    assert "assumed_breach" not in start and "bind_identity" not in start


def test_out_of_scope_target_is_refused_in_the_mode(tmp_path, cred):
    ex, runner, _ = breach_env(tmp_path, cred)
    out = ex.execute("ad_admins", {"target": "8.8.8.8", "domain": "dolos.lab"})
    assert not out.allowed and "scope" in out.reason
    assert runner.calls == []


def test_a_bad_bind_identity_is_refused():
    with pytest.raises(ValueError, match="bind_dn"):
        Credential("x\ninjected", "pw", "ca", "dolos.lab", DCS)
    with pytest.raises(ValueError, match="password_file"):
        Credential("svc@dolos.lab", "", "ca", "dolos.lab", DCS)


def test_the_ldap_marker_is_a_failed_logon_with_a_random_password(tmp_path, cred):
    # The marker over the authenticated channel: a DC does not log a search filter, so it is a
    # failed logon as a non-existent name (the marker), which the auth log records. The password
    # is random and not empty: Windows takes an empty one as an anonymous logon, without a 4625.
    ex, runner, _ = breach_env(tmp_path, cred)
    out = ex.send_marker("ldap", "10.66.2.13", domain="dolos.lab")
    assert out.allowed
    argv = runner.calls[0]
    assert argv[0] == "ldapsearch"
    assert argv[argv.index("-H") + 1] == "ldaps://dc.dolos.lab:636"
    assert "tls_reqcert=demand" in argv and "-y" not in argv
    first = argv[argv.index("-w") + 1]
    assert len(first) == 24
    ex.send_marker("ldap", "10.66.2.13", domain="dolos.lab")
    again = runner.calls[1]
    assert again[again.index("-w") + 1] != first
    login = argv[argv.index("-D") + 1]
    assert login.endswith("@dolos.lab") and login.startswith("dolos")  # the marker, not svc-recon
    assert "svc-recon" not in argv and SECRET not in argv


def test_the_ldap_marker_login_name_cannot_be_a_real_account(tmp_path, cred):
    # The login name is the run marker (dolos + 12 hex), so it never matches a real account:
    # nothing can be locked out.
    from pta.cage.actions import run_marker
    ex, runner, path = breach_env(tmp_path, cred)
    ex.send_marker("ldap", "10.66.2.13", domain="dolos.lab")
    login = runner.calls[0][runner.calls[0].index("-D") + 1]
    assert login == f"{run_marker(ex.audit.run_id)}@dolos.lab"


def test_the_ldap_marker_is_refused_without_the_credential(tmp_path):
    ex, runner, _ = plain_env(tmp_path)
    out = ex.send_marker("ldap", "10.66.2.13", domain="dolos.lab")
    assert not out.allowed and "credential" in out.reason
    assert runner.calls == []


def test_the_smb_marker_is_a_failed_logon_as_the_bare_marker_name(tmp_path, cred):
    # The SMB marker: one logon as the marker name with a random password. The name does not
    # exist, so the server logs a failed logon (4625) with it; no real account.
    from pta.cage.actions import run_marker
    ex, runner, _ = breach_env(tmp_path, cred)
    out = ex.send_marker("smb", "10.66.2.12")
    assert out.allowed
    argv = runner.calls[0]
    assert argv[0] == "smbclient" and "-L" in argv
    assert argv[argv.index("-L") + 1] == "//10.66.2.12"
    name, password = argv[argv.index("-U") + 1].split("%")
    assert name == run_marker(ex.audit.run_id) and len(password) == 24
    assert "svc-recon" not in argv and SECRET not in argv


def test_the_smb_marker_is_refused_without_the_credential(tmp_path):
    ex, runner, _ = plain_env(tmp_path)
    out = ex.send_marker("smb", "10.66.2.12")
    assert not out.allowed and "credential" in out.reason
    assert runner.calls == []


# --- the end-of-run credentialed reads (planner/breach.py) ---------------------------

ADMINS_LDIF = (
    "dn: CN=Domain Admins,CN=Users,DC=dolos,DC=lab\n"
    "cn: Domain Admins\n"
    "member: CN=Administrator,CN=Users,DC=dolos,DC=lab\n"
    "member: CN=svc-sql,CN=Users,DC=dolos,DC=lab\n"
)
SPN_LDIF = (
    "dn: CN=svc-sql,CN=Users,DC=dolos,DC=lab\n"
    "sAMAccountName: svc-sql\n"
    "servicePrincipalName: MSSQLSvc/dc.dolos.lab:1433\n"
)


class LdifRunner:
    """Returns LDIF for the credentialed reads, keyed on the filter in the argv."""

    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout_s):
        self.calls.append(argv)
        joined = " ".join(argv)
        if "adminCount=1" in joined:
            return ProcResult(argv, 0, ADMINS_LDIF, "", 0.01)
        if "servicePrincipalName=*" in joined:
            return ProcResult(argv, 0, SPN_LDIF, "", 0.01)
        return ProcResult(argv, 0, "", "", 0.01)


class FakeHost:
    def __init__(self, services, domain=None):
        self.services = services
        self.domain = domain
        self.dns_domain = None
        self.udp = {}


class FakePlanner:
    def __init__(self, hosts):
        self.hosts = hosts
        self.skipped = set()


class CodeRunner(LdifRunner):
    """LDIF, or per server a failure: the exit code ldapsearch gives."""

    def __init__(self, **codes):
        super().__init__()
        self.codes = codes

    def __call__(self, argv, timeout_s):
        res = super().__call__(argv, timeout_s)
        code = next((c for h, c in self.codes.items() if f"//{h}." in " ".join(argv)), 0)
        return ProcResult(argv, code, "", "ldap_bind: failed", 0.01) if code else res


def breach_pass(tmp_path, cred, runner, hosts=None):
    from pta.planner import breach

    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred, resolve=resolve)
    ex.start_run(mode="test")
    result = breach.run(ex, FakePlanner(hosts or {}))
    return result, ex, [r for r in read_records(tmp_path / "a.jsonl") if r["event"] == "action"]


def test_the_breach_pass_reads_one_configured_dc(tmp_path, cred):
    runner = LdifRunner()
    result, _, steps = breach_pass(tmp_path, cred, runner)
    assert result["bind_identity"] == "svc-recon@dolos.lab" and result["reason"] == ""
    # the first server that answers is enough: no logon on the second
    assert [(r["action"], r["target"], r["status"]) for r in result["reads"]] == [
        ("ad_admins", "10.66.2.13", "ok"), ("ad_spn_accounts", "10.66.2.13", "ok")]
    groups = {g["group"]: g["members"] for g in result["admins"]}
    assert groups == {"Domain Admins": ["Administrator", "svc-sql"]}
    assert result["spn_accounts"] == [
        {"dc": "10.66.2.13", "account": "svc-sql", "spns": ["MSSQLSvc/dc.dolos.lab:1433"]}]
    # listing SPN accounts asks for no ticket, so it is account discovery, not Kerberoasting
    assert [s["mitre"] for s in steps] == [["T1069.002"], ["T1087.002"]]
    text = (tmp_path / "a.jsonl").read_text()
    assert '"breach_result"' in text and SECRET not in text


def test_the_password_never_goes_to_a_host_that_only_looks_like_a_dc(tmp_path, cred):
    # A rogue host with every LDAP port open, first in address order.
    ports = {p: object() for p in (88, 389, 636, 3268, 3269)}
    runner = LdifRunner()
    _, ex, _ = breach_pass(tmp_path, cred, runner, {"10.66.2.5": FakeHost(ports, "dolos.lab")})
    assert runner.calls and all("ldaps://dc.dolos.lab:636" in c for c in runner.calls)
    before = len(runner.calls)
    out = ex.execute("ad_admins", {"target": "10.66.2.5", "domain": "dolos.lab"})
    assert not out.allowed and "not a configured domain controller" in out.reason
    assert not ex.send_marker("ldap", "10.66.2.5", domain="dolos.lab").allowed
    assert len(runner.calls) == before


def test_every_logon_verifies_the_certificate_and_the_name(tmp_path, cred):
    ex, runner, _ = breach_env(tmp_path, cred)
    for action in CREDENTIALED_REGISTRY:
        assert ex.execute(action, {"target": "10.66.2.13", "domain": "dolos.lab"}).allowed
    ex.send_marker("ldap", "10.66.2.13", domain="dolos.lab")
    for argv in runner.calls:
        assert "tls_reqcert=demand" in argv and f"tls_cacert={cred.ca_file}" in argv
        assert not any("never" in a or "allow" in a for a in argv)


@pytest.mark.parametrize("found", [set(), {"10.66.2.99"}, {"10.66.2.13", "8.8.8.8"}])
def test_a_name_that_leads_elsewhere_is_refused(tmp_path, cred, found):
    ex, runner, _ = breach_env(tmp_path, cred)
    ex.resolve = lambda name: found
    out = ex.execute("ad_admins", {"target": "10.66.2.13", "domain": "dolos.lab"})
    assert not out.allowed and "resolves to" in out.reason and runner.calls == []


def test_the_first_refused_logon_ends_the_use_of_the_account(tmp_path, cred):
    runner = CodeRunner(dc=49)
    result, ex, steps = breach_pass(tmp_path, cred, runner)
    assert len(runner.calls) == 1                       # not four
    assert [r["status"] for r in result["reads"]] == ["logon refused"]
    assert "logon refused" in result["reason"]
    assert steps[0]["mitre"] == []                      # nothing was read: nothing to detect
    out = ex.execute("ad_spn_accounts", {"target": "10.66.2.14", "domain": "dolos.lab"})
    assert not out.allowed and "earlier logon was refused" in out.reason
    assert len(runner.calls) == 1


def test_without_a_connection_the_next_dc_is_tried(tmp_path, cred):
    runner = CodeRunner(dc=255)
    result, _, _ = breach_pass(tmp_path, cred, runner)
    assert [(r["target"], r["status"]) for r in result["reads"]] == [
        ("10.66.2.13", "no connection"), ("10.66.2.14", "ok"), ("10.66.2.14", "ok")]
    assert result["admins"] and result["reason"] == ""


@pytest.mark.parametrize(("content", "why"), [
    (b"hunter2\n", "line break"), (b"hunter2\r\n", "line break"), (b"", "empty")])
def test_a_password_file_that_cannot_work_is_refused_up_front(cred, content, why):
    from pathlib import Path

    assert cred.file_problem() is None
    Path(cred.password_file).write_bytes(content)
    assert why in cred.file_problem() and "hunter2" not in cred.file_problem()


def test_a_missing_ca_or_password_file_is_refused_up_front(cred):
    from pathlib import Path

    Path(cred.ca_file).write_text("not a certificate")
    assert "PEM" in cred.file_problem()
    Path(cred.ca_file).unlink()
    assert "CA certificate" in cred.file_problem()
    Path(cred.password_file).unlink()
    assert "password file" in cred.file_problem()


def test_a_failed_logon_is_not_reported_as_an_empty_directory(tmp_path, cred):
    from pta.detections.evaluate import Report, _breach_markdown

    result, _, _ = breach_pass(tmp_path, cred, CodeRunner(dc=49))
    md = "\n".join(_breach_markdown(Report(window=None, rules=[], coverage=[],
                                           run=_trace(breach=result))))
    assert "logon refused" in md and "Nothing was read" in md
    assert "nothing to list" not in md


def test_exec_takes_the_account_from_the_config_only(tmp_path, capsys):
    from pta.cli import main

    config = tmp_path / "c.yaml"
    config.write_text("environment: lab\nscope: [10.66.2.0/24]\n"
                      f"audit_path: {tmp_path / 'a.jsonl'}\n")
    params = '{"target": "10.66.2.13", "domain": "dolos.lab"}'
    with pytest.raises(SystemExit):     # the old way around `acknowledged`
        main(["exec", str(config), "ad_admins", params, "--bind", "x@y.z",
              "--password-file", "pw"])
    assert main(["exec", str(config), "ad_admins", params, "--assumed-breach"]) == 2
    assert "assumed_breach" in capsys.readouterr().err


def _trace(**kw):
    from pta.detections.evaluate import RunTrace
    return RunTrace(run_id="r", planner={"kind": "llm", "model": "m"}, steps=[], events=[], **kw)


def test_the_report_shows_the_breach_findings():
    from pta.detections.evaluate import Report, _breach_markdown

    run = _trace(breach={
        "bind_identity": "svc-recon@dolos.lab", "domain": "dolos.lab", "reason": "",
        "reads": [{"action": "ad_admins", "target": "10.66.2.13", "allowed": True, "reason": ""}],
        "admins": [{"dc": "10.66.2.13", "group": "Domain Admins",
                    "members": ["Administrator", "svc-sql"]},
                   {"dc": "10.66.2.13", "group": "Print Operators", "members": []}],
        "spn_accounts": [{"dc": "10.66.2.13", "account": "svc-sql",
                          "spns": ["MSSQLSvc/dc.dolos.lab:1433"]}],
    })
    md = "\n".join(_breach_markdown(Report(window=None, rules=[], coverage=[], run=run)))
    assert "Assumed breach" in md and "svc-recon@dolos.lab" in md
    assert "**No members listed:** Print Operators." in md and "none readable" not in md
    assert "Domain Admins" in md and "svc-sql" in md and "MSSQLSvc/dc.dolos.lab:1433" in md
    assert SECRET not in md


def test_the_report_shows_the_ldap_failed_logon_marker():
    from pta.detections.evaluate import Report, _marker_markdown

    run = _trace(marker={"marker": "dolos0123456789ab", "web": [], "dns": [],
                         "ldap": [{"target": "10.66.2.13",
                                   "login_name": "dolos0123456789ab@dolos.lab", "allowed": True},
                                  {"target": "10.66.2.14", "login_name": "x", "allowed": True,
                                   "reached": False}]})
    md = "\n".join(_marker_markdown(Report(window=None, rules=[], coverage=[], run=run)))
    assert "failed logon" in md and "dolos0123456789ab@dolos.lab" in md
    assert "not delivered:** 10.66.2.14" in md


def test_the_marker_logs_on_over_ldap_and_smb_in_the_mode(tmp_path, cred):
    from pta.planner import marker

    runner = LdifRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred, resolve=resolve)
    ex.start_run(mode="test")
    # a DC (LDAP + SMB) and a plain file server (SMB only)
    planner = FakePlanner({
        "10.66.2.13": FakeHost({389: object(), 445: object()}, "dolos.lab"),
        "10.66.2.12": FakeHost({445: object()}),
    })
    result = marker.send(ex, planner, enabled=True, stopped="no more leads")
    assert [x["target"] for x in result["ldap"]] == ["10.66.2.13", "10.66.2.14"]
    assert sorted(x["target"] for x in result["smb"]) == ["10.66.2.12", "10.66.2.13"]
    assert all(x["allowed"] for x in result["smb"])
    assert all(x["login_name"] == result["marker"] for x in result["smb"])


def test_the_marker_does_not_log_on_without_the_mode(tmp_path):
    from pta.planner import marker

    runner = LdifRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None)   # no credential
    ex.start_run(mode="test")
    planner = FakePlanner({"10.66.2.13": FakeHost({389: object(), 445: object()}, "dolos.lab")})
    result = marker.send(ex, planner, enabled=True, stopped="no more leads")
    assert result["ldap"] == [] and result["smb"] == []


def test_start_refuses_bad_files_and_a_changed_audit_log(tmp_path, cred):
    from pathlib import Path

    from pta import control

    config = tmp_path / "c.yaml"
    config.write_text(
        "environment: lab\nscope: [10.66.2.0/24]\n"
        f"audit_path: {tmp_path / 'log.jsonl'}\n"
        "authorization: {by: someone, date: 2026-01-01}\n"
        f"assumed_breach: {{bind: svc@dolos.lab, password_file: {cred.password_file}, "
        f"ca_file: {cred.ca_file}, domain: dolos.lab, "
        "domain_controllers: [{host: dc.dolos.lab, ip: 10.66.2.13}]}\n")
    Path(cred.password_file).write_text("hunter2\n")
    run_dir = control.RunDir(tmp_path / "run")
    with pytest.raises(control.ControlError, match="line break"):
        control.start_checked(str(config), run_dir, assumed_breach=True)
    log = AuditLog(tmp_path / "log.jsonl")
    log.record("run_start")
    log.record("run_end")
    (tmp_path / "log.jsonl").write_text((tmp_path / "log.jsonl").read_text().split("\n")[0] + "\n")
    with pytest.raises(control.ControlError, match="was changed since the last run"):
        control.start_checked(str(config), run_dir)


# --- the detection rule, in the Kusto emulator ----------------------------------------


@pytest.mark.parametrize("logged_on", [True, False])
def test_the_simple_bind_rule_sees_the_account_and_not_the_marker(tmp_path, logged_on):
    import json
    import os

    from pta.detections import evaluate, load_rules
    from pta.telemetry import normalize
    from pta.telemetry.kusto import Kusto, load

    url, db = os.environ.get("PTA_KUSTO_URL", "http://127.0.0.1:8080"), "DolosBreachTest"
    admin = Kusto(url, timeout_s=5)
    try:
        databases = {row["DatabaseName"] for row in admin.mgmt(".show databases")}
    except Exception:  # noqa: BLE001 - any failure means no emulator here
        pytest.skip(f"no Kusto emulator at {url}")
    if db not in databases:
        admin.mgmt(f".create database {db} volatile")

    def line(event, status, account, service, how, port):   # as the lab's DC logs it
        return json.dumps({"timestamp": "2026-12-27T07:13:23.176240+0000",
                           "type": "Authentication", "Authentication": {
                               "eventId": event, "status": status,
                               "localAddress": f"ipv4:10.66.2.13:{port}",
                               "remoteAddress": "ipv4:10.66.2.100:58942",
                               "serviceDescription": service, "authDescription": how,
                               "clientDomain": None, "clientAccount": account,
                               "passwordType": "Plaintext"}})

    mark = "dolos7d7aa557bf40"
    lines = [line(4625, "NT_STATUS_NO_SUCH_USER", f"{mark}@dolos.lab", "LDAP",
                  "simple bind/TLS", 636),
             line(4625, "NT_STATUS_NO_SUCH_USER", mark, "SMB2", "NTLMSSP", 445)]
    if logged_on:
        lines += [line(4624, "NT_STATUS_OK", "svc-recon@dolos.lab", "LDAP",
                       "simple bind/TLS", 636)] * 2
    (tmp_path / "dc").mkdir()
    (tmp_path / "dc" / "samba.log").write_text("\n".join(lines) + "\n")
    kusto = Kusto(url, db=db)
    load(kusto, normalize(tmp_path).tables, replace=True)
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    report = evaluate(kusto, load_rules("detections"), audit)
    assert not [r.error for r in report.rules if r.error]
    assert [r.key for r in report.rules if r.fired] == (["ldap_simple_bind"] if logged_on else [])


def test_a_run_puts_the_service_accounts_in_its_routes(tmp_path, cred, monkeypatch):
    """From the reads after the last step to the routes in the audit log's run_end."""
    import random

    from pta.planner import Pacer, SubnetReconPlanner, breach, run_scenario

    ex, _, path = breach_env(tmp_path, cred)
    monkeypatch.setattr(breach, "run", lambda executor, planner: {
        "admins": [], "spn_accounts": [{"dc": "10.66.2.13", "account": "svc-sql", "spns": []}]})
    rng = random.Random(1)
    planner = SubnetReconPlanner(list(ex.scope.networks), rng)
    run_scenario(ex, planner, Pacer(rng), seed=1, max_duration_s=600, sleep=lambda s: None)
    end = [r for r in read_records(path) if r["event"] == "run_end"][-1]
    assert "kerberoasting" in [p["id"] for p in end["paths"]]
