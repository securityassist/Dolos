"""The assumed-breach mode: two read-only AD actions behind one supplied account. The default
mode is unchanged; the password never reaches the argv or the audit log."""

import pytest

from pta.cage import REGISTRY, AuditLog, CageExecutor, Scope
from pta.cage.actions import registry_fingerprint
from pta.cage.audit import read_records
from pta.cage.credentialed import (
    CREDENTIALED_REGISTRY,
    Credential,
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
    return Credential(bind_dn="svc-recon@dolos.lab", password_file=str(pw))


def breach_env(tmp_path, cred):
    runner = RecordingRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred)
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
        Credential(bind_dn="x\ninjected", password_file="pw")
    with pytest.raises(ValueError, match="password_file"):
        Credential(bind_dn="svc@dolos.lab", password_file="")


def test_the_ldap_marker_is_an_authenticated_rootdse_read(tmp_path, cred):
    # The marker over the authenticated channel: a DC does not log a search filter, so it is a
    # failed logon as a non-existent name (the marker), which the auth log records. No password,
    # no real account.
    ex, runner, _ = breach_env(tmp_path, cred)
    out = ex.send_marker("ldap", "10.66.2.13", domain="dolos.lab")
    assert out.allowed
    argv = runner.calls[0]
    assert argv[0] == "ldapsearch"
    assert argv[argv.index("-H") + 1] == "ldaps://10.66.2.13:636"
    assert argv[argv.index("-y") + 1] == "/dev/null"            # no password is ever sent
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
    # The SMB marker: one logon as the marker name with an empty password. The name does not
    # exist, so the server logs a failed logon (4625) with it; no real account, no password.
    from pta.cage.actions import run_marker
    ex, runner, _ = breach_env(tmp_path, cred)
    out = ex.send_marker("smb", "10.66.2.12")
    assert out.allowed
    argv = runner.calls[0]
    assert argv[0] == "smbclient" and "-L" in argv
    assert argv[argv.index("-L") + 1] == "//10.66.2.12"
    assert argv[argv.index("-U") + 1] == f"{run_marker(ex.audit.run_id)}%"   # empty password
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


def test_the_breach_pass_reads_admins_and_spn_accounts_from_each_dc(tmp_path, cred):
    from pta.planner import breach

    runner = LdifRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred)
    ex.start_run(mode="test")
    planner = FakePlanner({"10.66.2.13": FakeHost({389: object(), 636: object()}, "dolos.lab")})
    result = breach.run(ex, planner)

    assert result["domain"] == "dolos.lab"
    assert result["dcs"] == ["10.66.2.13"]
    assert result["bind_identity"] == "svc-recon@dolos.lab"
    assert {r["action"] for r in result["reads"]} == {"ad_admins", "ad_spn_accounts"}
    assert all(r["allowed"] for r in result["reads"])
    groups = {g["group"]: g["members"] for g in result["admins"]}
    assert groups == {"Domain Admins": ["Administrator", "svc-sql"]}
    assert result["spn_accounts"] == [
        {"dc": "10.66.2.13", "account": "svc-sql", "spns": ["MSSQLSvc/dc.dolos.lab:1433"]}]
    # it was recorded, and still no password anywhere
    text = (tmp_path / "a.jsonl").read_text()
    assert '"breach_result"' in text and SECRET not in text


def test_the_breach_pass_reads_nothing_without_a_domain_controller(tmp_path, cred):
    from pta.planner import breach

    runner = LdifRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred)
    ex.start_run(mode="test")
    planner = FakePlanner({"10.66.2.20": FakeHost({80: object()})})   # a web host, no DC
    result = breach.run(ex, planner)
    assert result["dcs"] == [] and "no domain controller" in result["reason"]
    assert runner.calls == []


def _trace(**kw):
    from pta.detections.evaluate import RunTrace
    return RunTrace(run_id="r", planner={"kind": "llm", "model": "m"}, steps=[], events=[], **kw)


def test_the_report_shows_the_breach_findings():
    from pta.detections.evaluate import Report, _breach_markdown

    run = _trace(breach={
        "bind_identity": "svc-recon@dolos.lab", "domain": "dolos.lab", "reason": "",
        "reads": [{"action": "ad_admins", "target": "10.66.2.13", "allowed": True, "reason": ""}],
        "admins": [{"dc": "10.66.2.13", "group": "Domain Admins",
                    "members": ["Administrator", "svc-sql"]}],
        "spn_accounts": [{"dc": "10.66.2.13", "account": "svc-sql",
                          "spns": ["MSSQLSvc/dc.dolos.lab:1433"]}],
    })
    md = "\n".join(_breach_markdown(Report(window=None, rules=[], coverage=[], run=run)))
    assert "Assumed breach" in md and "svc-recon@dolos.lab" in md
    assert "Domain Admins" in md and "svc-sql" in md and "MSSQLSvc/dc.dolos.lab:1433" in md
    assert SECRET not in md


def test_the_report_shows_the_ldap_failed_logon_marker():
    from pta.detections.evaluate import Report, _marker_markdown

    run = _trace(marker={"marker": "dolos0123456789ab", "web": [], "dns": [],
                         "ldap": [{"target": "10.66.2.13",
                                   "login_name": "dolos0123456789ab@dolos.lab", "allowed": True}]})
    md = "\n".join(_marker_markdown(Report(window=None, rules=[], coverage=[], run=run)))
    assert "failed logon" in md and "dolos0123456789ab@dolos.lab" in md


def test_the_marker_logs_on_over_ldap_and_smb_in_the_mode(tmp_path, cred):
    from pta.planner import marker

    runner = LdifRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred)
    ex.start_run(mode="test")
    # a DC (LDAP + SMB) and a plain file server (SMB only)
    planner = FakePlanner({
        "10.66.2.13": FakeHost({389: object(), 445: object()}, "dolos.lab"),
        "10.66.2.12": FakeHost({445: object()}),
    })
    result = marker.send(ex, planner, enabled=True, stopped="no more leads")
    assert [x["target"] for x in result["ldap"]] == ["10.66.2.13"]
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


def test_the_breach_pass_needs_the_domain_name(tmp_path, cred):
    from pta.planner import breach

    runner = LdifRunner()
    ex = CageExecutor(Scope(["10.66.2.0/24"]), AuditLog(tmp_path / "a.jsonl"), runner=runner,
                      sleep=lambda s: None, credential=cred)
    ex.start_run(mode="test")
    # a DC on its ports, but the run never learned the AD domain name
    planner = FakePlanner({"10.66.2.13": FakeHost({389: object()}, domain=None)})
    result = breach.run(ex, planner)
    assert result["dcs"] == ["10.66.2.13"] and "no AD domain name" in result["reason"]
    assert runner.calls == []
