"""Normalization of real lab logs (tests/fixtures/lab, captured from a smoke-test run) to ASIM."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from pta.telemetry import TABLES, nginx, normalize, sshd, write_jsonl, zeek
from pta.telemetry.pipeline import LAB_SOURCES

FIXTURES = "tests/fixtures/lab"
ATTACKER = "10.66.2.100"

_PY_TYPES = {
    "string": str,
    "datetime": str,
    "int": int,
    "long": int,
    "dynamic": (dict, list),
}


@pytest.fixture(scope="module")
def result():
    return normalize(FIXTURES)


def rows(result, table, **match):
    return [r for r in result.tables[table] if all(r.get(k) == v for k, v in match.items())]


# --- every record fits the ASIM table it goes to ---------------------------------------


# The lab run talks to no mail, SNMP or NFS server; the services run does (tests/fixtures/services).
SERVICES_ONLY = {"zeek-smtp", "zeek-snmp", "zeek-rpc"}
ACTIONS_ONLY = {"zeek-dce-rpc"}   # tests/fixtures/actions: the actions added in 1.1


def test_every_source_produced_rows(result):
    assert set(result.missing) == SERVICES_ONLY | ACTIONS_ONLY
    assert all(n > 0 for n in result.counts.values()), result.counts


def test_the_services_run_fills_the_services_sources():
    services = normalize("tests/fixtures/services")
    assert not SERVICES_ONLY & set(services.missing)
    assert all(services.counts[name] > 0 for name in SERVICES_ONLY), services.counts


def test_records_use_only_known_columns_with_matching_types(result):
    for table, table_rows in result.tables.items():
        columns = TABLES[table]
        for row in table_rows:
            unknown = set(row) - set(columns)
            assert not unknown, f"{table}: unknown columns {unknown}"
            for col, value in row.items():
                assert isinstance(value, _PY_TYPES[columns[col]]), (table, col, value)
                assert not isinstance(value, bool) or columns[col] == "dynamic", (col, value)


def test_mandatory_fields_and_allowed_values(result):
    for table_rows in result.tables.values():
        for row in table_rows:
            for col in ("TimeGenerated", "EventType", "EventResult", "EventProduct",
                        "EventVendor", "EventSchemaVersion", "Dvc"):
                assert col in row, (col, row)
            assert row["EventResult"] in {"Success", "Partial", "Failure", "NA"}
            assert row["EventSeverity"] in {"Informational", "Low", "Medium", "High"}
            datetime.strptime(row["TimeGenerated"], "%Y-%m-%dT%H:%M:%S.%fZ")


def test_jsonl_round_trip(result, tmp_path):
    paths = write_jsonl(result, tmp_path)
    assert {p.stem for p in paths} == set(result.tables)
    for p in paths:
        lines = p.read_text().splitlines()
        assert len(lines) == len(result.tables[p.stem])
        version = "0.1.7" if p.stem == "ASimDnsActivityLogs" else "1.0.0"
        assert all(json.loads(line)["EventSchemaVersion"] == version for line in lines)


# --- Zeek ----------------------------------------------------------------------------


def test_zeek_closed_port_is_a_reset_failure(result):
    rejected = rows(result, "ASimNetworkSessionLogs", EventProduct="Zeek",
                    EventOriginalResultDetails="REJ")
    assert len(rejected) >= 15  # most of the top-20 port scan hits closed ports
    assert all(r["EventResult"] == "Failure" and r["EventResultDetails"] == "Reset"
               for r in rejected)


def test_zeek_ping_sweep_is_icmp_without_ports(result):
    pings = rows(result, "ASimNetworkSessionLogs", NetworkProtocol="ICMP", SrcIpAddr=ATTACKER)
    assert {r["DstIpAddr"] for r in pings} >= {"10.66.2.10", "10.66.2.11", "10.66.2.12"}
    for r in pings:
        assert r["NetworkIcmpType"] == "8" and "DstPortNumber" not in r
        assert r["EventResult"] == "Success"
        assert r["NetworkDirection"] == "Local"


def test_zeek_icmp_without_reply_is_a_timeout():
    line = json.dumps({"ts": 1.0, "uid": "C1", "id.orig_h": "10.66.2.100", "id.orig_p": 8,
                       "id.resp_h": "10.66.2.9", "id.resp_p": 0, "proto": "icmp",
                       "conn_state": "OTH", "orig_pkts": 1, "resp_pkts": 0})
    (r,) = zeek.conn([line])
    assert (r["EventResult"], r["EventResultDetails"]) == ("Failure", "Timeout")


def test_zeek_http_probe(result):
    (robots,) = rows(result, "ASimWebSessionLogs", EventProduct="Zeek", UrlOriginal="/robots.txt")
    assert robots["Url"] == "http://10.66.2.10:80/robots.txt"
    assert robots["EventResult"] == "Success" and robots["EventResultDetails"] == "200"
    assert robots["HttpUserAgent"].startswith("curl/")


# --- nginx ---------------------------------------------------------------------------


def test_nginx_dotfile_probe_is_a_404_failure(result):
    (env,) = rows(result, "ASimWebSessionLogs", EventProduct="Nginx", UrlOriginal="/.env")
    assert env["EventResult"] == "Failure" and env["EventResultDetails"] == "404"
    assert env["SrcIpAddr"] == ATTACKER and env["Dvc"] == "web"
    assert env["HttpVersion"] == "1.1"


def test_nginx_missing_host_header_is_not_reported_as_host():
    line = json.dumps({"ts": 1.5, "src_ip": "10.66.2.100", "src_port": "1", "dst_ip": "10.66.2.10",
                       "dst_port": "80", "host": "_", "method": "GET", "uri": "/",
                       "protocol": "HTTP/1.0", "status": 200, "bytes_sent": 1,
                       "user_agent": "", "request_time": 0.0})
    (r,) = nginx.access([line], host="web")
    assert "HttpHost" not in r and "HttpUserAgent" not in r
    assert r["Url"] == "http://10.66.2.10:80/"


def test_web_status_400_and_up_is_failure():
    def status(code):
        line = json.dumps({"ts": 1.0, "src_ip": "a", "src_port": "1", "dst_ip": "b",
                           "dst_port": "80", "method": "GET", "uri": "/", "status": code})
        return next(nginx.access([line], host="web"))["EventResult"]

    assert [status(c) for c in (200, 302, 399, 400, 403, 500)] == [
        "Success", "Success", "Success", "Failure", "Failure", "Failure"]


# --- sshd ----------------------------------------------------------------------------


def test_sshd_one_session_per_connection_with_outcome(result):
    sessions = rows(result, "ASimNetworkSessionLogs", EventProduct="OpenSSH")
    assert len(sessions) == 9  # nine "Connection from" lines in the fixture
    outcomes = [r["EventOriginalResultDetails"].split(";")[0] for r in sessions]
    assert outcomes.count("negotiation failed") == 4   # ssh-hostkey tries four key types
    assert outcomes.count("kex failed") == 2
    assert outcomes.count("banner exchange failed") == 1
    for r in sessions:
        assert r["EventType"] == "EndpointNetworkSession"
        assert r["NetworkDirection"] == "Inbound" and r["SrcIpAddr"] == ATTACKER
        assert r["AdditionalFields"]["authenticated"] is False


def _ssh(*msgs, fmt="Dec 16 19:03:20 ssh sshd[42]: {}"):
    return list(sshd.parse([fmt.format(m) for m in msgs], host="ssh", year=2026))


def test_sshd_invalid_user_with_failed_password_is_one_logon():
    out = _ssh(
        "Connection from 10.66.2.100 port 5000 on 10.66.2.11 port 22 rdomain \"\"",
        "Invalid user admin from 10.66.2.100 port 5000",
        "Failed password for invalid user admin from 10.66.2.100 port 5000 ssh2",
        "Connection closed by invalid user admin 10.66.2.100 port 5000 [preauth]",
    )
    logons = [r for r in out if r["EventType"] == "Logon"]
    assert len(logons) == 1
    assert logons[0]["EventResultDetails"] == "No such user"
    assert logons[0]["TargetUsername"] == "admin"
    assert logons[0]["LogonMethod"] == "Username & Password"


def test_sshd_invalid_user_alone_is_still_a_logon_attempt():
    out = _ssh(
        "Connection from 10.66.2.100 port 5001 on 10.66.2.11 port 22 rdomain \"\"",
        "Invalid user oracle from 10.66.2.100 port 5001",
        "Connection closed by invalid user oracle 10.66.2.100 port 5001 [preauth]",
    )
    (logon,) = [r for r in out if r["EventType"] == "Logon"]
    assert logon["TargetUsername"] == "oracle" and logon["EventResult"] == "Failure"


def test_sshd_accepted_publickey_rfc3339_and_sshd_session():
    out = _ssh(
        "Connection from 10.66.2.100 port 5002 on 10.66.2.11 port 22 rdomain \"\"",
        "Accepted publickey for alice from 10.66.2.100 port 5002 ssh2: ED25519 SHA256:x",
        "Disconnected from user alice 10.66.2.100 port 5002",
        fmt="2026-12-16T19:03:20.250000+01:00 ssh sshd-session[7]: {}",
    )
    logon, session = out
    assert logon["EventResult"] == "Success" and logon["LogonMethod"] == "PKI"
    assert logon["TimeGenerated"] == "2026-12-16T18:03:20.250000Z"  # converted to UTC
    assert session["EventResult"] == "Success"
    assert session["AdditionalFields"]["authenticated"] is True


def test_sshd_lines_from_other_programs_and_unknown_pids_are_ignored():
    out = _ssh("Connection closed by 10.66.2.100 port 1 [preauth]") + list(sshd.parse(
        ["Dec 16 19:03:20 ssh cron[9]: Connection from 1.2.3.4 port 1 on 5.6.7.8 port 22"],
        host="ssh"))
    assert out == []


def test_sshd_classic_syslog_from_the_future_is_last_year():
    # Classic syslog has no year. Read with next year as the assumed year, a January date
    # lies in the future, so it must be moved back a year.
    this_year = datetime.now(UTC).year
    (r,) = list(sshd.parse(
        ["Jan  2 00:00:00 ssh sshd[1]: Connection from 10.0.0.1 port 1 on "
         "10.0.0.2 port 22 rdomain \"\""], host="ssh", year=this_year + 1))
    assert r["TimeGenerated"].startswith(f"{this_year}-01-02")


# --- Samba ---------------------------------------------------------------------------


def test_samba_null_password_logon_is_recorded(result):
    (r,) = [r for r in result.tables["ASimAuthenticationEventLogs"] if r["Dvc"] == "smb"]
    assert r["EventProduct"] == "Samba" and r["EventOriginalType"] == "4625"
    assert r["EventResult"] == "Failure" and r["EventResultDetails"] == "No such user"
    assert r["SrcIpAddr"] == ATTACKER and r["TargetPortNumber"] == 445
    assert r["TargetUsername"] == "WORKGROUP\\root"
    assert r["AdditionalFields"]["passwordType"] == "No-Password"


def test_missing_log_files_are_reported_not_fatal(tmp_path):
    out = normalize(tmp_path)
    assert out.tables == {} and len(out.missing) == len(LAB_SOURCES)


def test_domain_controller_logon_is_recorded(result):
    (r,) = [r for r in result.tables["ASimAuthenticationEventLogs"] if r["Dvc"] == "dc"]
    assert r["EventProduct"] == "Samba" and r["TargetAppName"] == "samba"
    assert r["EventOriginalType"] == "4625" and r["SrcIpAddr"] == ATTACKER
    assert r["TargetIpAddr"] == "10.66.2.13" and r["LogonProtocol"] == "SMB2"


# --- Zeek DNS and LDAP ----------------------------------------------------------------


def test_dns_srv_enumeration_is_recorded(result):
    rows = result.tables["ASimDnsActivityLogs"]
    srv = [r for r in rows if r.get("DnsQueryTypeName") == "SRV" and r["SrcIpAddr"] == ATTACKER]
    names = {r["DnsQuery"] for r in srv}
    assert {"_ldap._tcp.dolos.lab", "_kerberos._tcp.dolos.lab", "_gc._tcp.dolos.lab"} <= names
    found = next(r for r in srv if r["DnsQuery"] == "_ldap._tcp.dolos.lab")
    assert found["EventResult"] == "Success" and found["DnsResponseCode"] == 0
    assert found["DnsResponseName"] == "dc.dolos.lab" and found["DstIpAddr"] == "10.66.2.13"
    assert found["EventType"] == "Query" and found["EventSchemaVersion"] == "0.1.7"
    missing = next(r for r in srv if r["DnsQuery"] == "_sip._udp.dolos.lab")
    assert missing["EventResult"] == "Failure" and missing["EventResultDetails"] == "NXDOMAIN"


def test_ldap_rootdse_search_is_a_network_session_row(result):
    rows = [r for r in result.tables["ASimNetworkSessionLogs"]
            if r.get("EventOriginalType") == "ldap_search"]
    assert rows
    r = rows[0]
    assert r["NetworkApplicationProtocol"] == "LDAP" and r["DstPortNumber"] == 389
    assert r["AdditionalFields"]["LdapScope"] == "base"
    assert r["AdditionalFields"]["LdapBaseObject"] == ""
    assert r["AdditionalFields"]["LdapFilter"].lower() == "(objectclass=*)"


def test_kerberos_as_req_enumeration_is_recorded(result):
    rows = [r for r in result.tables["ASimAuthenticationEventLogs"]
            if r["EventProduct"] == "Zeek" and r["LogonProtocol"] == "Kerberos"]
    asreq = [r for r in rows if r.get("EventSubType") == "AS" and r["SrcIpAddr"] == ATTACKER]
    assert len({r["TargetUsername"] for r in asreq if r.get("TargetUsername")}) >= 5
    one = next(r for r in asreq if r.get("TargetUsername"))
    assert one["TargetIpAddr"] == "10.66.2.13" and one["TargetDomain"] == "DOLOS.LAB"
    assert "KDC_ERR" in one["EventOriginalResultDetails"]


def test_dce_rpc_calls_become_network_sessions_with_their_operation():
    rows = normalize("tests/fixtures/actions").tables["ASimNetworkSessionLogs"]
    calls = [r for r in rows if r.get("EventOriginalType") == "dce_rpc"]
    ops = {(r["AdditionalFields"]["DceRpcEndpoint"], r["AdditionalFields"]["DceRpcOperation"])
           for r in calls}
    assert ("samr", "SamrGetDomainPasswordInformation") in ops
    assert ("netlogon", "DsrEnumerateDomainTrusts") in ops
    assert ("epmapper", "ept_lookup") in ops
    assert all(r["SrcIpAddr"] == "10.66.2.100" and r["DstPortNumber"] in (135, 445) for r in calls)
    assert {r["NetworkApplicationProtocol"] for r in calls} >= {"DCERPC-SAMR"}
