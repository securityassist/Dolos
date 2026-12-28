"""Safety rails for the whole arsenal.

Every action in the registry must build a command line that is read-only and never carries a
credential. These tests enforce that for *all* actions at once, so a new tool cannot be added
without a reviewed safety sample. They are the guard the plan calls for before any tool lands.
"""

import re

import pytest

from pta.cage.actions import ALLOWED_BINARIES, REGISTRY, bundled_path

# One valid parameter set per action, used to build a real command line and inspect it.
# `test_every_action_has_a_safety_sample` fails if this does not cover every registered action,
# so you cannot ship an action without putting it through the credential and read-only checks.
SAMPLE_PARAMS: dict[str, dict] = {
    "ping_sweep": {"network": "10.66.2.8/29", "probes": "tcp"},
    "port_scan": {"target": "10.66.2.10", "top_ports": 100},
    "service_detect": {"target": "10.66.2.10", "ports": [80]},
    "vuln_scan": {"target": "10.66.2.10", "ports": [80, 443]},
    "nse_safe": {"target": "10.66.2.13", "ports": [389], "scripts": ["ldap-rootdse"]},
    "http_probe": {"target": "10.66.2.10", "paths": ["/", "/admin"]},
    "smb_list_shares": {"target": "10.66.2.12"},
    "dns_srv_lookup": {"target": "10.66.2.13", "domain": "dolos.lab"},
    "web_fingerprint": {"target": "10.66.2.10", "port": 80},
    "web_content_scan": {"target": "10.66.2.10", "port": 80, "wordlist": "common-small"},
    "smb_enum": {"target": "10.66.2.13"},
    "ldap_query": {"target": "10.66.2.13", "port": 389, "query": "users", "domain": "dolos.lab"},
    "kerbrute_userenum": {"target": "10.66.2.13", "domain": "dolos.lab"},
    "wordpress_enum": {"target": "10.66.2.25", "port": 80},
    "nfs_list_exports": {"target": "10.66.2.27"},
    "smtp_user_enum": {"target": "10.66.2.26", "domain": "branch.lab"},
    "udp_scan": {"target": "10.66.2.28", "ports": [53, 161]},
    "snmp_query": {"target": "10.66.2.28"},
    "dns_zone_transfer": {"target": "10.66.2.28", "domain": "branch.lab"},
    "passive_discovery": {"network": "10.66.2.0/24"},
    "reverse_dns_sweep": {"network": "10.66.2.0/24", "dns_server": "10.66.2.13"},
    "cldap_ping": {"target": "10.66.2.13"},
    "rpc_endpoint_enum": {"target": "10.66.2.13"},
    "password_policy_discovery": {"target": "10.66.2.13", "domain": "dolos.lab"},
    "domain_trust_enum": {"target": "10.66.2.13", "domain": "dolos.lab"},
    "adcs_endpoint_discovery": {"target": "10.66.2.13"},
    "tls_cert_inspect": {"target": "10.66.2.10", "ports": [443, 636]},
    "db_fingerprint": {"target": "10.66.2.30", "ports": [1433, 3306, 6379, 9200, 27017]},
    "rdp_fingerprint": {"target": "10.66.2.31"},
    "vpn_ike_fingerprint": {"target": "10.66.2.1"},
    "container_api_probe": {"target": "10.66.2.32"},
    "rsync_module_list": {"target": "10.66.2.33"},
    "tftp_probe": {"target": "10.66.2.34"},
    "ipv6_discovery": {"interface": "eth0"},
    "log_marker": {"kind": "web", "target": "10.66.2.10", "marker": "dolos0123456789ab"},
}

# Credential flags are per binary: `-p` is a port to nmap but a password to smbclient. For each
# tool that *can* send a secret, the flags that would do so. No action may emit any of them.
# (nmap and curl's documented password flags are listed; nmap's `-p` is ports, so it is not.)
CREDENTIAL_FLAGS: dict[str, frozenset[str]] = {
    "curl": frozenset({"-u", "--user", "-E", "--cert", "--key", "--ntlm", "--negotiate"}),
    "smbclient": frozenset({"-A", "--authentication-file", "--password", "--pw-nt-hash"}),
    "rpcclient": frozenset({"-A", "--authentication-file", "--password", "--pw-nt-hash"}),
    "ldapsearch": frozenset({"-w", "-W", "-y"}),      # bind-password flags
}
# A secret should never appear anywhere, whatever the tool.
CREDENTIAL_PATTERNS = [
    re.compile(r"password", re.IGNORECASE),
    re.compile(r"passwd", re.IGNORECASE),
    re.compile(r":\S*@"),          # user:pass@host style
]


def _argvs(action: str) -> list[list[str]]:
    spec = REGISTRY[action]
    model = spec.params.model_validate(SAMPLE_PARAMS[action])
    return spec.build(model)


def test_every_action_has_a_safety_sample():
    assert set(SAMPLE_PARAMS) == set(REGISTRY), (
        "add every registered action to SAMPLE_PARAMS so it is covered by the safety checks")


@pytest.mark.parametrize("action", sorted(REGISTRY))
def test_action_uses_only_allowed_binaries(action):
    for argv in _argvs(action):
        if REGISTRY[action].reader:   # reads the sensor's logs: no process at all
            assert argv[0] == "read" and argv[1] == "zeek/dns.log"
            continue
        assert argv and argv[0] in ALLOWED_BINARIES, (action, argv[:1])


@pytest.mark.parametrize("action", sorted(REGISTRY))
def test_action_never_sends_a_credential(action):
    for argv in _argvs(action):
        tool = argv[0]
        bad = CREDENTIAL_FLAGS.get(tool, frozenset()) & set(argv)
        assert not bad, f"{action} emits credential flag(s) {bad} in {argv}"
        joined = " ".join(argv)
        for pat in CREDENTIAL_PATTERNS:
            # Bundled wordlists hold plain names (no "password"), so a password string never
            # reaches a command line this way; this catches one slipping in by any route.
            assert not pat.search(joined), f"{action} argv matches {pat.pattern!r}: {argv}"


def test_bundled_path_resolves_shipped_files():
    assert bundled_path("wordlists", "common-small").endswith(
        "arsenal/wordlists/common-small.txt")
    assert bundled_path("users", "common").endswith("arsenal/users/common.txt")
    assert bundled_path("users", "mail").endswith("arsenal/users/mail.txt")


@pytest.mark.parametrize("category, name", [
    ("wordlists", "../../etc/passwd"),
    ("wordlists", "nope"),
    ("users", "/etc/shadow"),
    ("users", "common; rm -rf"),
    ("wordlists", "common"),       # right name, wrong category
])
def test_bundled_path_refuses_anything_but_a_shipped_name(category, name):
    with pytest.raises(ValueError, match="bundled"):
        bundled_path(category, name)


# --- web tools (httpx, ffuf) ---------------------------------------------------------

from pathlib import Path  # noqa: E402

from pydantic import ValidationError  # noqa: E402

from pta.cage.actions import WebContentScan, build_web_content_scan, build_web_fingerprint  # noqa: E402
from pta.planner.observe import parse_ffuf, parse_httpx  # noqa: E402

WEB = Path("tests/fixtures/web")


def test_web_fingerprint_tries_both_schemes_with_no_internet():
    argv, other = build_web_fingerprint(
        REGISTRY["web_fingerprint"].params.model_validate({"target": "10.66.2.10", "port": 80}))
    assert "https://10.66.2.10:80" in other and other[3:] == argv[3:]
    assert argv[0] == "httpx" and "http://10.66.2.10:80" in argv
    assert "-duc" in argv            # never checks the internet for updates (sovereignty)
    assert "-json" in argv


def test_web_content_scan_uses_a_bundled_wordlist_and_is_rate_limited():
    (argv,) = build_web_content_scan(
        WebContentScan(target="10.66.2.10", port=80, wordlist="common-small"))
    assert argv[0] == "ffuf" and argv[1:3] == ["-u", "http://10.66.2.10:80/FUZZ"]
    wl = argv[argv.index("-w") + 1]
    assert wl.endswith("arsenal/wordlists/common-small.txt:FUZZ")
    assert "-rate" in argv and argv[argv.index("-rate") + 1] == "50"


def test_web_content_scan_refuses_an_unknown_wordlist():
    with pytest.raises(ValidationError):
        WebContentScan(target="10.66.2.10", wordlist="/etc/passwd")
    with pytest.raises(ValidationError):
        WebContentScan(target="10.66.2.10", wordlist="rockyou")


def test_parse_real_web_tool_output():
    info = parse_httpx((WEB / "httpx_web.json").read_text())
    assert info["status"] == 200 and info["webserver"] == "nginx/1.27.5"
    assert "Nginx:1.27.5" in info["tech"]
    hits = parse_ffuf((WEB / "ffuf_web.jsonl").read_text())
    paths = {path for _status, path in hits}
    assert {"/admin", "/api", "/login"} <= paths
    assert all(status != 404 for status, _ in hits)


# --- AD enumeration: null session / anonymous / no password, positively asserted -----

from pta.cage.actions import (  # noqa: E402
    KerbruteUserenum,
    LdapQuery,
    build_kerbrute_userenum,
    build_ldap_query,
    build_smb_enum,
)


def test_smb_enum_is_a_null_session():
    (argv,) = build_smb_enum(REGISTRY["smb_enum"].params.model_validate({"target": "10.66.2.13"}))
    assert argv[0] == "rpcclient"
    assert "-N" in argv                                  # no password
    assert argv[argv.index("-U") + 1] == ""              # empty user = null session
    cmd = argv[argv.index("-c") + 1]
    assert all(c in cmd for c in ("querydominfo", "enumdomusers"))


def test_ldap_query_binds_anonymously():
    (argv,) = build_ldap_query(
        LdapQuery(target="10.66.2.13", port=389, query="users", domain="dolos.lab"))
    assert argv[0] == "ldapsearch" and "-x" in argv      # simple bind, anonymous
    assert "-D" not in argv                              # no bind DN
    assert argv[argv.index("-b") + 1] == "DC=dolos,DC=lab"
    assert "(objectClass=user)" in argv


def test_ldap_users_query_needs_a_domain():
    with pytest.raises(ValidationError):
        LdapQuery(target="10.66.2.13", query="users")    # no domain -> no base DN
    LdapQuery(target="10.66.2.13", query="rootdse")      # rootdse needs none


def test_kerbrute_is_always_userenum_with_a_bundled_list():
    (argv,) = build_kerbrute_userenum(
        KerbruteUserenum(target="10.66.2.13", domain="dolos.lab", userlist="common"))
    assert argv[0] == "kerbrute" and argv[1] == "userenum"   # never bruteforce/passwordspray
    assert argv[argv.index("-d") + 1] == "dolos.lab"
    assert argv[-1].endswith("arsenal/users/common.txt")


@pytest.mark.parametrize("userlist", ["/etc/passwd", "rockyou", "../users/common"])
def test_kerbrute_refuses_an_unknown_userlist(userlist):
    with pytest.raises(ValidationError):
        KerbruteUserenum(target="10.66.2.13", domain="dolos.lab", userlist=userlist)


@pytest.mark.parametrize("action", sorted(REGISTRY))
def test_nmap_never_asks_this_hosts_resolver(action):
    # nmap resolves the hosts it finds through this host's resolver, which may be public:
    # the cage adds -n. Only reverse_dns_sweep resolves, and only at the server it names.
    from pta.cage.executor import _no_dns
    for argv in map(_no_dns, _argvs(action)):
        if argv[:1] != ["nmap"]:
            continue
        if action == "reverse_dns_sweep":
            assert "-R" in argv and "--dns-servers" in argv and "-n" not in argv
        else:
            assert argv[1] == "-n", (action, argv)
