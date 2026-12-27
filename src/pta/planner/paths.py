"""Possible attack paths, for the report: what an attacker could try next, given what the run saw.

Analysis only. Nothing here sends a packet, proposes a step or reaches the cage, and no path
holds a command, a tool or an exploit. Fixed rules, no AI: the same findings always give the
same paths. Each path names

  * its evidence: what this run observed, on which hosts;
  * the possible next steps, with their ATT&CK technique. Dolos tested none of them;
  * what has to be true for it to work, which Dolos does not know;
  * how to close it, and where an attempt would show.

Something that was not measured is never evidence: a host whose SMB signing is unknown gives
no relay path.

The report turns the paths into a work list: each path has a fixed impact class, by what an
attacker would gain, and a concrete action per host. There is no risk score.

  * high: accounts or the domain (passing on a logon, certificate enrollment, known
    accounts with a place to log on, service accounts to crack offline);
  * medium: data or a foothold (file shares, NFS exports, SMBv1, trusts, remote management);
  * low: information that helps plan an attack (zone transfer, SNMP, WordPress, mail).

Within a class, paths that need the fewest assumptions come first, then those on most hosts.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from pta.planner.netmap import ROLE_PORTS

if TYPE_CHECKING:
    from pta.planner.subnet_recon import HostState

Hosts = Mapping[str, "HostState"]

DOMAIN_SOURCES = ("Kerberos", "SMB null session", "anonymous LDAP")
LOGIN_PORTS = {88: "Kerberos", 389: "LDAP", 445: "SMB", 3389: "RDP", 5985: "WinRM"}
MANAGEMENT_PORTS = ROLE_PORTS["remote management"]
STANDARD_SHARES = {"SYSVOL", "NETLOGON", "ADMIN$", "C$", "PRINT$"}   # say nothing by themselves


@dataclass(frozen=True)
class AttackPath:
    id: str
    title: str
    hosts: list[str]
    evidence: list[str]
    steps: list[tuple[str, str]]     # (what an attacker could try, ATT&CK technique)
    assumptions: list[str]
    close: str
    detect: str


def _safe(text: str) -> str:
    """A name that came from a scanned host, reduced to harmless characters."""
    return re.sub(r"[^\w .$/@-]", "", text)[:40].strip()


def _names(items: list[str], limit: int = 5) -> str:
    shown = [s for s in map(_safe, items) if s]
    more = len(shown) - limit
    return ", ".join(shown[:limit]) + (f" and {more} more" if more > 0 else "")


def _n(count: int, what: str) -> str:
    return f"{count} {what}" + ("" if count == 1 else "s")


def _sorted(ips: list[str]) -> list[str]:
    return sorted(set(ips), key=ipaddress.ip_address)


def _shares(hosts: Hosts) -> dict[str, list[str]]:
    found = {ip: [n for kind, n in h.shares if kind == "Disk"
                  and n.upper() not in STANDARD_SHARES] for ip, h in hosts.items()}
    return {ip: names for ip, names in found.items() if names}


# --- the rules: each returns one path, or None without its evidence --------------------------


def _password_spraying(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    evidence, where, anonymous = [], [], set()
    for ip, h in hosts.items():
        for source in DOMAIN_SOURCES:
            if h.users_by.get(source):
                evidence.append(f"{_n(len(h.users_by[source]), 'account name')} confirmed by "
                                f"{ip} over {source}, without a password")
                where.append(ip)
                if source != "Kerberos":
                    anonymous.add(source)
    logins = {ip: [n for p, n in LOGIN_PORTS.items() if p in h.services]
              for ip, h in hosts.items()}
    logins = {ip: names for ip, names in logins.items() if names}
    if not where or not logins:
        return None
    evidence += [f"{ip} accepts logons over {', '.join(names)}" for ip, names in logins.items()]
    evidence += _policy_evidence(hosts)
    steps = [("try a few common passwords against every known account", "T1110.003"),
             ("log on with an account that was guessed", "T1078.002")]
    shares = _shares(hosts)
    if shares:
        steps.append(("read the file shares that account may open", "T1039"))
        evidence += [f"{ip} lists shares: {_names(n)}" for ip, n in shares.items()]
    close = ("Multi-factor authentication where it is possible, a ban on common passwords, and a "
             "lockout policy that counts per account.")
    if anonymous:
        close += f" Turn off account listing over {' and '.join(sorted(anonymous))}."
    return AttackPath(
        "password-spraying", "Known account names and a place to log on with them",
        _sorted(where), evidence, steps, ["at least one account has a common password",
                "no second factor or lockout stops the attempts"],
        close, "Failed logons for many accounts from one source in a short time (Windows events "
        "4625 and 4771).")


def _policy_evidence(hosts: Hosts) -> list[str]:
    """The measured password policy, as the defender reads it: how much guessing it allows."""
    out = []
    for ip, h in hosts.items():
        policy = h.password_policy
        if not policy:
            continue
        parts = []
        if isinstance(policy.get("min_length"), int):
            parts.append(f"minimum length {policy['min_length']}")
        if "complexity" in policy:
            parts.append("complexity " + ("required" if policy["complexity"] else "not required"))
        threshold = policy.get("lockout_threshold")
        if isinstance(threshold, int):
            parts.append("no account lockout" if threshold == 0
                         else f"lockout after {threshold} failed logons")
        if parts:
            out.append(f"{ip} gave its password policy without a logon: {', '.join(parts)}")
    return out


def _adcs_web(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = [ip for ip, h in hosts.items() if h.adcs]
    if not where:
        return None
    return AttackPath(
        "adcs-web-enrollment", "Certificate enrollment open over the web", _sorted(where),
        [f"{ip} publishes AD Certificate Services web enrollment (/certsrv/)"
         for ip in _sorted(where)],
        [("pass an intercepted logon on to the enrollment pages and obtain a certificate "
          "for that account", "T1649"),
         ("log on with that certificate", "T1550")],
        ["the attacker can intercept a logon, for example of a domain controller",
         "the enrollment pages accept NTLM without Extended Protection"],
        "Turn off web enrollment if it is not needed; otherwise require HTTPS with Extended "
        "Protection for Authentication and turn off NTLM on it.",
        "Certificate requests (CA event 4886 and 4887) for machine or admin accounts from an "
        "unexpected source.")


def _trusts(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    found = {ip: h.trusts for ip, h in hosts.items() if h.trusts}
    if not found:
        return None
    return AttackPath(
        "domain-trusts", "Routes into other domains", _sorted(list(found)),
        [f"{ip} names trusts with {_names(list(t))}, readable without a logon"
         for ip, t in found.items()],
        [("use an account of one domain to read or log on in a domain that trusts it",
          "T1078.002")],
        ["the trust direction lets accounts of this domain in",
         "the attacker first holds an account in one of the domains"],
        "Review each trust: remove the ones not needed, and use selective authentication and "
        "SID filtering on the others.",
        "Logons and Kerberos referrals (Windows event 4769) across the trust from accounts that "
        "never used it before.")


def _smb_relay(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = [ip for ip, h in hosts.items() if h.smb_signing is False]
    if not where:
        return None
    return AttackPath(
        "smb-relay", "Passing on a logon to a server without SMB signing", _sorted(where),
        [f"{ip} does not require SMB signing" for ip in _sorted(where)],
        [("intercept a logon on the network and pass it on to this server", "T1557.001")],
        ["the attacker can intercept a logon, for example on the same segment",
         "the intercepted account has rights on this server"],
        "Require SMB signing on servers and clients; turn off LLMNR and NetBIOS name resolution.",
        "Logons (Windows event 4624) whose workstation name does not match the source address.")


def _smbv1(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = [ip for ip, h in hosts.items() if h.smbv1]
    if not where:
        return None
    return AttackPath(
        "smbv1", "An outdated file sharing protocol", _sorted(where),
        [f"{ip} still offers SMBv1" for ip in _sorted(where)],
        [("abuse a known weakness in the old protocol", "T1210")],
        ["the host misses security updates"],
        "Turn off SMBv1. Isolate a device that cannot do without it.",
        "SMBv1 sessions in network telemetry or in the server's SMB audit log.")


def _open_shares(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    shares = _shares(hosts)
    if not shares:
        return None
    return AttackPath(
        "file-shares", "File shares visible without a logon", _sorted(list(shares)),
        [f"{ip} lists {_n(len(n), 'share')} without credentials: {_names(n)}"
         for ip, n in shares.items()],
        [("collect files from a share", "T1039"),
         ("look for passwords in those files", "T1552.001")],
        ["a share can be read without a logon; Dolos saw the names and opened nothing"],
        "Turn off guest access and anonymous listing; review who may read each share.",
        "Anonymous logons, and one source opening many files (Windows events 4624 and 5145).")


def _nfs_exports(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = {ip: h.exports for ip, h in hosts.items() if h.exports}
    if not where:
        return None
    return AttackPath(
        "nfs-exports", "NFS exports visible on the network", _sorted(list(where)),
        [f"{ip} exports {_names(e)}" for ip, e in where.items()],
        [("mount an export and collect its files", "T1039")],
        ["the export allows the attacker's address; Dolos mounted nothing"],
        "Limit each export to named hosts, and use NFSv4 with Kerberos.",
        "Mount requests from an address that is not a known client.")


def _snmp_public(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = [ip for ip, h in hosts.items() if h.snmp]
    if not where:
        return None
    return AttackPath(
        "snmp-public", "Device information for anyone who asks", _sorted(where),
        [f"{ip} answers SNMP on the default community 'public'" for ip in _sorted(where)],
        [("read the device's configuration data to plan further steps", "T1602.001")], [],
        "Use SNMPv3, or at least another community, limited to the monitoring server.",
        "SNMP requests from any address other than the monitoring server.")


def _zone_transfer(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = {ip: h.zone for ip, h in hosts.items() if h.zone}
    if not where:
        return None
    return AttackPath(
        "zone-transfer", "The DNS zone as a list of targets", _sorted(list(where)),
        [f"{ip} handed out its zone: {_n(len(z), 'name')}" for ip, z in where.items()],
        [("pick targets by name, such as backup or VPN servers", "T1590.002")], [],
        "Allow zone transfers only to the secondary name servers.",
        "Zone transfer requests (AXFR) from any other address.")


def _wordpress(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = {ip: h for ip, h in hosts.items() if h.wordpress or h.users_by.get("WordPress")}
    if not where:
        return None
    evidence, steps, assumptions = [], [], []
    if any(h.wordpress for h in where.values()):
        steps.append(("abuse a weakness in an outdated component", "T1190"))
        assumptions.append("a component is outdated; Dolos did not check versions against "
                           "known vulnerabilities")
    if any(h.users_by.get("WordPress") for h in where.values()):
        steps.append(("try common passwords on the authors' accounts", "T1110.003"))
        assumptions.append("an author has a common password and no second factor")
    for ip, h in where.items():
        if h.wordpress:
            evidence.append(f"{ip} shows its WordPress components: {_names(h.wordpress)}")
        if h.users_by.get("WordPress"):
            evidence.append(f"{ip} shows {_n(len(h.users_by['WordPress']), 'author account')}")
    return AttackPath(
        "wordpress", "The WordPress site as a way in", _sorted(list(where)), evidence, steps,
        assumptions, "Update the site and its components, remove unused ones, hide author names, "
        "and put a second factor on the login page.",
        "Many requests for component paths or the login page from one source.")


def _phishing(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = {ip: h.users_by["SMTP"] for ip, h in hosts.items() if h.users_by.get("SMTP")}
    if not where:
        return None
    return AttackPath(
        "phishing", "Mail to addresses that are known to exist", _sorted(list(where)),
        [f"{ip} confirmed {len(u)} mail address{'' if len(u) == 1 else 'es'}"
         for ip, u in where.items()],
        [("send targeted mail to the confirmed addresses", "T1566")],
        ["the mail filter lets the message through", "a recipient acts on it"],
        "Let the mail server answer the same for known and unknown recipients; keep mail "
        "filtering and awareness up to date.",
        "Many recipient checks without a message from one source.")


def _remote_management(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    evidence, where = [], []
    for seg in net.get("segments", []):
        if not seg.get("hops"):     # Dolos's own segment, or a distance that is not known
            continue
        for ip in seg["hosts"]:
            ports = sorted(set(hosts[ip].services) & MANAGEMENT_PORTS) if ip in hosts else []
            if ports:
                where.append(ip)
                evidence.append(f"{ip} in {seg['network']} answers on management port"
                                f"{'s' if len(ports) > 1 else ''} "
                                f"{', '.join(map(str, ports))} from another segment")
    if not where:
        return None
    return AttackPath(
        "remote-management", "Remote management reachable from another segment", _sorted(where),
        evidence, [("log on remotely and move on from there", "T1021")],
        ["the attacker has valid credentials for this host"],
        "Allow management ports only from a management network or a jump host.",
        "Remote logons that do not come from the management network.")


def _in_groups(account: str, breach: dict[str, Any]) -> list[str]:
    """The privileged groups that list this account as a direct member."""
    return [str(g.get("group")) for g in breach.get("admins") or []
            if account.lower() in {str(m).lower() for m in g.get("members") or []}]


def _kerberoast(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    """Only after an assumed-breach run: the supplied account read which accounts have a
    service principal name. Any account in the domain can do the same."""
    breach = net.get("breach") or {}
    found: dict[str, list[str]] = {}
    for a in breach.get("spn_accounts") or []:
        found.setdefault(str(a["dc"]), []).append(str(a["account"]))
    if not found:
        return None
    evidence = [f"{ip} lists {_n(len(names), 'account')} with a service principal name to any "
                f"account in the domain: {_names(names)}" for ip, names in found.items()]
    for ip, names in found.items():
        for name in names:
            if groups := _in_groups(name, breach):
                evidence.append(f"{ip} lists {_safe(name)} as a member of {_names(groups)}")
    return AttackPath(
        "kerberoasting", "Service accounts whose password can be guessed offline",
        _sorted(list(found)), evidence,
        [("ask for a service ticket and guess the account's password offline", "T1558.003"),
         ("log on as the service account", "T1078.002")],
        ["the attacker holds any one account in the domain, as this run did",
         "the service account has a password that can be guessed; Dolos asked for no ticket"],
        "Use group managed service accounts, or random passwords of at least 25 characters; "
        "allow only AES for their tickets, and keep them out of privileged groups.",
        "Service ticket requests (Windows event 4769) for several service accounts from one "
        "source in a short time, or with RC4 encryption (type 0x17).")


WEB_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8888}


def _vulnerable(hosts: Hosts) -> dict[str, list[tuple[int, dict[str, Any]]]]:
    """Per host the ports whose exact version is inside the range of a known exploited CVE."""
    found = {ip: [(port, v) for port, v in sorted(h.vulns.items())
                  if v.get("outcome") == "vulnerable" and v.get("cves")]
             for ip, h in hosts.items()}
    return {ip: ports for ip, ports in found.items() if ports}


def _product(v: dict[str, Any]) -> str:
    """Vendor, product and version from the CPE: parsed fields, no banner text."""
    parts = (v.get("cpe") or "").split(":")[2:5]
    return _safe(" ".join(x.replace("_", " ") for x in parts if x)) or "the software"


def _known_exploited(hosts: Hosts, net: dict[str, Any]) -> AttackPath | None:
    where = _vulnerable(hosts)
    if not where:
        return None
    evidence, web, other = [], False, False
    for ip, ports in where.items():
        for port, v in ports:
            web, other = web or port in WEB_PORTS, other or port not in WEB_PORTS
            ids = [c["id"] for c in v["cves"]][:3]
            more = len(v["cves"]) - len(ids) + int(v.get("more") or 0)
            evidence.append(f"{ip}:{port} runs {_product(v)}, inside the range of "
                            f"{', '.join(map(_safe, ids))}"
                            + (f" and {more} more" if more > 0 else "")
                            + " (CISA KEV)")
    steps = []
    if web:
        steps.append(("exploit the known vulnerability in the public-facing service", "T1190"))
    if other:
        steps.append(("exploit the known vulnerability in the network service", "T1210"))
    return AttackPath(
        "known-exploited", "Known exploited vulnerabilities in the versions found",
        _sorted(list(where)), evidence, steps,
        ["the detected version is right", "the vendor did not backport a fix",
         "the vulnerable feature is turned on"],
        "Update the software to a fixed version; CISA sets a due date for each KEV entry.",
        "Exploit traffic to the service, followed by new processes or outbound connections "
        "from the host.")


RULES: tuple[Callable[[Hosts, dict[str, Any]], AttackPath | None], ...] = (
    _known_exploited, _password_spraying, _kerberoast, _smb_relay, _smbv1, _open_shares,
    _nfs_exports, _snmp_public, _zone_transfer, _wordpress, _phishing, _remote_management,
    _adcs_web, _trusts)


IMPACT: dict[str, str] = {
    "known-exploited": "high", "password-spraying": "high", "smb-relay": "high",
    "adcs-web-enrollment": "high", "kerberoasting": "high",
    "file-shares": "medium", "nfs-exports": "medium", "smbv1": "medium",
    "domain-trusts": "medium", "remote-management": "medium",
    "zone-transfer": "low", "snmp-public": "low", "wordpress": "low", "phishing": "low",
}
IMPACT_ORDER = {"high": 0, "medium": 1, "low": 2}


# --- where the advice comes from: maintained standards --------------------------------------
#
# Per route: ATT&CK mitigations (Enterprise ATT&CK v20.1; each one is linked there to a technique
# of the route), CIS Controls v8.1 safeguards by number only (their text is CIS's), and the
# Microsoft setting or guidance where one exists. Routes outside Windows have no Microsoft entry.

MITIGATIONS = {
    "M1015": "Active Directory Configuration", "M1016": "Vulnerability Scanning",
    "M1017": "User Training", "M1018": "User Account Management",
    "M1022": "Restrict File and Directory Permissions", "M1026": "Privileged Account Management",
    "M1027": "Password Policies",
    "M1032": "Multi-factor Authentication", "M1035": "Limit Access to Resource Over Network",
    "M1036": "Account Use Policies", "M1037": "Filter Network Traffic",
    "M1041": "Encrypt Sensitive Information", "M1042": "Disable or Remove Feature or Program",
    "M1051": "Update Software", "M1054": "Software Configuration",
}

REFERENCES: dict[str, dict[str, list[str]]] = {
    "known-exploited": {"mitre": ["M1051", "M1016"], "cis": ["7.4", "7.7"], "microsoft": []},
    "password-spraying": {
        "mitre": ["M1027", "M1032", "M1036"], "cis": ["5.2", "6.3", "6.4"],
        "microsoft": ["Network access: Do not allow anonymous enumeration of SAM accounts and "
                      "shares",
                      "Network access: Restrict anonymous access to Named Pipes and Shares"]},
    "kerberoasting": {
        "mitre": ["M1041", "M1027", "M1026"], "cis": ["5.2", "5.4", "5.5"],
        "microsoft": ["Group Managed Service Accounts",
                      "Network security: Configure encryption types allowed for Kerberos"]},
    "smb-relay": {
        "mitre": ["M1037", "M1042"], "cis": ["4.1", "12.2"],
        "microsoft": ["Microsoft network server: Digitally sign communications (always)",
                      "Turn off multicast name resolution (LLMNR)"]},
    "smbv1": {
        "mitre": ["M1042", "M1051"], "cis": ["4.8"],
        "microsoft": ["Microsoft's SMB guidance: disable SMBv1 (SMB1 = 0 under "
                      "LanmanServer\\Parameters)"]},
    "file-shares": {
        "mitre": ["M1022"], "cis": ["3.3"],
        "microsoft": ["Network access: Restrict anonymous access to Named Pipes and Shares"]},
    "nfs-exports": {"mitre": [], "cis": ["3.3", "4.8"], "microsoft": []},
    "snmp-public": {"mitre": ["M1041", "M1037", "M1054"], "cis": ["4.6", "3.10"],
                    "microsoft": []},
    "zone-transfer": {"mitre": ["M1054"], "cis": ["4.1"], "microsoft": []},
    "wordpress": {"mitre": ["M1051", "M1016", "M1032"], "cis": ["7.4", "6.3"], "microsoft": []},
    "phishing": {"mitre": ["M1054", "M1017"], "cis": ["4.1", "14.1"], "microsoft": []},
    "remote-management": {
        "mitre": ["M1035", "M1032", "M1042"], "cis": ["4.4", "6.4", "13.4"],
        "microsoft": ["Require user authentication for remote connections by using Network "
                      "Level Authentication"]},
    "adcs-web-enrollment": {
        "mitre": ["M1042", "M1041", "M1015"], "cis": ["4.8", "3.10"],
        "microsoft": ["KB5005413: Extended Protection for Authentication and HTTPS only on "
                      "Certificate Authority Web Enrollment, NTLM off"]},
    "domain-trusts": {"mitre": ["M1018"], "cis": ["6.8"], "microsoft": []},
}


def references(path_id: str) -> dict[str, list[str]]:
    ref = REFERENCES[path_id]
    return {"mitre": [f"{m} {MITIGATIONS[m]}" for m in ref["mitre"]],
            "cis": [f"CIS Controls {c}" for c in ref["cis"]],
            "microsoft": list(ref["microsoft"])}


# --- what to do, per host: the work list ---------------------------------------------------


def _do_accounts(ip: str, h: HostState, net: dict[str, Any]) -> str:
    todo = []
    anonymous = [s for s in ("SMB null session", "anonymous LDAP") if h.users_by.get(s)]
    if anonymous:
        todo.append(f"turn off account listing over {' and '.join(anonymous)} "
                    "(RestrictAnonymous, no anonymous LDAP reads)")
    policy = h.password_policy
    if isinstance(policy.get("min_length"), int) and policy["min_length"] < 12:
        todo.append(f"raise the minimum password length from {policy['min_length']} to 12 "
                    "or more")
    if policy.get("lockout_threshold") == 0:
        todo.append("set an account lockout threshold")
    if policy:
        todo.append("stop handing out the password policy without a logon")
    logins = [n for p, n in LOGIN_PORTS.items() if p in h.services]
    if logins:
        todo.append(f"require multi-factor authentication for logons over {', '.join(logins)}")
    if h.users_by.get("Kerberos") and not anonymous:
        todo.append("Kerberos confirms names by design: watch for AS-REQ bursts (event 4768)")
    return "; ".join(todo) or "review which accounts this host confirms to anyone"


def _do_kerberoast(ip: str, h: HostState | None, net: dict[str, Any]) -> str:
    breach = net.get("breach") or {}
    names = [str(a["account"]) for a in breach.get("spn_accounts") or [] if a["dc"] == ip]
    todo = [f"give {_names(names)} a random password of at least 25 characters, or replace it "
            "with a group managed service account", "allow only AES for its Kerberos tickets"]
    todo += [f"take {_safe(n)} out of {_names(groups)}" for n in names
             if (groups := _in_groups(n, breach))]
    return "; ".join(todo)


def _do_shares(ip: str, h: HostState, net: dict[str, Any]) -> str:
    names = _shares({ip: h}).get(ip, [])
    return f"remove guest and anonymous access to {_names(names)}"


def _do_remote(ip: str, h: HostState, net: dict[str, Any]) -> str:
    ports = ", ".join(map(str, sorted(set(h.services) & MANAGEMENT_PORTS)))
    return f"allow port{'s' if ',' in ports else ''} {ports} only from the management network"


def _do_wordpress(ip: str, h: HostState, net: dict[str, Any]) -> str:
    todo = []
    if h.wordpress:
        todo.append(f"update or remove {_names(h.wordpress, 3)}")
    if h.users_by.get("WordPress"):
        todo.append("hide the author archives and put a second factor on wp-login.php")
    return "; ".join(todo)


def _do_update(ip: str, h: HostState, net: dict[str, Any]) -> str:
    items = [f"{_product(v)} on port {port} ({', '.join(c['id'] for c in v['cves'][:2])})"
             for port, v in _vulnerable({ip: h}).get(ip, [])]
    return "update " + "; ".join(items)


ACTIONS: dict[str, Callable[[str, HostState, dict[str, Any]], str]] = {
    "known-exploited": _do_update,
    "password-spraying": _do_accounts,
    "kerberoasting": _do_kerberoast,
    "smb-relay": lambda ip, h, n: (
        "require SMB signing (Group Policy 'Microsoft network server: Digitally sign "
        "communications (always)', or 'server signing = mandatory' in Samba)"),
    "smbv1": lambda ip, h, n: (
        "turn off SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false, or "
        "'server min protocol = SMB2' in Samba)"),
    "file-shares": _do_shares,
    "nfs-exports": lambda ip, h, n: f"limit {_names(h.exports, 3)} to named client hosts",
    "snmp-public": lambda ip, h, n: (
        "replace the community 'public' with SNMPv3, allowed only from the monitoring server"),
    "zone-transfer": lambda ip, h, n: (
        "allow zone transfers only to the secondary name servers (allow-transfer)"),
    "wordpress": _do_wordpress,
    "phishing": lambda ip, h, n: (
        "answer the same for unknown and known recipients (no VRFY, no early RCPT rejects)"),
    "remote-management": _do_remote,
    "adcs-web-enrollment": lambda ip, h, n: (
        "turn off web enrollment on /certsrv/, or require HTTPS with Extended Protection "
        "and turn off NTLM there"),
    "domain-trusts": lambda ip, h, n: (
        f"review the trust{'s' if len(h.trusts or []) > 1 else ''} with "
        f"{_names(list(h.trusts or []), 3)}: remove what is not needed, use selective "
        "authentication and SID filtering on the rest"),
}


def attack_paths(hosts: Hosts, network: dict[str, Any],
                 breach: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The paths that follow from these findings, as a work list: by impact class, then
    fewest assumptions, then most hosts. Each carries what to do on each of its hosts.
    `breach`: what an assumed-breach run read with its account (planner/breach.py)."""
    network = {**network, "breach": breach}
    ordered = {ip: hosts[ip] for ip in sorted(hosts, key=ipaddress.ip_address)}
    found = [p for rule in RULES if (p := rule(ordered, network)) is not None]
    found.sort(key=lambda p: (IMPACT_ORDER[IMPACT[p.id]], len(p.assumptions),
                              -len(p.hosts)))   # stable: then rule order
    return [{**asdict(p), "steps": [{"what": w, "technique": t} for w, t in p.steps],
             "impact": IMPACT[p.id], "references": references(p.id),
             "actions": [{"host": ip, "do": ACTIONS[p.id](ip, ordered.get(ip), network)}
                         for ip in p.hosts if ip in ordered or p.id == "kerberoasting"]}
            for p in found]
