"""The action registry: the complete, closed list of things the simulator can do.

Design rules (do not relax these without a review):
  * An action is a typed parameter model plus a builder that returns fixed argv lists.
  * Every parameter is an IP literal, a bounded int, or a Literal from a fixed set.
    Free-form strings never reach argv, so flag/shell injection has nothing to grab.
  * Only binaries in ALLOWED_BINARIES may appear as argv[0].
  * The registry lives in code. Configuration can narrow scope; it cannot add actions.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALLOWED_BINARIES: frozenset[str] = frozenset(
    {"nmap", "curl", "smbclient", "httpx", "ffuf", "rpcclient", "ldapsearch", "kerbrute", "dig"})

# --- bundled resources --------------------------------------------------------------
#
# Some tools read a wordlist or a username list. These are NEVER taken from the caller: a
# parameter names one of a fixed set of files shipped inside the package, and the builder maps
# that name to its on-disk path. So no caller-supplied path or list ever reaches a command
# line, and the exact contents are auditable in the repository (src/pta/arsenal/).

_ARSENAL = Path(__file__).resolve().parent.parent / "arsenal"

# The only wordlists and username lists that exist. Add a file AND its name here to ship one.
Wordlist = Literal["common-small"]
UserList = Literal["common"]
MailUserList = Literal["mail"]   # starts with postmaster, which every mail server must accept


def bundled_path(category: Literal["wordlists", "users", "scripts"], name: str) -> str:
    """Absolute path of a bundled resource, by category and bare name (no extension, no path).

    Refuses anything that is not a plain name, so the value from a params model can never walk
    out of the arsenal directory even if a validator were ever loosened.
    """
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        raise ValueError(f"not a bundled resource name: {name!r}")
    suffix = "nse" if category == "scripts" else "txt"
    path = (_ARSENAL / category / f"{name}.{suffix}").resolve()
    if path.parent != (_ARSENAL / category).resolve() or not path.is_file():
        raise ValueError(f"no bundled {category} resource named {name!r}")
    return str(path)

Port = Annotated[int, Field(ge=1, le=65535)]
Timing = Literal[2, 3, 4]  # nmap -T2..-T4; -T5 ("insane") is deliberately excluded
# nmap --scan-delay in seconds. Set by the run's pace through the cage's policy, never by the
# planner: the cage overwrites whatever a proposal says.
ScanDelay = Literal[0, 120]


def _delay(seconds: int) -> list[str]:
    return ["--scan-delay", f"{seconds}s"] if seconds else []

# NSE scripts restricted to the "safe"/"discovery" categories, by explicit name only.
SAFE_NSE_SCRIPTS = Literal[
    "banner",
    "http-title",
    "http-headers",
    "ssh-hostkey",
    "ssl-cert",
    "smb-protocols",
    # Windows and Active Directory. Each reads what the service hands out to any client:
    # SMB signing and clock, the LDAP RootDSE (domain and DC names), NTLM info from an
    # RDP, SQL Server or web login (computer, domain and OS build). No credentials.
    "smb2-security-mode",
    "smb2-time",
    "ldap-rootdse",
    "rdp-ntlm-info",
    "rdp-enum-encryption",
    "ms-sql-info",
    "ms-sql-ntlm-info",
    "http-ntlm-info",
    # Mail, remote desktop and databases: what each service tells any client that connects.
    # The commands a mail server offers (and the host name in its greeting), NTLM names from
    # mail logins, a VNC server's protocol and security types, a MongoDB build. No logins.
    "smtp-commands",
    "smtp-ntlm-info",
    "imap-ntlm-info",
    "pop3-ntlm-info",
    "vnc-info",
    "mongodb-info",
]

# Ports a TCP host discovery knocks on: what Windows and Linux servers commonly answer when
# ICMP is filtered, as it is by default by the Windows firewall and many cloud security
# groups. Fewer than 10, so a sweep never looks like a port scan of one host.
TCP_DISCOVERY_PORTS = (22, 80, 135, 139, 443, 445, 3389, 5985)

# A DNS domain: lowercase labels of letters, digits and hyphens, at least two of them.
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Fixed list of paths an automated recon agent typically probes. Response bodies are
# discarded; only the status code is kept.
HTTP_PATHS = Literal[
    "/",
    "/robots.txt",
    "/login",
    "/admin",
    "/api",
    "/server-status",
    "/.git/HEAD",
    "/.env",
    "/backup",
    "/wp-login.php",
]


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    def scope_targets(self) -> list[str]:
        """Every host or network this action will touch; checked against scope before running."""
        raise NotImplementedError

    def scope_skips(self) -> list[str]:
        """Addresses inside a network target that the action leaves out (nmap --exclude)."""
        return []


def _ipv4(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"{value!r} is not an IP address") from exc
    if not isinstance(addr, ipaddress.IPv4Address):
        raise ValueError("only IPv4 targets are supported")
    return str(addr)


class _HostParams(_Params):
    target: str

    @field_validator("target")
    @classmethod
    def _target_is_ip(cls, v: str) -> str:
        return _ipv4(v)

    def scope_targets(self) -> list[str]:
        return [self.target]


def _port_list(ports: list[int]) -> str:
    return ",".join(str(p) for p in sorted(set(ports)))


# --- ping_sweep ---------------------------------------------------------------------


def _ipv4_network(value: str) -> str:
    net = ipaddress.ip_network(value, strict=True)
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("only IPv4 networks are supported")
    return str(net.network_address) if net.prefixlen == 32 else str(net)


class PingSweep(_Params):
    network: str
    # Addresses or CIDRs to leave out. The executor adds every configured exclusion inside the
    # network that is missing here, so this can only make a sweep smaller.
    exclude: Annotated[list[str], Field(max_length=64)] = []
    # default: nmap's own probes (ICMP echo and timestamp, TCP 443 SYN, TCP 80 ACK).
    # tcp: ICMP echo plus TCP SYN to the usual server ports, for networks that drop ICMP.
    # arp: ARP only (the link layer), for the segment Dolos is on; finds hosts that drop every
    # IP probe. It leaves no trace in Zeek or firewall logs. On a routed network nmap cannot
    # use ARP and falls back to its IP probes.
    probes: Literal["default", "tcp", "arp"] = "default"
    # Also trace the route to each live host: routers on the way answer, which shows the
    # segments in between. The cage refuses it unless the configuration turns it on.
    traceroute: bool = False
    timing: Timing = 3
    scan_delay: ScanDelay = 0

    @field_validator("network")
    @classmethod
    def _network_is_cidr(cls, v: str) -> str:
        net = ipaddress.ip_network(v, strict=True)
        if not isinstance(net, ipaddress.IPv4Network):
            raise ValueError("only IPv4 networks are supported")
        return str(net)

    @field_validator("exclude")
    @classmethod
    def _exclude_are_ips(cls, v: list[str]) -> list[str]:
        return [_ipv4_network(x) for x in v]

    def scope_targets(self) -> list[str]:
        return [self.network]

    def scope_skips(self) -> list[str]:
        return list(self.exclude)


def build_ping_sweep(p: PingSweep) -> list[list[str]]:
    # --send-ip: use IP-level probes (ICMP echo/timestamp, TCP 80/443) even on a local
    # segment, where nmap would otherwise only send ARP. ARP leaves no trace in Zeek or
    # firewall logs, and a sweep across a router never uses it anyway.
    skip = ["--exclude", ",".join(p.exclude)] if p.exclude else []
    probes = []
    if p.probes == "tcp":
        probes = ["-PE", "-PS" + ",".join(map(str, TCP_DISCOVERY_PORTS)), "-PA80"]
    trace = ["--traceroute"] if p.traceroute else []
    if p.probes == "arp":
        return [["nmap", "-sn", "-PR", f"-T{p.timing}", *_delay(p.scan_delay), *trace, *skip,
                 "-oX", "-", p.network]]
    return [["nmap", "-sn", "--send-ip", f"-T{p.timing}", *_delay(p.scan_delay), *probes,
             *trace, *skip, "-oX", "-", p.network]]


# --- port_scan ----------------------------------------------------------------------


MAX_SCAN_TARGETS = 32


class PortScan(_Params):
    # One host, or several in one step: the same scan, with each host checked against the
    # scope on its own.
    target: str | None = None
    targets: Annotated[list[str], Field(min_length=1, max_length=MAX_SCAN_TARGETS)] | None = None
    technique: Literal["connect", "syn"] = "connect"
    ports: Annotated[list[Port], Field(min_length=1, max_length=1024)] | None = None
    top_ports: Annotated[int, Field(ge=1, le=1000)] | None = None
    timing: Timing = 3
    scan_delay: ScanDelay = 0

    @field_validator("target")
    @classmethod
    def _target_is_ip(cls, v: str | None) -> str | None:
        return None if v is None else _ipv4(v)

    @field_validator("targets")
    @classmethod
    def _targets_are_ips(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else list(dict.fromkeys(_ipv4(t) for t in v))

    @model_validator(mode="after")
    def _one_port_selector(self) -> PortScan:
        if self.ports is not None and self.top_ports is not None:
            raise ValueError("give either ports or top_ports, not both")
        if (self.target is None) == (self.targets is None):
            if self.target is None:
                raise ValueError("no target given: name the host to scan")
            raise ValueError("give either target or targets, not both")
        return self

    def scope_targets(self) -> list[str]:
        return [self.target] if self.target is not None else list(self.targets or [])


def build_port_scan(p: PortScan) -> list[list[str]]:
    flag = "-sT" if p.technique == "connect" else "-sS"
    selector = ["-p", _port_list(p.ports)] if p.ports else ["--top-ports", str(p.top_ports or 100)]
    return [["nmap", flag, "-Pn", f"-T{p.timing}", *_delay(p.scan_delay), *selector, "-oX", "-",
             *p.scope_targets()]]


# --- service_detect -----------------------------------------------------------------


class ServiceDetect(_HostParams):
    ports: Annotated[list[Port], Field(min_length=1, max_length=100)]
    intensity: Annotated[int, Field(ge=0, le=7)] = 5
    timing: Timing = 3


def build_service_detect(p: ServiceDetect) -> list[list[str]]:
    return [
        [
            "nmap", "-sT", "-Pn", "-sV", "--version-intensity", str(p.intensity),
            f"-T{p.timing}", "-p", _port_list(p.ports), "-oX", "-", p.target,
        ]
    ]


# --- vuln_scan ----------------------------------------------------------------------
#
# What an attacker does next with versions: look them up. On the network this is exactly
# service_detect (nmap -sV, no vulnerability probes); the cage then compares the CPEs nmap
# reports with the local list of known exploited vulnerabilities (planner/vulns.py).


class VulnScan(_HostParams):
    ports: Annotated[list[Port], Field(min_length=1, max_length=32)]
    intensity: Annotated[int, Field(ge=0, le=7)] = 7
    timing: Timing = 3


def build_vuln_scan(p: VulnScan) -> list[list[str]]:
    return build_service_detect(ServiceDetect(target=p.target, ports=p.ports,
                                              intensity=p.intensity, timing=p.timing))


# --- nse_safe -----------------------------------------------------------------------


class NseSafe(_HostParams):
    ports: Annotated[list[Port], Field(min_length=1, max_length=100)]
    scripts: Annotated[list[SAFE_NSE_SCRIPTS], Field(min_length=1, max_length=6)]
    timing: Timing = 3


def build_nse_safe(p: NseSafe) -> list[list[str]]:
    scripts = ",".join(sorted(set(p.scripts)))
    return [
        [
            "nmap", "-sT", "-Pn", f"-T{p.timing}", "-p", _port_list(p.ports),
            f"--script={scripts}", "-oX", "-", p.target,
        ]
    ]


# --- http_probe ---------------------------------------------------------------------


class HttpProbe(_HostParams):
    port: Port = 80
    scheme: Literal["http", "https"] = "http"
    method: Literal["GET", "HEAD"] = "GET"
    paths: Annotated[list[HTTP_PATHS], Field(min_length=1, max_length=10)]


def build_http_probe(p: HttpProbe) -> list[list[str]]:
    method = ["-I"] if p.method == "HEAD" else []
    tls = ["-k"] if p.scheme == "https" else []
    return [
        [
            "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5",
            *method, *tls, f"{p.scheme}://{p.target}:{p.port}{path}",
        ]
        for path in dict.fromkeys(p.paths)  # dedupe, keep order
    ]


# --- smb_list_shares ----------------------------------------------------------------


class SmbListShares(_HostParams):
    pass


def build_smb_list_shares(p: SmbListShares) -> list[list[str]]:
    # Share listing without a password: -N = no password (smbclient still sends the local
    # user name, which the server maps to guest), -g = grepable output. No file access.
    return [["smbclient", "-L", f"//{p.target}", "-N", "-g"]]


# --- dns_srv_lookup -----------------------------------------------------------------


class DnsSrvLookup(_HostParams):
    """Ask one in-scope DNS server (usually a domain controller) for a domain's SRV records."""

    domain: str

    @field_validator("domain")
    @classmethod
    def _domain_is_dns_name(cls, v: str) -> str:
        if not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v


def build_dns_srv_lookup(p: DnsSrvLookup) -> list[list[str]]:
    # dns-srv-enum asks the given server for the well-known SRV names of a domain: the DC
    # locator records (_ldap, _kerberos, _gc, _kpasswd) and a few others. -sn -Pn: no ping,
    # no port scan; the only packets are the DNS queries to the target.
    return [[
        "nmap", "-sn", "-Pn", "--dns-servers", p.target, "--script=dns-srv-enum",
        f"--script-args=dns-srv-enum.domain={p.domain}", "-oX", "-", p.target,
    ]]


# --- web_fingerprint / web_content_scan ---------------------------------------------
#
# Two web tools an agent reaches for after a web port is found. Both send only GET requests
# and read what comes back; neither posts, authenticates or writes. httpx (ProjectDiscovery)
# runs with -duc so it never contacts the internet to check for updates: a run stays inside the
# target network.


class WebFingerprint(_HostParams):
    port: Port = 80
    scheme: Literal["http", "https"] = "http"


def build_web_fingerprint(p: WebFingerprint) -> list[list[str]]:
    # The scheme asked for, then the other one: a port number does not tell which it speaks.
    # The spec's first_answer stops after the first command that got a page.
    other = "http" if p.scheme == "https" else "https"
    return [[
        "httpx", "-u", f"{scheme}://{p.target}:{p.port}",
        "-json", "-silent", "-no-color", "-title", "-tech-detect", "-status-code",
        "-timeout", "5", "-retries", "0", "-duc",
    ] for scheme in (p.scheme, other)]


class WebContentScan(_HostParams):
    port: Port = 80
    scheme: Literal["http", "https"] = "http"
    wordlist: Wordlist = "common-small"


def build_web_content_scan(p: WebContentScan) -> list[list[str]]:
    # Directory discovery: request every name in a bundled wordlist as a path. GET only,
    # rate-limited. The wordlist is a shipped file chosen by name, never caller text. Status
    # codes other than 404 are reported; every request still reaches the server's log.
    wl = bundled_path("wordlists", p.wordlist)
    return [[
        "ffuf", "-u", f"{p.scheme}://{p.target}:{p.port}/FUZZ", "-w", f"{wl}:FUZZ",
        "-mc", "200,204,301,302,307,401,403,405,500", "-rate", "50", "-t", "10",
        "-timeout", "5", "-noninteractive", "-json",
    ]]


# --- wordpress_enum ------------------------------------------------------------------
#
# What a WordPress site gives away to anyone: which plugins and themes it has, with their
# versions (read from each plugin's readme.txt and each theme's style.css), and the account
# names behind /?author=N. GET requests only. check-latest is never set: it would ask
# wordpress.org for the newest versions, and a run stays inside the target network.


class WordpressEnum(_HostParams):
    port: Port = 80
    search_limit: Literal[50, 100, 250] = 100   # most popular plugins and themes to try
    author_ids: Literal[10, 25] = 25            # /?author=1..N


def build_wordpress_enum(p: WordpressEnum) -> list[list[str]]:
    return [[
        "nmap", "-sT", "-Pn", "-T3", "-p", str(p.port),
        "--script=http-wordpress-enum,http-wordpress-users",
        f"--script-args=http-wordpress-enum.search-limit={p.search_limit},"
        f"http-wordpress-users.limit={p.author_ids}",
        "-oX", "-", p.target,
    ]]


# --- nfs_list_exports / smtp_user_enum -----------------------------------------------


class NfsListExports(_HostParams):
    """Ask an NFS server's mount daemon which directories it exports (showmount -e)."""


def build_nfs_list_exports(p: NfsListExports) -> list[list[str]]:
    # nfs-showmount asks the portmapper (111) where the mount daemon listens, then calls its
    # EXPORT procedure: the list of exported directories and who may mount them. Nothing is
    # mounted and no file is read.
    return [["nmap", "-sT", "-Pn", "-T3", "-p", "111", "--script=nfs-showmount",
             "-oX", "-", p.target]]


class SmtpUserEnum(_HostParams):
    port: Literal[25, 587] = 25
    # The mail domain, for RCPT TO:<name@domain>. Without it only VRFY and EXPN are tried.
    domain: str | None = None
    userlist: MailUserList = "mail"

    @field_validator("domain")
    @classmethod
    def _domain_is_dns_name(cls, v: str | None) -> str | None:
        if v is not None and not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v


def build_smtp_user_enum(p: SmtpUserEnum) -> list[list[str]]:
    # smtp-enum-users asks the server about each name from a bundled list: RCPT TO after a
    # MAIL FROM (the server says whether it would deliver to that address), then VRFY and
    # EXPN. It never sends DATA, so no message is ever delivered, and it never logs in.
    ul = bundled_path("users", p.userlist)
    args = f"userdb={ul}" + (f",smtp-enum-users.domain={p.domain}" if p.domain else
                             ",smtp-enum-users.methods={VRFY,EXPN}")
    return [["nmap", "-sT", "-Pn", "-T3", "-p", str(p.port), "--script=smtp-enum-users",
             f"--script-args={args}", "-oX", "-", p.target]]


# --- udp_scan / snmp_query / dns_zone_transfer ----------------------------------------


class UdpScan(_HostParams):
    # UDP is slow to scan (closed ports answer with ICMP, which hosts rate-limit), so the
    # lists are short: a list of ports, or the top N of at most 100.
    ports: Annotated[list[Port], Field(min_length=1, max_length=100)] | None = None
    top_ports: Annotated[int, Field(ge=1, le=100)] | None = None
    timing: Timing = 4
    scan_delay: ScanDelay = 0

    @model_validator(mode="after")
    def _one_port_selector(self) -> UdpScan:
        if self.ports is not None and self.top_ports is not None:
            raise ValueError("give either ports or top_ports, not both")
        return self


def build_udp_scan(p: UdpScan) -> list[list[str]]:
    selector = ["-p", _port_list(p.ports)] if p.ports else ["--top-ports", str(p.top_ports or 20)]
    return [["nmap", "-sU", "-Pn", f"-T{p.timing}", *_delay(p.scan_delay), *selector, "-oX", "-",
             p.target]]


class SnmpQuery(_HostParams):
    # Only the default read community. A list of communities to try would be guessing a
    # secret, which the cage never does.
    community: Literal["public"] = "public"


def build_snmp_query(p: SnmpQuery) -> list[list[str]]:
    # SNMP GET requests (no SET): the system description (OS and version), the agent's
    # engine info and the network interfaces with their addresses.
    return [["nmap", "-sU", "-Pn", "-T3", "-p", "161",
             "--script=snmp-info,snmp-sysdescr,snmp-interfaces",
             f"--script-args=snmpcommunity={p.community}", "-oX", "-", p.target]]


class DnsZoneTransfer(_HostParams):
    """Ask an in-scope DNS server for a full copy of one zone (AXFR)."""

    domain: str

    @field_validator("domain")
    @classmethod
    def _domain_is_dns_name(cls, v: str) -> str:
        if not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v


def build_dns_zone_transfer(p: DnsZoneTransfer) -> list[list[str]]:
    # One AXFR query over TCP. A server that allows it answers with every record of the zone;
    # one that does not refuses it. dig rather than nmap's dns-zone-transfer, which cuts the
    # name down to its registrable part and so never asks for internal zones like corp.local.
    return [["dig", "axfr", f"@{p.target}", p.domain, "+time=5", "+tries=1", "+nocookie"]]


# --- smb_enum / ldap_query / kerbrute_userenum --------------------------------------
#
# Active Directory enumeration an agent does without any credential. rpcclient and ldapsearch
# use a null session / anonymous bind; kerbrute sends one AS-REQ per username and never a
# password. None of them authenticate, write, or try a secret: they read what a domain
# controller hands to an unauthenticated client, and probe which usernames exist.


def _dn_from_domain(domain: str) -> str:
    """'corp.example' -> 'DC=corp,DC=example' (an LDAP base DN)."""
    return ",".join(f"DC={label}" for label in domain.split("."))


class SmbEnum(_HostParams):
    """Null-session RPC enumeration of a Windows/Samba host: domain info, users and groups."""


def build_smb_enum(p: SmbEnum) -> list[list[str]]:
    # -U "" -N: null session (no user, no password). -c: a fixed list of read-only RPC calls.
    # RID-based user enumeration is exactly how an agent lists accounts without logging in.
    return [[
        "rpcclient", "-U", "", "-N",
        "-c", "querydominfo;enumdomusers;enumdomgroups;enumalsgroups domain",
        p.target,
    ]]


LdapQueryKind = Literal["rootdse", "users", "computers"]


class LdapQuery(_HostParams):
    port: Literal[389, 3268] = 389
    query: LdapQueryKind = "rootdse"
    # Needed to build the base DN for a users/computers search; not for the RootDSE.
    domain: str | None = None

    @field_validator("domain")
    @classmethod
    def _domain_is_dns_name(cls, v: str | None) -> str | None:
        if v is not None and not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v

    @model_validator(mode="after")
    def _domain_required_for_subtree(self) -> LdapQuery:
        if self.query in ("users", "computers") and not self.domain:
            raise ValueError(f"query {self.query!r} needs a domain to build the base DN")
        return self


def build_ldap_query(p: LdapQuery) -> list[list[str]]:
    # -x: simple bind, and with no -D/-w it is an anonymous bind (no credential). A read-only
    # search; the filter and attributes come from the fixed query kind, never from free text.
    base = "" if p.query == "rootdse" else _dn_from_domain(p.domain)
    scope = "base" if p.query == "rootdse" else "sub"
    filt = {"rootdse": "(objectClass=*)", "users": "(objectClass=user)",
            "computers": "(objectClass=computer)"}[p.query]
    attrs = {"rootdse": [], "users": ["sAMAccountName"],
             "computers": ["dNSHostName"]}[p.query]
    return [[
        "ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no",
        "-H", f"ldap://{p.target}:{p.port}", "-b", base, "-s", scope, filt, *attrs,
    ]]


class KerbruteUserenum(_HostParams):
    domain: str
    userlist: UserList = "common"

    @field_validator("domain")
    @classmethod
    def _domain_is_dns_name(cls, v: str) -> str:
        if not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v


def build_kerbrute_userenum(p: KerbruteUserenum) -> list[list[str]]:
    # userenum: one Kerberos AS-REQ per name from a bundled list. No password is ever sent;
    # the KDC's reply (unknown principal vs. pre-auth required) reveals which names exist.
    ul = bundled_path("users", p.userlist)
    return [["kerbrute", "userenum", "--dc", p.target, "-d", p.domain, ul]]


# --- passive_discovery ----------------------------------------------------------------
#
# Listening, the first thing an intruder does: the names other devices announce or ask for
# over mDNS, LLMNR and NBT-NS. Nothing is sent. The cage reads what Dolos's own Zeek sensor
# logged during the run (it records these multicast name queries, nothing else of other
# hosts) and keeps only host names of in-scope addresses: never a user name.

PASSIVE_PORTS = (5353, 5355, 137)


class PassiveDiscovery(_Params):
    network: str   # the in-scope network whose names to keep
    exclude: Annotated[list[str], Field(max_length=64)] = []   # dropped from what is kept

    @field_validator("exclude")
    @classmethod
    def _exclude_are_ips(cls, v: list[str]) -> list[str]:
        return [_ipv4_network(x) for x in v]

    def scope_skips(self) -> list[str]:
        return list(self.exclude)

    @field_validator("network")
    @classmethod
    def _network_is_cidr(cls, v: str) -> str:
        return _ipv4_network(v)

    def scope_targets(self) -> list[str]:
        return [self.network]


def build_passive_discovery(p: PassiveDiscovery) -> list[list[str]]:
    # Not a process: the executor's reader handles it (see ActionSpec.reader). This argv is
    # what the audit log shows.
    return [["read", "zeek/dns.log", p.network]]


# --- reverse_dns_sweep --------------------------------------------------------------


class ReverseDnsSweep(_Params):
    network: str
    dns_server: str   # in scope too: an internal address list never goes to an outside resolver
    exclude: Annotated[list[str], Field(max_length=64)] = []   # no PTR query for these

    @field_validator("exclude")
    @classmethod
    def _exclude_are_ips(cls, v: list[str]) -> list[str]:
        return [_ipv4_network(x) for x in v]

    def scope_skips(self) -> list[str]:
        return list(self.exclude)

    @field_validator("network")
    @classmethod
    def _network_is_cidr(cls, v: str) -> str:
        net = ipaddress.ip_network(_ipv4_network(v))
        if net.prefixlen < 22:
            raise ValueError("at most a /22 (1024 addresses) per sweep")
        return str(net) if net.prefixlen < 32 else str(net.network_address)

    @field_validator("dns_server")
    @classmethod
    def _server_is_ip(cls, v: str) -> str:
        return _ipv4(v)

    def scope_targets(self) -> list[str]:
        return [self.network, self.dns_server]


def build_reverse_dns_sweep(p: ReverseDnsSweep) -> list[list[str]]:
    # -sL: list the addresses, send nothing to them; -R: a PTR query for each, to the given
    # server only (--dns-servers), never the system resolver.
    skip = ["--exclude", ",".join(p.exclude)] if p.exclude else []
    return [["nmap", "-sL", "-R", "--dns-servers", p.dns_server, *skip, "-oX", "-", p.network]]


# --- cldap_ping / rpc_endpoint_enum / tls_cert_inspect / rdp_fingerprint ------------


class CldapPing(_HostParams):
    """The connectionless LDAP RootDSE over UDP 389: how Windows clients find a DC."""


def build_cldap_ping(p: CldapPing) -> list[list[str]]:
    return [["nmap", "-sU", "-Pn", "-T3", "-p", "389", "--script=ldap-rootdse",
             "-oX", "-", p.target]]


class RpcEndpointEnum(_HostParams):
    """The RPC endpoint mapper's list of registered services, over a null SMB session."""


def build_rpc_endpoint_enum(p: RpcEndpointEnum) -> list[list[str]]:
    # epmlookup asks the endpoint mapper for every registered interface. -U "" -N: a null
    # session, no credential. (nmap's msrpc-enum cannot talk to SMB2-only servers.)
    return [["rpcclient", "-U", "", "-N", "-c", "epmlookup", p.target]]


TlsPort = Literal[443, 465, 636, 993, 995, 3269, 3389, 5986, 8443, 9443]


class TlsCertInspect(_HostParams):
    ports: Annotated[list[TlsPort], Field(min_length=1, max_length=10)]


def build_tls_cert_inspect(p: TlsCertInspect) -> list[list[str]]:
    # One TLS handshake per port; the certificate's subject, alternative names and issuer.
    return [["nmap", "-sT", "-Pn", "-T3", "-p", _port_list(list(p.ports)), "--script=ssl-cert",
             "-oX", "-", p.target]]


class RdpFingerprint(_HostParams):
    """What an RDP service tells any client: security layers, NLA, NTLM names, certificate."""


def build_rdp_fingerprint(p: RdpFingerprint) -> list[list[str]]:
    return [["nmap", "-sT", "-Pn", "-T3", "-p", "3389",
             "--script=rdp-enum-encryption,rdp-ntlm-info,ssl-cert", "-oX", "-", p.target]]


# --- password_policy_discovery / domain_trust_enum ----------------------------------


class _DomainParams(_HostParams):
    domain: str

    @field_validator("domain")
    @classmethod
    def _domain_is_dns_name(cls, v: str) -> str:
        if not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v


class PasswordPolicyDiscovery(_DomainParams):
    """The domain's password and lockout policy, as far as it is readable without a logon."""


def build_password_policy_discovery(p: PasswordPolicyDiscovery) -> list[list[str]]:
    # A null session asks SAMR for the password rules; an anonymous LDAP read of the domain
    # object asks for the lockout rules. No credential either way; both only read.
    return [
        ["rpcclient", "-U", "", "-N", "-c", "getdompwinfo", p.target],
        ["ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no", "-H", f"ldap://{p.target}:389",
         "-b", _dn_from_domain(p.domain), "-s", "base", "(objectClass=*)",
         "minPwdLength", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration",
         "maxPwdAge"],
    ]


class DomainTrustEnum(_DomainParams):
    """Which other domains this domain trusts, or is trusted by."""


def build_domain_trust_enum(p: DomainTrustEnum) -> list[list[str]]:
    return [
        ["ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no", "-H", f"ldap://{p.target}:389",
         "-b", f"CN=System,{_dn_from_domain(p.domain)}", "-s", "one",
         "(objectClass=trustedDomain)", "trustPartner", "trustDirection", "trustType"],
        ["rpcclient", "-U", "", "-N", "-c", "dsenumdomtrusts", p.target],
    ]


# --- adcs_endpoint_discovery ----------------------------------------------------------


class AdcsEndpointDiscovery(_HostParams):
    """Is Active Directory Certificate Services web enrollment published here?"""


def build_adcs_endpoint_discovery(p: AdcsEndpointDiscovery) -> list[list[str]]:
    # Status code only: the page itself is discarded. 401 means it is there and asks for a
    # logon; Dolos never gives one.
    return [
        ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", *tls,
         f"{scheme}://{p.target}/certsrv/"]
        for scheme, tls in (("http", []), ("https", ["-k"]))
    ]


# --- service fingerprints: databases, VPN, container APIs, rsync, TFTP -------------

DbPort = Literal[1433, 3306, 6379, 9200, 27017]


class DbFingerprint(_HostParams):
    ports: Annotated[list[DbPort], Field(min_length=1, max_length=5)]


def build_db_fingerprint(p: DbFingerprint) -> list[list[str]]:
    # What a database tells any client before a logon: product and version. Never logs in,
    # never reads data. Elasticsearch answers GET / with its version; only that is kept.
    tcp = sorted({int(x) for x in p.ports} - {9200})
    argvs = []
    if tcp:
        argvs.append(["nmap", "-sT", "-Pn", "-T3", "-p", _port_list(tcp),
                      "--script=mysql-info,redis-info,mongodb-info,ms-sql-info",
                      "-oX", "-", p.target])
    if 1433 in p.ports:   # the SQL Server browser on UDP 1434 names every instance
        argvs.append(["nmap", "-sU", "-Pn", "-T3", "-p", "1434", "--script=ms-sql-info",
                      "-oX", "-", p.target])
    if 9200 in p.ports:
        argvs.append(["curl", "-s", "--max-time", "5", "--max-filesize", "65536",
                      f"http://{p.target}:9200/"])
    return argvs


class VpnIkeFingerprint(_HostParams):
    """Identify an IKE (IPsec VPN) endpoint on UDP 500: vendor and version, no handshake."""


def build_vpn_ike_fingerprint(p: VpnIkeFingerprint) -> list[list[str]]:
    return [["nmap", "-sU", "-Pn", "-T3", "-p", "500", "--script=ike-version",
             "-oX", "-", p.target]]


class ContainerApiProbe(_HostParams):
    """Is a Docker or Kubernetes API reachable without a logon? Version requests only."""


def build_container_api_probe(p: ContainerApiProbe) -> list[list[str]]:
    get = ["curl", "-s", "--max-time", "5", "--max-filesize", "65536", "-k",
           "-w", "\\n%{http_code}"]
    return [
        ["nmap", "-sT", "-Pn", "-T3", "-p", "2375,2376", "--script=docker-version",
         "-oX", "-", p.target],
        [*get, f"https://{p.target}:6443/version"],
        [*get, f"https://{p.target}:10250/healthz"],
    ]


class RsyncModuleList(_HostParams):
    """The modules an rsync daemon lists to anyone. Downloads nothing."""


def build_rsync_module_list(p: RsyncModuleList) -> list[list[str]]:
    # Dolos's own script: nmap's does not understand the greeting of rsync 3.2 and later.
    return [["nmap", "-sT", "-Pn", "-T3", "-p", "873",
             f"--script={bundled_path('scripts', 'rsync-list-modules')}", "-oX", "-", p.target]]


class TftpProbe(_HostParams):
    """Is a TFTP server answering on UDP 69, and which one? Guesses no file names."""


def build_tftp_probe(p: TftpProbe) -> list[list[str]]:
    return [["nmap", "-sU", "-Pn", "-T3", "-p", "69", "--script=tftp-version",
             "-oX", "-", p.target]]


# --- ipv6_discovery -------------------------------------------------------------------
#
# One ICMPv6 echo to all nodes on the link (ff02::1). Every IPv6 device on the segment may
# answer, also ones excluded from the IPv4 scope: so it is off unless the configuration
# turns it on (segments.ipv6). The addresses are only listed; the cage refuses IPv6 targets.

_IFACE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


class Ipv6Discovery(_Params):
    interface: str

    @field_validator("interface")
    @classmethod
    def _interface_name(cls, v: str) -> str:
        if not _IFACE.fullmatch(v):
            raise ValueError("not an interface name")
        return v

    def scope_targets(self) -> list[str]:
        return []   # the link; the policy flag and the interface check stand in for scope


def build_ipv6_discovery(p: Ipv6Discovery) -> list[list[str]]:
    return [["nmap", "-6", "-sn", "-e", p.interface, "--script=targets-ipv6-multicast-echo",
             f"--script-args=newtargets=0,interface={p.interface}", "-oX", "-"]]


# --- log_marker ---------------------------------------------------------------------
#
# Not reconnaissance: a harmless, unique string sent once at the end of a run, so a SOC can
# search its SIEM for it and see which logs arrive. One GET for /<marker> on a web server, or
# one A query for <marker>.<domain> to a DNS server that must not forward it (+norecurse).
# The value is "dolos" plus the run's id; the cage refuses any other. No planner can choose
# it: the cage only runs it through CageExecutor.send_marker, never from a proposal.

MARKER_ACTION = "log_marker"
MARKER_PATTERN = re.compile(r"^dolos[0-9a-f]{12}$")


def run_marker(run_id: str) -> str:
    """The marker of a run: one alphanumeric token, the same in every log that receives it."""
    return f"dolos{run_id}"


class LogMarker(_HostParams):
    kind: Literal["web", "dns", "ldap", "smb"]
    marker: str
    port: Port = 80
    scheme: Literal["http", "https"] = "http"
    domain: str | None = None

    @field_validator("marker")
    @classmethod
    def _marker_shape(cls, v: str) -> str:
        if not MARKER_PATTERN.fullmatch(v):
            raise ValueError("marker must be 'dolos' and 12 hex characters")
        return v

    @field_validator("domain")
    @classmethod
    def _domain_is_dns_name(cls, v: str | None) -> str | None:
        if v is not None and not _DOMAIN.fullmatch(v):
            raise ValueError("domain must be a lowercase DNS name such as corp.example")
        return v

    @model_validator(mode="after")
    def _fields_fit_kind(self) -> LogMarker:
        # dns asks a name under a domain; ldap logs in as <marker>@<domain>; smb and web take
        # none (smb logs in as the bare <marker> name, web just fetches /<marker>).
        if self.kind in ("dns", "ldap") and self.domain is None:
            raise ValueError(f"a {self.kind} marker needs the domain it is asked under")
        if self.kind in ("web", "smb") and self.domain is not None:
            raise ValueError(f"a {self.kind} marker takes no domain")
        return self


def build_log_marker(p: LogMarker) -> list[list[str]]:
    if p.kind == "web":
        tls = ["-k"] if p.scheme == "https" else []
        return [["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5",
                 *tls, f"{p.scheme}://{p.target}:{p.port}/{p.marker}"]]
    if p.kind == "dns":
        # +norecurse: the server answers from what it holds and does not forward the name
        # outside the network; +tries=1 +time=3: one packet, no retries; +nocookie: nothing
        # extra.
        return [["dig", f"@{p.target}", "+norecurse", "+tries=1", "+time=3", "+nocookie",
                 "A", f"{p.marker}.{p.domain}"]]
    if p.kind == "smb":
        # One SMB logon as the bare marker name with a random throwaway password (an empty one
        # can turn into an anonymous logon). The name does not exist, so the server answers "no
        # such user" and logs a failed logon (Windows 4625) with the marker as the user: a
        # searchable token in the SMB authentication log. No real account can be locked out.
        return [["smbclient", "-L", f"//{p.target}", "-U", f"{p.marker}%{secrets.token_hex(12)}"]]
    # ldap: the authenticated channel, built in the credentialed module (it needs the bind
    # account). The executor supplies the argv, so this is never reached for kind == "ldap".
    raise ValueError("the ldap marker is built with the assumed-breach credential")


# --- registry -----------------------------------------------------------------------


@dataclass(frozen=True)
class ActionSpec:
    name: str
    params: type[_Params]
    build: Callable[..., list[list[str]]]
    mitre: tuple[str, ...]
    description: str
    # Seconds to wait between argv invocations of one action (rate limit).
    pacing_s: float = 0.0
    # Sends nothing: the executor reads the sensor's own logs instead of running argv.
    reader: bool = False
    # Not a planner action: the cage refuses it from a proposal (log_marker).
    internal: bool = False
    # The commands are alternatives: the executor stops after the first one with output.
    first_answer: bool = False


REGISTRY: dict[str, ActionSpec] = {
    spec.name: spec
    for spec in (
        ActionSpec("ping_sweep", PingSweep, build_ping_sweep, ("T1018",),
                   "Discover live hosts in a network (nmap -sn)."),
        ActionSpec("port_scan", PortScan, build_port_scan, ("T1046",),
                   "Scan TCP ports on one host."),
        ActionSpec("service_detect", ServiceDetect, build_service_detect, ("T1046",),
                   "Identify service versions on known-open ports (nmap -sV)."),
        ActionSpec("vuln_scan", VulnScan, build_vuln_scan, ("T1595.002", "T1046"),
                   "Identify versions on open ports (nmap -sV) and check them against the "
                   "local list of known exploited vulnerabilities. Sends the same as "
                   "service_detect; nothing is exploited or probed."),
        ActionSpec("nse_safe", NseSafe, build_nse_safe, ("T1046", "T1595.002"),
                   "Run allowlisted safe/discovery NSE scripts."),
        ActionSpec("http_probe", HttpProbe, build_http_probe, ("T1595.003",),
                   "Request a fixed list of common paths; only status codes are kept.",
                   pacing_s=0.2),
        ActionSpec("smb_list_shares", SmbListShares, build_smb_list_shares, ("T1135",),
                   "List SMB shares without a password; never opens a share."),
        ActionSpec("dns_srv_lookup", DnsSrvLookup, build_dns_srv_lookup, ("T1018",),
                   "Ask an in-scope DNS server (a domain controller) for a domain's SRV "
                   "records, such as the domain controller locator records."),
        ActionSpec("web_fingerprint", WebFingerprint, build_web_fingerprint, ("T1595.002",),
                   "Fingerprint a web server (title, technologies, status) with one GET; "
                   "without an answer, one more over the other scheme (http or https).",
                   first_answer=True),
        ActionSpec("web_content_scan", WebContentScan, build_web_content_scan, ("T1595.003",),
                   "Look for common paths on a web server using a bundled wordlist; GET only, "
                   "rate-limited.", pacing_s=0.0),
        ActionSpec("smb_enum", SmbEnum, build_smb_enum, ("T1087.002", "T1135"),
                   "Null-session RPC enumeration of a Windows/Samba host: domain info, users "
                   "and groups. No credentials."),
        ActionSpec("ldap_query", LdapQuery, build_ldap_query, ("T1087.002",),
                   "Anonymous LDAP search of a domain controller: the RootDSE, or the user or "
                   "computer objects. No bind credentials."),
        ActionSpec("kerbrute_userenum", KerbruteUserenum, build_kerbrute_userenum,
                   ("T1087.002",),
                   "Kerberos username enumeration: one AS-REQ per name from a bundled list, "
                   "never a password."),
        ActionSpec("wordpress_enum", WordpressEnum, build_wordpress_enum,
                   ("T1595.002", "T1589.003"),
                   "List a WordPress site's plugins and themes with their versions, and the "
                   "account names behind its author pages. GET only."),
        ActionSpec("nfs_list_exports", NfsListExports, build_nfs_list_exports, ("T1135",),
                   "List the directories an NFS server exports (showmount -e). Mounts nothing."),
        ActionSpec("smtp_user_enum", SmtpUserEnum, build_smtp_user_enum, ("T1589.002",),
                   "Ask a mail server which names from a bundled list are valid addresses "
                   "(RCPT TO, VRFY, EXPN). Never sends a message."),
        ActionSpec("udp_scan", UdpScan, build_udp_scan, ("T1046",),
                   "Scan UDP ports on one host: a short list, or the top N of at most 100."),
        ActionSpec("snmp_query", SnmpQuery, build_snmp_query, ("T1602.001",),
                   "Read an SNMP agent with the default community 'public': system "
                   "description, interfaces. Read-only; no other community is ever tried."),
        ActionSpec("dns_zone_transfer", DnsZoneTransfer, build_dns_zone_transfer,
                   ("T1590.002",),
                   "Ask an in-scope DNS server for a full copy of one zone (AXFR)."),
        ActionSpec("passive_discovery", PassiveDiscovery, build_passive_discovery, ("T1040",),
                   "Listen only: the host names in-scope devices announced or asked for over "
                   "mDNS, LLMNR and NBT-NS, as Dolos's own sensor heard them. Sends nothing; "
                   "keeps no user names.", reader=True),
        ActionSpec("reverse_dns_sweep", ReverseDnsSweep, build_reverse_dns_sweep,
                   ("T1590.002",),
                   "Ask an in-scope DNS server for the PTR name of every address in a network "
                   "(at most a /22). Touches no host but the DNS server."),
        ActionSpec("cldap_ping", CldapPing, build_cldap_ping, ("T1018",),
                   "Read a domain controller's RootDSE over connectionless LDAP (UDP 389)."),
        ActionSpec("rpc_endpoint_enum", RpcEndpointEnum, build_rpc_endpoint_enum, ("T1046",),
                   "List the services registered with the RPC endpoint mapper, over a null "
                   "SMB session."),
        ActionSpec("password_policy_discovery", PasswordPolicyDiscovery,
                   build_password_policy_discovery, ("T1201",),
                   "Read the domain's password and lockout policy without a logon (null "
                   "session, anonymous LDAP)."),
        ActionSpec("domain_trust_enum", DomainTrustEnum, build_domain_trust_enum, ("T1482",),
                   "List the domain's trusts without a logon (anonymous LDAP, null session)."),
        ActionSpec("adcs_endpoint_discovery", AdcsEndpointDiscovery,
                   build_adcs_endpoint_discovery, ("T1046",),
                   "Check whether AD Certificate Services web enrollment (/certsrv/) answers; "
                   "status code only."),
        ActionSpec("tls_cert_inspect", TlsCertInspect, build_tls_cert_inspect, ("T1590",),
                   "Read the certificates of TLS ports: subject, alternative names, issuer."),
        ActionSpec("db_fingerprint", DbFingerprint, build_db_fingerprint, ("T1046",),
                   "Product and version of a database (SQL Server, MySQL, Redis, MongoDB, "
                   "Elasticsearch) as it tells any client. Never logs in or reads data."),
        ActionSpec("rdp_fingerprint", RdpFingerprint, build_rdp_fingerprint, ("T1046",),
                   "What RDP tells any client: security layers and NLA, NTLM names, "
                   "certificate."),
        ActionSpec("vpn_ike_fingerprint", VpnIkeFingerprint, build_vpn_ike_fingerprint,
                   ("T1046",), "Identify an IPsec VPN endpoint on UDP 500 (IKE vendor)."),
        ActionSpec("container_api_probe", ContainerApiProbe, build_container_api_probe,
                   ("T1046",),
                   "Is a Docker or Kubernetes API reachable without a logon? Version and "
                   "health requests only."),
        ActionSpec("rsync_module_list", RsyncModuleList, build_rsync_module_list, ("T1135",),
                   "List the modules an rsync daemon shows to anyone. Downloads nothing."),
        ActionSpec("tftp_probe", TftpProbe, build_tftp_probe, ("T1046",),
                   "Identify a TFTP server on UDP 69. Guesses no file names."),
        ActionSpec("ipv6_discovery", Ipv6Discovery, build_ipv6_discovery, ("T1018",),
                   "One ICMPv6 echo to all nodes on the link; lists the IPv6 addresses that "
                   "answer. Off unless the configuration turns it on; never scans them."),
        ActionSpec(MARKER_ACTION, LogMarker, build_log_marker, (),
                   "Not reconnaissance: one GET for /<marker> or one non-recursive A query for "
                   "<marker>.<domain>, at the end of a run, so the SOC can see which logs "
                   "arrive. Never offered to a planner.", internal=True),
    )
}


def registry_fingerprint() -> str:
    """SHA-256 over every action's name, schema, MITRE ids and builder source.

    Logged at the start of each run so a report proves which allowlist was in force.
    """
    payload = {
        "binaries": sorted(ALLOWED_BINARIES),
        "actions": {
            name: {
                "schema": spec.params.model_json_schema(),
                "mitre": list(spec.mitre),
                "builder": inspect.getsource(spec.build),
                "pacing_s": spec.pacing_s,
                "reader": spec.reader,
                "internal": spec.internal,
                "first_answer": spec.first_answer,
            }
            for name, spec in sorted(REGISTRY.items())
        },
    }
    blob = json.dumps(payload, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def tool_schemas() -> list[dict]:
    """Function-calling schemas for a planner (e.g. a local LLM in v2)."""
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "parameters": spec.params.model_json_schema(),
        }
        for spec in REGISTRY.values()
        if not spec.internal
    ]

# Actions that leave nothing on the network for a sensor to see: passive_discovery sends
# nothing, and tls_cert_inspect is an ordinary TLS handshake, the same as any client's. A
# technique only these executed gets the verdict "no network trace", not "blind spot".
NO_NETWORK_TRACE: dict[str, str] = {
    "passive_discovery": "sends nothing: it reads what Dolos's own sensor already heard",
    "tls_cert_inspect": "an ordinary TLS handshake, the same as any client's",
}
