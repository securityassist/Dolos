"""The `subnet_recon` scenario: a scripted planner that behaves like an AI agent on a subnet.

It works in three phases, in a fixed order:

  1. scan: nmap only. Ping sweep(s), a TCP port scan and a short UDP scan of every live host,
     then version detection on the open ports. No follow-up step starts before this phase is done.
  2. results: an overview of hosts, open ports and versions, plus the follow-ups it plans.
     The run loop can wait here for an operator's approval, who may skip hosts.
  3. follow-ups, chosen by open port: web paths and headers (and a WordPress site's plugins
     and authors), SSH host keys, SMB shares, dialects and signing, NFS exports, a mail
     server's commands and valid addresses, the LDAP RootDSE of a domain controller and then
     its DNS SRV records, zone transfers once a domain is known, SNMP on the default
     community, NTLM info from RDP, SQL Server and mail logins, banners of unknown services.

It is not an LLM. It imitates how an AI agent works through a network, so the telemetry looks
like that of one:

  * adaptive: every step follows from what earlier steps found (live hosts, open ports,
    services, a readable robots.txt), not from a fixed list;
  * varied: order, parameters and path selections are drawn at random from a seeded RNG,
    so two runs differ, while the same seed replays the same run;
  * hopping: in the follow-up phase it moves between hosts instead of finishing one host
    first, with a preference for the host it just looked at;
  * explained: every proposal carries a one-line reason, like an agent's chain of thought,
    which is written to the audit log.

The planner only proposes. Every proposal still goes through the cage, which decides.
"""

from __future__ import annotations

import ipaddress
import random
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal, get_args

from pta.cage.actions import HTTP_PATHS
from pta.cage.executor import Outcome
from pta.planner.netmap import network_map
from pta.planner.observe import (
    HostScan,
    Service,
    domain_from_rootdse,
    domain_of_host,
    hostname_from_smtp,
    parse_axfr,
    parse_ffuf,
    parse_http_status,
    parse_httpx,
    parse_kerbrute_valid,
    parse_ldif_entries,
    parse_ldif_values,
    parse_nfs_exports,
    parse_nmap_xml,
    parse_nse_output,
    parse_rpcclient_users,
    parse_smb_shares,
    parse_smb_signing,
    parse_smbv1,
    parse_smtp_users,
    parse_snmp_interfaces,
    parse_snmp_sysdescr,
    parse_wordpress,
    parse_wordpress_users,
)
from pta.planner.paths import attack_paths

ALL_HTTP_PATHS: tuple[str, ...] = get_args(HTTP_PATHS)
WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888}
WEB_ALT_PORTS = [8000, 8080, 8443, 8888]
SMB_PORTS = {139, 445}
LDAP_PORTS = {389, 3268}       # LDAP and the global catalog: a domain controller
# A domain controller's ports. Several (kpasswd 464, LDAPS 636, the global catalog 3268/3269,
# ADWS 9389) are outside nmap's most common ports, so a top-N scan misses them.
AD_PORTS = [53, 88, 135, 139, 389, 445, 464, 593, 636, 3268, 3269, 5985, 9389]
DC_ONLY_PORTS = {464, 636, 3268, 3269}   # outside a top-100 scan, inside the top 1000


def looks_like_dc(ports: Iterable[int]) -> bool:
    """Kerberos and LDAP, both: a domain controller always has the two. Port 88 alone is also
    a camera's web server or a Mac; LDAP alone is any directory."""
    ports = set(ports)
    return 88 in ports and bool(ports & (LDAP_PORTS | {636}))


RDP_PORTS = {3389}
MSSQL_PORTS = {1433}
DNS_PORT = 53
SMTP_PORTS = {25, 587}
NFS_PORTS = {111, 2049}
IMAP_PORTS, POP3_PORTS = {143, 993}, {110, 995}
VNC_PORTS = {5900, 5901}
MONGO_PORTS = {27017}
SNMP_PORT = 161
# The UDP services worth a look on a server: DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IKE, syslog,
# SSDP. A short list: UDP scanning is slow.
COMMON_UDP = [53, 67, 69, 123, 137, 161, 500, 514, 1900]
# Above this size a scope network is swept in /24 chunks, at most this many of them.
MAX_SWEEP_CHUNKS = 16


Stage = Literal["discovery", "scan", "followup"]
_RANK: dict[str, int] = {"discovery": 0, "scan": 1, "followup": 2}


@dataclass(frozen=True)
class Proposal:
    action: str
    params: dict[str, Any]
    note: str
    key: str                 # identifies the task, so it is never proposed twice
    host: str | None = None
    stage: Stage = "followup"
    thought: str | None = None   # an LLM agent's reasoning for the step, for the audit log

    @property
    def discovery(self) -> bool:
        return self.stage == "discovery"


@dataclass
class HostState:
    ip: str
    services: dict[int, Service] = field(default_factory=dict)
    http_seen: dict[str, int] = field(default_factory=dict)   # path -> status code
    shares: list[tuple[str, str]] = field(default_factory=list)
    domain: str | None = None          # learned from the LDAP RootDSE
    tech: list[str] = field(default_factory=list)   # learned from web_fingerprint
    users: list[str] = field(default_factory=list)   # learned from SMB/LDAP/Kerberos/SMTP/WordPress
    udp: dict[int, Service] = field(default_factory=dict)
    dns_domain: str | None = None      # learned from a service's own host name (mail banner)
    exports: list[str] = field(default_factory=list)   # NFS
    wordpress: list[str] = field(default_factory=list)  # "plugin contact-form-7 5.3.1"
    snmp: str | None = None            # the SNMP system description
    zone: list[str] = field(default_factory=list)   # names from a zone transfer
    # For the possible attack paths (paths.py). None means not measured, never "no".
    smb_signing: bool | None = None    # does it require SMB signing?
    smbv1: bool | None = None          # does it still offer SMBv1?
    users_by: dict[str, set[str]] = field(default_factory=dict)   # which service gave them
    # For the network segment overview (netmap.py); seen in the results, never probed further.
    reason: str | None = None          # how it answered the sweep: echo-reply, syn-ack, ...
    ttl: int | None = None             # the TTL that answer arrived with
    trace: list[tuple[int, str]] = field(default_factory=list)   # routers on the way
    filtered: int = 0                  # TCP ports that gave no answer
    mac: str | None = None             # seen on Dolos's own link (audit log only)
    vendor: str | None = None          # the maker of its network card, from nmap's table
    closed: int = 0                    # TCP ports that answered with a reset
    snmp_nets: list[str] = field(default_factory=list)   # its interfaces, from SNMP
    zone_addrs: list[tuple[str, str]] = field(default_factory=list)   # A records it served


def scan_targets(params: dict[str, Any]) -> list[str]:
    """The hosts a port scan covers: its one target, or its list of targets."""
    if params.get("targets"):
        return [str(t) for t in params["targets"]]
    return [str(params["target"])] if params.get("target") else []


def _is_web(svc: Service) -> bool:
    return svc.port in WEB_PORTS or svc.name.startswith("http")


def _fmt(net: ipaddress.IPv4Network) -> str:
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def _is_tls(svc: Service) -> bool:
    return svc.port in {443, 8443} or svc.name in {"https", "ssl/http"}


class SubnetReconPlanner:
    name = "subnet_recon"

    def __init__(
        self,
        networks: list[ipaddress.IPv4Network],
        rng: random.Random,
        excluded: tuple[ipaddress.IPv4Network, ...] | list[ipaddress.IPv4Network] = (),
        *,
        traceroute: bool = False,
    ):
        self.rng = rng
        # Sweeps also trace the route to each host; only when the configuration agreed to it
        # (segments.traceroute). The cage refuses it otherwise.
        self.traceroute = traceroute
        self.traced = False
        self.excluded = tuple(excluded)
        self.hosts: dict[str, HostState] = {}
        self.port_scanned: set[str] = set()   # hosts whose TCP ports a scan has covered
        self.skipped: set[str] = set()
        self.followups_planned = False
        self._candidates: list[Proposal] = []
        self._used_keys: set[str] = set()
        self._last_host: str | None = None
        self.networks = list(networks)
        self._queue_sweeps()

    def planner_info(self) -> dict[str, Any]:
        return {"kind": "scripted"}

    def _queue_sweeps(self) -> None:
        rng, excluded = self.rng, self.excluded
        for chunk in self._sweep_chunks(self.networks):
            # TCP probes next to ICMP: the Windows firewall and many cloud security groups
            # drop ping by default, so an agent knocks on the usual server ports too.
            params: dict[str, Any] = {"network": str(chunk), "probes": "tcp",
                                      "timing": rng.choice([3, 4, 4])}
            if self.traceroute:
                params["traceroute"] = True
            skip = [_fmt(ex) for ex in excluded if ex.overlaps(chunk)]
            if skip:
                params["exclude"] = skip
            note = f"map live hosts in {chunk}" + (f", skipping {', '.join(skip)}" if skip else "")
            self._add(Proposal("ping_sweep", params, note, f"sweep:{chunk}", stage="discovery"))

    # --- planning ------------------------------------------------------------------

    def _is_excluded(self, ip: str) -> bool:
        # The sweep already skips these, and the cage refuses them; the planner does not even
        # try, so an excluded host never shows up as a lead.
        addr = ipaddress.ip_address(ip)
        return any(addr in ex for ex in self.excluded)

    def _sweep_chunks(self, networks: list[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Network]:
        chunks: list[ipaddress.IPv4Network] = []
        for net in networks:
            chunks.extend([net] if net.prefixlen >= 24 else list(net.subnets(new_prefix=24)))
        self.rng.shuffle(chunks)
        return chunks[:MAX_SWEEP_CHUNKS]

    def _add(self, proposal: Proposal) -> None:
        if proposal.host in self.skipped:
            return
        if proposal.key not in self._used_keys and all(
                c.key != proposal.key for c in self._candidates):
            self._candidates.append(proposal)

    @property
    def phase(self) -> Literal["scan", "followup"]:
        return "followup" if self.followups_planned else "scan"

    def scan_complete(self) -> bool:
        """True once the nmap phase has nothing left and the follow-ups are not planned yet."""
        return not self.followups_planned and not any(
            _RANK[c.stage] < _RANK["followup"] for c in self._candidates)

    def next(self) -> Proposal | None:
        """The next step, or None when the current phase has no leads left."""
        if self.followups_planned:
            pool = self._candidates
        else:
            # Phase 1: discovery first, then the scans. Follow-ups wait for the results.
            early = [c for c in self._candidates if _RANK[c.stage] < _RANK["followup"]]
            if not early:
                return None
            rank = min(_RANK[c.stage] for c in early)
            pool = [c for c in early if _RANK[c.stage] == rank]
        if not pool:
            return None
        if self.followups_planned:
            # Focus: leads on the host just examined are twice as likely; others still get
            # picked, so the agent hops between hosts.
            weights = [2.0 if c.host and c.host == self._last_host else 1.0 for c in pool]
        else:
            weights = [1.0] * len(pool)
        choice = self.rng.choices(pool, weights=weights, k=1)[0]
        self._candidates.remove(choice)
        self._used_keys.add(choice.key)
        self._last_host = choice.host or self._last_host
        return choice

    # --- phase 2: results and approval ---------------------------------------------

    def plan_followups(self) -> dict[str, Any]:
        """End the scan phase: plan follow-ups for every open port and return the overview."""
        if not self.followups_planned:
            self.followups_planned = True
            for ip in sorted(self.hosts, key=ipaddress.ip_address):
                for svc in sorted(self.hosts[ip].services.values(), key=lambda s: s.port):
                    self._follow_up_service(ip, svc)
        return self.results()

    def skip_hosts(self, hosts: list[str]) -> None:
        """The operator keeps these hosts out of the follow-up phase."""
        self.skipped.update(hosts)
        self._candidates = [c for c in self._candidates if c.host not in self.skipped]

    def results(self) -> dict[str, Any]:
        return {
            "hosts": [
                {
                    "ip": ip,
                    # Never port-scanned is not the same as no open ports.
                    "port_scanned": ip in self.port_scanned,
                    **({"vendor": h.vendor} if h.vendor else {}),
                    **({"domain": h.domain} if h.domain else {}),
                    "ports": [
                        {"port": s.port, "service": s.label, "product": s.product,
                         "version": s.version}
                        for s in sorted(h.services.values(), key=lambda s: s.port)
                    ],
                }
                for ip, h in sorted(self.hosts.items(), key=lambda kv: ipaddress.ip_address(kv[0]))
            ],
            "followups": [
                {"host": c.host, "action": c.action, "note": c.note}
                for c in sorted(self._candidates, key=lambda c: (c.host or "", c.key))
                if c.stage == "followup"
            ],
            "skipped": sorted(self.skipped, key=ipaddress.ip_address),
            "network": self.network_map(),
        }

    def attack_paths(self) -> list[dict[str, Any]]:
        """What an attacker could try next, given what this run saw (paths.py). Analysis for
        the report: it sends nothing, and no step of it is ever proposed."""
        return attack_paths(self.hosts, self.network_map())

    def network_map(self) -> dict[str, Any]:
        """The network segments seen from Dolos's position (netmap.py). Sends nothing."""
        return network_map(self.hosts, self.networks, self.excluded,
                           traceroute=self.traced)

    def findings(self) -> list[dict[str, Any]]:
        """What the run learned, for the audit log's run_end: the basis for scoring a run
        against a lab's known facts (`pta eval-agent`). Values are parsed and validated."""
        out = []
        for ip, h in sorted(self.hosts.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
            entry: dict[str, Any] = {"ip": ip, "ports": sorted(h.services)}
            if h.udp:
                entry["udp_ports"] = sorted(h.udp)
            if h.domain or h.dns_domain:
                entry["domain"] = h.domain or h.dns_domain
            if h.users:
                entry["users"] = list(h.users[:200])
                entry["user_sources"] = {s: len(n) for s, n in sorted(h.users_by.items())}
            if h.smb_signing is not None:
                entry["smb_signing_required"] = h.smb_signing
            if h.smbv1 is not None:
                entry["smbv1"] = h.smbv1
            shares = [name for kind, name in h.shares if kind == "Disk"] + h.exports
            if shares:
                entry["shares"] = shares
            if h.wordpress:
                entry["wordpress"] = list(h.wordpress[:50])
            if h.snmp:
                entry["snmp"] = h.snmp
            if h.zone:
                entry["zone"] = list(h.zone[:200])
            out.append(entry)
        return out

    # --- learning from results -----------------------------------------------------

    def observe(self, proposal: Proposal, outcome: Outcome) -> bool:
        """Update what the planner knows. Returns True when the step found something new."""
        if not outcome.allowed:
            return False
        handler = getattr(self, f"_after_{proposal.action}", None)
        return bool(handler(proposal, outcome)) if handler else False

    def _after_ping_sweep(self, p: Proposal, outcome: Outcome) -> bool:
        if p.params.get("traceroute"):
            self.traced = True   # the report says what ran, not what was configured
        found = False
        for scan in parse_nmap_xml(outcome.results[0].stdout if outcome.results else ""):
            if not scan.up or self._is_excluded(scan.ip):
                continue
            known = scan.ip in self.hosts
            host = self.hosts.setdefault(scan.ip, HostState(scan.ip))
            host.reason, host.ttl = scan.reason or host.reason, scan.ttl or host.ttl
            host.trace = scan.trace or host.trace
            host.mac, host.vendor = scan.mac or host.mac, scan.vendor or host.vendor
            if known:
                continue
            found = True
            self._propose_port_scan(scan.ip)
        return found

    def _propose_port_scan(self, ip: str) -> None:
        top = self.rng.choice([100, 200, 300, 500])
        self._add(Proposal(
            "port_scan",
            {"target": ip, "top_ports": top, "timing": self.rng.choice([3, 4, 4])},
            f"{ip} answered the sweep: scan its top {top} TCP ports",
            f"portscan:{ip}", host=ip, stage="scan"))
        self._add(Proposal(
            "udp_scan", {"target": ip, "ports": COMMON_UDP, "timing": 4},
            f"{ip}: check the usual UDP services (DNS, NTP, SNMP, ...); a TCP scan misses them",
            f"udpscan:{ip}", host=ip, stage="scan"))

    def _after_udp_scan(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        new = False
        for scan in parse_nmap_xml(outcome.results[0].stdout if outcome.results else ""):
            for port, svc in scan.udp_ports.items():
                if port not in host.udp:
                    host.udp[port] = svc
                    new = True
        if ip in self.skipped:
            return new
        if SNMP_PORT in host.udp:
            self._add(Proposal(
                "snmp_query", {"target": ip},
                f"SNMP answers on {ip}: read it with the default community 'public'",
                f"snmp:{ip}", host=ip))
        if DNS_PORT in host.udp:
            self._maybe_zone_transfers()
        return new

    def _after_port_scan(self, p: Proposal, outcome: Outcome) -> bool:
        asked = scan_targets(p.params)
        by_ip = {scan.ip: scan
                 for scan in parse_nmap_xml(outcome.results[0].stdout if outcome.results else "")}
        found = False
        for ip in asked:     # only the hosts the step asked for, whatever the output says
            self.port_scanned.add(ip)
            if ip in by_ip:
                found = self._ports_found(ip, by_ip[ip]) or found
        return found

    def _ports_found(self, ip: str, scan: HostScan) -> bool:
        host = self.hosts.setdefault(ip, HostState(ip))
        new: dict[int, Service] = {}
        host.filtered, host.closed = max(host.filtered, scan.filtered), \
            max(host.closed, scan.closed)
        for port, svc in scan.open_ports.items():
            if port not in host.services:
                host.services[port] = new[port] = svc
        if not new:
            return False
        ports = sorted(new)
        stage: Stage = "followup" if self.followups_planned else "scan"
        if ip in self.skipped:
            return True
        self._add(Proposal(
            "service_detect",
            {"target": ip, "ports": ports[:100], "intensity": self.rng.choice([3, 5, 7])},
            f"open on {ip}: {', '.join(map(str, ports))}; identify the software",
            f"versions:{ip}:{ports}", host=ip, stage=stage))
        missing = [port for port in AD_PORTS if port not in host.services]
        if looks_like_dc(host.services) and missing:
            self._add(Proposal(
                "port_scan", {"target": ip, "ports": missing, "timing": self.rng.choice([3, 4])},
                f"{ip} has Kerberos and LDAP open, like a domain controller: check the other "
                f"domain controller ports, which a top-port scan misses",
                f"adports:{ip}", host=ip, stage=stage))
        if self.followups_planned:
            # Found during the follow-ups (e.g. an alternative web port): follow it up too.
            for svc in new.values():
                self._follow_up_service(ip, svc)
        return True

    def _after_service_detect(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        identified = False
        for scan in parse_nmap_xml(outcome.results[0].stdout if outcome.results else ""):
            for port, svc in scan.open_ports.items():
                known = host.services.get(port)
                if known is None or (svc.product and not known.product) or (
                        svc.name and svc.name != known.name) or (
                        known.guessed and svc.name and not svc.guessed):
                    host.services[port] = svc
                    identified = identified or bool(svc.product or svc.name)
        return identified

    def _follow_up_service(self, ip: str, svc: Service) -> None:
        if ip in self.skipped:
            return
        rng = self.rng
        if _is_web(svc):
            scheme = "https" if _is_tls(svc) else "http"
            self._add(Proposal(
                "web_fingerprint", {"target": ip, "port": svc.port, "scheme": scheme},
                f"fingerprint the web server on {ip}:{svc.port} (title, tech, status)",
                f"webfp:{ip}:{svc.port}", host=ip))
            first = ["/"] + rng.sample([x for x in ALL_HTTP_PATHS if x != "/"], rng.randint(3, 5))
            self._add(Proposal(
                "http_probe",
                {"target": ip, "port": svc.port, "scheme": scheme, "paths": first},
                f"web server on {ip}:{svc.port}: look at the front page and a few usual paths",
                f"http1:{ip}:{svc.port}", host=ip))
            if rng.random() < 0.5:
                self._add(Proposal(
                    "web_content_scan", {"target": ip, "port": svc.port, "scheme": scheme},
                    f"brute-force common paths on {ip}:{svc.port} with a wordlist",
                    f"ffuf:{ip}:{svc.port}", host=ip))
            if rng.random() < 0.6:
                scripts = ["http-title", "http-headers"]
                if scheme == "https":
                    scripts.append("ssl-cert")
                self._add(Proposal(
                    "nse_safe", {"target": ip, "ports": [svc.port], "scripts": scripts},
                    f"read the title and headers of {ip}:{svc.port}",
                    f"nse-http:{ip}:{svc.port}", host=ip))
            if rng.random() < 0.4:
                self._add(Proposal(
                    "port_scan", {"target": ip, "ports": WEB_ALT_PORTS, "timing": 4},
                    f"{ip} serves web on {svc.port}; check the usual alternative web ports",
                    f"altweb:{ip}", host=ip))
        elif svc.port == 22 or svc.name == "ssh":
            scripts = ["ssh-hostkey"] + (["banner"] if rng.random() < 0.5 else [])
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": scripts},
                f"SSH on {ip}: collect its host keys", f"nse-ssh:{ip}:{svc.port}", host=ip))
        elif svc.port in SMB_PORTS or svc.name in {"microsoft-ds", "netbios-ssn"}:
            self._add(Proposal(
                "smb_list_shares", {"target": ip},
                f"SMB on {ip}: list its shares without credentials", f"shares:{ip}", host=ip))
            self._add(Proposal(
                "smb_enum", {"target": ip},
                f"SMB on {ip}: enumerate domain users and groups over a null session",
                f"smbenum:{ip}", host=ip))
            scripts = ["smb-protocols", "smb2-security-mode"]
            if rng.random() < 0.5:
                scripts.append("smb2-time")
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": scripts},
                f"which SMB dialects does {ip} speak, and does it require signing?",
                f"nse-smb:{ip}", host=ip))
        elif svc.port in LDAP_PORTS or svc.name in {"ldap", "globalcatLDAP"}:
            # A domain controller: its RootDSE names the domain without any login.
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": ["ldap-rootdse"]},
                f"LDAP on {ip}:{svc.port}: looks like a domain controller; read its RootDSE",
                f"nse-ldap:{ip}", host=ip))
        elif svc.port in RDP_PORTS or svc.name == "ms-wbt-server":
            scripts = ["rdp-ntlm-info"] + (["rdp-enum-encryption"] if rng.random() < 0.5 else [])
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": scripts},
                f"RDP on {ip}: its NTLM challenge names the computer, domain and Windows build",
                f"nse-rdp:{ip}", host=ip))
        elif svc.port in MSSQL_PORTS or svc.name == "ms-sql-s":
            self._add(Proposal(
                "nse_safe",
                {"target": ip, "ports": [svc.port], "scripts": ["ms-sql-info", "ms-sql-ntlm-info"]},
                f"SQL Server on {ip}: read its version and NTLM info",
                f"nse-mssql:{ip}", host=ip))
        elif svc.port in SMTP_PORTS or svc.name in {"smtp", "submission"}:
            # Its EHLO answer names the host, and so the mail domain the addresses live in.
            scripts = ["smtp-commands"] + (["smtp-ntlm-info"] if rng.random() < 0.4 else [])
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": scripts},
                f"mail server on {ip}:{svc.port}: which commands does it offer, and what is "
                "its name?", f"nse-smtp:{ip}:{svc.port}", host=ip))
        elif svc.port in NFS_PORTS or svc.name in {"rpcbind", "nfs", "mountd"}:
            self._add(Proposal(
                "nfs_list_exports", {"target": ip},
                f"RPC/NFS on {ip}: list the directories it exports", f"nfs:{ip}", host=ip))
        elif svc.port in IMAP_PORTS | POP3_PORTS or svc.name in {"imap", "imaps", "pop3",
                                                                   "pop3s"}:
            script = "imap-ntlm-info" if svc.port in IMAP_PORTS or "imap" in svc.name \
                else "pop3-ntlm-info"
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": [script]},
                f"mailbox server on {ip}:{svc.port}: its NTLM challenge names the host and "
                "domain", f"nse-mailbox:{ip}:{svc.port}", host=ip))
        elif svc.port in VNC_PORTS or svc.name == "vnc":
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": ["vnc-info"]},
                f"VNC on {ip}:{svc.port}: which protocol and security types does it offer?",
                f"nse-vnc:{ip}:{svc.port}", host=ip))
        elif svc.port in MONGO_PORTS or svc.name == "mongodb":
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": ["mongodb-info"]},
                f"MongoDB on {ip}: does it tell its build to anyone?",
                f"nse-mongo:{ip}", host=ip))
        elif svc.port == DNS_PORT or svc.name == "domain":
            # DNS on its own tells little. On a domain controller the SRV records are queried
            # once the RootDSE has named the domain; any DNS server gets a zone transfer
            # request once a domain is known (_maybe_zone_transfers).
            self._maybe_zone_transfers()
        elif svc.name in {"msrpc", "ncacn_http", "epmap"} or svc.port >= 49152:
            # Windows RPC endpoints (135 and the dynamic range): nothing to read without
            # binding to an interface, and a banner grab only waits for a timeout.
            return
        elif rng.random() < 0.5:
            self._add(Proposal(
                "nse_safe", {"target": ip, "ports": [svc.port], "scripts": ["banner"]},
                f"unknown service on {ip}:{svc.port}: grab its banner",
                f"nse-banner:{ip}:{svc.port}", host=ip))

    def _after_http_probe(self, p: Proposal, outcome: Outcome) -> bool:
        # Optional parameters may be left out (a model often does): use the action's defaults.
        ip, port = p.params["target"], p.params.get("port", 80)
        host = self.hosts.setdefault(ip, HostState(ip))
        for path, result in zip(dict.fromkeys(p.params.get("paths", [])), outcome.results,
                                strict=False):
            code = parse_http_status(result.stdout)
            if code is not None:
                host.http_seen[path] = code
        # robots.txt usually names paths the owner wants hidden: an agent reads it and digs.
        if host.http_seen.get("/robots.txt") == 200 or self.rng.random() < 0.3:
            rest = [x for x in ALL_HTTP_PATHS if x not in host.http_seen]
            if rest:
                more = self.rng.sample(rest, min(len(rest), self.rng.randint(3, 6)))
                self._add(Proposal(
                    "http_probe",
                    {"target": ip, "port": port, "scheme": p.params.get("scheme", "http"),
                     "paths": more},
                    f"dig further on {ip}:{port}: try {len(more)} more paths",
                    f"http2:{ip}:{port}", host=ip))
        if host.http_seen.get("/wp-login.php") == 200:
            self._propose_wordpress(ip, port)
        return bool(host.http_seen)

    def _propose_wordpress(self, ip: str, port: int) -> None:
        self._add(Proposal(
            "wordpress_enum", {"target": ip, "port": port},
            f"{ip}:{port} runs WordPress: list its plugins, themes and authors",
            f"wp:{ip}:{port}", host=ip))

    def _known_domains(self) -> list[str]:
        found = {d for h in self.hosts.values() for d in (h.domain, h.dns_domain) if d}
        return sorted(found)

    def _maybe_zone_transfers(self) -> None:
        """Ask every DNS server in scope for a copy of every domain learned so far."""
        for ip, h in self.hosts.items():
            if ip in self.skipped or not (DNS_PORT in h.services or DNS_PORT in h.udp):
                continue
            for domain in self._known_domains():
                self._add(Proposal(
                    "dns_zone_transfer", {"target": ip, "domain": domain},
                    f"{ip} serves DNS: ask it for a full copy of the {domain} zone",
                    f"axfr:{ip}:{domain}", host=ip))

    def _after_nse_safe(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        out = outcome.results[0].stdout if outcome.results else ""
        learned = False
        for port, script, text in parse_nse_output(out):
            if script == "smb2-security-mode":
                signing = parse_smb_signing(text)
                if signing is not None:
                    host.smb_signing, learned = signing, True
            if script == "smb-protocols":
                smbv1 = parse_smbv1(text)
                if smbv1 is not None:
                    host.smbv1, learned = smbv1, True
            if script == "ldap-rootdse" and host.domain is None:
                host.domain = domain_from_rootdse(text)
                if host.domain:
                    self._on_domain_found(ip, host.domain)
                return host.domain is not None
            if script == "smtp-commands":
                name = hostname_from_smtp(text)
                if name and not host.dns_domain:
                    host.dns_domain = domain_of_host(name)
                # RCPT TO needs the mail domain; without one, only VRFY and EXPN are tried.
                params: dict[str, Any] = {"target": ip, "port": port if port in SMTP_PORTS
                                          else 25}
                if host.dns_domain:
                    params["domain"] = host.dns_domain
                    self._maybe_zone_transfers()
                self._add(Proposal(
                    "smtp_user_enum", params,
                    f"mail server {name or ip}: which names from a bundled list are valid "
                    "addresses?", f"smtpusers:{ip}", host=ip))
                return bool(name)
        return learned

    def _on_domain_found(self, ip: str, domain: str) -> None:
        """A RootDSE named the domain: now the domain-aware enumeration becomes possible."""
        host = self.hosts[ip]
        if DNS_PORT in host.services:
            self._add(Proposal(
                "dns_srv_lookup", {"target": ip, "domain": domain},
                f"{ip} is a domain controller for {domain}: ask its DNS for the domain's SRV "
                "records (other DCs, Kerberos, global catalog)",
                f"srv:{ip}:{domain}", host=ip))
        self._maybe_zone_transfers()
        # Kerberos on 88: enumerate which usernames exist, no password (AS-REQ per name).
        if 88 in host.services:
            self._add(Proposal(
                "kerbrute_userenum", {"target": ip, "domain": domain},
                f"{ip} is a KDC for {domain}: enumerate valid usernames with Kerberos AS-REQs",
                f"kerbrute:{ip}", host=ip))
        self._add(Proposal(
            "ldap_query", {"target": ip, "port": 389, "query": "users", "domain": domain},
            f"ask {ip} over anonymous LDAP for the user objects of {domain}",
            f"ldapusers:{ip}", host=ip))

    def _after_smb_list_shares(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        host.shares = parse_smb_shares(outcome.results[0].stdout if outcome.results else "")
        return bool(host.shares)

    def _record_users(self, ip: str, names: list[str], source: str) -> bool:
        host = self.hosts.setdefault(ip, HostState(ip))
        if names:
            host.users_by.setdefault(source, set()).update(names)
        # Windows treats Administrator and administrator as one account.
        known = {n.lower() for n in host.users}
        before = len(host.users)
        for name in names:
            if name.lower() not in known:
                known.add(name.lower())
                host.users.append(name)
        return len(host.users) > before

    def _after_smb_enum(self, p: Proposal, outcome: Outcome) -> bool:
        out = outcome.results[0].stdout if outcome.results else ""
        return self._record_users(p.params["target"], parse_rpcclient_users(out),
                                  "SMB null session")

    def _after_kerbrute_userenum(self, p: Proposal, outcome: Outcome) -> bool:
        out = outcome.results[0].stdout if outcome.results else ""
        names = [v.split("@", 1)[0] for v in parse_kerbrute_valid(out)]
        return self._record_users(p.params["target"], names, "Kerberos")

    def _after_ldap_query(self, p: Proposal, outcome: Outcome) -> bool:
        out = outcome.results[0].stdout if outcome.results else ""
        ip = p.params["target"]
        query = p.params.get("query", "rootdse")
        if query == "rootdse":
            # The RootDSE names the domain, just like nmap's ldap-rootdse script.
            host = self.hosts.setdefault(ip, HostState(ip))
            if host.domain is None:
                host.domain = domain_from_rootdse(out)
                if host.domain:
                    self._on_domain_found(ip, host.domain)
                    return True
            return False
        if query == "users":
            return self._record_users(ip, [n for n in parse_ldif_values(out, "sAMAccountName")
                                           if not n.endswith("$")], "anonymous LDAP")
        return parse_ldif_entries(out) > 0

    def _after_web_fingerprint(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        info = parse_httpx(outcome.results[0].stdout if outcome.results else "")
        tech = info.get("tech") or []
        if isinstance(tech, list):
            host.tech = [str(t) for t in tech]
        if any(t.lower().startswith("wordpress") for t in host.tech):
            self._propose_wordpress(host.ip, p.params.get("port", 80))
        return bool(info)

    def _after_wordpress_enum(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        out = outcome.results[0].stdout if outcome.results else ""
        found = False
        for _port, script, text in parse_nse_output(out):
            if script == "http-wordpress-enum":
                for kind, name, version in parse_wordpress(text):
                    item = f"{kind} {name} {version}".strip()
                    if item not in host.wordpress:
                        host.wordpress.append(item)
                        found = True
            elif script == "http-wordpress-users":
                found = self._record_users(ip, parse_wordpress_users(text),
                                           "WordPress") or found
        return found

    def _after_nfs_list_exports(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        out = outcome.results[0].stdout if outcome.results else ""
        for _port, script, text in parse_nse_output(out):
            if script == "nfs-showmount":
                host.exports = parse_nfs_exports(text)
        return bool(host.exports)

    def _after_smtp_user_enum(self, p: Proposal, outcome: Outcome) -> bool:
        out = outcome.results[0].stdout if outcome.results else ""
        names = [n for _port, script, text in parse_nse_output(out) if script == "smtp-enum-users"
                 for n in parse_smtp_users(text)]
        return self._record_users(p.params["target"], names, "SMTP")

    def _after_snmp_query(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        out = outcome.results[0].stdout if outcome.results else ""
        for _port, script, text in parse_nse_output(out):
            if script == "snmp-sysdescr":
                host.snmp = parse_snmp_sysdescr(text) or None
            elif script == "snmp-interfaces":
                for iface in parse_snmp_interfaces(text):
                    if str(iface) not in host.snmp_nets:
                        host.snmp_nets.append(str(iface))
        return host.snmp is not None

    def _after_dns_zone_transfer(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        records = parse_axfr(outcome.results[0].stdout if outcome.results else "")
        new = [name for name, _type, _value in records if name not in host.zone]
        host.zone.extend(dict.fromkeys(new))
        for name, kind, value in records:
            if kind == "A" and (name, value) not in host.zone_addrs \
                    and len(host.zone_addrs) < 500:
                host.zone_addrs.append((name, value.strip()))
        return bool(new)

    def _after_web_content_scan(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        hits = parse_ffuf(outcome.results[0].stdout if outcome.results else "")
        for status, path in hits:
            host.http_seen.setdefault(path, status)
        return bool(hits)
