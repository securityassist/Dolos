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
from pta.cage.nmapxml import finished as nmap_finished
from pta.planner.netmap import network_map
from pta.planner.observe import (
    HostScan,
    Service,
    domain_from_rootdse,
    domain_of_host,
    hostname_from_smtp,
    http_status_of,
    parse_axfr,
    parse_cert,
    parse_epm,
    parse_ffuf,
    parse_http_status,
    parse_httpx,
    parse_ipv6_addresses,
    parse_json_version,
    parse_kerbrute_valid,
    parse_ldif_entries,
    parse_ldif_values,
    parse_nfs_exports,
    parse_nmap_xml,
    parse_nse_output,
    parse_passive,
    parse_password_policy,
    parse_ptr_names,
    parse_rpcclient_users,
    parse_rsync_modules,
    parse_script_version,
    parse_smb_shares,
    parse_smb_signing,
    parse_smbv1,
    parse_smtp_users,
    parse_snmp_interfaces,
    parse_snmp_sysdescr,
    parse_trusts,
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
TLS_PORTS = {443, 465, 636, 993, 995, 3269, 3389, 5986, 8443, 9443}
DB_PORTS = {1433, 3306, 6379, 9200, 27017}
CONTAINER_PORTS = {2375, 2376, 6443, 10250}
RSYNC_PORT, IKE_PORT, TFTP_PORT = 873, 500, 69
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
    # An LLM agent's structured reason: the goal (1-5), the earlier steps it builds on, and
    # what it expects. Checked by the planner; for the audit log and the report only.
    explain: dict[str, Any] = field(default_factory=dict)

    @property
    def discovery(self) -> bool:
        return self.stage == "discovery"


def scan_covered(outcome: Outcome, asked: list[str]) -> set[str]:
    """The hosts every scan of a port_scan step finished. The step is two scans: the one asked
    for and the cage's short check of the fragile ports. Each is judged on its own: one that was
    stopped at its time limit (or failed) covered only the hosts in its output. So a finished
    fragile-port check never makes a cut-off port scan look complete, or the reverse; the other
    hosts are not "no open ports", they are not scanned yet."""
    covered = set(asked) if outcome.results else set()
    for r in outcome.results:
        if r.returncode != 0 or not nmap_finished(r.stdout):
            covered &= {scan.ip for scan in parse_nmap_xml(r.stdout)}
    return covered


@dataclass
class HostState:
    ip: str
    services: dict[int, Service] = field(default_factory=dict)
    http_seen: dict[str, int] = field(default_factory=dict)   # path -> status code
    shares: list[tuple[str, str]] = field(default_factory=list)
    domain: str | None = None          # learned from the LDAP RootDSE
    tech: list[str] = field(default_factory=list)   # learned from web_fingerprint
    titles: dict[int, str] = field(default_factory=dict)   # web port -> its page title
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
    # From the actions added in 1.1. Names: where each name for this host came from.
    names: dict[str, set[str]] = field(default_factory=dict)   # name -> {"PTR", "mDNS", ...}
    cert: dict[int, dict[str, object]] = field(default_factory=dict)   # TLS port -> cert
    password_policy: dict[str, object] = field(default_factory=dict)
    trusts: list[str] | None = None       # None: not asked; []: asked, none found
    rpc_endpoints: list[str] = field(default_factory=list)
    adcs: bool | None = None              # AD CS web enrollment answered on /certsrv/
    db: dict[int, str] = field(default_factory=dict)          # port -> product and version
    vpn: str | None = None
    container_api: dict[str, str] = field(default_factory=dict)   # api -> what answered
    rsync: list[str] = field(default_factory=list)
    tftp: str | None = None
    rdp_nla: bool | None = None           # RDP asks for a logon before the session (NLA)
    # vuln_scan: per port the outcome against the list of known exploited vulnerabilities
    # (planner/vulns.py): outcome, reason, CVEs. Version-based, nothing confirmed.
    vulns: dict[int, dict[str, Any]] = field(default_factory=dict)


def scan_targets(params: dict[str, Any]) -> list[str]:
    """The hosts a port scan covers: its one target, or its list of targets."""
    if params.get("targets"):
        return [str(t) for t in params["targets"]]
    return [str(params["target"])] if params.get("target") else []


def _extras(h: HostState) -> dict[str, Any]:
    """What the actions added in 1.1 learned about a host; only what is there."""
    out: dict[str, Any] = {}
    if h.names:
        out["names"] = {n: sorted(s) for n, s in sorted(h.names.items())[:50]}
    if h.cert:
        out["certificates"] = {str(port): c for port, c in sorted(h.cert.items())}
    if h.password_policy:
        out["password_policy"] = dict(h.password_policy)
    if h.trusts is not None:
        out["trusts"] = list(h.trusts)
    if h.rpc_endpoints:
        out["rpc_endpoints"] = list(h.rpc_endpoints[:100])
    if h.adcs is not None:
        out["adcs_web_enrollment"] = h.adcs
    if h.rdp_nla is not None:
        out["rdp_nla"] = h.rdp_nla
    for key, value in (("databases", {str(k): v for k, v in sorted(h.db.items())}),
                       ("vpn", h.vpn), ("container_api", dict(h.container_api)),
                       ("rsync_modules", list(h.rsync)), ("tftp", h.tftp)):
        if value:
            out[key] = value
    return out


def _is_web(svc: Service) -> bool:
    return svc.port in WEB_PORTS or svc.name.startswith("http")


def _fmt(net: ipaddress.IPv4Network) -> str:
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def _is_tls(svc: Service) -> bool:
    if svc.tls is not None:
        return svc.tls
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
        passive: bool = False,
        ipv6_interface: str | None = None,
    ):
        self.rng = rng
        # passive_discovery and ipv6_discovery: only when the configuration has them on.
        self.passive = passive
        self.ipv6_interface = ipv6_interface
        self.passive_heard = 0
        self.ipv6_seen: list[str] = []
        self.seen_names: dict[str, set[str]] = {}   # out-of-scope names, from certs and PTRs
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
        if self.ipv6_interface:
            self._add(Proposal(
                "ipv6_discovery", {"interface": self.ipv6_interface},
                "which devices answer over IPv6 on this link? Listed only, never scanned",
                "ipv6", stage="discovery"))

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
                self._maybe_vuln_scan(ip)
        return self.results()

    def _maybe_vuln_scan(self, ip: str) -> None:
        """Look the identified versions of a host up, as an attacker would next."""
        named = sorted(port for port, svc in self.hosts[ip].services.items()
                       if svc.product or svc.cpe)
        if named:
            self._add(Proposal(
                "vuln_scan", {"target": ip, "ports": named[:32]},
                f"{ip} runs identified software on {', '.join(map(str, named[:8]))}: check the "
                "versions against the known exploited vulnerabilities",
                f"vuln:{ip}", host=ip))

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
                    **_extras(h),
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
            **({"passive_heard": self.passive_heard} if self.passive else {}),
            **({"ipv6_seen": list(self.ipv6_seen)} if self.ipv6_seen else {}),
        }

    def attack_paths(self, breach: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """What an attacker could try next, given what this run saw (paths.py). Analysis for
        the report: it sends nothing, and no step of it is ever proposed."""
        return attack_paths(self.hosts, self.network_map(), breach)

    def network_map(self) -> dict[str, Any]:
        """The network segments seen from Dolos's position (netmap.py). Sends nothing."""
        return network_map(self.hosts, self.networks, self.excluded,
                           traceroute=self.traced, names=self.seen_names, ipv6=self.ipv6_seen)

    def findings(self) -> list[dict[str, Any]]:
        """What the run learned, for the audit log's run_end: the basis for scoring a run
        against a lab's known facts (`pta eval-agent`). Values are parsed and validated."""
        out = []
        for ip, h in sorted(self.hosts.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
            entry: dict[str, Any] = {"ip": ip, "ports": sorted(h.services)}
            if ip not in self.port_scanned:
                entry["not_port_scanned"] = True   # never scanned, or its scan was cut off
            # What runs on each port, for the report's host table: nmap's name, product and
            # version, a guessed name marked with "?".
            named = {str(port): _service_text(svc) for port, svc in sorted(h.services.items())}
            named = {port: text for port, text in named.items() if text}
            if named:
                entry["services"] = named
            cpes = {str(port): svc.cpe for port, svc in sorted(h.services.items()) if svc.cpe}
            if cpes:
                entry["cpe"] = cpes
            if h.vulns:
                entry["vulns"] = [{"port": port, **v} for port, v in sorted(h.vulns.items())]
            if h.vendor:
                entry["vendor"] = h.vendor
            if ip in self.skipped:
                entry["skipped"] = True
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
            entry.update(_extras(h))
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
        if found and self.passive:
            # Listening costs nothing: what did devices announce while Dolos was here?
            # Proposed in the scan phase, so it runs after the scans have had time.
            net = p.params["network"]
            self._add(Proposal(
                "passive_discovery",
                {"network": net, **({"exclude": p.params["exclude"]}
                                    if p.params.get("exclude") else {})},
                f"listen: which host names did devices in {net} announce (mDNS, LLMNR, "
                "NBT-NS)? Sends nothing", f"passive:{net}", stage="scan"))
        return found

    def _propose_port_scan(self, ip: str) -> None:
        top = self.rng.choice([100, 200, 300, 500])
        self._add(Proposal(
            "port_scan",
            {"target": ip, "top_ports": top, "timing": self.rng.choice([3, 4, 4])},
            f"{ip} answered the sweep: scan its top {top} TCP ports",
            f"portscan:{ip}", host=ip, stage="scan"))

    def _propose_udp_scan(self, ip: str) -> None:
        """Only after a finished port scan: that one shows if the host is a fragile device, and
        the cage refuses a UDP scan before it."""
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
            self._maybe_reverse_dns(ip)
        if IKE_PORT in host.udp:
            self._add(Proposal("vpn_ike_fingerprint", {"target": ip},
                               f"IKE answers on {ip}: which VPN endpoint is it?",
                               f"ike:{ip}", host=ip))
        if TFTP_PORT in host.udp:
            self._add(Proposal("tftp_probe", {"target": ip},
                               f"TFTP answers on {ip}: which server is it?",
                               f"tftp:{ip}", host=ip))
        return new

    def _maybe_reverse_dns(self, server: str) -> None:
        """A DNS server in scope: ask it for the PTR names of each scope network (≤ /22)."""
        for net in self.networks:
            chunks = [net] if net.prefixlen >= 22 else list(net.subnets(new_prefix=22))[:4]
            for chunk in chunks:
                skip = [_fmt(ex) for ex in self.excluded if ex.overlaps(chunk)]
                self._add(Proposal(
                    "reverse_dns_sweep",
                    {"network": str(chunk), "dns_server": server,
                     **({"exclude": skip} if skip else {})},
                    f"ask {server} for the PTR names of {chunk}: names for addresses, without "
                    "touching them", f"ptr:{chunk}", host=server))

    def _after_port_scan(self, p: Proposal, outcome: Outcome) -> bool:
        asked = scan_targets(p.params)
        # The scan, then the cage's check of the fragile ports: what either found counts.
        by_ip: dict[str, HostScan] = {}
        for result in outcome.results:
            for scan in parse_nmap_xml(result.stdout):
                if scan.ip in by_ip:
                    by_ip[scan.ip].open_ports.update(scan.open_ports)
                else:
                    by_ip[scan.ip] = scan
        covered = scan_covered(outcome, asked)
        found = False
        for ip in asked:     # only the hosts the step asked for, whatever the output says
            if ip in covered:
                self.port_scanned.add(ip)
            if ip in by_ip:
                found = self._ports_found(ip, by_ip[ip]) or found
            if ip in covered and ip not in self.skipped:
                self._propose_udp_scan(ip)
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

    def _after_vuln_scan(self, p: Proposal, outcome: Outcome) -> bool:
        identified = self._after_service_detect(p, outcome)
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        for v in getattr(outcome, "vulns", None) or []:
            host.vulns[int(v["port"])] = {k: v[k] for k in ("outcome", "reason", "cves", "more",
                                                             "cpe", "banner") if k in v}
        return identified or any(v.get("outcome") in ("vulnerable", "possibly vulnerable")
                                 for v in host.vulns.values())

    def _after_service_detect(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        identified = False
        for scan in parse_nmap_xml(outcome.results[0].stdout if outcome.results else ""):
            for port, svc in scan.open_ports.items():
                known = host.services.get(port)
                if known is None or (svc.product and not known.product) or (
                        svc.name and svc.name != known.name) or (
                        known.guessed and svc.name and not svc.guessed) or (
                        svc.version and not known.version) or (svc.cpe and not known.cpe):
                    if known is not None:
                        svc.tls = known.tls
                    host.services[port] = svc
                    identified = identified or bool(svc.product or svc.name)
        return identified

    def _follow_up_service(self, ip: str, svc: Service) -> None:
        if ip in self.skipped:
            return
        rng = self.rng
        self._follow_up_new(ip, svc)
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
            self._add(Proposal(
                "rdp_fingerprint", {"target": ip},
                f"RDP on {ip}: is NLA required, and what do its NTLM challenge and certificate "
                "name?", f"rdp:{ip}", host=ip))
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
        elif svc.port in DB_PORTS:
            return   # db_fingerprint, proposed in _follow_up_new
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

    def _follow_up_new(self, ip: str, svc: Service) -> None:
        """The follow-ups added in 1.1, by open port. Several can apply to one service."""
        if svc.port in TLS_PORTS:
            self._add(Proposal(
                "tls_cert_inspect", {"target": ip, "ports": [svc.port]},
                f"TLS on {ip}:{svc.port}: which names does its certificate carry?",
                f"cert:{ip}:{svc.port}", host=ip))
        if svc.port in DB_PORTS:
            self._add(Proposal(
                "db_fingerprint", {"target": ip, "ports": [svc.port]},
                f"database port {svc.port} on {ip}: which product and version does it tell "
                "any client?", f"db:{ip}:{svc.port}", host=ip))
        if svc.port in CONTAINER_PORTS:
            self._add(Proposal(
                "container_api_probe", {"target": ip},
                f"{ip}:{svc.port} looks like a Docker or Kubernetes API: does it answer without "
                "a logon?", f"container:{ip}", host=ip))
        if svc.port == DNS_PORT:
            self._maybe_reverse_dns(ip)
        if svc.port == RSYNC_PORT:
            self._add(Proposal(
                "rsync_module_list", {"target": ip},
                f"rsync on {ip}: which modules does it list to anyone?",
                f"rsync:{ip}", host=ip))
        services = self.hosts[ip].services if ip in self.hosts else {}
        if svc.port in {80, 443} and (looks_like_dc(services) or 443 in services):
            self._add(Proposal(
                "adcs_endpoint_discovery", {"target": ip},
                f"does {ip} publish AD Certificate Services web enrollment (/certsrv/)?",
                f"adcs:{ip}", host=ip))
        if looks_like_dc(services) and svc.port in LDAP_PORTS:
            self._add(Proposal(
                "cldap_ping", {"target": ip},
                f"{ip} looks like a domain controller: ask it over connectionless LDAP (UDP "
                "389), as Windows clients do", f"cldap:{ip}", host=ip))
        if looks_like_dc(services) and svc.port in SMB_PORTS:
            self._add(Proposal(
                "rpc_endpoint_enum", {"target": ip},
                f"which RPC services does {ip} register with its endpoint mapper?",
                f"epm:{ip}", host=ip))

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
        self._add(Proposal(
            "password_policy_discovery", {"target": ip, "domain": domain},
            f"read the password and lockout policy of {domain} from {ip} without a logon",
            f"pwpolicy:{ip}", host=ip))
        self._add(Proposal(
            "domain_trust_enum", {"target": ip, "domain": domain},
            f"which other domains does {domain} trust? Ask {ip} without a logon",
            f"trusts:{ip}", host=ip))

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
        info = parse_httpx(outcome.results[-1].stdout if outcome.results else "")
        svc = host.services.get(p.params.get("port", 80))
        if svc is not None and info.get("scheme") in ("http", "https"):
            svc.tls = info["scheme"] == "https"
        if info.get("title"):
            host.titles[p.params.get("port", 80)] = str(info["title"])[:200]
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

    # --- the actions added in 1.1 ------------------------------------------------------

    def _out(self, outcome: Outcome, i: int = 0) -> str:
        return outcome.results[i].stdout if len(outcome.results) > i else ""

    def _name(self, ip: str, name: str, source: str) -> bool:
        """Record a name for an address: on the host if it is one of ours, else as seen."""
        if ip in self.hosts:
            sources = self.hosts[ip].names.setdefault(name, set())
            new = source not in sources
            sources.add(source)
            return new
        if not self._is_excluded(ip) and any(ipaddress.ip_address(ip) in n
                                             for n in self.networks):
            return False   # in scope but not live: a name without a host, left out
        self.seen_names.setdefault(name, set()).add(source)
        return True

    def _after_passive_discovery(self, p: Proposal, outcome: Outcome) -> bool:
        names, heard = parse_passive(self._out(outcome))
        self.passive_heard += heard
        return any([self._name(ip, name, proto) for ip, name, proto in names])

    def _after_reverse_dns_sweep(self, p: Proposal, outcome: Outcome) -> bool:
        return any([self._name(ip, name, "PTR")
                    for ip, name in parse_ptr_names(self._out(outcome))])

    def _after_cldap_ping(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        for _port, script, text in parse_nse_output(self._out(outcome)):
            if script == "ldap-rootdse" and host.domain is None:
                host.domain = domain_from_rootdse(text)
                if host.domain:
                    self._on_domain_found(ip, host.domain)
                    return True
        return False

    def _after_rpc_endpoint_enum(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        host.rpc_endpoints = parse_epm(self._out(outcome))
        return bool(host.rpc_endpoints)

    def _after_password_policy_discovery(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        host.password_policy = parse_password_policy(self._out(outcome, 0),
                                                     self._out(outcome, 1))
        return bool(host.password_policy)

    def _after_domain_trust_enum(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        host.trusts = parse_trusts(self._out(outcome, 0), self._out(outcome, 1),
                                   p.params.get("domain"))
        return bool(host.trusts)

    def _after_adcs_endpoint_discovery(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        codes = [parse_http_status(r.stdout) for r in outcome.results]
        # 200 or 401 (asks for a logon): the enrollment pages are there. 404: not here.
        host.adcs = any(c in (200, 401, 403) for c in codes if c)
        return host.adcs

    def _after_tls_cert_inspect(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        learned = False
        for port, script, text in parse_nse_output(self._out(outcome)):
            if script != "ssl-cert":
                continue
            cert = parse_cert(text)
            if cert:
                host.cert[port] = cert
                learned = True
                subject = cert.get("subject")
                if isinstance(subject, str) and "." in subject and "*" not in subject:
                    host.names.setdefault(subject, set()).add("certificate")
                # The other names a certificate carries can be other systems: listed as seen,
                # never resolved or scanned.
                for name in cert.get("san") or []:
                    if isinstance(name, str) and name != subject and name not in host.names:
                        self.seen_names.setdefault(name, set()).add(f"certificate of {ip}")
        return learned

    def _after_rdp_fingerprint(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        learned = False
        for port, script, text in parse_nse_output(self._out(outcome)):
            if script == "ssl-cert" and parse_cert(text):
                host.cert[port] = parse_cert(text)
                learned = True
            if script == "rdp-enum-encryption":
                host.rdp_nla = "CredSSP" in text
                learned = True
        return learned

    def _after_db_fingerprint(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        for result in outcome.results:
            if result.argv and result.argv[0] == "curl":
                version = parse_json_version(result.stdout)
                if version:
                    host.db[9200] = f"Elasticsearch {version}"
                continue
            for port, script, text in parse_nse_output(result.stdout):
                version = parse_script_version(text)
                product = {"mysql-info": "MySQL", "redis-info": "Redis",
                           "mongodb-info": "MongoDB", "ms-sql-info": "SQL Server"}.get(script)
                if product and version:
                    host.db[port or 1433] = f"{product} {version}"
                elif product and text.strip():
                    host.db.setdefault(port or 1433, f"{product} (answered)")
        return bool(host.db)

    def _after_vpn_ike_fingerprint(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        for scan in parse_nmap_xml(self._out(outcome)):
            svc = scan.udp_ports.get(IKE_PORT)
            if svc is not None:
                host.vpn = " ".join(x for x in (svc.product, svc.version) if x) or "IKE"
        return host.vpn is not None

    def _after_container_api_probe(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        for result in outcome.results:
            if result.argv and result.argv[0] == "nmap":
                for port, script, text in parse_nse_output(result.stdout):
                    if script == "docker-version" and text.strip():
                        version = parse_script_version(text) or "answered"
                        host.container_api[f"docker:{port}"] = version
                for scan in parse_nmap_xml(result.stdout):
                    for port, svc in scan.open_ports.items():
                        if svc.product and "docker" in svc.product.lower():
                            label = " ".join(x for x in (svc.product, svc.version) if x)
                            host.container_api.setdefault(f"docker:{port}", label)
                continue
            code = http_status_of(result.stdout)
            api = "kubernetes" if ":6443/" in result.argv[-1] else "kubelet"
            if code is not None:
                version = parse_json_version(result.stdout)
                host.container_api[api] = f"HTTP {code}" + (f", {version}" if version else "")
        return bool(host.container_api)

    def _after_rsync_module_list(self, p: Proposal, outcome: Outcome) -> bool:
        host = self.hosts.setdefault(p.params["target"], HostState(p.params["target"]))
        for _port, script, text in parse_nse_output(self._out(outcome)):
            if script == "rsync-list-modules":
                host.rsync = parse_rsync_modules(text)
        return bool(host.rsync)

    def _after_tftp_probe(self, p: Proposal, outcome: Outcome) -> bool:
        ip = p.params["target"]
        host = self.hosts.setdefault(ip, HostState(ip))
        for scan in parse_nmap_xml(self._out(outcome)):
            svc = scan.udp_ports.get(TFTP_PORT)
            if svc is not None:
                host.tftp = " ".join(x for x in (svc.product, svc.version) if x) or "TFTP"
        return host.tftp is not None

    def _after_ipv6_discovery(self, p: Proposal, outcome: Outcome) -> bool:
        new = [a for a in parse_ipv6_addresses(self._out(outcome)) if a not in self.ipv6_seen]
        self.ipv6_seen.extend(new)
        return bool(new)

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


def _service_text(svc: Any) -> str:
    """'http lighttpd 1.4' for the report; '' when nmap said nothing about the port."""
    name = f"{svc.name}?" if getattr(svc, "guessed", False) and svc.name else svc.name
    return " ".join(x for x in (name, svc.product, svc.version) if x)[:120]
