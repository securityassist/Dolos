"""Turn tool output into facts the planner can act on.

The output comes from scanned hosts (banners, service names), so it is untrusted: XML is
parsed with defusedxml, and only the fields the planner needs are kept.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field

from defusedxml import DefusedXmlException, ElementTree


@dataclass
class Service:
    port: int
    name: str = ""
    product: str = ""
    version: str = ""
    # nmap named the service after its port number (its table) and did not check it: port 88
    # is then "kerberos-sec", also on a camera that runs a web server there.
    guessed: bool = False

    @property
    def label(self) -> str:
        """The service name, with a question mark when it is only a guess."""
        return f"{self.name}?" if self.guessed and self.name not in ("", "unknown") \
            else self.name


@dataclass
class HostScan:
    ip: str
    up: bool
    open_ports: dict[int, Service] = field(default_factory=dict)   # TCP
    udp_ports: dict[int, Service] = field(default_factory=dict)    # UDP ports that answered
    # How the host answered: the probe that got a reply (echo-reply, syn-ack, reset, ...) and
    # the TTL it arrived with. None when nmap was told the host is up (-Pn).
    reason: str | None = None
    ttl: int | None = None
    trace: list[tuple[int, str]] = field(default_factory=list)   # (hop number, router IP)
    filtered: int = 0    # TCP ports that gave no answer: something dropped the probe
    closed: int = 0      # TCP ports that answered with a reset: reached, nothing listening
    # Only for hosts on Dolos's own link: nmap saw their Ethernet address, and names the
    # maker from its own table. Nothing extra is sent for it.
    mac: str | None = None
    vendor: str | None = None


def parse_nmap_xml(text: str) -> list[HostScan]:
    """Hosts from `nmap -oX -` output. Empty or truncated output gives an empty list."""
    if not text.strip():
        return []
    try:
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, DefusedXmlException):
        return []   # truncated output, or XML with entity tricks: learn nothing from it
    hosts = []
    for host in root.iter("host"):
        addr = next((a.get("addr") for a in host.iter("address")
                     if a.get("addrtype") == "ipv4"), None)
        status = host.find("status")
        if addr is None or status is None:
            continue
        scan = HostScan(ip=addr, up=status.get("state") == "up")
        mac = next((a for a in host.iter("address") if a.get("addrtype") == "mac"), None)
        if mac is not None and _MAC.fullmatch(mac.get("addr") or ""):
            scan.mac = (mac.get("addr") or "").upper()
            scan.vendor = _VENDOR.sub("", mac.get("vendor") or "")[:40] or None
        reason = status.get("reason") or ""
        if reason and reason not in ("user-set", "localhost-response"):
            scan.reason = reason[:40]
            scan.ttl = _int(status.get("reason_ttl"))
        for hop in host.iter("hop"):
            ttl, ip = _int(hop.get("ttl")), hop.get("ipaddr") or ""
            if ttl is not None and _is_ipv4(ip):
                scan.trace.append((ttl, ip))
        scan.trace.sort()
        for extra in host.iter("extraports"):
            count = _int(extra.get("count")) or 0
            if extra.get("state") == "filtered":
                scan.filtered += count
            elif extra.get("state") == "closed":
                scan.closed += count
        for port in host.iter("port"):
            state = port.find("state")
            proto = port.get("protocol")
            if proto == "tcp" and state is not None and state.get("state") == "filtered":
                scan.filtered += 1
            elif proto == "tcp" and state is not None and state.get("state") == "closed":
                scan.closed += 1
            if proto not in ("tcp", "udp") or state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            number = int(port.get("portid", "0"))
            (scan.open_ports if proto == "tcp" else scan.udp_ports)[number] = Service(
                port=number,
                name=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
                guessed=svc is not None and svc.get("method") == "table",
            )
        hosts.append(scan)
    return hosts


_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
_VENDOR = re.compile(r"[^\w .,&()+-]")


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _is_ipv4(text: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(text), ipaddress.IPv4Address)
    except ValueError:
        return False


def parse_smb_shares(text: str) -> list[tuple[str, str]]:
    """(type, name) pairs from `smbclient -L -g` output, e.g. ("Disk", "public")."""
    shares = []
    for line in text.splitlines():
        parts = line.split("|")
        if len(parts) >= 2 and parts[0] in {"Disk", "IPC", "Printer"}:
            shares.append((parts[0], parts[1]))
    return shares


def parse_http_status(stdout: str) -> int | None:
    """curl -w '%{http_code}' prints just the code; 000 means no answer."""
    code = stdout.strip()
    return int(code) if code.isdigit() and code != "000" else None


def parse_nse_output(text: str) -> list[tuple[int, str, str]]:
    """(port, script id, output) from `nmap --script ... -oX -` output."""
    if not text.strip():
        return []
    try:
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, DefusedXmlException):
        return []
    found = []
    for port in root.iter("port"):
        number = int(port.get("portid", "0"))
        for script in port.iter("script"):
            found.append((number, script.get("id", ""), script.get("output", "")))
    # Host scripts (smb2-time, smb2-security-mode) and pre-rule scripts (dns-srv-enum)
    # are not tied to a port: they come back with port 0.
    for tag in ("prescript", "hostscript", "postscript"):
        for block in root.iter(tag):
            for script in block.iter("script"):
                found.append((0, script.get("id", ""), script.get("output", "")))
    return found


_NAMING_CONTEXT = re.compile(r"defaultNamingContext:\s*((?:DC=[A-Za-z0-9-]{1,63},?\s*){2,10})")


def domain_from_rootdse(text: str) -> str | None:
    """The DNS domain from ldap-rootdse output: 'DC=corp,DC=example' -> 'corp.example'.

    The text comes from the scanned host, so only a well-formed naming context is used."""
    match = _NAMING_CONTEXT.search(text)
    if not match:
        return None
    labels = [part.split("=", 1)[1].lower() for part in re.findall(r"DC=[A-Za-z0-9-]+",
                                                                   match.group(1))]
    return ".".join(labels) if len(labels) >= 2 else None


def parse_httpx(text: str) -> dict[str, object]:
    """httpx -json output (one object): the title, server, technologies and status code."""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                return {}
            return {
                "title": d.get("title", ""),
                "webserver": d.get("webserver", ""),
                "tech": d.get("tech", []),
                "status": d.get("status_code"),
            }
    return {}


def parse_ffuf(text: str) -> list[tuple[int, str]]:
    """ffuf -json output (one object per hit): (status code, path) for each result.

    ffuf streams one JSON object per matched request. The URL is the server's, echoed back,
    so only the path after the host is kept, and only when it is a single clean path segment.
    """
    hits: list[tuple[int, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        status, url = d.get("status"), d.get("url", "")
        if not isinstance(status, int) or "/" not in url:
            continue
        path = "/" + url.split("/", 3)[-1] if url.count("/") >= 3 else "/"
        if re.fullmatch(r"/[A-Za-z0-9._-]*", path):
            hits.append((status, path))
    return hits


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_RPC_USER = re.compile(r"user:\[([^\]]+)\]")
_KERBRUTE_VALID = re.compile(r"VALID USERNAME:\s*(\S+)")


def parse_rpcclient_users(text: str) -> list[str]:
    """Usernames from rpcclient `enumdomusers` output: `user:[name] rid:[0x..]`."""
    return _RPC_USER.findall(text)


def parse_kerbrute_valid(text: str) -> list[str]:
    """Valid principals kerbrute reported (`VALID USERNAME: user@domain`), ANSI stripped."""
    return _KERBRUTE_VALID.findall(_ANSI.sub("", text))


_LDIF_VALUE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{0,63}):\s?(.*)$")
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$")


def parse_ldif_values(text: str, attribute: str) -> list[str]:
    """The values of one attribute in an ldapsearch (LDIF) answer, in order, without repeats.

    The text comes from the scanned host: only short, plain values (account and host names)
    are kept, so a crafted directory cannot slip text into what the planner reads."""
    out: list[str] = []
    for line in text.splitlines():
        m = _LDIF_VALUE.match(line.strip())
        if m and m.group(1).lower() == attribute.lower():
            value = m.group(2).strip()
            if _SAFE_VALUE.fullmatch(value) and value not in out:
                out.append(value)
    return out


def parse_ldif_entries(text: str) -> int:
    """Number of entries an ldapsearch (LDIF) answer returned: count of `dn:` lines."""
    return sum(1 for line in text.splitlines() if line.startswith("dn:"))


# --- the services around a domain: WordPress, NFS, SMTP, SNMP, DNS zones --------------
#
# Script output and dig answers come from the scanned host. Only short values of a known
# shape are kept (names, versions, paths), so a crafted answer cannot slip text through.

_WP_ITEM = re.compile(r"^\s{4}([a-z0-9][a-z0-9_.-]{0,63})(?:\s+([0-9][0-9.]{0,15}))?\s*$")
_WP_USER = re.compile(r"Username found:\s*([A-Za-z0-9][A-Za-z0-9._@-]{0,63})\s*$")
_EXPORT = re.compile(r"^\s*(/[A-Za-z0-9._/-]{0,200})(?:\s|$)")
_MAIL_USER = re.compile(r"^\s{2}([A-Za-z0-9][A-Za-z0-9._-]{0,63})\s*$")
_FQDN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def parse_wordpress(text: str) -> list[tuple[str, str, str]]:
    """(kind, name, version) from http-wordpress-enum output; kind is "plugin" or "theme"."""
    out: list[tuple[str, str, str]] = []
    kind = ""
    for line in text.splitlines():
        heading = line.strip()
        if heading in ("plugins", "themes"):
            kind = heading[:-1]
            continue
        m = _WP_ITEM.match(line)
        if kind and m:
            out.append((kind, m.group(1), m.group(2) or ""))
    return out


def parse_wordpress_users(text: str) -> list[str]:
    """Account names from http-wordpress-users output (`Username found: name`)."""
    return [m.group(1) for line in text.splitlines() if (m := _WP_USER.search(line))]


def parse_nfs_exports(text: str) -> list[str]:
    """Exported directories from nfs-showmount output (`/srv/backup 10.66.2.0/24`)."""
    return [m.group(1) for line in text.splitlines() if (m := _EXPORT.match(line))]


def parse_smtp_users(text: str) -> list[str]:
    """Valid addresses from smtp-enum-users output: one indented name per line. Its notes
    ("Method RCPT returned ...", "Couldn't find any accounts") have spaces and are skipped."""
    return [m.group(1) for line in text.splitlines() if (m := _MAIL_USER.match(line))]


def domain_of_host(name: str) -> str | None:
    """'mail.branch.lab' -> 'branch.lab': the DNS domain a fully qualified host name sits in."""
    name = name.strip().rstrip(".").lower()
    if not _FQDN.fullmatch(name) or name.count(".") < 2:
        return None
    return name.split(".", 1)[1]


def hostname_from_smtp(text: str) -> str | None:
    """The host name a mail server gives in its EHLO answer (smtp-commands' first item)."""
    first = text.strip().split(",", 1)[0].strip().lower()
    return first if _FQDN.fullmatch(first) else None


def parse_smb_signing(text: str) -> bool | None:
    """Does the server require SMB signing (smb2-security-mode)? None when it did not say."""
    if "not required" in text:
        return False
    return True if "signing enabled and required" in text else None


def parse_smbv1(text: str) -> bool | None:
    """Does the server still offer SMBv1 (smb-protocols)? None without a list of dialects."""
    if "dialects" not in text:
        return None
    return "SMBv1" in text or "NT LM 0.12" in text


def parse_snmp_sysdescr(text: str) -> str:
    """The system description from snmp-sysdescr output (its first line), at most 120 chars."""
    first = text.strip().splitlines()[0] if text.strip() else ""
    return re.sub(r"[^\x20-\x7e]", "", first)[:120]


_IPV4 = r"(\d{1,3}(?:\.\d{1,3}){3})"
_SNMP_IFACE = re.compile(rf"IP address: {_IPV4}\s+Netmask: {_IPV4}")


def parse_snmp_interfaces(text: str) -> list[ipaddress.IPv4Interface]:
    """The IPv4 addresses with their netmask from snmp-interfaces output; loopback left out."""
    found = []
    for addr, mask in _SNMP_IFACE.findall(text):
        try:
            iface = ipaddress.IPv4Interface(f"{addr}/{mask}")
        except ValueError:
            continue
        if not iface.ip.is_loopback and iface not in found:
            found.append(iface)
    return found[:32]


_AXFR_RECORD = re.compile(
    r"^([A-Za-z0-9._-]{1,253})\.\s+\d+\s+IN\s+(A|AAAA|CNAME|MX|NS|SRV|TXT|PTR|SOA)\s+(\S.*)$")


def parse_axfr(text: str) -> list[tuple[str, str, str]]:
    """(name, type, value) of each record in a dig axfr answer; empty when the transfer was
    refused (dig then prints only the SOA, or "Transfer failed")."""
    if "Transfer failed" in text:
        return []
    records = []
    for line in text.splitlines():
        m = _AXFR_RECORD.match(line.strip())
        if m:
            records.append((m.group(1).lower(), m.group(2), m.group(3)[:120]))
    # A real transfer holds more than the SOA it starts and ends with.
    return records if any(t != "SOA" for _, t, _ in records) else []
