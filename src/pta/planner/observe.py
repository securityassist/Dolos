"""Turn tool output into facts the planner can act on.

The output comes from scanned hosts (banners, service names), so it is untrusted: XML is
parsed with defusedxml, and only the fields the planner needs are kept.
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field

from defusedxml import DefusedXmlException, ElementTree

from pta.cage.nmapxml import salvage


@dataclass
class Service:
    port: int
    name: str = ""
    product: str = ""
    version: str = ""
    # nmap named the service after its port number (its table) and did not check it: port 88
    # is then "kerberos-sec", also on a camera that runs a web server there.
    guessed: bool = False
    # nmap's extra detail ("Ubuntu Linux; protocol 2.0") and its CPE names for the service
    # ("cpe:/a:lighttpd:lighttpd:1.4.35"): what the CVE match compares. Parsed, not free text.
    extrainfo: str = ""
    cpe: list[str] = field(default_factory=list)
    # Whether the port speaks TLS, once a web server there answered; None: not known.
    tls: bool | None = None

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
    """Hosts from `nmap -oX -` output. Output cut off at a time limit gives the hosts nmap
    finished; empty or broken output gives an empty list."""
    text = salvage(text)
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
            scan.vendor = _VENDOR.sub("", _utf8(mac.get("vendor") or ""))[:40].strip() or None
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
                extrainfo=_clean(svc.get("extrainfo", "")) if svc is not None else "",
                cpe=[c for c in ((e.text or "").strip() for e in svc.iter("cpe"))
                     if _CPE.fullmatch(c)][:4] if svc is not None else [],
            )
        hosts.append(scan)
    return hosts


_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
# A CPE 2.2 URI as nmap writes it: part, vendor, product and optionally version and update.
_CPE = re.compile(r"cpe:/[aho](?::[A-Za-z0-9._~%+-]{1,64}){1,4}")


def _clean(text: str) -> str:
    """A short, printable piece of a service banner: letters, digits and simple punctuation."""
    return re.sub(r"[^\w .;:,()/+-]", "", text)[:80].strip()
_VENDOR = re.compile(r"[^\w .,&()+-]")


def _utf8(text: str) -> str:
    """nmap writes each byte of a non-ASCII maker name as its own character reference, so
    "Hausgeräte" arrives as "HausgerÃ¤te". Undo that where it is what happened, then fold
    full-width forms ("（") to plain ones. Anything else stays as it is."""
    try:
        return unicodedata.normalize("NFKC", text.encode("latin-1").decode("utf-8"))
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text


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
                "scheme": d.get("scheme", ""),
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


# --- the actions added in 1.1: what each one learned -----------------------------------
#
# Every value comes from a scanned host: only short, plain values are kept (names, versions,
# numbers), so a crafted answer cannot slip text into what the planner or the report reads.

_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9*]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_VERSION = re.compile(r"[A-Za-z0-9 ._()+:/-]{1,80}")


def _plain(value: str, pattern: re.Pattern[str] = _VERSION) -> str | None:
    value = value.strip()
    return value if pattern.fullmatch(value) else None


def parse_cert(text: str) -> dict[str, object]:
    """ssl-cert output: the subject and issuer common names, and the DNS names and IP
    addresses it is also valid for."""
    out: dict[str, object] = {}
    sans: list[str] = []
    addresses: list[str] = []
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if key in ("subject", "issuer"):
            cn = re.search(r"commonName=([^/]+)", value)
            if cn and _plain(cn.group(1), _HOSTNAME):
                out[key] = cn.group(1).strip().lower()
            elif cn and _plain(cn.group(1)):
                out[key] = cn.group(1).strip()
        elif key == "subject alternative name":
            for item in value.split(","):
                kind, _, name = item.strip().partition(":")
                if kind == "IP Address" and re.fullmatch(_IPV4, name) and name not in addresses:
                    addresses.append(name)
                if kind == "DNS" and _plain(name, _HOSTNAME) and name.lower() not in sans:
                    sans.append(name.strip().lower())
    if sans:
        out["san"] = sans[:50]
    if addresses:
        out["addresses"] = addresses[:20]
    return out


def parse_ptr_names(text: str) -> list[tuple[str, str]]:
    """(address, name) pairs from `nmap -sL -R` output: the PTR names a DNS server gave."""
    if not text.strip():
        return []
    try:
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, DefusedXmlException):
        return []
    found = []
    for host in root.iter("host"):
        addr = next((a.get("addr") for a in host.iter("address")
                     if a.get("addrtype") == "ipv4"), None)
        for name in host.iter("hostname"):
            value = (name.get("name") or "").rstrip(".").lower()
            if addr and name.get("type") == "PTR" and _plain(value, _HOSTNAME):
                found.append((addr, value))
    return found


def parse_password_policy(rpc: str, ldif: str) -> dict[str, object]:
    """What getdompwinfo (null session) and an anonymous read of the domain object told."""
    policy: dict[str, object] = {}
    length = re.search(r"min_password_length:\s*(\d{1,3})", rpc)
    if length:
        policy["min_length"] = int(length.group(1))
    if "DOMAIN_PASSWORD_COMPLEX" in rpc:
        policy["complexity"] = True
    elif length:
        policy["complexity"] = False
    for attr, key in (("minPwdLength", "min_length"), ("lockoutThreshold", "lockout_threshold"),
                      ("pwdHistoryLength", "history")):
        values = parse_ldif_values(ldif, attr)
        if values and values[0].isdigit():
            policy[key] = int(values[0])
    duration = parse_ldif_values(ldif, "lockoutDuration")
    if duration and re.fullmatch(r"-?\d{1,20}", duration[0]):
        policy["lockout_minutes"] = abs(int(duration[0])) // 600_000_000
    return policy


def parse_trusts(ldif: str, rpc: str, own_domain: str | None) -> list[str]:
    """Domains this one trusts or is trusted by. The domain itself, which the list from
    DsrEnumerateDomainTrusts also names, is left out."""
    names = [v.lower() for v in parse_ldif_values(ldif, "trustPartner")]
    for line in rpc.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9.-]{1,253})\s+\(([A-Za-z0-9_-]{1,15})\)\s*$", line)
        if m and _plain(m.group(1), _HOSTNAME):
            names.append(m.group(1).lower())
    own = (own_domain or "").lower()
    return sorted({n for n in names if n and n != own})[:50]


def parse_epm(text: str) -> list[str]:
    """The interface names the RPC endpoint mapper listed (rpcclient epmlookup)."""
    names = set()
    for line in text.splitlines():
        if "ncacn_" not in line:
            continue
        name = line.rsplit(": ", 1)[-1].strip()
        if re.fullmatch(r"[A-Za-z0-9_ .-]{1,40}", name):
            names.add(name)
    return sorted(names)[:80]


def parse_script_version(text: str) -> str | None:
    """The version line of a service fingerprint script (mysql-info, redis-info, ...)."""
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() in ("version", "server version") and _plain(value):
            return value.strip()
    return None


def parse_json_version(text: str) -> str | None:
    """A version from a JSON answer: Elasticsearch's version.number, Kubernetes' gitVersion."""
    body = text.rsplit("\n", 1)[0] if re.search(r"\n\d{3}$", text) else text
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    value = version.get("number") if isinstance(version, dict) else data.get("gitVersion")
    return _plain(str(value)) if value else None


def http_status_of(text: str) -> int | None:
    """The status code curl appended (-w '\\n%{http_code}'); 000 means no answer."""
    m = re.search(r"(?:^|\n)(\d{3})\s*$", text)
    return int(m.group(1)) if m and m.group(1) != "000" else None


def parse_rsync_modules(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        m = re.match(r"^\s{2,}([A-Za-z0-9_.-]{1,40})(?:\s|$)", line)
        if m and m.group(1) not in names:
            names.append(m.group(1))
    return names[:50]


def parse_ipv6_addresses(text: str) -> list[str]:
    """IPv6 addresses that answered the all-nodes echo (targets-ipv6-multicast-echo)."""
    found = []
    for token in re.findall(r"IP:\s*([0-9a-fA-F:]{3,45})", text):
        try:
            addr = ipaddress.ip_address(token)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and str(addr) not in found:
            found.append(str(addr))
    return found[:256]


def parse_passive(text: str) -> tuple[list[tuple[str, str, str]], int]:
    """passive_discovery output: (ip, name, protocol) per name, and how many queries it heard."""
    names, heard = [], 0
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        if "heard" in row and isinstance(row["heard"], int):
            heard = row["heard"]
        elif _is_ipv4(str(row.get("ip"))) and _plain(str(row.get("name")), _HOSTNAME) \
                and row.get("protocol") in ("mDNS", "LLMNR", "NBT-NS"):
            names.append((str(row["ip"]), str(row["name"]).lower(), str(row["protocol"])))
    return names, heard
