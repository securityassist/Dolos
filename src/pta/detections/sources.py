"""Which Sentinel source can carry each rule, and what to deploy where no log source can.

The default rule set (`detections/`) is what an endpoint-heavy Microsoft Sentinel can feed:
Defender for Endpoint, Defender for Identity, and Windows or Linux logs through ASIM. The sensor
set (`detections/sensor/`) needs a network sensor or a web server log of its own. Where neither
exists, a canary or another decoy catches the same recon better than a KQL rule could: nobody
has a reason to touch it, so any touch is a signal. Dolos only gives this advice; it deploys
nothing.
"""

from __future__ import annotations

# Rule key -> what feeds it in an endpoint-heavy Sentinel.
SENTINEL_SOURCE: dict[str, str] = {
    "tcp_port_scan": "firewall logs; Defender for Endpoint network events on onboarded hosts "
                     "(partial: check that failed connections reach the rule's filter)",
    "host_discovery_sweep": "firewall logs that record ICMP (Defender for Endpoint does not)",
    "kerberos_user_enumeration": "DC events 4768/4771; Defender for Identity alerts on it too",
    "smb_null_session": "Samba audit log on Linux file servers; for Windows file servers, "
                        "Defender for Identity's SMB reconnaissance alert",
    "ldap_simple_bind": "Samba audit log on Samba domain controllers; for Windows domain "
                        "controllers, Defender for Identity (IdentityLogonEvents and "
                        "IdentityQueryEvents, see detections/hunting/)",
    "dns_zone_transfer": "Windows DNS server logs; Defender for Identity alerts on AXFR too",
    "ad_srv_record_enumeration": "Windows DNS server logs",
    "reverse_dns_sweep": "Windows DNS server logs",
    "ssh_fingerprinting": "sshd's own log via Syslog",
    "ai_agent_recon_burst": "any of the sources above",
}
SENSOR_SOURCE = "needs its own network sensor or web server log"

# Technique -> a decoy that catches it where no log source does. Defensive wording only.
DECEPTION: dict[str, str] = {
    "T1046": "a decoy host on an unused address: any connection to it, TCP or UDP, is a scan",
    "T1018": "a decoy host on an unused address, and a Defender for Identity honeytoken "
             "account that nobody should look up",
    "T1135": "a decoy file share or NFS export with an alert on every access or mount",
    "T1602.001": "a decoy SNMP device that alerts when anyone uses a community string",
    "T1589.002": "a monitored honey mail address that no real sender knows",
    "T1589.003": "a canary author page or user name on the web site that alerts when requested",
    "T1595.002": "a canary path on the web server (a fake plugin or admin page) that alerts "
                 "when requested",
    "T1595.003": "a canary file on the web server (a fake backup or .env) that alerts when "
                 "requested",
    "T1201": "a Defender for Identity honeytoken account: SAMR and LDAP reads of it alert",
    "T1482": "a Defender for Identity honeytoken account or decoy AD object that alerts when read",
    "T1087.002": "a Defender for Identity honeytoken account that alerts on any lookup or logon",
    "T1069.002": "a decoy group with a privileged-sounding name, and an alert on any read or "
                 "change of it",
    "T1590.002": "a decoy DNS record that no client resolves, with an alert on every query",
}

# Defender for Identity alert names -> the techniques they catch. Used only when an alert
# export carries no technique column; Sentinel's own `Techniques` column wins.
PRODUCT_ALERTS: dict[str, list[str]] = {
    "Account enumeration reconnaissance": ["T1087.002"],
    "Account enumeration reconnaissance (LDAP)": ["T1087.002"],
    "Network-mapping reconnaissance (DNS)": ["T1590.002"],
    "User and group membership reconnaissance (SAMR)": ["T1087.002", "T1069.002"],
    "Security principal reconnaissance (LDAP)": ["T1087.002", "T1018"],
    "User and IP address reconnaissance (SMB)": ["T1135"],
}


def sentinel_source(key: str, sensor: bool) -> str:
    return SENSOR_SOURCE if sensor else SENTINEL_SOURCE.get(key, "")


def product_techniques(alert_name: str) -> list[str]:
    name = alert_name.strip().lower()
    for known, techniques in PRODUCT_ALERTS.items():
        if name.startswith(known.lower()):
            return list(techniques)
    return []
