"""ASIM (Advanced Security Information Model) output shared by every source parser.

Records target Microsoft Sentinel's native ingestion-time ASIM tables, so the same rows can
go to a local Kusto emulator now and to Sentinel through the Logs Ingestion API later:

  ASimNetworkSessionLogs        Zeek conn.log, sshd connections
  ASimWebSessionLogs            nginx access log, Zeek http.log
  ASimAuthenticationEventLogs   Samba auth audit (file server and domain controller), sshd logons
  ASimDnsActivityLogs           Zeek dns.log

TABLES lists the subset of each table's columns this project writes, with the column types
from the Azure Monitor table reference. Detections may only use these columns; a test
checks every emitted record against them.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

# Current versions: NetworkSession, WebSession and Authentication share one; Dns has its own.
SCHEMA_VERSION = "1.0.0"
DNS_SCHEMA_VERSION = "0.1.7"

_COMMON = {
    "TimeGenerated": "datetime",
    "EventCount": "int",
    "EventStartTime": "datetime",
    "EventEndTime": "datetime",
    "EventType": "string",
    "EventSubType": "string",
    "EventResult": "string",
    "EventResultDetails": "string",
    "EventOriginalType": "string",
    "EventOriginalResultDetails": "string",
    "EventOriginalUid": "string",
    "EventSeverity": "string",
    "EventMessage": "string",
    "EventProduct": "string",
    "EventProductVersion": "string",
    "EventVendor": "string",
    "EventSchemaVersion": "string",
    "Dvc": "string",
    "DvcHostname": "string",
    "DvcIpAddr": "string",
    "AdditionalFields": "dynamic",
}

_NETWORK = {
    "SrcIpAddr": "string",
    "SrcPortNumber": "int",
    "DstIpAddr": "string",
    "DstPortNumber": "int",
    "NetworkProtocol": "string",
    "NetworkProtocolVersion": "string",
    "NetworkDirection": "string",
    "NetworkApplicationProtocol": "string",
    "NetworkDuration": "int",
    "NetworkSessionId": "string",
    "SrcBytes": "long",
    "DstBytes": "long",
    "SrcPackets": "long",
    "DstPackets": "long",
}

TABLES: dict[str, dict[str, str]] = {
    "ASimNetworkSessionLogs": {
        **_COMMON,
        **_NETWORK,
        "NetworkConnectionHistory": "string",
        "NetworkIcmpType": "string",
        "NetworkIcmpCode": "int",
    },
    "ASimWebSessionLogs": {
        **_COMMON,
        **_NETWORK,
        "Url": "string",
        "UrlOriginal": "string",
        "HttpRequestMethod": "string",
        "HttpVersion": "string",
        "HttpUserAgent": "string",
        "HttpHost": "string",
        "HttpRequestTime": "int",
        "HttpContentType": "string",
    },
    "ASimAuthenticationEventLogs": {
        **_COMMON,
        "LogonProtocol": "string",
        "LogonMethod": "string",
        "SrcIpAddr": "string",
        "SrcPortNumber": "int",
        "SrcHostname": "string",
        "TargetIpAddr": "string",
        "TargetPortNumber": "int",
        "TargetHostname": "string",
        "TargetUsername": "string",
        "TargetUsernameType": "string",
        "TargetUserType": "string",
        "TargetDomain": "string",
        "TargetAppName": "string",
    },
    "ASimDnsActivityLogs": {
        **_COMMON,
        "SrcIpAddr": "string",
        "SrcPortNumber": "int",
        "DstIpAddr": "string",
        "DstPortNumber": "int",
        "NetworkProtocol": "string",
        "DnsQuery": "string",
        "DnsQueryType": "int",
        "DnsQueryTypeName": "string",
        "DnsResponseCode": "int",
        "DnsResponseCodeName": "string",
        "DnsResponseName": "string",
        "DnsNetworkDuration": "int",
        "TransactionIdHex": "string",
    },
}

# The detections read ASIM through Sentinel's built-in unifying parsers, not the tables: in a
# real workspace a parser unions every source that delivers that schema (Zeek, firewalls,
# Defender, Windows events), while a table holds only what was ingested into it. The local
# Kusto emulator gets a function of the same name per parser that reads Dolos' own table.
PARSERS: dict[str, str] = {
    "_Im_NetworkSession": "ASimNetworkSessionLogs",
    "_Im_WebSession": "ASimWebSessionLogs",
    "_Im_Authentication": "ASimAuthenticationEventLogs",
    "_Im_Dns": "ASimDnsActivityLogs",
}


def iso(ts: float | datetime) -> str:
    """UTC ISO 8601 with microseconds and a Z, the form Kusto and the Ingestion API accept."""
    dt = ts if isinstance(ts, datetime) else datetime.fromtimestamp(ts, UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ip_version(addr: str) -> str:
    return "IPv6" if ":" in addr else "IPv4"


def record(
    *,
    start: float | datetime,
    end: float | datetime | None = None,
    event_type: str,
    result: str,
    vendor: str,
    product: str,
    dvc: str,
    dvc_ip: str | None = None,
    **fields: Any,
) -> dict[str, Any]:
    """A record with the common ASIM fields filled in. None-valued fields are dropped."""
    row: dict[str, Any] = {
        "TimeGenerated": iso(start),
        "EventStartTime": iso(start),
        "EventEndTime": iso(end if end is not None else start),
        "EventCount": 1,
        "EventType": event_type,
        "EventResult": result,
        "EventSeverity": "Informational",
        "EventVendor": vendor,
        "EventProduct": product,
        "EventSchemaVersion": SCHEMA_VERSION,
        "Dvc": dvc,
        "DvcHostname": dvc,
        "DvcIpAddr": dvc_ip,
        **fields,
    }
    return {k: v for k, v in row.items() if v is not None and v != ""}
