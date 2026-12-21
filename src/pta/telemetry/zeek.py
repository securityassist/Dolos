"""Zeek JSON logs to ASIM.

  conn.log          NetworkSession
  ldap_search.log   NetworkSession, one row per LDAP search (EventOriginalType "ldap_search")
  http.log          WebSession
  dns.log           Dns
  smtp.log          NetworkSession, one row per mail transaction (EventOriginalType "smtp")
  snmp.log          NetworkSession, one row per SNMP exchange (EventOriginalType "snmp")
  rpc.log           NetworkSession, one row per Sun RPC call to the portmapper or the NFS
                    mount daemon (EventOriginalType "rpc"; written by the Dolos Zeek script)
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from typing import Any

from pta.telemetry.asim import DNS_SCHEMA_VERSION, ip_version, record

VENDOR, PRODUCT = "Corelight", "Zeek"  # the ASIM designators for Zeek

# conn_state -> (EventResult, EventResultDetails). States not listed count as Success.
# https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
_CONN_STATE: dict[str, tuple[str, str]] = {
    "S0": ("Failure", "Timeout"),        # SYN sent, no reply
    "REJ": ("Failure", "Reset"),         # SYN answered with RST: closed port
    "RSTOS0": ("Failure", "Reset"),      # originator sent SYN then RST, no SYN-ACK seen
    "RSTRH": ("Failure", "Reset"),       # responder SYN-ACK then RST, no SYN from originator
    "SH": ("Failure", "Invalid TCP"),    # SYN then FIN, never established
    "SHR": ("Failure", "Invalid TCP"),
}


def _direction(row: dict[str, Any]) -> str:
    orig, resp = row.get("local_orig"), row.get("local_resp")
    if orig and resp:
        return "Local"
    if orig:
        return "Outbound"
    if resp:
        return "Inbound"
    return "External"


def _json_lines(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            yield json.loads(line)


def conn(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    for z in _json_lines(lines):
        proto = z["proto"].upper()
        src, dst = z["id.orig_h"], z["id.resp_h"]
        state = z.get("conn_state", "")
        duration = z.get("duration") or 0.0
        icmp = proto == "ICMP"

        if state in _CONN_STATE:
            result, details = _CONN_STATE[state]
        elif icmp and state == "OTH":
            # ICMP has no handshake: a reply means the probe reached a live host.
            result, details = ("Success", None) if z.get("resp_pkts") else ("Failure", "Timeout")
        else:
            result, details = "Success", None

        yield record(
            start=z["ts"],
            end=z["ts"] + duration,
            event_type="NetworkSession",
            EventSubType="End",
            result=result,
            EventResultDetails=details,
            EventOriginalResultDetails=state,
            vendor=VENDOR,
            product=PRODUCT,
            dvc=sensor,
            EventOriginalUid=z["uid"],
            NetworkSessionId=z["uid"],
            SrcIpAddr=src,
            DstIpAddr=dst,
            # Zeek puts the ICMP type and code in the port fields.
            SrcPortNumber=None if icmp else z["id.orig_p"],
            DstPortNumber=None if icmp else z["id.resp_p"],
            NetworkIcmpType=str(z["id.orig_p"]) if icmp else None,
            NetworkIcmpCode=z["id.resp_p"] if icmp else None,
            NetworkProtocol=proto,
            NetworkProtocolVersion=ip_version(src),
            NetworkDirection=_direction(z),
            NetworkApplicationProtocol=(z.get("service") or "").upper() or None,
            NetworkDuration=int(round(duration * 1000)),
            NetworkConnectionHistory=z.get("history"),
            SrcBytes=z.get("orig_ip_bytes"),
            DstBytes=z.get("resp_ip_bytes"),
            SrcPackets=z.get("orig_pkts"),
            DstPackets=z.get("resp_pkts"),
        )


def http(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    for z in _json_lines(lines):
        src, dst, port = z["id.orig_h"], z["id.resp_h"], z["id.resp_p"]
        status = z.get("status_code")
        host = z.get("host") or dst
        uri = z.get("uri", "")
        if status is None:
            result, details = "Failure", "NA"   # request seen, no response
        else:
            result, details = ("Success" if status < 400 else "Failure"), str(status)

        yield record(
            start=z["ts"],
            event_type="HTTPsession",
            result=result,
            EventResultDetails=details,
            vendor=VENDOR,
            product=PRODUCT,
            dvc=sensor,
            EventOriginalUid=z["uid"],
            NetworkSessionId=z["uid"],
            SrcIpAddr=src,
            SrcPortNumber=z["id.orig_p"],
            DstIpAddr=dst,
            DstPortNumber=port,
            NetworkProtocol="TCP",
            NetworkProtocolVersion=ip_version(src),
            NetworkApplicationProtocol="HTTP",
            Url=f"http://{host}:{port}{uri}",
            UrlOriginal=uri,
            HttpRequestMethod=z.get("method"),
            HttpVersion=z.get("version"),
            HttpUserAgent=z.get("user_agent"),
            HttpHost=z.get("host"),
            HttpContentType=(z.get("resp_mime_types") or [None])[0],
            SrcBytes=z.get("request_body_len"),
            DstBytes=z.get("response_body_len"),
        )


def dns(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    for z in _json_lines(lines):
        src, dst = z["id.orig_h"], z["id.resp_h"]
        rcode = z.get("rcode")
        answered = rcode is not None
        if not answered:
            result, details = "Failure", "NA"          # query seen, no response
        else:
            result = "Success" if rcode == 0 else "Failure"
            details = z.get("rcode_name")
        rtt = z.get("rtt")
        answers = z.get("answers") or []
        trans_id = z.get("trans_id")

        row = record(
            start=z["ts"],
            event_type="Query",
            EventSubType="response" if answered else "request",
            result=result,
            EventResultDetails=details,
            vendor=VENDOR,
            product=PRODUCT,
            dvc=sensor,
            EventOriginalUid=z["uid"],
            SrcIpAddr=src,
            SrcPortNumber=z["id.orig_p"],
            DstIpAddr=dst,
            DstPortNumber=z["id.resp_p"],
            NetworkProtocol=(z.get("proto") or "").upper() or None,
            DnsQuery=z.get("query"),
            DnsQueryType=z.get("qtype"),
            DnsQueryTypeName=z.get("qtype_name"),
            DnsResponseCode=rcode,
            DnsResponseCodeName=z.get("rcode_name"),
            DnsResponseName=",".join(str(a) for a in answers) or None,
            DnsNetworkDuration=int(round(rtt * 1000)) if rtt is not None else None,
            TransactionIdHex=f"{trans_id:x}" if isinstance(trans_id, int) else None,
        )
        row["EventSchemaVersion"] = DNS_SCHEMA_VERSION
        yield row


def ldap_search(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    """One row per LDAP search request. ASIM has no LDAP schema: the search goes into
    NetworkSession with the LDAP details in AdditionalFields, the way Zeek's own
    ldap_search.log describes it."""
    for z in _json_lines(lines):
        src, dst = z["id.orig_h"], z["id.resp_h"]
        ok = z.get("result") == "success"
        extra = {
            "LdapScope": z.get("scope"),
            "LdapBaseObject": z.get("base_object", ""),   # Zeek leaves it out when empty
            "LdapFilter": z.get("filter"),
            "LdapResultCount": z.get("result_count"),
            "LdapAttributes": z.get("attributes"),
        }
        yield record(
            start=z["ts"],
            event_type="NetworkSession",
            EventSubType="Start",
            EventOriginalType="ldap_search",
            result="Success" if ok else "Failure",
            EventResultDetails=None if ok else "NA",
            EventOriginalResultDetails=z.get("result"),
            vendor=VENDOR,
            product=PRODUCT,
            dvc=sensor,
            EventOriginalUid=z["uid"],
            NetworkSessionId=z["uid"],
            SrcIpAddr=src,
            SrcPortNumber=z["id.orig_p"],
            DstIpAddr=dst,
            DstPortNumber=z["id.resp_p"],
            NetworkProtocol="TCP",
            NetworkProtocolVersion=ip_version(src),
            NetworkApplicationProtocol="LDAP",
            AdditionalFields={k: v for k, v in extra.items() if v is not None},
        )


def kerberos(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    """Zeek kerberos.log to ASIM Authentication.

    One row per Kerberos request. An AS-REQ carries the client principal the requester asked
    for, so a burst of AS-REQs for many principals from one source is username enumeration
    (kerbrute). The client field is "user/REALM"; a malformed probe may leave the user empty."""
    for z in _json_lines(lines):
        src, dst = z["id.orig_h"], z["id.resp_h"]
        ok = bool(z.get("success"))
        client = z.get("client") or ""
        user, _, realm = client.rpartition("/")
        if not user and realm and "/" not in client:
            user, realm = realm, ""      # no "/" in the field: treat it all as the user
        yield record(
            start=z["ts"],
            event_type="Logon",
            EventSubType=z.get("request_type"),          # AS, TGS
            result="Success" if ok else "Failure",
            EventOriginalResultDetails=z.get("error_msg"),
            vendor=VENDOR,
            product=PRODUCT,
            dvc=sensor,
            EventOriginalUid=z["uid"],
            LogonProtocol="Kerberos",
            SrcIpAddr=src,
            SrcPortNumber=z.get("id.orig_p"),
            TargetIpAddr=dst,
            TargetPortNumber=z.get("id.resp_p"),
            TargetUsername=user or None,
            TargetUsernameType="UPN" if user else None,
            TargetDomain=realm or None,
            AdditionalFields={
                k: v for k, v in {
                    "KerberosService": z.get("service"),
                    "RequestType": z.get("request_type"),
                }.items() if v
            } or None,
        )


def _session(z: dict[str, Any], *, kind: str, app: str, ok: bool, sensor: str,
             proto: str | None, extra: dict[str, Any]) -> dict[str, Any]:
    """A NetworkSession row for an application exchange ASIM has no schema of its own for:
    the details go into AdditionalFields, the way ldap_search does."""
    src = z["id.orig_h"]
    return record(
        start=z["ts"],
        end=z["ts"] + (z.get("duration") or 0.0),
        event_type="NetworkSession",
        EventSubType="End",
        EventOriginalType=kind,
        result="Success" if ok else "Failure",
        vendor=VENDOR,
        product=PRODUCT,
        dvc=sensor,
        EventOriginalUid=z["uid"],
        NetworkSessionId=z["uid"],
        SrcIpAddr=src,
        SrcPortNumber=z["id.orig_p"],
        DstIpAddr=z["id.resp_h"],
        DstPortNumber=z["id.resp_p"],
        NetworkProtocol=proto,
        NetworkProtocolVersion=ip_version(src),
        NetworkApplicationProtocol=app,
        AdditionalFields={k: v for k, v in extra.items() if v is not None},
    )


def smtp(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    """One row per mail transaction. A transaction that names many recipients and carries no
    message is address probing (RCPT TO enumeration): SmtpRecipients against SmtpMessage."""
    for z in _json_lines(lines):
        recipients = z.get("rcptto") or []
        message = bool(z.get("fuids") or z.get("msg_id") or z.get("date"))
        yield _session(z, kind="smtp", app="SMTP", ok=message, sensor=sensor, proto="TCP",
                       extra={"SmtpHelo": z.get("helo"), "SmtpMailFrom": z.get("mailfrom"),
                              "SmtpRecipients": len(recipients),
                              "SmtpMessage": message, "SmtpLastReply": z.get("last_reply")})


# SNMP communities every agent ships with. The community itself is a password: rows only say
# whether a default one was used, so a real community never lands in the SIEM.
DEFAULT_COMMUNITIES = frozenset({"public", "private"})


def snmp(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    for z in _json_lines(lines):
        community = z.get("community")
        yield _session(
            z, kind="snmp", app="SNMP", ok=bool(z.get("get_responses")), sensor=sensor,
            proto="UDP",
            extra={"SnmpVersion": z.get("version"),
                   "SnmpDefaultCommunity": (community in DEFAULT_COMMUNITIES
                                            if community is not None else None),
                   "SnmpGetRequests": z.get("get_requests"),
                   "SnmpGetBulkRequests": z.get("get_bulk_requests"),
                   "SnmpSetRequests": z.get("set_requests"),
                   "SnmpResponses": z.get("get_responses")})


def rpc(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    for z in _json_lines(lines):
        name = z.get("program_name") or "other"
        yield _session(
            z, kind="rpc", app=name.upper(), ok=z.get("status") == "RPC_SUCCESS",
            sensor=sensor, proto=None,
            extra={"RpcProgram": z.get("program"), "RpcProgramName": name,
                   "RpcVersion": z.get("version"), "RpcProcedure": z.get("procedure"),
                   "RpcProcedureName": z.get("procedure_name"), "RpcStatus": z.get("status")})


def dce_rpc(lines: Iterable[str], *, sensor: str = "zeek") -> Iterator[dict[str, Any]]:
    """One row per DCE/RPC call Zeek decoded (stock Zeek writes dce_rpc.log): which
    interface (endpoint) and operation, over which named pipe. Into NetworkSession with the
    details in AdditionalFields, like rpc."""
    for z in _json_lines(lines):
        endpoint = z.get("endpoint") or "unknown"
        yield _session(
            z, kind="dce_rpc", app=f"DCERPC-{endpoint.upper()}", ok=True,
            sensor=sensor, proto=None,
            extra={"DceRpcEndpoint": endpoint, "DceRpcOperation": z.get("operation"),
                   "NamedPipe": z.get("named_pipe")})
