"""Samba `auth_json_audit` lines to ASIM Authentication.

The same format comes from a Samba file server (smbd's log) and a Samba Active Directory
domain controller (the samba log), with the Windows event ids 4624 and 4625."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import Any

from pta.telemetry.asim import record

VENDOR, PRODUCT = "Samba", "Samba"  # no ASIM designator allocated yet

# NTSTATUS -> ASIM EventResultDetails (closed list in the Authentication schema).
_STATUS = {
    "NT_STATUS_NO_SUCH_USER": "No such user",
    "NT_STATUS_WRONG_PASSWORD": "Incorrect password",
    "NT_STATUS_LOGON_FAILURE": "No such user or password",
    "NT_STATUS_ACCOUNT_DISABLED": "User disabled",
    "NT_STATUS_ACCOUNT_LOCKED_OUT": "User locked",
    "NT_STATUS_ACCOUNT_EXPIRED": "Account expired",
    "NT_STATUS_PASSWORD_EXPIRED": "Password expired",
}


def _addr(value: str | None) -> tuple[str | None, int | None]:
    """'ipv4:10.66.2.100:39678' -> ('10.66.2.100', 39678)."""
    if not value or ":" not in value:
        return None, None
    _, rest = value.split(":", 1)
    ip, _, port = rest.rpartition(":")
    return ip.strip("[]"), int(port) if port.isdigit() else None


def auth(lines: Iterable[str], *, host: str, app: str = "smbd") -> Iterator[dict[str, Any]]:
    for line in lines:
        line = line.strip()
        if not line.startswith('{"timestamp"'):
            continue
        doc = json.loads(line)
        if doc.get("type") != "Authentication":
            continue
        a = doc["Authentication"]
        status = a.get("status", "")
        ok = status == "NT_STATUS_OK"
        src_ip, src_port = _addr(a.get("remoteAddress"))
        dst_ip, dst_port = _addr(a.get("localAddress"))
        account, domain = a.get("clientAccount"), a.get("clientDomain")

        yield record(
            start=datetime.strptime(doc["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z"),
            event_type="Logon",
            EventSubType="Remote",          # logonType 3: network logon
            result="Success" if ok else "Failure",
            EventResultDetails=None if ok else _STATUS.get(status, "Other"),
            EventOriginalResultDetails=status,
            EventOriginalType=str(a.get("eventId", "")),
            vendor=VENDOR,
            product=PRODUCT,
            dvc=host,
            dvc_ip=dst_ip,
            LogonProtocol=a.get("serviceDescription"),
            SrcIpAddr=src_ip,
            SrcPortNumber=src_port,
            SrcHostname=a.get("workstation"),
            TargetIpAddr=dst_ip,
            TargetPortNumber=dst_port,
            TargetHostname=host,
            TargetUsername=f"{domain}\\{account}" if domain and account else account,
            TargetUsernameType="Windows" if domain and account else "Simple",
            TargetUserType="Anonymous" if not account else None,
            TargetDomain=domain,
            TargetAppName=app,
            AdditionalFields={
                k: a.get(k)
                for k in ("passwordType", "authDescription", "becameAccount", "mappedAccount")
                if a.get(k)
            } or None,
        )
