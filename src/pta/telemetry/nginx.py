"""nginx JSON access log (the lab's `pta_json` log_format) to ASIM WebSession."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from typing import Any

from pta.telemetry.asim import ip_version, record

# Nginx has no ASIM vendor/product designator yet; these are the obvious names.
VENDOR, PRODUCT = "Nginx", "Nginx"


def access(lines: Iterable[str], *, host: str) -> Iterator[dict[str, Any]]:
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        n = json.loads(line)
        status = int(n["status"])
        dst, port = n["dst_ip"], int(n["dst_port"])
        # $host falls back to server_name ("_") when the client sent no Host header.
        http_host = n.get("host") if n.get("host") not in (None, "", "_") else None
        protocol = n.get("protocol", "")

        yield record(
            start=float(n["ts"]),
            event_type="WebServerSession",
            result="Success" if status < 400 else "Failure",
            EventResultDetails=str(status),
            vendor=VENDOR,
            product=PRODUCT,
            dvc=host,
            dvc_ip=dst,
            SrcIpAddr=n["src_ip"],
            SrcPortNumber=int(n["src_port"]),
            DstIpAddr=dst,
            DstPortNumber=port,
            NetworkProtocol="TCP",
            NetworkProtocolVersion=ip_version(dst),
            NetworkApplicationProtocol="HTTP",
            Url=f"http://{http_host or dst}:{port}{n['uri']}",
            UrlOriginal=n["uri"],
            HttpRequestMethod=n["method"],
            HttpVersion=protocol.removeprefix("HTTP/") or None,
            HttpUserAgent=n.get("user_agent") or None,
            HttpHost=http_host,
            HttpRequestTime=int(round(float(n.get("request_time", 0)) * 1000)),
            DstBytes=int(n.get("bytes_sent", 0)),
        )
