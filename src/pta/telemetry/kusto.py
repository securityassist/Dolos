"""Load ASIM rows into a Kusto engine (the local Kustainer emulator) and run KQL against them.

Plain REST over the standard library: the emulator needs no authentication, and this keeps
the Azure SDKs out of the dependency list. Rows are ingested inline as CSV, in the column
order of asim.TABLES, which works the same on the emulator and on a real cluster.
"""

from __future__ import annotations

import csv
import io
import json
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from typing import Any

from pta.telemetry.asim import PARSERS, TABLES

DEFAULT_URL = "http://127.0.0.1:8080"
DEFAULT_DB = "NetDefaultDB"   # the emulator's built-in database
CHUNK_ROWS = 500              # rows per inline ingest command


class KustoError(RuntimeError):
    pass


class Kusto:
    def __init__(self, url: str = DEFAULT_URL, db: str = DEFAULT_DB, timeout_s: float = 60):
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"Kusto URL must be http(s), got {url!r}")
        self.url = url.rstrip("/")
        self.db = db
        self.timeout_s = timeout_s

    def _post(self, path: str, csl: str) -> list[dict[str, Any]]:
        body = json.dumps({"db": self.db, "csl": csl}).encode()
        req = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self.url + path, body, {"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310 - idem
                data = json.load(resp)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            try:
                detail = json.loads(detail)["error"]["@message"]
            except (ValueError, KeyError, TypeError):
                pass
            raise KustoError(f"{csl.splitlines()[0][:80]!r}: {detail}") from exc
        table = data["Tables"][0]
        names = [c["ColumnName"] for c in table["Columns"]]
        return [dict(zip(names, row, strict=True)) for row in table["Rows"]]

    def mgmt(self, csl: str) -> list[dict[str, Any]]:
        """A management (dot) command, e.g. `.create table`."""
        return self._post("/v1/rest/mgmt", csl)

    def query(self, kql: str) -> list[dict[str, Any]]:
        return self._post("/v1/rest/query", kql)

    def wait_ready(self, timeout_s: float = 120) -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                self.mgmt(".show databases")
                return
            except (OSError, KustoError) as exc:
                if time.monotonic() > deadline:
                    raise KustoError(f"Kusto at {self.url} not ready: {exc}") from exc
                time.sleep(2)


def create_tables(kusto: Kusto, tables: dict[str, dict[str, str]] = TABLES) -> None:
    for name, columns in tables.items():
        cols = ", ".join(f"{col}:{typ}" for col, typ in columns.items())
        kusto.mgmt(f".create-merge table {name} ({cols})")
    for parser, table in PARSERS.items():
        if table in tables:
            kusto.mgmt(f'.create-or-alter function with (folder="ASIM", docstring="Local '
                       f'stand-in for the Sentinel parser") {parser}() {{ {table} }}')


def _csv(rows: Iterable[dict[str, Any]], columns: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for row in rows:
        out = []
        for col in columns:
            value = row.get(col)
            if isinstance(value, dict | list):
                value = json.dumps(value, separators=(",", ":"))
            out.append("" if value is None else value)
        writer.writerow(out)
    return buf.getvalue()


def load(
    kusto: Kusto, tables: dict[str, list[dict[str, Any]]], *, replace: bool = True,
) -> dict[str, int]:
    """Ingest rows per table. With replace, earlier data in those tables is cleared first."""
    create_tables(kusto)
    loaded: dict[str, int] = {}
    for name in TABLES:
        rows = tables.get(name, [])
        if replace:
            kusto.mgmt(f".clear table {name} data")
        columns = list(TABLES[name])
        for i in range(0, len(rows), CHUNK_ROWS):
            payload = _csv(rows[i:i + CHUNK_ROWS], columns)
            result = kusto.mgmt(
                f".ingest inline into table {name} with (format='csv') <|\n{payload}")
            if any(r.get("HasErrors") for r in result):
                raise KustoError(f"ingest into {name} reported errors: {result}")
        loaded[name] = len(rows)
    return loaded
