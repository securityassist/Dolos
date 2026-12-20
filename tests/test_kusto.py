"""The Kusto loader, against a fake client: what it sends, without a running emulator."""

import csv
import io
import json

import pytest

from pta.telemetry import TABLES
from pta.telemetry.kusto import CHUNK_ROWS, Kusto, KustoError, _csv, load


class FakeKusto:
    def __init__(self, ingest_errors=False):
        self.commands: list[str] = []
        self.ingest_errors = ingest_errors

    def mgmt(self, csl):
        self.commands.append(csl)
        if csl.startswith(".ingest"):
            return [{"HasErrors": self.ingest_errors}]
        return []


def test_only_http_urls_are_accepted():
    with pytest.raises(ValueError):
        Kusto("file:///etc/passwd")
    Kusto("https://example.kusto.windows.net")


def test_csv_follows_column_order_and_encodes_awkward_values():
    columns = ["S", "N", "D", "Missing"]
    text = _csv([{"S": 'a,"b"\nc', "N": 5, "D": {"k": [1, 2]}}], columns)
    (row,) = list(csv.reader(io.StringIO(text)))
    assert row == ['a,"b"\nc', "5", '{"k":[1,2]}', ""]
    assert json.loads(row[2]) == {"k": [1, 2]}


def test_load_creates_all_tables_clears_and_ingests_in_chunks():
    fake = FakeKusto()
    rows = [{"TimeGenerated": "2026-12-16T00:00:00.000000Z", "EventType": "x"}] * (CHUNK_ROWS + 1)
    loaded = load(fake, {"ASimWebSessionLogs": rows})

    assert loaded == {"ASimNetworkSessionLogs": 0, "ASimWebSessionLogs": CHUNK_ROWS + 1,
                      "ASimAuthenticationEventLogs": 0, "ASimDnsActivityLogs": 0}
    creates = [c for c in fake.commands if c.startswith(".create-merge table")]
    assert len(creates) == len(TABLES)
    assert sum(c.startswith(".clear table") for c in fake.commands) == len(TABLES)
    ingests = [c for c in fake.commands if c.startswith(".ingest inline into table")]
    assert len(ingests) == 2  # one full chunk plus one row


def test_append_does_not_clear():
    fake = FakeKusto()
    load(fake, {}, replace=False)
    assert not any(c.startswith(".clear") for c in fake.commands)


def test_ingest_errors_are_raised():
    with pytest.raises(KustoError):
        load(FakeKusto(ingest_errors=True), {"ASimWebSessionLogs": [{"EventType": "x"}]})


def test_load_creates_a_stand_in_for_each_sentinel_parser():
    fake = FakeKusto()
    load(fake, {})
    functions = [c for c in fake.commands if c.startswith(".create-or-alter function")]
    assert len(functions) == 4
    assert any("_Im_NetworkSession() { ASimNetworkSessionLogs }" in c for c in functions)
    assert any("_Im_Dns() { ASimDnsActivityLogs }" in c for c in functions)
