"""Append-only, hash-chained audit log (JSONL).

Every record carries the SHA-256 of the previous record, so deleting, reordering or editing
a line breaks the chain and `verify_chain` reports where. The last line has no successor to
carry its hash, so the log keeps a head file next to it (`audit.jsonl.head`): the number of
records and the hash of the last one. Editing the last line, or cutting lines off the end,
no longer matches it. The chain is not keyed: someone who can write the host can rewrite the
log and its head together. Copy the head (`pta verify-audit` prints it) somewhere they cannot.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _digest(record: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def head_path(path: str | Path) -> Path:
    return Path(f"{path}.head")


def _write_head(path: Path, count: int, digest: str) -> None:
    head = head_path(path)
    tmp = head.with_name(head.name + ".tmp")
    tmp.write_text(f"{count} {digest}\n", encoding="utf-8")
    tmp.replace(head)


class AuditLog:
    def __init__(self, path: str | Path, run_id: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self._seq = 0
        self._count, self._prev = self._last_hash()

    def _last_hash(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last, count = None, 0
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last, count = line, count + 1
        return count, _digest(json.loads(last)) if last else GENESIS

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        self._seq += 1
        rec = {
            "ts": _now(),
            "run_id": self.run_id,
            "seq": self._seq,
            "event": event,
            **fields,
            "prev_hash": self._prev,
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            fh.flush()
        self._prev = _digest(rec)
        self._count += 1
        _write_head(self.path, self._count, self._prev)
        return rec


def read_records(path: str | Path) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def verify_chain(path: str | Path) -> tuple[bool, str]:
    """Return (ok, message). Message names the first broken line if not ok. The head file
    covers the end of the log: an edited last line or lines cut off the end."""
    prev, records = GENESIS, read_records(path)
    for lineno, rec in enumerate(records, start=1):
        if rec.get("prev_hash") != prev:
            return False, f"chain broken at line {lineno} (seq {rec.get('seq')})"
        prev = _digest(rec)
    head = head_path(path)
    if not head.exists():
        return True, ("chain intact, but there is no head file: an edit of the last line or "
                      "lines cut off the end cannot be seen")
    try:
        count_text, digest = head.read_text(encoding="utf-8").split()
        count = int(count_text)
    except ValueError:
        return False, f"head file {head.name} is not readable"
    if count != len(records):
        return False, (f"the log has {len(records)} records, its head says {count}: lines were "
                       "removed from the end, or added outside Dolos")
    if digest != prev:
        return False, "the last line does not match the head: it was edited"
    return True, f"chain intact; {count} records, head {digest}"
