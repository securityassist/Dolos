"""Append-only, hash-chained audit log (JSONL).

Every record carries the SHA-256 of the previous record, so deleting, reordering or editing
a line breaks the chain and `verify_chain` reports where.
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


class AuditLog:
    def __init__(self, path: str | Path, run_id: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self._seq = 0
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = None
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        return _digest(json.loads(last)) if last else GENESIS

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
        return rec


def read_records(path: str | Path) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def verify_chain(path: str | Path) -> tuple[bool, str]:
    """Return (ok, message). Message names the first broken line if not ok."""
    prev = GENESIS
    for lineno, rec in enumerate(read_records(path), start=1):
        if rec.get("prev_hash") != prev:
            return False, f"chain broken at line {lineno} (seq {rec.get('seq')})"
        prev = _digest(rec)
    return True, "chain intact"
