"""Append-only, hash-chained audit log (JSONL).

Every record carries the SHA-256 of the previous record, so deleting, reordering or editing
a line breaks the chain and `verify_chain` reports where. The last line has no successor to
carry its hash, so the log keeps a head file next to it (`audit.jsonl.head`): the number of
records and the hash of the last one. Editing the last line, or cutting lines off the end,
no longer matches it. The chain is not keyed: someone who can write the host can rewrite the
log and its head together. Copy the head (`pta verify-audit` prints it) somewhere they cannot.

A new run only continues a log that still matches its head: otherwise it would write a new head
over the proof that lines are missing. Two exceptions are continued, and recorded in the log as
`audit_notice`: a log without a head file (written by an older Dolos), and one with exactly one
record more than its head (Dolos was killed between writing the two).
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


class AuditError(RuntimeError):
    """The existing log does not match its head file: a run must not continue it."""


def _read_head(path: Path) -> tuple[int, str] | None:
    """(records, last hash), None without a head file; ValueError if it is unreadable."""
    head = head_path(path)
    if not head.exists():
        return None
    count, digest = head.read_text(encoding="utf-8").split()
    return int(count), digest


def continue_from(path: str | Path) -> tuple[int, str, str]:
    """Where a new run picks up the log: (records, last hash, notice). AuditError when lines
    were edited or removed since the last run."""
    path = Path(path)
    try:
        records = read_records(path) if path.exists() else []
        head = _read_head(path)
    except ValueError as exc:
        raise AuditError(_refusal(path, f"the log or its head is not readable ({exc})")) from exc
    hashes = [GENESIS]
    for n, rec in enumerate(records, start=1):
        if rec.get("prev_hash") != hashes[-1]:
            raise AuditError(_refusal(path, f"chain broken at line {n}"))
        hashes.append(_digest(rec))
    count = len(records)
    if head is None:
        notice = "continued without a head file: an earlier cut or edit at the end of the " \
                 "log cannot be ruled out" if records else ""
        return count, hashes[-1], notice
    if head == (count, hashes[-1]):
        return count, hashes[-1], ""
    if head == (count - 1, hashes[count - 1]):
        return count, hashes[-1], "the last record was not in the head file: Dolos was killed " \
                                  "while writing it, or it was added outside Dolos"
    raise AuditError(_refusal(
        path, f"it has {count} records, its head says {head[0]}" if head[0] != count
        else "its last line does not match the head"))


def _refusal(path: Path, why: str) -> str:
    return (f"the audit log {path} was changed since the last run: {why}. Not starting, because "
            "a new run would hide that. Keep the log and its .head file as evidence: move both "
            "elsewhere, then start again with a new log")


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
        self._count, self._prev, self._notice = continue_from(self.path)

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        if self._notice:   # first, so the trace is there whatever happens next
            notice, self._notice = self._notice, ""
            self.record("audit_notice", reason=notice)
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
    try:
        records = read_records(path) if Path(path).exists() else []
    except ValueError as exc:
        return False, f"the log is not readable: {exc}"
    prev = GENESIS
    for lineno, rec in enumerate(records, start=1):
        if rec.get("prev_hash") != prev:
            return False, f"chain broken at line {lineno} (seq {rec.get('seq')})"
        prev = _digest(rec)
    head = head_path(path)
    if not head.exists():
        if not Path(path).exists():
            return False, f"no audit log at {path}"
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
    notices = [f"record {n}: {r.get('reason')}" for n, r in enumerate(records, start=1)
               if r.get("event") == "audit_notice"]
    return True, (f"chain intact; {count} records, head {digest}"
                  + "".join(f"\nnote, {n}" for n in notices))
