"""Retention: delete run output older than the configured number of days (`dolos purge`).

Run output holds what Dolos learned about the network: host and service names in the audit
log and the results, account names found by user enumeration, and the sensor's own logs. Some
of that is personal data, so it is kept no longer than `retention_days`. Forward the audit log
to your SIEM first if your policy keeps evidence longer.

Only files below the output directory (the audit log's folder) are touched, and never while
a run is active.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

# Not run output: the dashboard link stays the same until `dolos dashboard --new-link`.
KEEP = {".gitkeep", "dashboard-token"}


@dataclass
class PurgePlan:
    root: Path
    cutoff: float
    files: list[Path] = field(default_factory=list)

    @property
    def size(self) -> int:
        return sum(p.stat().st_size for p in self.files if p.exists())


def plan_purge(root: str | Path, days: int, now: float | None = None) -> PurgePlan:
    """The files below `root` last changed more than `days` ago."""
    base = Path(root)
    cutoff = (now if now is not None else time.time()) - days * 86400
    plan = PurgePlan(base, cutoff)
    if not base.is_dir():
        return plan
    for path in sorted(base.rglob("*")):
        # Never follow a link out of the output directory, and never delete one's target.
        if path.is_symlink() or not path.is_file():
            continue
        if path.name in KEEP:
            continue
        if path.stat().st_mtime < cutoff:
            plan.files.append(path)
    # An audit log and its head file go together: a head without its log would stop a new run.
    for path in list(plan.files):
        head = path.with_name(path.name + ".head")
        if head.is_file() and not head.is_symlink() and head not in plan.files:
            plan.files.append(head)
    return plan


def execute_purge(plan: PurgePlan) -> int:
    """Delete the planned files, then the folders they leave empty. Returns files deleted."""
    deleted = 0
    for path in plan.files:
        try:
            path.unlink()
            deleted += 1
        except FileNotFoundError:
            continue
    for folder in sorted({p.parent for p in plan.files}, key=lambda p: len(p.parts),
                         reverse=True):
        while folder != plan.root and folder.is_relative_to(plan.root):
            try:
                folder.rmdir()
            except OSError:
                break
            folder = folder.parent
    return deleted
