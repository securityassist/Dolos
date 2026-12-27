"""The cage: the closed set of read-only actions and the only layer that may execute them."""

from pta.cage.actions import ALLOWED_BINARIES, REGISTRY, registry_fingerprint, tool_schemas
from pta.cage.audit import AuditError, AuditLog, verify_chain
from pta.cage.executor import CageExecutor, Outcome
from pta.cage.scope import Scope, ScopeError

__all__ = [
    "ALLOWED_BINARIES",
    "REGISTRY",
    "AuditError",
    "AuditLog",
    "CageExecutor",
    "Outcome",
    "Scope",
    "ScopeError",
    "registry_fingerprint",
    "tool_schemas",
    "verify_chain",
]
