"""Detection rules: Microsoft Sentinel scheduled analytics rules, one YAML file each.

The files use the format of the Azure-Sentinel repository, so a rule can be imported into
Sentinel as it is. Loading validates the fields Dolos relies on; unknown keys are allowed,
because Sentinel's format has more optional fields than this project uses.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal
from uuid import UUID

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from pta.telemetry.asim import PARSERS, TABLES

_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
_DURATION = re.compile(r"^\d+[mhd]$")
TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery",
    "LateralMovement", "Collection", "CommandAndControl", "Exfiltration", "Impact",
}


class DataConnector(BaseModel):
    """Where a rule's data comes from, in Sentinel's `requiredDataConnectors` format.

    Dolos uses the ASIM product name as connectorId (Zeek, Nginx, OpenSSH, Samba): the
    evaluator checks that this product delivered rows to one of the dataTypes (ASIM tables).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    connectorId: str = Field(min_length=1)
    dataTypes: list[str] = Field(min_length=1)

    @field_validator("dataTypes")
    @classmethod
    def _known_tables(cls, v: list[str]) -> list[str]:
        unknown = set(v) - set(TABLES)
        if unknown:
            raise ValueError(f"dataTypes Dolos does not produce: {sorted(unknown)}")
        return v


class Rule(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    key: str = Field(exclude=True)   # file stem, e.g. "tcp_port_scan"
    sensor: bool = Field(default=False, exclude=True)   # from detections/sensor/
    id: UUID
    name: str
    description: str
    severity: Literal["Informational", "Low", "Medium", "High"]
    query: str
    queryFrequency: str
    queryPeriod: str
    triggerOperator: Literal["gt", "lt", "eq"]
    triggerThreshold: int = Field(ge=0)
    tactics: list[str] = Field(min_length=1)
    relevantTechniques: list[str] = Field(min_length=1)
    kind: Literal["Scheduled"]
    version: str
    requiredDataConnectors: list[DataConnector] = Field(default_factory=list)

    @field_validator("relevantTechniques")
    @classmethod
    def _techniques(cls, v: list[str]) -> list[str]:
        bad = [t for t in v if not _TECHNIQUE.match(t)]
        if bad:
            raise ValueError(f"not ATT&CK technique ids: {bad}")
        return v

    @field_validator("tactics")
    @classmethod
    def _tactics(cls, v: list[str]) -> list[str]:
        bad = set(v) - TACTICS
        if bad:
            raise ValueError(f"unknown tactics: {sorted(bad)}")
        return v

    @field_validator("queryFrequency", "queryPeriod")
    @classmethod
    def _duration(cls, v: str) -> str:
        if not _DURATION.match(v):
            raise ValueError(f"duration must look like 5m, 1h or 1d, got {v!r}")
        return v

    @field_validator("query")
    @classmethod
    def _query_uses_known_tables(cls, v: str) -> str:
        used = set(re.findall(r"\bASim\w+", v)) | set(re.findall(r"\b_Im_\w+", v))
        if not used:
            raise ValueError("query reads no ASIM parser (_Im_...) or table")
        unknown = used - set(TABLES) - set(PARSERS)
        if unknown:
            raise ValueError(f"query reads tables Dolos does not produce: {sorted(unknown)}")
        return v

    @property
    def portable(self) -> bool:
        """Reads ASIM only through Sentinel's parsers, so it sees every source a workspace
        has for that schema, not just Dolos' own tables."""
        return not re.findall(r"\bASim\w+", self.query)

    def has_telemetry(self, available: set[tuple[str, str]]) -> bool:
        """True if any of the rule's data sources delivered rows: (table, product) pairs.

        A rule that declares no source is assumed to have its data.
        """
        if not self.requiredDataConnectors:
            return True
        return any((table, c.connectorId) in available
                   for c in self.requiredDataConnectors for table in c.dataTypes)

    def fires(self, rows: int) -> bool:
        """Sentinel's alert condition: number of result rows compared with the threshold."""
        return {
            "gt": rows > self.triggerThreshold,
            "lt": rows < self.triggerThreshold,
            "eq": rows == self.triggerThreshold,
        }[self.triggerOperator]

    def covers(self, technique: str) -> bool:
        """True only if the rule names this exact technique.

        A parent does not cover its sub-techniques: a broad rule claiming T1595 must not hide a
        blind spot for T1595.002 just because it fired on something else.
        """
        return technique in self.relevantTechniques


SENSOR_DIR = "sensor"


def load_rules(directory: str | Path = "detections", sensor: bool = True) -> list[Rule]:
    """The default set in `directory`, plus the optional sensor set in `<directory>/sensor/`.

    The default set is what an endpoint-heavy Sentinel can feed (Defender for Endpoint,
    Defender for Identity, Windows and Linux logs). The sensor set needs a network sensor or a
    web server log of its own; Dolos's own sensor feeds it in the local Kusto evaluation.
    """
    base = Path(directory)
    paths = [(p, False) for p in sorted(base.glob("*.yaml"))]
    if sensor:
        paths += [(p, True) for p in sorted((base / SENSOR_DIR).glob("*.yaml"))]
    rules = []
    for path, in_sensor in paths:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules.append(Rule.model_validate({**data, "key": path.stem, "sensor": in_sensor}))
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("two rules share an id")
    return rules
