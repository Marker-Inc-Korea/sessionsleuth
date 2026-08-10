"""Stable, raw-free contracts used by parsers, rules, and reports."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal, TypeAlias

EVENT_SCHEMA = "sessionsleuth.event.v1"
REPORT_SCHEMA = "sessionsleuth.forensic-report.v1"
COMPARE_SCHEMA = "sessionsleuth.comparison.v1"
DOCTOR_SCHEMA = "sessionsleuth.doctor.v1"
_SHA256_RE = re.compile(r"[0-9a-f]{64}")

JsonPrimitive: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonPrimitive | list["JsonValue"] | dict[str, "JsonValue"]
AgentKind: TypeAlias = Literal["claude-code", "codex", "unknown"]
EventKind: TypeAlias = Literal[
    "message",
    "tool_call",
    "tool_result",
    "configuration",
    "system",
    "snapshot",
]
Actor: TypeAlias = Literal["user", "assistant", "tool", "system"]
Severity: TypeAlias = Literal["info", "low", "medium", "high", "critical"]
Basis: TypeAlias = Literal["fact", "inference"]
Confidence: TypeAlias = Literal["certain", "high", "medium", "low"]


def _digest(value: str, name: str) -> None:
    if not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{name} must be a lowercase SHA-256 digest")


def _json_value(value: Any) -> JsonValue:
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return [_json_value(item) for item in value]
    return str(value)


@dataclass(frozen=True)
class NormalizedEvent:
    """One normalized event with public evidence and transient private data."""

    event_id: str
    sequence: int
    source_line: int
    timestamp: str | None
    kind: EventKind
    actor: Actor
    name: str
    status: str
    call_id: str | None
    parent_event_id: str | None
    summary: str
    content_bytes: int
    content_sha256: str
    source_record_sha256: str
    metadata: Mapping[str, JsonValue] = field(default_factory=dict)
    normalized_event_sha256: str = ""
    previous_event_sha256: str | None = None
    chain_sha256: str = ""
    private: Mapping[str, Any] = field(
        default_factory=dict,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        if self.sequence < 1 or self.source_line < 1:
            raise ValueError("event sequence and source line must be positive")
        _digest(self.content_sha256, "content_sha256")
        _digest(self.source_record_sha256, "source_record_sha256")
        if self.normalized_event_sha256:
            _digest(self.normalized_event_sha256, "normalized_event_sha256")
        if self.previous_event_sha256 is not None:
            _digest(self.previous_event_sha256, "previous_event_sha256")
        if self.chain_sha256:
            _digest(self.chain_sha256, "chain_sha256")
        object.__setattr__(
            self,
            "metadata",
            {str(key): _json_value(value) for key, value in self.metadata.items()},
        )
        object.__setattr__(self, "private", dict(self.private))

    def with_integrity(
        self,
        *,
        normalized_event_sha256: str,
        previous_event_sha256: str | None,
        chain_sha256: str,
    ) -> NormalizedEvent:
        return replace(
            self,
            normalized_event_sha256=normalized_event_sha256,
            previous_event_sha256=previous_event_sha256,
            chain_sha256=chain_sha256,
        )

    def public_dict(self) -> dict[str, JsonValue]:
        return {
            "schema": EVENT_SCHEMA,
            "event_id": self.event_id,
            "sequence": self.sequence,
            "source_line": self.source_line,
            "timestamp": self.timestamp,
            "kind": self.kind,
            "actor": self.actor,
            "name": self.name,
            "status": self.status,
            "call_id": self.call_id,
            "parent_event_id": self.parent_event_id,
            "summary": self.summary,
            "content_bytes": self.content_bytes,
            "content_sha256": self.content_sha256,
            "metadata": dict(self.metadata),
            "evidence": {
                "source_record_sha256": self.source_record_sha256,
                "normalized_event_sha256": self.normalized_event_sha256,
                "previous_event_sha256": self.previous_event_sha256,
                "chain_sha256": self.chain_sha256,
            },
        }


@dataclass(frozen=True)
class AcquisitionWarning:
    code: str
    message: str
    source_line: int | None = None

    def to_dict(self) -> dict[str, JsonValue]:
        return {
            "code": self.code,
            "message": self.message,
            "source_line": self.source_line,
        }


@dataclass(frozen=True)
class SessionTrace:
    """Normalized session. ``source_path`` and private event data are never emitted."""

    agent: AgentKind
    session_id: str
    source_path: Path = field(repr=False, compare=False)
    source_name: str
    source_size: int
    source_sha256: str
    source_mtime: str
    acquired_at: str
    workspace_name: str | None
    workspace_locator_sha256: str | None
    agent_version: str | None
    model: str | None
    completeness: Literal["complete", "partial"]
    valid_source_records: int
    recognized_records: int
    unsupported_record_types: Mapping[str, int]
    events: tuple[NormalizedEvent, ...]
    warnings: tuple[AcquisitionWarning, ...] = ()

    def __post_init__(self) -> None:
        _digest(self.source_sha256, "source_sha256")
        if self.workspace_locator_sha256 is not None:
            _digest(self.workspace_locator_sha256, "workspace_locator_sha256")
        if self.source_size < 0:
            raise ValueError("source_size must not be negative")
        if not 0 <= self.recognized_records <= self.valid_source_records:
            raise ValueError("recognized records must be within valid source records")
        object.__setattr__(
            self,
            "unsupported_record_types",
            {
                str(key): int(value)
                for key, value in self.unsupported_record_types.items()
                if value > 0
            },
        )

    def public_dict(self) -> dict[str, JsonValue]:
        return {
            "agent": self.agent,
            "session_id": self.session_id,
            "source": {
                "name": self.source_name,
                "size_bytes": self.source_size,
                "sha256": self.source_sha256,
                "modified_at": self.source_mtime,
                "acquired_at": self.acquired_at,
            },
            "workspace": {
                "name": self.workspace_name,
                "locator_sha256": self.workspace_locator_sha256,
            },
            "agent_version": self.agent_version,
            "model": self.model,
            "completeness": self.completeness,
            "parser": {
                "valid_source_records": self.valid_source_records,
                "recognized_records": self.recognized_records,
                "coverage": round(
                    self.recognized_records / self.valid_source_records,
                    6,
                )
                if self.valid_source_records
                else 1.0,
                "unsupported_record_types": dict(self.unsupported_record_types),
            },
            "warnings": [warning.to_dict() for warning in self.warnings],
            "events": [event.public_dict() for event in self.events],
        }


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: Severity
    basis: Basis
    confidence: Confidence
    summary: str
    evidence_ids: tuple[str, ...]
    remediation: str
    metadata: Mapping[str, JsonValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_ids", tuple(dict.fromkeys(self.evidence_ids)))
        object.__setattr__(
            self,
            "metadata",
            {str(key): _json_value(value) for key, value in self.metadata.items()},
        )

    def to_dict(self) -> dict[str, JsonValue]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "basis": self.basis,
            "confidence": self.confidence,
            "summary": self.summary,
            "evidence_ids": list(self.evidence_ids),
            "remediation": self.remediation,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ForensicReport:
    """A sealed report represented by a JSON-compatible mapping."""

    payload: Mapping[str, JsonValue]

    def to_dict(self) -> dict[str, JsonValue]:
        return {str(key): _json_value(value) for key, value in self.payload.items()}
