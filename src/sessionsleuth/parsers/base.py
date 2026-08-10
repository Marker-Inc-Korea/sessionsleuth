"""Shared parser helpers for privacy-preserving normalized events."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from ..acquisition import AcquiredJsonl, JsonlRecord
from ..integrity import canonical_json_bytes, chain_events, sha256_bytes
from ..jsonutil import StrictJsonError, loads_strict
from ..models import (
    AcquisitionWarning,
    Actor,
    AgentKind,
    EventKind,
    NormalizedEvent,
    SessionTrace,
)
from ..privacy import (
    detect_sensitive_types,
    redact_path,
    redact_text,
    safe_preview,
    sha256_text,
)

_ERROR_RE = re.compile(
    r"(?i)(?:\bexit(?:ed)?\s+(?:status|code)\s*[:=]?\s*[1-9]\d*\b|"
    r"\bprocess exited with code [1-9]\d*\b|\btraceback \(most recent call last\)|"
    r"\bcommand failed\b|\bis_error[\"']?\s*[:=]\s*true\b)"
)
_SAFE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_ISO_TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})"
)


class ParserError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class SessionParser(Protocol):
    agent: AgentKind

    def confidence(self, acquired: AcquiredJsonl) -> int: ...

    def parse(self, acquired: AcquiredJsonl) -> SessionTrace: ...


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_timestamp(value: str | None) -> str | None:
    """Keep only bounded, timezone-qualified ISO 8601 timestamps."""
    if value is None or not _ISO_TIMESTAMP_RE.fullmatch(value):
        return None
    candidate = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        return None
    return value


def safe_nonnegative_int(value: Any) -> int | None:
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= (2**63 - 1)
    ):
        return value
    return None


def content_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, Mapping):
        for key in ("text", "content", "output", "message", "result", "error"):
            candidate = value.get(key)
            if isinstance(candidate, str):
                return candidate
        try:
            return canonical_json_bytes(value).decode("ascii")
        except ValueError:
            return str(value)
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return "\n".join(part for part in (content_text(item) for item in value) if part)
    return str(value)


def canonical_private(value: Any) -> str:
    if isinstance(value, Mapping):
        try:
            return canonical_json_bytes(value).decode("ascii")
        except ValueError:
            return str(value)
    return content_text(value)


def safe_identifier(value: Any, *, prefix: str) -> str:
    text = str(value or "")
    if _SAFE_ID_RE.fullmatch(text) and not detect_sensitive_types(text):
        return text
    return f"{prefix}_{sha256_text(text or prefix)[:20]}"


def result_status(value: Any, *, explicit_error: bool = False) -> str:
    if explicit_error:
        return "error"
    candidate = value
    if isinstance(value, str):
        try:
            candidate = loads_strict(value)
        except (StrictJsonError, TypeError):
            candidate = value
    if isinstance(candidate, Mapping):
        if candidate.get("is_error") is True or candidate.get("success") is False:
            return "error"
        for key in ("exit_code", "exitCode", "status_code", "returncode"):
            code = candidate.get(key)
            if isinstance(code, int) and not isinstance(code, bool) and code != 0:
                return "error"
        status = candidate.get("status")
        if isinstance(status, str) and status.lower() in {"error", "failed", "failure"}:
            return "error"
    text = content_text(value)
    return "error" if _ERROR_RE.search(text[:16_384]) else "ok"


def argument_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return {str(key): item for key, item in value.items()}
    if isinstance(value, str):
        try:
            decoded = loads_strict(value)
        except StrictJsonError:
            return {"value": value}
        if isinstance(decoded, dict):
            return {str(key): item for key, item in decoded.items()}
        return {"value": decoded}
    return {"value": value}


def tool_summary(
    name: str,
    arguments: Mapping[str, Any],
    *,
    workspace: str | None,
) -> tuple[str, dict[str, Any]]:
    safe_name = safe_preview(name, limit=80)
    metadata: dict[str, Any] = {
        "argument_keys": sorted(safe_preview(str(key), limit=80) for key in arguments)
    }
    for key in ("command", "cmd", "script"):
        value = arguments.get(key)
        if isinstance(value, str):
            target = safe_preview(value, limit=320)
            metadata.update({"target_type": "command", "target": target})
            return f"{safe_name}: {target}", metadata
    for key in ("file_path", "path", "workdir", "cwd"):
        value = arguments.get(key)
        if isinstance(value, str):
            target = redact_path(value, workspace=workspace)
            metadata.update({"target_type": "path", "target": target})
            return f"{safe_name}: {target}", metadata
    if name in {"apply_patch", "Edit", "Write", "write_file"}:
        metadata["target_type"] = "workspace-mutation"
        return f"{safe_name}: workspace mutation payload omitted", metadata
    metadata["target_type"] = "none"
    return f"{safe_name}: arguments omitted", metadata


def message_summary(actor: Actor, text: str) -> str:
    label = "User" if actor == "user" else "Assistant"
    return f"{label} message content omitted ({len(text.encode('utf-8'))} bytes)"


def make_event(
    *,
    sequence: int,
    subindex: int,
    record: JsonlRecord,
    timestamp: str | None,
    kind: EventKind,
    actor: Actor,
    name: str,
    status: str,
    content: Any,
    summary: str,
    call_id: Any = None,
    parent_event_id: str | None = None,
    metadata: Mapping[str, Any] | None = None,
    private: Mapping[str, Any] | None = None,
) -> NormalizedEvent:
    text = canonical_private(content)
    encoded = text.encode("utf-8", errors="replace")
    if kind in {"message", "tool_result"}:
        fingerprint_material = f"{kind}:content-omitted:{len(encoded)}"
    else:
        fingerprint_material = redact_text(text)
    event_id = f"evt_{sequence:06d}_{record.record_sha256[:10]}_{subindex}"
    return NormalizedEvent(
        event_id=event_id,
        sequence=sequence,
        source_line=record.line_number,
        timestamp=safe_timestamp(timestamp),
        kind=kind,
        actor=actor,
        name=safe_preview(name, limit=80),
        status=status,
        call_id=safe_identifier(call_id, prefix="call") if call_id else None,
        parent_event_id=parent_event_id,
        summary=safe_preview(summary, limit=500),
        content_bytes=len(encoded),
        content_sha256=sha256_bytes(fingerprint_material.encode("utf-8")),
        source_record_sha256=record.record_sha256,
        metadata=metadata or {},
        private={"text": text, **(private or {})},
    )


def workspace_fields(cwd: str | None) -> tuple[str | None, str | None]:
    if not cwd:
        return None, None
    path = Path(cwd)
    name = path.name or "workspace"
    return safe_preview(name, limit=80), sha256_text(path.as_posix())


def parser_coverage(
    acquired: AcquiredJsonl,
    supported_signatures: set[str] | frozenset[str],
) -> tuple[int, Counter[str]]:
    """Calculate coverage over all valid records, including filtered acquisition."""

    unsupported: Counter[str] = Counter()
    recognized = 0
    for signature, count in acquired.record_type_counts.items():
        if signature in supported_signatures:
            recognized += count
        else:
            unsupported[signature] += count
    return recognized, unsupported


def build_trace(
    *,
    acquired: AcquiredJsonl,
    agent: AgentKind,
    session_id: Any,
    cwd: str | None,
    agent_version: str | None,
    model: str | None,
    events: Sequence[NormalizedEvent],
    recognized_records: int,
    unsupported_record_types: Mapping[str, int],
) -> SessionTrace:
    if not events:
        raise ParserError("empty_session", "supported session contained no usable events")
    chained = chain_events(events)
    workspace_name, workspace_digest = workspace_fields(cwd)
    normalized_unsupported: Counter[str] = Counter()
    for name, count in unsupported_record_types.items():
        normalized_unsupported[safe_preview(str(name), limit=80)] += int(count)
    parser_warnings = tuple(
        AcquisitionWarning(
            code="unsupported_record_type",
            message=f"{count} valid record(s) of type {name!r} were not interpreted",
        )
        for name, count in sorted(normalized_unsupported.items())
    )
    warnings = (*acquired.warnings, *parser_warnings)
    return SessionTrace(
        agent=agent,
        session_id=safe_identifier(session_id or acquired.source_sha256[:24], prefix="session"),
        source_path=acquired.path,
        source_name=safe_preview(acquired.source_name, limit=160),
        source_size=acquired.source_size,
        source_sha256=acquired.source_sha256,
        source_mtime=acquired.source_mtime,
        acquired_at=acquired.acquired_at,
        workspace_name=workspace_name,
        workspace_locator_sha256=workspace_digest,
        agent_version=safe_preview(agent_version, limit=80) if agent_version else None,
        model=safe_preview(model, limit=120) if model else None,
        completeness="complete" if not warnings else "partial",
        valid_source_records=acquired.valid_record_count,
        recognized_records=recognized_records,
        unsupported_record_types=dict(normalized_unsupported),
        events=chained,
        warnings=warnings,
    )
