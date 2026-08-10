"""Session parser selection and public parsing entry points."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from ..acquisition import AcquiredJsonl, acquire_jsonl
from ..models import AgentKind, SessionTrace
from .base import ParserError, SessionParser
from .claude import ClaudeCodeParser
from .codex import CodexParser

_PARSERS: tuple[SessionParser, ...] = (ClaudeCodeParser(), CodexParser())
AUDIT_MAX_FILE_BYTES = 512 * 1024 * 1024
AUDIT_MAX_RECORDS = 500_000
AUDIT_MAX_RETAINED_RECORDS = 20_000


def _contains_message_text(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if not isinstance(value, Sequence) or isinstance(value, str | bytes | bytearray):
        return False
    return any(
        isinstance(item, str)
        or (isinstance(item, Mapping) and item.get("type") == "text")
        for item in value
    )


def _audit_record_selector(value: Mapping[str, Any]) -> bool:
    """Retain requirement-bearing records while acquisition hashes every byte."""

    record_type = value.get("type")
    payload = value.get("payload")
    if record_type in {"session_meta", "turn_context"}:
        return True
    if record_type == "event_msg" and isinstance(payload, Mapping):
        return payload.get("type") in {"user_message", "agent_message"}
    if record_type == "response_item" and isinstance(payload, Mapping):
        return payload.get("type") == "message" and payload.get("role") in {
            "user",
            "assistant",
        }
    if record_type not in {"user", "assistant"}:
        return False
    message = value.get("message")
    if isinstance(message, str):
        return bool(message.strip())
    return isinstance(message, Mapping) and _contains_message_text(
        message.get("content")
    )


def detect_parser(acquired: AcquiredJsonl) -> SessionParser:
    ranked = sorted(
        ((parser.confidence(acquired), parser) for parser in _PARSERS),
        key=lambda item: item[0],
        reverse=True,
    )
    if not ranked or ranked[0][0] <= 0:
        raise ParserError(
            "unsupported_format",
            "session JSONL does not match a supported Claude Code or Codex format",
        )
    if len(ranked) > 1 and ranked[0][0] == ranked[1][0]:
        raise ParserError("ambiguous_format", "session JSONL format is ambiguous")
    return ranked[0][1]


def parser_for_agent(agent: AgentKind) -> SessionParser:
    for parser in _PARSERS:
        if parser.agent == agent:
            return parser
    raise ParserError("unsupported_agent", f"unsupported agent: {agent}")


def parse_session(
    source: str | Path,
    *,
    agent: Literal["auto", "claude-code", "codex"] = "auto",
    purpose: Literal["forensics", "requirements"] = "forensics",
) -> SessionTrace:
    if purpose not in {"forensics", "requirements"}:
        raise ParserError("invalid_parse_purpose", "unsupported session parse purpose")
    acquired = (
        acquire_jsonl(
            source,
            max_file_bytes=AUDIT_MAX_FILE_BYTES,
            max_records=AUDIT_MAX_RECORDS,
            selector=_audit_record_selector,
            max_retained_records=AUDIT_MAX_RETAINED_RECORDS,
        )
        if purpose == "requirements"
        else acquire_jsonl(source)
    )
    parser = detect_parser(acquired) if agent == "auto" else parser_for_agent(agent)
    if parser.confidence(acquired) <= 0:
        raise ParserError(
            "agent_format_mismatch",
            f"session does not match the requested {agent} parser",
        )
    return parser.parse(acquired)


def supported_agents() -> tuple[str, ...]:
    return tuple(parser.agent for parser in _PARSERS)


__all__ = [
    "ParserError",
    "detect_parser",
    "parse_session",
    "supported_agents",
]
