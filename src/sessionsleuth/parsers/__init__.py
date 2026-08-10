"""Session parser selection and public parsing entry points."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from ..acquisition import AcquiredJsonl, acquire_jsonl
from ..models import AgentKind, SessionTrace
from .base import ParserError, SessionParser
from .claude import ClaudeCodeParser
from .codex import CodexParser

_PARSERS: tuple[SessionParser, ...] = (ClaudeCodeParser(), CodexParser())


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
) -> SessionTrace:
    acquired = acquire_jsonl(source)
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
