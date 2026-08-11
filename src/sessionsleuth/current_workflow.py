"""One-command current-session selection and completion verification."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, cast

from .discovery import (
    DiscoveryError,
    SessionCandidate,
    current_codex_session,
    sessions_for_workspace,
)
from .gate_state import resolve_workspace
from .parsers import parse_session
from .session_goals import (
    audit_sessions,
    render_session_audit_text,
    session_message_sha256,
)

VERIFY_CURRENT_SCHEMA = "sessionsleuth.verify-current.v1"


def _current_candidate(
    workspace: Path,
    *,
    agent: Literal["auto", "claude-code", "codex"],
    max_scan: int,
) -> tuple[SessionCandidate | None, str | None]:
    matches = sessions_for_workspace(
        workspace,
        agent=agent,
        max_scan=max_scan,
    )
    if agent in {"auto", "codex"}:
        try:
            current = current_codex_session()
        except DiscoveryError:
            current = None
        if current is not None and any(item.path == current.path for item in matches):
            return current, "active-codex-thread"
    if not matches:
        return None, None
    return matches[0], "latest-workspace-session"


def _last_user_message_sha256(
    source: Path,
    *,
    agent: Literal["auto", "claude-code", "codex"],
) -> str | None:
    trace = parse_session(source, agent=agent, purpose="requirements")
    for event in reversed(trace.events):
        text = event.private.get("text")
        if event.kind == "message" and event.actor == "user" and isinstance(text, str):
            return session_message_sha256(text)
    return None


def verify_current_workspace(
    workspace: str | Path,
    *,
    sources: Sequence[str | Path] = (),
    agent: Literal["auto", "claude-code", "codex"] = "auto",
    extractor: str = "auto",
    reviewer: str = "auto",
    extractor_model: str | None = None,
    reviewer_model: str | None = None,
    timeout_seconds: float = 600,
    max_budget_usd: float = 2.0,
    state_root: str | Path | None = None,
    max_scan: int = 200,
    exclude_last_user_message: bool = False,
) -> dict[str, Any]:
    root = resolve_workspace(workspace)
    selected_sources: list[Path]
    selection_reason: str
    selected_agent = agent
    if sources:
        selected_sources = [Path(item).expanduser().resolve(strict=True) for item in sources]
        selection_reason = "explicit"
    else:
        candidate, selection_reason_value = _current_candidate(
            root,
            agent=agent,
            max_scan=max_scan,
        )
        if candidate is None or selection_reason_value is None:
            raise DiscoveryError(
                "workspace_session_not_found",
                "no recent session recorded this workspace; provide --source explicitly",
            )
        selected_sources = [candidate.path]
        selection_reason = selection_reason_value
        if selected_agent == "auto":
            if candidate.agent not in {"codex", "claude-code"}:
                raise DiscoveryError(
                    "unsupported_session_agent",
                    "selected session agent is unsupported",
                )
            selected_agent = cast(
                Literal["claude-code", "codex"],
                candidate.agent,
            )
    excluded: tuple[str, ...] = ()
    if exclude_last_user_message:
        digest = _last_user_message_sha256(
            selected_sources[-1],
            agent=selected_agent,
        )
        if digest is not None:
            excluded = (digest,)
    audit = audit_sessions(
        root,
        selected_sources,
        agent=selected_agent,
        extractor=extractor,
        reviewer=reviewer,
        extractor_model=extractor_model,
        reviewer_model=reviewer_model,
        timeout_seconds=timeout_seconds,
        max_budget_usd=max_budget_usd,
        state_root=state_root,
        excluded_user_message_sha256=excluded,
    )
    return {
        "schema": VERIFY_CURRENT_SCHEMA,
        "selection": {
            "reason": selection_reason,
            "source_count": len(selected_sources),
            "agent": selected_agent,
            "excluded_last_user_message": bool(excluded),
        },
        "audit": audit,
    }


def render_verify_current_text(value: Mapping[str, Any]) -> str:
    selection = value.get("selection")
    audit = value.get("audit")
    lines: list[str] = []
    if isinstance(selection, Mapping):
        lines.extend(
            [
                f"Session selection: {selection.get('reason')}",
                f"Agent: {selection.get('agent')}",
            ]
        )
    if isinstance(audit, Mapping):
        lines.append(render_session_audit_text(audit).rstrip())
    return "\n".join(lines) + "\n"
