"""OpenAI Codex CLI local rollout JSONL adapter."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from ..acquisition import AcquiredJsonl, JsonlRecord
from ..models import AgentKind, NormalizedEvent, SessionTrace
from ..privacy import safe_preview, sha256_text
from .base import (
    argument_mapping,
    build_trace,
    content_text,
    make_event,
    message_summary,
    parser_coverage,
    result_status,
    safe_identifier,
    safe_nonnegative_int,
    tool_summary,
)

_SUPPORTED_OUTER_TYPES = frozenset(
    {
        "compacted",
        "event_msg",
        "response_item",
        "session_meta",
        "turn_context",
        "world_state",
    }
)
_SUPPORTED_EVENT_TYPES = frozenset(
    {
        "agent_message",
        "context_compacted",
        "patch_apply_end",
        "task_complete",
        "task_started",
        "thread_goal_updated",
        "thread_rolled_back",
        "thread_settings_applied",
        "token_count",
        "turn_aborted",
        "user_message",
        "web_search_end",
    }
)
_SUPPORTED_RESPONSE_TYPES = frozenset(
    {
        "custom_tool_call",
        "custom_tool_call_output",
        "function_call",
        "function_call_output",
        "message",
        "reasoning",
        "tool_search_call",
        "tool_search_output",
        "web_search_call",
    }
)
_SUPPORTED_SIGNATURES = frozenset(
    {"compacted", "session_meta", "turn_context", "world_state"}
    | {f"event_msg:{item}" for item in _SUPPORTED_EVENT_TYPES}
    | {f"response_item:{item}" for item in _SUPPORTED_RESPONSE_TYPES}
)
_TOKEN_KEYS = (
    "cached_input_tokens",
    "input_tokens",
    "output_tokens",
    "reasoning_output_tokens",
    "total_tokens",
)


def _token_counts(value: Any) -> dict[str, int]:
    if not isinstance(value, Mapping):
        return {}
    return {
        key: count
        for key in _TOKEN_KEYS
        if (count := safe_nonnegative_int(value.get(key))) is not None
    }


class CodexParser:
    agent: AgentKind = "codex"

    def confidence(self, acquired: AcquiredJsonl) -> int:
        score = 0
        for record in acquired.records[:100]:
            value = record.value
            record_type = value.get("type")
            payload = value.get("payload")
            if record_type in {"session_meta", "turn_context", "response_item", "event_msg"}:
                score += 2
            if isinstance(payload, Mapping) and payload.get("type") in {
                "function_call",
                "function_call_output",
                "task_started",
                "agent_message",
            }:
                score += 1
        return score

    def parse(self, acquired: AcquiredJsonl) -> SessionTrace:
        events: list[NormalizedEvent] = []
        session_id: Any = None
        cwd: str | None = None
        version: str | None = None
        model: str | None = None
        sequence = 0
        seen_messages: set[tuple[str, str, str]] = set()
        has_authoritative_user_messages = (
            acquired.record_type_counts.get("event_msg:user_message", 0) > 0
        )

        def emit(
            record: JsonlRecord,
            *,
            subindex: int,
            timestamp: str | None,
            kind: Any,
            actor: Any,
            name: str,
            status: str,
            content: Any,
            summary: str,
            call_id: Any = None,
            metadata: Mapping[str, Any] | None = None,
            private: Mapping[str, Any] | None = None,
        ) -> None:
            nonlocal sequence
            sequence += 1
            events.append(
                make_event(
                    sequence=sequence,
                    subindex=subindex,
                    record=record,
                    timestamp=timestamp,
                    kind=kind,
                    actor=actor,
                    name=name,
                    status=status,
                    content=content,
                    summary=summary,
                    call_id=call_id,
                    metadata=metadata,
                    private=private,
                )
            )

        def emit_message(
            record: JsonlRecord,
            *,
            timestamp: str | None,
            actor: Any,
            text: str,
            subindex: int,
        ) -> None:
            digest = sha256_text(text)
            # Codex can record the same message in event_msg and response_item.
            # Only coalesce those timestamp-identical representations; repeated
            # messages at different times remain distinct forensic events.
            key = (str(actor), digest, timestamp or f"line:{record.line_number}")
            if key in seen_messages:
                return
            seen_messages.add(key)
            emit(
                record,
                subindex=subindex,
                timestamp=timestamp,
                kind="message",
                actor=actor,
                name=f"{actor}_message",
                status="ok",
                content=text,
                summary=message_summary(actor, text),
            )

        for record in acquired.records:
            value = record.value
            timestamp = value.get("timestamp") if isinstance(value.get("timestamp"), str) else None
            record_type = value.get("type")
            payload = value.get("payload")
            if record_type not in _SUPPORTED_OUTER_TYPES:
                continue
            if not isinstance(payload, Mapping):
                continue

            if record_type == "compacted":
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="system",
                    actor="system",
                    name="context_compacted",
                    status="observed",
                    content="",
                    summary="Codex context compaction observed; replacement history omitted",
                    metadata={
                        "window_number": safe_nonnegative_int(
                            payload.get("window_number")
                        )
                    },
                )
                continue

            if record_type == "session_meta":
                session_id = session_id or payload.get("session_id") or payload.get("id")
                candidate_cwd = payload.get("cwd")
                if cwd is None and isinstance(candidate_cwd, str):
                    cwd = candidate_cwd
                candidate_version = payload.get("cli_version")
                if version is None and isinstance(candidate_version, str):
                    version = candidate_version
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="configuration",
                    actor="system",
                    name="session_meta",
                    status="observed",
                    content="",
                    summary="Codex session metadata observed; instructions omitted",
                    metadata={
                        "model_provider": safe_preview(
                            str(payload.get("model_provider") or "unknown"), limit=80
                        ),
                        "originator": safe_preview(
                            str(payload.get("originator") or "unknown"), limit=80
                        ),
                    },
                )
                continue

            if record_type == "turn_context":
                candidate_model = payload.get("model")
                if isinstance(candidate_model, str):
                    model = candidate_model
                candidate_cwd = payload.get("cwd")
                if cwd is None and isinstance(candidate_cwd, str):
                    cwd = candidate_cwd
                sandbox = payload.get("sandbox_policy")
                approval = payload.get("approval_policy")
                sandbox_summary = safe_preview(content_text(sandbox), limit=120)
                approval_summary = safe_preview(content_text(approval), limit=80)
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="configuration",
                    actor="system",
                    name="turn_context",
                    status="observed",
                    content={"sandbox_policy": sandbox, "approval_policy": approval},
                    summary=f"Codex turn context: sandbox={sandbox_summary}, approval={approval_summary}",
                    metadata={
                        "sandbox_policy": sandbox_summary,
                        "approval_policy": approval_summary,
                        "model": safe_preview(str(candidate_model), limit=120)
                        if candidate_model is not None
                        else None,
                    },
                )
                continue

            if record_type == "world_state":
                full = payload.get("full")
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="snapshot",
                    actor="system",
                    name="world_state",
                    status="observed",
                    content="",
                    summary="Codex world-state snapshot observed; state omitted",
                    metadata={"full": full if isinstance(full, bool) else None},
                )
                continue

            payload_type = payload.get("type")
            if record_type == "event_msg":
                if payload_type not in _SUPPORTED_EVENT_TYPES:
                    continue
                if payload_type == "user_message":
                    text = content_text(payload.get("message") or payload.get("text_elements"))
                    emit_message(
                        record,
                        timestamp=timestamp,
                        actor="user",
                        text=text,
                        subindex=1,
                    )
                elif payload_type == "agent_message":
                    text = content_text(payload.get("message"))
                    emit_message(
                        record,
                        timestamp=timestamp,
                        actor="assistant",
                        text=text,
                        subindex=1,
                    )
                elif payload_type in {"task_started", "task_complete"}:
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="system",
                        actor="system",
                        name=str(payload_type),
                        status="observed",
                        content="",
                        summary=f"Codex {payload_type.replace('_', ' ')}",
                        metadata={
                            "duration_ms": safe_nonnegative_int(
                                payload.get("duration_ms")
                            ),
                            "turn_id": safe_identifier(payload.get("turn_id"), prefix="turn")
                            if payload.get("turn_id")
                            else None,
                        },
                    )
                elif payload_type == "token_count":
                    info = payload.get("info")
                    info_mapping = info if isinstance(info, Mapping) else {}
                    last_usage = _token_counts(info_mapping.get("last_token_usage"))
                    total_usage = _token_counts(info_mapping.get("total_token_usage"))
                    context_window = info_mapping.get("model_context_window")
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="system",
                        actor="system",
                        name="token_count",
                        status="observed",
                        content="",
                        summary="Codex token-usage snapshot observed",
                        metadata={
                            "last_token_usage": last_usage,
                            "total_token_usage": total_usage,
                            "model_context_window": safe_nonnegative_int(context_window),
                        },
                    )
                elif payload_type == "patch_apply_end":
                    success = payload.get("success")
                    patch_output = {
                        "stdout": payload.get("stdout"),
                        "stderr": payload.get("stderr"),
                        "success": success,
                    }
                    status = result_status(
                        patch_output,
                        explicit_error=success is False,
                    )
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="tool_result",
                        actor="tool",
                        name="patch_apply",
                        status=status,
                        content=patch_output,
                        summary=f"Patch application result: {status}",
                        call_id=payload.get("call_id"),
                        private={"result": patch_output},
                    )
                elif payload_type == "web_search_end":
                    search_output = {
                        "action": payload.get("action"),
                        "query": payload.get("query"),
                    }
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="tool_result",
                        actor="tool",
                        name="web_search",
                        status="ok",
                        content=search_output,
                        summary="Web search result observed; query and result omitted",
                        call_id=payload.get("call_id"),
                        private={"result": search_output},
                    )
                elif payload_type == "thread_settings_applied":
                    settings = payload.get("thread_settings")
                    settings_mapping = settings if isinstance(settings, Mapping) else {}
                    candidate_model = settings_mapping.get("model")
                    if isinstance(candidate_model, str):
                        model = candidate_model
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="configuration",
                        actor="system",
                        name="thread_settings_applied",
                        status="observed",
                        content="",
                        summary="Codex thread settings applied; sensitive settings omitted",
                        metadata={
                            "model": safe_preview(str(candidate_model), limit=120)
                            if candidate_model is not None
                            else None,
                            "approval_policy": safe_preview(
                                str(settings_mapping.get("approval_policy") or "unknown"),
                                limit=80,
                            ),
                        },
                    )
                elif payload_type in {
                    "context_compacted",
                    "thread_goal_updated",
                    "thread_rolled_back",
                }:
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="system",
                        actor="system",
                        name=str(payload_type),
                        status="observed",
                        content="",
                        summary=f"Codex {str(payload_type).replace('_', ' ')} observed",
                    )
                elif payload_type == "turn_aborted":
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="system",
                        actor="system",
                        name="turn_aborted",
                        status="error",
                        content=payload.get("reason") or "",
                        summary="Codex turn aborted",
                    )
                continue

            if record_type != "response_item":
                continue
            if payload_type not in _SUPPORTED_RESPONSE_TYPES:
                continue
            if payload_type in {"function_call", "custom_tool_call"}:
                name = str(payload.get("name") or "unknown_tool")
                raw_arguments = (
                    payload.get("arguments")
                    if payload_type == "function_call"
                    else payload.get("input")
                )
                arguments = argument_mapping(raw_arguments)
                summary, metadata = tool_summary(name, arguments, workspace=cwd)
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="tool_call",
                    actor="assistant",
                    name=name,
                    status="requested",
                    content=arguments,
                    summary=summary,
                    call_id=payload.get("call_id") or payload.get("id"),
                    metadata=metadata,
                    private={"arguments": arguments, "cwd": cwd},
                )
            elif payload_type in {
                "function_call_output",
                "custom_tool_call_output",
                "tool_search_output",
            }:
                tool_output = (
                    payload.get("tools")
                    if payload_type == "tool_search_output"
                    else payload.get("output")
                )
                explicit_error = str(payload.get("status") or "").casefold() in {
                    "error",
                    "failed",
                    "failure",
                }
                status = result_status(tool_output, explicit_error=explicit_error)
                text = content_text(tool_output)
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="tool_result",
                    actor="tool",
                    name=str(payload_type),
                    status=status,
                    content=tool_output,
                    summary=f"Tool result: {status} ({len(text.encode('utf-8'))} bytes)",
                    call_id=payload.get("call_id"),
                    private={"result": tool_output},
                )
            elif payload_type == "message":
                role = payload.get("role")
                if role not in {"assistant", "user"}:
                    safe_role = safe_preview(str(role or "unknown"), limit=32)
                    emit(
                        record,
                        subindex=1,
                        timestamp=timestamp,
                        kind="system",
                        actor="system",
                        name=f"{safe_role}_message_omitted",
                        status="observed",
                        content="",
                        summary=f"Codex {safe_role} message content intentionally omitted",
                        metadata={"role": safe_role},
                    )
                    continue
                if role == "user" and has_authoritative_user_messages:
                    # Current Codex writes environment and instruction envelopes as
                    # response-item user messages. event_msg:user_message is the
                    # authoritative human-input stream when it is available.
                    continue
                content = payload.get("content")
                text = content_text(content)
                emit_message(
                    record,
                    timestamp=timestamp,
                    actor=role,
                    text=text,
                    subindex=1,
                )
            elif payload_type == "reasoning":
                reasoning_summary = payload.get("summary")
                count = (
                    len(reasoning_summary)
                    if isinstance(reasoning_summary, Sequence)
                    and not isinstance(reasoning_summary, str | bytes | bytearray)
                    else 0
                )
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="system",
                    actor="system",
                    name="reasoning_omitted",
                    status="observed",
                    content="",
                    summary="Codex reasoning content intentionally omitted",
                    metadata={"summary_parts": count},
                )
            elif payload_type == "tool_search_call":
                arguments = argument_mapping(payload.get("arguments"))
                summary, metadata = tool_summary(
                    "tool_search",
                    arguments,
                    workspace=cwd,
                )
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="tool_call",
                    actor="assistant",
                    name="tool_search",
                    status="requested",
                    content=arguments,
                    summary=summary,
                    call_id=payload.get("call_id") or payload.get("id"),
                    metadata=metadata,
                    private={"arguments": arguments, "cwd": cwd},
                )
            elif payload_type == "web_search_call":
                action = payload.get("action")
                arguments = dict(action) if isinstance(action, Mapping) else {}
                summary, metadata = tool_summary(
                    "web_search",
                    arguments,
                    workspace=cwd,
                )
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="tool_call",
                    actor="assistant",
                    name="web_search",
                    status="requested",
                    content=arguments,
                    summary=summary,
                    call_id=payload.get("call_id") or payload.get("id"),
                    metadata=metadata,
                    private={"arguments": arguments, "cwd": cwd},
                )

        recognized_records, unsupported_types = parser_coverage(
            acquired,
            _SUPPORTED_SIGNATURES,
        )
        return build_trace(
            acquired=acquired,
            agent=self.agent,
            session_id=session_id,
            cwd=cwd,
            agent_version=version,
            model=model,
            events=events,
            recognized_records=recognized_records,
            unsupported_record_types=unsupported_types,
        )
