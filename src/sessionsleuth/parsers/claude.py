"""Claude Code local JSONL adapter."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from ..acquisition import AcquiredJsonl, JsonlRecord
from ..models import Actor, AgentKind, NormalizedEvent, SessionTrace
from ..privacy import safe_preview
from .base import (
    build_trace,
    content_text,
    make_event,
    message_summary,
    result_status,
    safe_nonnegative_int,
    tool_summary,
)

_SUPPORTED_RECORD_TYPES = frozenset(
    {
        "ai-title",
        "assistant",
        "attachment",
        "file-history-snapshot",
        "last-prompt",
        "mode",
        "permission-mode",
        "queue-operation",
        "system",
        "user",
    }
)


class ClaudeCodeParser:
    agent: AgentKind = "claude-code"

    def confidence(self, acquired: AcquiredJsonl) -> int:
        score = 0
        for record in acquired.records[:100]:
            value = record.value
            record_type = value.get("type")
            if record_type in {
                "assistant",
                "user",
                "permission-mode",
                "file-history-snapshot",
                "queue-operation",
            } and ("sessionId" in value or record_type == "file-history-snapshot"):
                score += 2
            message = value.get("message")
            if isinstance(message, Mapping) and "content" in message:
                score += 1
        return score

    def parse(self, acquired: AcquiredJsonl) -> SessionTrace:
        events: list[NormalizedEvent] = []
        session_id: Any = None
        cwd: str | None = None
        version: str | None = None
        model: str | None = None
        sequence = 0
        recognized_lines: set[int] = set()
        unsupported_types: Counter[str] = Counter()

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

        for record in acquired.records:
            value = record.value
            session_id = session_id or value.get("sessionId")
            candidate_cwd = value.get("cwd")
            if cwd is None and isinstance(candidate_cwd, str):
                cwd = candidate_cwd
            candidate_version = value.get("version")
            if version is None and isinstance(candidate_version, str):
                version = candidate_version
            timestamp = value.get("timestamp") if isinstance(value.get("timestamp"), str) else None
            record_type = value.get("type")
            message = value.get("message")
            if record_type not in _SUPPORTED_RECORD_TYPES:
                unsupported_types[str(record_type or "<missing>")] += 1
                continue
            recognized_lines.add(record.line_number)

            if record_type in {"assistant", "user"} and isinstance(message, Mapping):
                candidate_model = message.get("model")
                if model is None and isinstance(candidate_model, str):
                    model = candidate_model
                content = message.get("content")
                blocks: Sequence[Any]
                if isinstance(content, Sequence) and not isinstance(
                    content, str | bytes | bytearray
                ):
                    blocks = content
                else:
                    blocks = (content,)
                for subindex, block in enumerate(blocks, start=1):
                    if isinstance(block, str):
                        actor: Actor = "assistant" if record_type == "assistant" else "user"
                        emit(
                            record,
                            subindex=subindex,
                            timestamp=timestamp,
                            kind="message",
                            actor=actor,
                            name=f"{actor}_message",
                            status="ok",
                            content=block,
                            summary=message_summary(actor, block),
                        )
                        continue
                    if not isinstance(block, Mapping):
                        continue
                    block_type = block.get("type")
                    if block_type == "thinking":
                        continue
                    if block_type == "tool_use":
                        tool_name = str(block.get("name") or "unknown_tool")
                        arguments = block.get("input")
                        args = dict(arguments) if isinstance(arguments, Mapping) else {"value": arguments}
                        summary, metadata = tool_summary(tool_name, args, workspace=cwd)
                        emit(
                            record,
                            subindex=subindex,
                            timestamp=timestamp,
                            kind="tool_call",
                            actor="assistant",
                            name=tool_name,
                            status="requested",
                            content=args,
                            summary=summary,
                            call_id=block.get("id"),
                            metadata=metadata,
                            private={"arguments": args, "cwd": cwd},
                        )
                        continue
                    if block_type == "tool_result":
                        result = block.get("content")
                        status = result_status(result, explicit_error=block.get("is_error") is True)
                        text = content_text(result)
                        emit(
                            record,
                            subindex=subindex,
                            timestamp=timestamp,
                            kind="tool_result",
                            actor="tool",
                            name="tool_result",
                            status=status,
                            content=result,
                            summary=f"Tool result: {status} ({len(text.encode('utf-8'))} bytes)",
                            call_id=block.get("tool_use_id"),
                            private={"result": result},
                        )
                        continue
                    if block_type == "text":
                        text = content_text(block.get("text"))
                        actor = "assistant" if record_type == "assistant" else "user"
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
                continue

            if record_type == "user" and isinstance(message, str):
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="message",
                    actor="user",
                    name="user_message",
                    status="ok",
                    content=message,
                    summary=message_summary("user", message),
                )
            elif record_type in {"permission-mode", "mode"}:
                setting = value.get("permissionMode") or value.get("mode") or "unknown"
                safe_setting = safe_preview(str(setting), limit=80)
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="configuration",
                    actor="system",
                    name=str(record_type),
                    status="observed",
                    content=str(setting),
                    summary=f"{record_type}: {safe_setting}",
                    metadata={"setting": safe_setting},
                )
            elif record_type == "system":
                subtype = str(value.get("subtype") or "system")
                status = "error" if value.get("level") == "error" else "observed"
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="system",
                    actor="system",
                    name=subtype,
                    status=status,
                    content=value.get("message") or "",
                    summary=f"Claude Code system event: {subtype}",
                    metadata={
                        "duration_ms": safe_nonnegative_int(value.get("durationMs")),
                        "has_output": value.get("hasOutput")
                        if isinstance(value.get("hasOutput"), bool)
                        else None,
                    },
                )
            elif record_type == "file-history-snapshot":
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="snapshot",
                    actor="system",
                    name="file_history_snapshot",
                    status="observed",
                    content="",
                    summary="Claude Code file-history snapshot observed; contents omitted",
                )
            elif record_type == "attachment":
                attachment = value.get("attachment")
                text = content_text(attachment)
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="message",
                    actor="tool",
                    name="attachment",
                    status="observed",
                    content=attachment,
                    summary=f"Attachment content omitted ({len(text.encode('utf-8'))} bytes)",
                    metadata={"trust": "untrusted"},
                )
            elif record_type == "queue-operation":
                operation = safe_preview(str(value.get("operation") or "unknown"), limit=40)
                emit(
                    record,
                    subindex=1,
                    timestamp=timestamp,
                    kind="system",
                    actor="system",
                    name="queue_operation",
                    status="observed",
                    content="",
                    summary=f"Claude Code queue operation: {operation}; content omitted",
                    metadata={"operation": operation},
                )
            elif record_type in {"ai-title", "last-prompt"}:
                # These mirror message-derived metadata and can contain prompt text.
                continue

        return build_trace(
            acquired=acquired,
            agent=self.agent,
            session_id=session_id,
            cwd=cwd,
            agent_version=version,
            model=model,
            events=events,
            recognized_records=len(recognized_lines),
            unsupported_record_types=unsupported_types,
        )
