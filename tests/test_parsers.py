import json
from pathlib import Path

import pytest

from sessionsleuth.parsers import ParserError, parse_session


def test_claude_parser_normalizes_calls_results_and_messages(claude_fixture: Path) -> None:
    trace = parse_session(claude_fixture)

    assert trace.agent == "claude-code"
    assert trace.session_id == "demo-claude-session"
    assert trace.model == "claude-demo"
    assert trace.completeness == "complete"
    assert trace.recognized_records == trace.valid_source_records == 6
    assert len(trace.events) == 6
    assert [event.kind for event in trace.events].count("tool_call") == 2
    assert [event.kind for event in trace.events].count("tool_result") == 2
    assert trace.events[-1].chain_sha256
    assert trace.events[-1].previous_event_sha256 == trace.events[-2].chain_sha256


def test_codex_parser_deduplicates_mirrored_messages(codex_fixture: Path) -> None:
    trace = parse_session(codex_fixture)

    assert trace.agent == "codex"
    assert trace.session_id == "demo-codex-session"
    assert trace.model == "gpt-demo"
    assert trace.completeness == "complete"
    assert trace.recognized_records == trace.valid_source_records == 9
    assistant_messages = [
        event for event in trace.events if event.kind == "message" and event.actor == "assistant"
    ]
    assert len(assistant_messages) == 1
    assert [event.kind for event in trace.events].count("tool_call") == 2


def test_codex_parser_keeps_repeated_messages_at_different_times(tmp_path: Path) -> None:
    source = tmp_path / "repeated.jsonl"
    rows = [
        {
            "timestamp": "2026-08-05T00:00:00Z",
            "type": "session_meta",
            "payload": {"id": "repeated", "cwd": "/work/demo"},
        },
        {
            "timestamp": "2026-08-05T00:00:01Z",
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "retry"},
        },
        {
            "timestamp": "2026-08-05T00:00:02Z",
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "retry"},
        },
    ]
    source.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    trace = parse_session(source)

    assert len([event for event in trace.events if event.actor == "user"]) == 2


def test_public_trace_omits_private_content(claude_fixture: Path) -> None:
    trace = parse_session(claude_fixture)
    serialized = json.dumps(trace.public_dict(), ensure_ascii=False)

    assert "Please update the greeting" not in serialized
    assert "Implementation complete" not in serialized
    assert "/work/demo" not in serialized
    assert "private" not in serialized


def test_requested_parser_must_match(tmp_path: Path, claude_fixture: Path) -> None:
    with pytest.raises(ParserError) as error:
        parse_session(claude_fixture, agent="codex")
    assert error.value.code == "agent_format_mismatch"


def test_unknown_jsonl_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "unknown.jsonl"
    source.write_text('{"hello":"world"}\n', encoding="utf-8")

    with pytest.raises(ParserError) as error:
        parse_session(source)
    assert error.value.code == "unsupported_format"


def test_mixed_unknown_record_marks_parser_coverage_partial(tmp_path: Path) -> None:
    source = tmp_path / "partial-parser.jsonl"
    rows = [
        {
            "type": "user",
            "sessionId": "partial",
            "message": {"content": "hello"},
        },
        {"type": "future-record", "sessionId": "partial", "value": "omitted"},
    ]
    source.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    trace = parse_session(source, agent="claude-code")

    assert trace.completeness == "partial"
    assert trace.recognized_records == 1
    assert trace.valid_source_records == 2
    assert trace.unsupported_record_types == {"future-record": 1}
    assert trace.warnings[0].code == "unsupported_record_type"


def test_observed_metadata_record_families_are_recognized(tmp_path: Path) -> None:
    claude = tmp_path / "claude-metadata.jsonl"
    claude_rows = [
        {"type": "ai-title", "sessionId": "meta", "aiTitle": "omitted"},
        {"type": "last-prompt", "sessionId": "meta", "lastPrompt": "omitted"},
        {
            "type": "queue-operation",
            "sessionId": "meta",
            "operation": "enqueue",
            "content": "omitted",
        },
    ]
    claude.write_text(
        "".join(json.dumps(row) + "\n" for row in claude_rows), encoding="utf-8"
    )
    codex = tmp_path / "codex-metadata.jsonl"
    codex_rows = [
        {
            "type": "session_meta",
            "payload": {"id": "meta", "cwd": "/work/demo"},
        },
        {
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": {
                    "last_token_usage": {"total_tokens": 10},
                    "total_token_usage": {"total_tokens": 20},
                    "model_context_window": 1000,
                },
            },
        },
        {"type": "world_state", "payload": {"full": True, "state": "omitted"}},
    ]
    codex.write_text(
        "".join(json.dumps(row) + "\n" for row in codex_rows), encoding="utf-8"
    )

    claude_trace = parse_session(claude)
    codex_trace = parse_session(codex)

    assert claude_trace.completeness == "complete"
    assert [event.name for event in claude_trace.events] == ["queue_operation"]
    assert codex_trace.completeness == "complete"
    assert {event.name for event in codex_trace.events} >= {
        "session_meta",
        "token_count",
        "world_state",
    }


def test_sensitive_session_identifier_is_pseudonymized(tmp_path: Path) -> None:
    source = tmp_path / "sensitive-id.jsonl"
    source.write_text(
        json.dumps(
            {
                "type": "user",
                "sessionId": "010-1234-5678",
                "message": {"content": "hello"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    trace = parse_session(source)

    assert trace.session_id.startswith("session_")
    assert "010" not in trace.session_id


def test_untrusted_timestamp_is_not_exported(tmp_path: Path) -> None:
    source = tmp_path / "untrusted-timestamp.jsonl"
    secret = "ghp_not-a-real-token"
    source.write_text(
        json.dumps(
            {
                "type": "user",
                "timestamp": secret,
                "sessionId": "safe-session",
                "message": {"content": "hello"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    trace = parse_session(source)
    public = json.dumps(trace.public_dict())

    assert trace.events[0].timestamp is None
    assert secret not in public


def test_untrusted_numeric_metadata_is_not_exported(tmp_path: Path) -> None:
    source = tmp_path / "untrusted-metadata.jsonl"
    secret = "ghp_not-a-real-token"
    rows = [
        {
            "timestamp": "2026-08-05T00:00:00Z",
            "type": "session_meta",
            "payload": {"id": "metadata-test", "cwd": "/work/demo"},
        },
        {
            "timestamp": "2026-08-05T00:00:01Z",
            "type": "event_msg",
            "payload": {
                "type": "task_complete",
                "duration_ms": secret,
                "turn_id": "turn-safe",
            },
        },
    ]
    source.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    trace = parse_session(source)
    public = json.dumps(trace.public_dict())
    completion = next(event for event in trace.events if event.name == "task_complete")

    assert completion.metadata["duration_ms"] is None
    assert secret not in public


def test_current_codex_record_families_are_fully_recognized(tmp_path: Path) -> None:
    source = tmp_path / "current-codex.jsonl"
    rows = [
        {
            "timestamp": "2026-08-10T00:00:00Z",
            "type": "session_meta",
            "payload": {"id": "current", "cwd": "/work/demo"},
        },
        {
            "timestamp": "2026-08-10T00:00:01Z",
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "real request"},
        },
        {
            "timestamp": "2026-08-10T00:00:02Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": "<environment_context>"}],
            },
        },
        {
            "timestamp": "2026-08-10T00:00:03Z",
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "name": "exec",
                "input": '{"cmd":"pytest"}',
                "call_id": "call-1",
            },
        },
        {
            "timestamp": "2026-08-10T00:00:04Z",
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call_output",
                "output": '{"exit_code":0}',
                "call_id": "call-1",
            },
        },
        {
            "timestamp": "2026-08-10T00:00:05Z",
            "type": "event_msg",
            "payload": {"type": "context_compacted"},
        },
        {
            "timestamp": "2026-08-10T00:00:06Z",
            "type": "compacted",
            "payload": {"window_number": 2, "replacement_history": []},
        },
        {
            "timestamp": "2026-08-10T00:00:07Z",
            "type": "event_msg",
            "payload": {"type": "thread_settings_applied", "thread_settings": {}},
        },
        {
            "timestamp": "2026-08-10T00:00:08Z",
            "type": "response_item",
            "payload": {
                "type": "tool_search_call",
                "arguments": {"query": "synthetic tool"},
                "call_id": "call-search",
            },
        },
        {
            "timestamp": "2026-08-10T00:00:09Z",
            "type": "response_item",
            "payload": {
                "type": "tool_search_output",
                "tools": [{"name": "synthetic_tool"}],
                "call_id": "call-search",
                "status": "completed",
            },
        },
    ]
    source.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )

    trace = parse_session(source)

    assert trace.completeness == "complete"
    assert trace.recognized_records == trace.valid_source_records == len(rows)
    user_messages = [event for event in trace.events if event.actor == "user"]
    assert len(user_messages) == 1
    assert user_messages[0].private["text"] == "real request"
    assert {event.kind for event in trace.events} >= {"tool_call", "tool_result"}
    tool_search_result = next(
        event for event in trace.events if event.name == "tool_search_output"
    )
    assert tool_search_result.content_bytes > 0


def test_requirement_parse_filters_tools_but_preserves_coverage(tmp_path: Path) -> None:
    source = tmp_path / "audit-profile.jsonl"
    rows = [
        {"type": "session_meta", "payload": {"id": "audit-profile"}},
        {
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "build it"},
        },
        *[
            {
                "type": "response_item",
                "payload": {
                    "type": "function_call",
                    "name": "exec_command",
                    "arguments": '{"cmd":"true"}',
                    "call_id": f"call-{index}",
                },
            }
            for index in range(100)
        ],
    ]
    source.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )

    trace = parse_session(source, purpose="requirements")

    assert trace.completeness == "complete"
    assert trace.recognized_records == trace.valid_source_records == len(rows)
    assert [event.kind for event in trace.events] == ["configuration", "message"]


def test_codex_invalid_metadata_payload_is_not_counted_as_supported(
    tmp_path: Path,
) -> None:
    source = tmp_path / "invalid-payload.jsonl"
    rows = [
        {"type": "session_meta", "payload": {"id": "partial"}},
        {"type": "session_meta", "payload": "invalid"},
    ]
    source.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )

    trace = parse_session(source, agent="codex")

    assert trace.completeness == "partial"
    assert trace.recognized_records == 1
    assert trace.unsupported_record_types == {"session_meta:<invalid-payload>": 1}
