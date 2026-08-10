from pathlib import Path

import pytest

from sessionsleuth.discovery import (
    DiscoveryError,
    current_codex_session,
    discover_sessions,
    latest_session,
)


def test_discovery_sorts_and_excludes_subagents(tmp_path: Path) -> None:
    claude = tmp_path / "claude"
    codex = tmp_path / "codex"
    claude.mkdir()
    codex.mkdir()
    first = claude / "first.jsonl"
    first.write_text("{}\n", encoding="utf-8")
    subdir = claude / "subagents"
    subdir.mkdir()
    sub = subdir / "sub.jsonl"
    sub.write_text("{}\n", encoding="utf-8")
    latest = codex / "latest.jsonl"
    latest.write_text("{}\n", encoding="utf-8")
    first.touch()
    latest.touch()

    roots = {"claude-code": claude, "codex": codex}
    candidates = discover_sessions(roots=roots)

    assert [item.path.name for item in candidates] == ["latest.jsonl", "first.jsonl"]
    assert latest_session(roots=roots).path == latest
    assert len(discover_sessions(roots=roots, include_subagents=True)) == 3


def test_requested_agent_requires_configured_root(tmp_path: Path) -> None:
    with pytest.raises(DiscoveryError) as error:
        discover_sessions(agent="codex", roots={"claude-code": tmp_path})

    assert error.value.code == "root_missing"


def test_current_codex_session_matches_exact_thread_id(tmp_path: Path) -> None:
    codex = tmp_path / "codex"
    codex.mkdir()
    thread_id = "019fe9ad-d1e1-7992-a253-181d2b8b7c9a"
    exact = codex / f"rollout-2026-08-10T12-18-30-{thread_id}.jsonl"
    distractor = codex / "rollout-2026-08-10T12-19-00-other-thread.jsonl"
    exact.write_text("{}\n", encoding="utf-8")
    distractor.write_text("{}\n", encoding="utf-8")

    selected = current_codex_session(
        roots={"codex": codex},
        environ={"CODEX_THREAD_ID": thread_id},
    )

    assert selected.path == exact


def test_current_codex_session_requires_thread_environment(tmp_path: Path) -> None:
    codex = tmp_path / "codex"
    codex.mkdir()

    with pytest.raises(DiscoveryError) as error:
        current_codex_session(roots={"codex": codex}, environ={})

    assert error.value.code == "current_session_unavailable"
