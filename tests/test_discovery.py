from pathlib import Path

import pytest

from sessionsleuth.discovery import DiscoveryError, discover_sessions, latest_session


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
