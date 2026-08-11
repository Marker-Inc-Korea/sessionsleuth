from pathlib import Path

from jsonschema import Draft202012Validator

from sessionsleuth.compatibility import assess_compatibility
from sessionsleuth.contracts import load_schema
from sessionsleuth.discovery import SessionCandidate


def test_compatibility_samples_each_agent_fixture(
    claude_fixture: Path,
    codex_fixture: Path,
    monkeypatch,
) -> None:
    candidates = (
        SessionCandidate(
            claude_fixture,
            "claude-code",
            2.0,
            claude_fixture.stat().st_size,
        ),
        SessionCandidate(
            codex_fixture,
            "codex",
            1.0,
            codex_fixture.stat().st_size,
        ),
    )
    monkeypatch.setattr(
        "sessionsleuth.compatibility.discover_sessions",
        lambda **_kwargs: candidates,
    )

    result = assess_compatibility(sample_count=1, minimum_coverage=0.5)

    assert result["status"] == "pass"
    assert [item["agent"] for item in result["agents"]] == [
        "claude-code",
        "codex",
    ]
    assert all(item["parsed_count"] == 1 for item in result["agents"])
    Draft202012Validator(load_schema("compatibility")).validate(result)
