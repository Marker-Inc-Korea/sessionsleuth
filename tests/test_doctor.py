from pathlib import Path

from sessionsleuth.acquisition import AcquisitionError
from sessionsleuth.discovery import SessionCandidate
from sessionsleuth.doctor import run_doctor


def test_doctor_warns_when_latest_artifact_exceeds_safe_bound(
    tmp_path: Path, monkeypatch
) -> None:
    claude_root = tmp_path / "claude"
    codex_root = tmp_path / "codex"
    claude_root.mkdir()
    codex_root.mkdir()
    source = codex_root / "large.jsonl"
    source.write_text("{}\n", encoding="utf-8")
    candidate = SessionCandidate(
        path=source,
        agent="codex",
        modified_at=0,
        size_bytes=3,
    )

    monkeypatch.setattr(
        "sessionsleuth.doctor.default_roots",
        lambda: {"claude-code": claude_root, "codex": codex_root},
    )
    monkeypatch.setattr(
        "sessionsleuth.doctor.discover_sessions", lambda **_kwargs: (candidate,)
    )
    monkeypatch.setattr(
        "sessionsleuth.doctor.acquire_jsonl",
        lambda _path: (_ for _ in ()).throw(
            AcquisitionError("source_too_large", "synthetic oversized source")
        ),
    )

    result = run_doctor()
    checks = result["checks"]

    assert result["status"] == "warn"
    assert isinstance(checks, list)
    latest = next(
        item
        for item in checks
        if isinstance(item, dict) and item.get("check") == "codex.latest-schema"
    )
    assert latest["status"] == "warn"
    assert "safe inspection bound" in str(latest["message"])
