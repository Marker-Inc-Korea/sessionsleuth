import json
from pathlib import Path

from jsonschema import Draft202012Validator

from sessionsleuth.contracts import load_schema
from sessionsleuth.current_workflow import verify_current_workspace
from sessionsleuth.discovery import SessionCandidate, sessions_for_workspace


def _codex_session(path: Path, *, cwd: Path) -> Path:
    records = [
        {
            "timestamp": "2026-01-01T00:00:00Z",
            "type": "session_meta",
            "payload": {"id": path.stem, "cwd": str(cwd)},
        },
        {
            "timestamp": "2026-01-01T00:00:01Z",
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "Implement the task"},
        },
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(item) for item in records) + "\n", encoding="utf-8")
    return path


def test_sessions_for_workspace_matches_recorded_cwd(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    codex_root = tmp_path / "codex"
    exact = _codex_session(codex_root / "exact.jsonl", cwd=workspace)
    _codex_session(codex_root / "other.jsonl", cwd=tmp_path)

    matches = sessions_for_workspace(
        workspace,
        agent="codex",
        roots={"codex": codex_root, "claude-code": tmp_path / "claude"},
    )

    assert [item.path for item in matches] == [exact]


def test_verify_current_runs_selected_session_without_path_output(
    tmp_path: Path,
    monkeypatch,
) -> None:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    source = _codex_session(tmp_path / "session.jsonl", cwd=workspace)
    candidate = SessionCandidate(source, "codex", 1.0, source.stat().st_size)
    captured = {}

    monkeypatch.setattr(
        "sessionsleuth.current_workflow._current_candidate",
        lambda *_args, **_kwargs: (candidate, "latest-workspace-session"),
    )

    def fake_audit(workspace_arg, sources, **kwargs):
        captured["workspace"] = workspace_arg
        captured["sources"] = sources
        captured["excluded"] = kwargs["excluded_user_message_sha256"]
        return {"schema": "sessionsleuth.session-audit.v1", "verdict": "pass"}

    monkeypatch.setattr("sessionsleuth.current_workflow.audit_sessions", fake_audit)

    result = verify_current_workspace(
        workspace,
        exclude_last_user_message=True,
    )

    assert result["selection"] == {
        "reason": "latest-workspace-session",
        "source_count": 1,
        "agent": "codex",
        "excluded_last_user_message": True,
    }
    assert captured["workspace"] == workspace
    assert captured["sources"] == [source]
    assert len(captured["excluded"]) == 1
    Draft202012Validator(load_schema("verify-current")).validate(result)
