import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from sessionsleuth.gate_policy import write_suggested_policy
from sessionsleuth.gate_state import (
    StateError,
    latest_receipt,
    workspace_locator_sha256,
)
from sessionsleuth.hooks import handle_hook


def _git(workspace: Path, *args: str) -> None:
    git = shutil.which("git")
    assert git is not None
    subprocess.run(  # noqa: S603 - test-only fixed executable and controlled argv
        [git, *args],
        cwd=workspace,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _workspace(
    tmp_path: Path,
    *,
    mode: str = "enforce",
    session_audit_mode: str = "off",
) -> Path:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    _git(workspace, "init")
    _git(workspace, "config", "user.email", "test@example.com")
    _git(workspace, "config", "user.name", "SessionSleuth Test")
    (workspace / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (workspace / "tests").mkdir()
    (workspace / "tests" / "test_demo.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
    (workspace / "src").mkdir()
    (workspace / "src" / "demo.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(workspace, "add", ".")
    _git(workspace, "commit", "-m", "fixture")
    write_suggested_policy(
        workspace,
        mode=mode,
        session_audit_mode=session_audit_mode,
    )
    _git(workspace, "add", ".sessionsleuth/policy.json")
    _git(workspace, "commit", "-m", "policy")
    return workspace


def _base(workspace: Path, event: str, *, session: str = "session-1") -> dict[str, Any]:
    return {
        "session_id": session,
        "transcript_path": "/private/transcript.jsonl",
        "cwd": str(workspace),
        "hook_event_name": event,
        "permission_mode": "default",
    }


def _start(workspace: Path, state: Path, *, agent: str = "claude-code") -> None:
    payload = _base(workspace, "SessionStart")
    payload["source"] = "startup"
    assert handle_hook(payload, agent=agent, state_root=state) is None


def _prompt(
    workspace: Path,
    state: Path,
    prompt: str,
    *,
    agent: str = "claude-code",
) -> None:
    payload = _base(workspace, "UserPromptSubmit")
    payload["prompt"] = prompt
    assert handle_hook(payload, agent=agent, state_root=state) is None


def _semantic_audit(verdict: str) -> dict[str, Any]:
    return {
        "audit_id": f"audit-{verdict}",
        "audit_sha256": "a" * 64,
        "verdict": verdict,
        "reason_codes": [],
        "review": {
            "summary": "One requested behavior still needs evidence.",
            "recommended_actions": ["Add the missing regression test."],
            "receipt_sha256": "b" * 64,
        },
    }


def _write_event(
    workspace: Path,
    state: Path,
    *,
    path: str = "src/demo.py",
    agent: str = "claude-code",
) -> None:
    payload = _base(workspace, "PostToolUse")
    payload.update(
        {
            "tool_name": "Write" if agent == "claude-code" else "apply_patch",
            "tool_use_id": "tool-write",
            "tool_input": {"file_path": str(workspace / path), "content": "private source"},
            "tool_response": {"success": True},
        }
    )
    assert handle_hook(payload, agent=agent, state_root=state) is None


def _test_event(
    workspace: Path,
    state: Path,
    *,
    success: bool,
    agent: str = "claude-code",
    command: str = "python -m pytest -q",
) -> None:
    event_name = "PostToolUse" if success or agent == "codex" else "PostToolUseFailure"
    payload = _base(workspace, event_name)
    payload.update(
        {
            "tool_name": "Bash",
            "tool_use_id": "tool-test",
            "tool_input": {"command": command},
        }
    )
    if agent == "codex":
        payload["tool_response"] = {"exit_code": 0 if success else 1, "output": "SECRET"}
    elif success:
        payload["tool_response"] = {"success": True, "output": "SECRET"}
    else:
        payload["error"] = "SECRET failure output"
    assert handle_hook(payload, agent=agent, state_root=state) is None


def _stop(workspace: Path, state: Path, *, agent: str = "claude-code") -> dict[str, Any] | None:
    payload = _base(workspace, "Stop")
    payload.update(
        {
            "stop_hook_active": False,
            "last_assistant_message": "Everything is complete. SECRET",
            "background_tasks": [],
        }
    )
    return handle_hook(payload, agent=agent, state_root=state)


def test_edit_without_fresh_validation_blocks(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)

    output = _stop(workspace, state)
    receipt = latest_receipt(workspace, root=state)

    assert output is not None and output["decision"] == "block"
    assert "python-tests" in output["reason"]
    assert receipt is not None and receipt["verdict"] == "block"
    assert receipt["missing_check_ids"] == ["python-tests"]


def test_nice_wrapped_configured_validation_satisfies_gate(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)

    _test_event(
        workspace,
        state,
        success=True,
        command="nice -n 19 /tmp/project-venv/bin/python -m pytest -q",
    )

    assert _stop(workspace, state) is None
    receipt = latest_receipt(workspace, root=state)
    assert receipt is not None
    assert receipt["evidence"]["successful_validation_count"] == 1
    assert receipt["evidence"]["successful_check_ids"] == ["python-tests"]


def test_fresh_pass_allows_but_later_edit_invalidates_it(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)
    _test_event(workspace, state, success=True)

    assert _stop(workspace, state) is None
    assert latest_receipt(workspace, root=state)["verdict"] == "pass"  # type: ignore[index]

    (workspace / "src" / "demo.py").write_text("VALUE = 3\n", encoding="utf-8")
    _write_event(workspace, state)
    output = _stop(workspace, state)
    assert output is not None and output["decision"] == "block"


def test_failed_validation_blocks_and_is_not_counted_as_evidence(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)
    _test_event(workspace, state, success=False)

    output = _stop(workspace, state)
    receipt = latest_receipt(workspace, root=state)

    assert output is not None and output["decision"] == "block"
    assert receipt is not None
    assert "latest_validation_failed" in receipt["reason_codes"]
    assert receipt["evidence"]["successful_validation_count"] == 0


def test_document_only_change_is_policy_exempt(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "README.md").write_text("documentation\n", encoding="utf-8")
    _write_event(workspace, state, path="README.md")

    assert _stop(workspace, state) is None
    receipt = latest_receipt(workspace, root=state)
    assert receipt is not None and receipt["verdict"] == "pass"


def test_unobserved_workspace_change_blocks(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 99\n", encoding="utf-8")

    output = _stop(workspace, state)
    receipt = latest_receipt(workspace, root=state)

    assert output is not None and output["decision"] == "block"
    assert receipt is not None
    assert "workspace_changed_outside_observed_tools" in receipt["reason_codes"]


def test_unclassified_shell_mutation_is_inferred_from_git_state(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "generated.py").write_text("VALUE = 7\n", encoding="utf-8")
    payload = _base(workspace, "PostToolUse")
    payload.update(
        {
            "tool_name": "Bash",
            "tool_use_id": "tool-generator",
            "tool_input": {"command": "python3 generate_sources.py"},
            "tool_response": {"success": True},
        }
    )
    handle_hook(payload, agent="claude-code", state_root=state)

    output = _stop(workspace, state)
    receipt = latest_receipt(workspace, root=state)

    assert output is not None and output["decision"] == "block"
    assert receipt is not None
    assert receipt["missing_check_ids"] == ["python-tests"]
    assert receipt["evidence"]["mutation_count"] == 1


def test_retry_gate_is_bounded(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)

    assert _stop(workspace, state)["decision"] == "block"  # type: ignore[index]
    assert _stop(workspace, state)["decision"] == "block"  # type: ignore[index]
    assert _stop(workspace, state)["decision"] == "block"  # type: ignore[index]
    final = _stop(workspace, state)

    assert final is not None and "NEEDS_REVIEW" in final["systemMessage"]
    assert latest_receipt(workspace, root=state)["verdict"] == "needs_review"  # type: ignore[index]


def test_codex_adapter_accepts_structured_exit_code(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state, agent="codex")
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state, agent="codex")
    _test_event(workspace, state, success=True, agent="codex")

    assert _stop(workspace, state, agent="codex") is None
    assert latest_receipt(workspace, root=state)["verdict"] == "pass"  # type: ignore[index]


def test_private_payload_content_never_enters_state(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("API_TOKEN='top-secret-value'\n", encoding="utf-8")
    payload = _base(workspace, "PostToolUse")
    payload.update(
        {
            "tool_name": "Write",
            "tool_use_id": "secret-tool-id",
            "tool_input": {
                "file_path": str(workspace / "src" / "demo.py"),
                "content": "API_TOKEN='top-secret-value'",
            },
            "tool_response": {"success": True, "output": "top-secret-output"},
        }
    )
    handle_hook(payload, agent="claude-code", state_root=state)
    _stop(workspace, state)

    persisted = "\n".join(
        path.read_text(encoding="utf-8", errors="ignore")
        for path in state.rglob("*")
        if path.is_file() and path.name != ".lock"
    )
    assert "top-secret-value" not in persisted
    assert "top-secret-output" not in persisted
    assert "secret-tool-id" not in persisted
    assert "/private/transcript.jsonl" not in persisted


def test_gate_receipt_matches_public_schema(tmp_path: Path) -> None:
    jsonschema = __import__("jsonschema")
    from sessionsleuth.contracts import load_schema

    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    _stop(workspace, state)
    receipt = latest_receipt(workspace, root=state)

    jsonschema.validate(receipt, load_schema("gate-receipt"))
    assert receipt is not None and len(receipt["receipt_sha256"]) == 64


def test_gate_receipt_digest_rejects_tampering(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    _stop(workspace, state)
    workspace_state = state / workspace_locator_sha256(workspace)
    receipt_path = next(workspace_state.glob("*/latest-receipt.json"))
    value = json.loads(receipt_path.read_text(encoding="utf-8"))
    value["verdict"] = "pass" if value["verdict"] != "pass" else "block"
    receipt_path.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(StateError, match="digest verification failed"):
        latest_receipt(workspace, root=state)


def test_advisory_mode_warns_without_blocking(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path, mode="advisory")
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)

    output = _stop(workspace, state)
    receipt = latest_receipt(workspace, root=state)

    assert output is not None and "advisory" in output["systemMessage"]
    assert receipt is not None and receipt["verdict"] == "advisory"


def test_non_git_workspace_uses_ledger_only_binding(tmp_path: Path) -> None:
    workspace = tmp_path / "plain"
    workspace.mkdir()
    (workspace / "pyproject.toml").write_text("", encoding="utf-8")
    (workspace / "tests").mkdir()
    (workspace / "src").mkdir()
    write_suggested_policy(workspace, mode="enforce")
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)
    _test_event(workspace, state, success=True)

    assert _stop(workspace, state) is None
    receipt = latest_receipt(workspace, root=state)
    assert receipt is not None
    assert receipt["evidence"]["state_binding"] == "ledger-only"


def test_policy_change_requires_evidence_under_new_digest(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)
    policy_path = workspace / ".sessionsleuth" / "policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    policy["max_retries"] = 4
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    _test_event(workspace, state, success=True)

    assert _stop(workspace, state) is None
    receipt = latest_receipt(workspace, root=state)
    assert receipt is not None and receipt["verdict"] == "pass"


def test_tampered_ledger_never_issues_trusted_receipt(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    _start(workspace, state)
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)
    ledger_path = next(state.rglob("events.jsonl"))
    tampered = ledger_path.read_text(encoding="utf-8").replace(
        '"mutation":true',
        '"mutation":false',
        1,
    )
    ledger_path.write_text(tampered, encoding="utf-8")

    output = _stop(workspace, state)

    assert output is not None
    assert "trusted completion receipt" in output["systemMessage"]
    assert latest_receipt(workspace, root=state) is None


def test_session_audit_pass_is_required_once_and_reused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path, session_audit_mode="enforce")
    state = tmp_path / "state"
    calls: list[int] = []

    def fake_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1)
        return _semantic_audit("pass")

    monkeypatch.setattr("sessionsleuth.hooks.audit_sessions", fake_audit)
    _start(workspace, state)
    _prompt(workspace, state, "Implement the requested behavior.")

    assert _stop(workspace, state) is None
    assert _stop(workspace, state) is None
    assert len(calls) == 1
    receipt = latest_receipt(workspace, root=state)
    assert receipt is not None
    assert receipt["evidence"]["session_audit_mode"] == "enforce"
    assert receipt["evidence"]["session_audit_pending"] is False
    assert receipt["evidence"]["session_audit_verdict"] == "pass"


def test_failed_session_audit_returns_work_and_control_prompt_is_not_new_goal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path, session_audit_mode="enforce")
    state = tmp_path / "state"
    verdicts = ["fail", "pass"]

    def fake_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        excluded = kwargs.get("excluded_user_message_sha256", ())
        if len(verdicts) == 1:
            assert excluded
        return _semantic_audit(verdicts.pop(0))

    monkeypatch.setattr("sessionsleuth.hooks.audit_sessions", fake_audit)
    _start(workspace, state)
    _prompt(workspace, state, "Implement private-customer behavior.")

    blocked = _stop(workspace, state)
    assert blocked is not None and blocked["decision"] == "block"
    assert "independent session audit" in blocked["reason"]
    assert "missing regression test" in blocked["reason"]
    _prompt(workspace, state, blocked["reason"])

    assert _stop(workspace, state) is None
    persisted = "\n".join(
        path.read_text(encoding="utf-8", errors="ignore")
        for path in state.rglob("*")
        if path.is_file() and path.name != ".lock"
    )
    assert "private-customer" not in persisted
    assert "missing regression test" not in persisted


def test_session_audit_retry_loop_is_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path, session_audit_mode="enforce")
    state = tmp_path / "state"
    calls: list[int] = []

    def fake_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1)
        return _semantic_audit("fail")

    monkeypatch.setattr("sessionsleuth.hooks.audit_sessions", fake_audit)
    _start(workspace, state)
    _prompt(workspace, state, "Implement the requested behavior.")

    assert _stop(workspace, state)["decision"] == "block"  # type: ignore[index]
    assert _stop(workspace, state)["decision"] == "block"  # type: ignore[index]
    final = _stop(workspace, state)

    assert len(calls) == 3
    assert final is not None and "NEEDS_REVIEW" in final["systemMessage"]
    assert latest_receipt(workspace, root=state)["verdict"] == "needs_review"  # type: ignore[index]


def test_mechanical_evidence_is_resolved_before_expensive_session_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path, session_audit_mode="enforce")
    state = tmp_path / "state"
    calls: list[int] = []

    def fake_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1)
        return _semantic_audit("pass")

    monkeypatch.setattr("sessionsleuth.hooks.audit_sessions", fake_audit)
    _start(workspace, state)
    _prompt(workspace, state, "Change the implementation and test it.")
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_event(workspace, state)

    blocked = _stop(workspace, state)
    assert blocked is not None and blocked["decision"] == "block"
    assert calls == []

    _test_event(workspace, state, success=True)
    assert _stop(workspace, state) is None
    assert len(calls) == 1


def test_session_audit_runtime_failure_is_bounded_gate_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path, session_audit_mode="enforce")
    state = tmp_path / "state"
    _start(workspace, state)

    def fake_audit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("provider process stopped unexpectedly")

    monkeypatch.setattr("sessionsleuth.hooks.audit_sessions", fake_audit)
    blocked = _stop(workspace, state)

    assert blocked["decision"] == "block"
    assert "could not run" in blocked["reason"]
    receipt = latest_receipt(workspace, root=state)
    assert receipt is not None
    assert receipt["reason_codes"] == ["session_audit_unavailable"]
