import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sessionsleuth.cli import EXIT_FINDINGS, EXIT_OK, main
from sessionsleuth.contracts import load_schema
from sessionsleuth.delegation import (
    DelegationError,
    create_goal,
    delegation_inbox,
    read_goal_file,
    review_goal,
)
from sessionsleuth.gate_state import workspace_snapshot
from sessionsleuth.reviewers import build_review_prompt, run_reviewer


def _git(workspace: Path, *args: str) -> None:
    git = shutil.which("git")
    assert git is not None
    subprocess.run(  # noqa: S603 - fixed test executable and controlled argv
        [git, *args],
        cwd=workspace,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    _git(workspace, "init")
    _git(workspace, "config", "user.email", "test@example.com")
    _git(workspace, "config", "user.name", "SessionSleuth Test")
    (workspace / "app.py").write_text("def answer():\n    return 41\n", encoding="utf-8")
    (workspace / "test_app.py").write_text(
        "from app import answer\n\ndef test_answer():\n    assert answer() == 42\n",
        encoding="utf-8",
    )
    _git(workspace, "add", ".")
    _git(workspace, "commit", "-m", "fixture")
    (workspace / "app.py").write_text("def answer():\n    return 42\n", encoding="utf-8")
    return workspace


def _filesystem_workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "artifact"
    workspace.mkdir()
    (workspace / "app.py").write_text(
        "def answer():\n    return 42\n",
        encoding="utf-8",
    )
    nested = workspace / "results"
    nested.mkdir()
    (nested / "summary.txt").write_text("complete\n", encoding="utf-8")
    (workspace / "empty").mkdir()
    (workspace / "latest").symlink_to("results/summary.txt")
    return workspace


def _fake_codex(
    bin_directory: Path,
    *,
    mutate: bool = False,
    mutate_and_restore: bool = False,
    invalid: bool = False,
    empty_evidence: bool = False,
    verdict: str = "pass",
) -> None:
    executable = bin_directory / "codex"
    if mutate_and_restore:
        mutation = (
            "target = pathlib.Path('app.py'); original = target.read_bytes(); "
            "target.write_text('def answer():\\n    return 43\\n', encoding='utf-8'); "
            "target.write_bytes(original)"
        )
    elif mutate:
        mutation = "pathlib.Path('app.py').write_text('def answer():\\n    return 43\\n', encoding='utf-8')"
    else:
        mutation = "None"
    payload = "not json" if invalid else json.dumps(
        {
            "overall_verdict": verdict,
            "summary": f"Synthetic {verdict} review result.",
            "criteria": [
                {
                    "id": "C1",
                    "verdict": verdict,
                    "reason": "app.py returns 42 and test_app.py asserts it.",
                    "evidence": [] if empty_evidence else ["app.py:2", "test_app.py:4"],
                }
            ],
            "risks": [],
            "recommended_actions": [],
        }
    )
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        "assert '<delegation_contract>' in sys.stdin.read()\n"
        "assert ('--skip-git-repo-check' in sys.argv) == "
        "(not pathlib.Path('.git').is_dir())\n"
        f"{mutation}\n"
        "output = pathlib.Path(sys.argv[sys.argv.index('--output-last-message') + 1])\n"
        f"output.write_text({payload!r}, encoding='utf-8')\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)


def _fake_claude(bin_directory: Path, *, auth_failure: bool = False) -> None:
    executable = bin_directory / "claude"
    if auth_failure:
        envelope = json.dumps(
            {
                "type": "result",
                "is_error": True,
                "result": "Not logged in - Please run /login",
            }
        )
        executable.write_text(
            "#!/usr/bin/env python3\n"
            f"print({envelope!r})\n"
            "raise SystemExit(1)\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)
        return
    structured = {
        "overall_verdict": "indeterminate",
        "summary": "Runtime validation evidence is unavailable.",
        "criteria": [
            {
                "id": "C1",
                "verdict": "indeterminate",
                "reason": "The source is present but no fresh run is bound to the goal.",
                "evidence": ["app.py:1"],
            }
        ],
        "risks": ["A static review cannot prove runtime behavior."],
        "recommended_actions": ["Run the repository test suite."],
    }
    envelope = json.dumps({"structured_output": structured})
    executable.write_text(
        "#!/usr/bin/env python3\n"
        f"print({envelope!r})\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)


def _prepend_path(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")


def test_workspace_snapshot_hashes_dirty_file_content(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    first = workspace_snapshot(workspace)
    (workspace / "app.py").write_text("def answer():\n    return 43\n", encoding="utf-8")
    second = workspace_snapshot(workspace)

    assert first.complete and second.complete
    assert first.changed_entries == second.changed_entries
    assert first.sha256 != second.sha256


def test_workspace_snapshot_hashes_untracked_content_and_symlink_target(
    tmp_path: Path,
) -> None:
    workspace = _workspace(tmp_path)
    untracked = workspace / "notes.txt"
    untracked.write_text("first\n", encoding="utf-8")
    link = workspace / "notes-link"
    link.symlink_to("notes.txt")
    first = workspace_snapshot(workspace)
    untracked.write_text("second\n", encoding="utf-8")
    second = workspace_snapshot(workspace)
    link.unlink()
    link.symlink_to("app.py")
    third = workspace_snapshot(workspace)

    assert first.complete and second.complete and third.complete
    assert first.sha256 != second.sha256
    assert second.sha256 != third.sha256


def test_filesystem_snapshot_is_explicit_and_hashes_final_state(tmp_path: Path) -> None:
    workspace = _filesystem_workspace(tmp_path)

    default = workspace_snapshot(workspace)
    first = workspace_snapshot(workspace, allow_filesystem=True)
    (workspace / "results" / "summary.txt").write_text(
        "revised\n",
        encoding="utf-8",
    )
    second = workspace_snapshot(workspace, allow_filesystem=True)
    (workspace / "latest").unlink()
    (workspace / "latest").symlink_to("app.py")
    third = workspace_snapshot(workspace, allow_filesystem=True)
    (workspace / "another-empty").mkdir()
    fourth = workspace_snapshot(workspace, allow_filesystem=True)

    assert default.kind == "non-git"
    assert default.complete is False
    assert all(item.complete for item in (first, second, third, fourth))
    assert all(item.kind == "filesystem" for item in (first, second, third, fourth))
    assert first.sha256 != second.sha256
    assert second.sha256 != third.sha256
    assert third.sha256 != fourth.sha256


def test_filesystem_snapshot_fails_closed_for_unsupported_or_large_entries(
    tmp_path: Path,
) -> None:
    fifo_workspace = tmp_path / "fifo-artifact"
    fifo_workspace.mkdir()
    os.mkfifo(fifo_workspace / "event.pipe")
    fifo = workspace_snapshot(fifo_workspace, allow_filesystem=True)

    large_workspace = tmp_path / "large-artifact"
    large_workspace.mkdir()
    with (large_workspace / "large.bin").open("wb") as handle:
        handle.truncate(8 * 1024 * 1024 + 1)
    large = workspace_snapshot(large_workspace, allow_filesystem=True)

    assert fifo.kind == "filesystem" and fifo.complete is False
    assert large.kind == "filesystem" and large.complete is False


def test_delegation_state_cannot_be_inside_reviewed_workspace(
    tmp_path: Path,
) -> None:
    workspace = _filesystem_workspace(tmp_path)

    with pytest.raises(DelegationError) as error:
        create_goal(
            workspace,
            objective="Do not let private state invalidate its own review.",
            state_root=workspace / ".private-state",
        )

    assert error.value.code == "unsafe_state_location"


def test_codex_review_supports_non_git_final_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _filesystem_workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Verify the organized final artifact.",
        criteria=["answer() returns the integer 42 and has concrete evidence."],
        worker_agent="unknown",
        state_root=state,
    )

    receipt = review_goal(
        workspace,
        goal,
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )
    inbox = delegation_inbox(workspace, state_root=state)

    assert receipt["verdict"] == "pass"
    assert receipt["workspace"]["git_head"] is None
    assert receipt["workspace"]["before"]["kind"] == "filesystem"
    assert receipt["workspace"]["after"]["kind"] == "filesystem"
    assert "filesystem_final_state_only" in receipt["reason_codes"]
    assert inbox["counts"]["verified"] == 1


def test_review_cli_supports_non_git_final_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workspace = _filesystem_workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries)
    _prepend_path(monkeypatch, binaries)
    monkeypatch.chdir(workspace)

    exit_code = main(
        [
            "review",
            "--goal",
            "Verify the organized final artifact.",
            "--criterion",
            "answer() returns 42 and has concrete evidence.",
            "--worker",
            "codex",
            "--reviewer",
            "codex",
            "--timeout",
            "30",
            "--state-dir",
            str(state),
        ]
    )

    assert exit_code == EXIT_OK
    output = capsys.readouterr().out
    assert "Delegation review: PASS" in output
    assert "filesystem_final_state_only" in output
    assert main(["inbox", "--state-dir", str(state)]) == EXIT_OK
    assert "Verified: 1" in capsys.readouterr().out


def test_non_git_mutate_then_restore_during_review_is_sticky(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _filesystem_workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries, mutate_and_restore=True)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Verify the organized final artifact.",
        state_root=state,
    )

    receipt = review_goal(
        workspace,
        goal,
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert receipt["workspace"]["unchanged_during_review"] is True
    assert receipt["workspace"]["mutation_monitor"]["changed"] is True
    assert receipt["verdict"] == "indeterminate"
    assert "workspace_mutation_observed_during_review" in receipt["reason_codes"]


def test_codex_review_persists_schema_valid_receipt_and_inbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    jsonschema = __import__("jsonschema")
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Make answer() return 42.",
        criteria=["answer() returns the integer 42 and has a regression test."],
        worker_agent="claude-code",
        state_root=state,
    )

    receipt = review_goal(
        workspace,
        goal,
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )
    inbox = delegation_inbox(workspace, state_root=state)

    assert receipt["verdict"] == "pass"
    assert receipt["reviewer"]["cross_vendor"] is True
    assert receipt["workspace"]["unchanged_during_review"] is True
    assert inbox["counts"]["verified"] == 1
    assert inbox["items"][0]["goal_id"] == goal["goal_id"]
    jsonschema.validate(goal, load_schema("delegation-goal"))
    jsonschema.validate(receipt, load_schema("delegation-review"))
    jsonschema.validate(inbox, load_schema("delegation-inbox"))
    state_files = [path for path in state.rglob("*.json") if path.is_file()]
    assert state_files
    assert all(path.stat().st_mode & 0o077 == 0 for path in state_files)


def test_consensus_review_persists_disagreement_as_indeterminate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    jsonschema = __import__("jsonschema")
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries)
    _fake_claude(binaries)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Make answer() return 42.",
        criteria=["answer() returns the integer 42 and has a regression test."],
        worker_agent="unknown",
        state_root=state,
    )

    receipt = review_goal(
        workspace,
        goal,
        reviewer="consensus",
        timeout_seconds=30,
        state_root=state,
    )

    assert receipt["verdict"] == "indeterminate"
    assert receipt["reviewer"]["agent"] == "consensus"
    assert len(receipt["reviewer"]["members"]) == 2
    assert "reviewer_disagreement" in receipt["reason_codes"]
    jsonschema.validate(receipt, load_schema("delegation-review"))


def test_workspace_change_during_review_downgrades_pass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries, mutate=True)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Make answer() return 42.",
        worker_agent="unknown",
        state_root=state,
    )

    receipt = review_goal(
        workspace,
        goal,
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert receipt["model_verdict"] == "pass"
    assert receipt["verdict"] == "indeterminate"
    assert "workspace_changed_during_review" in receipt["reason_codes"]


def test_mutate_then_restore_during_review_is_sticky(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries, mutate_and_restore=True)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Make answer() return 42.",
        worker_agent="unknown",
        state_root=state,
    )

    receipt = review_goal(
        workspace,
        goal,
        reviewer="codex",
        timeout_seconds=30,
        state_root=state,
    )

    assert receipt["model_verdict"] == "pass"
    assert receipt["workspace"]["unchanged_during_review"] is True
    assert receipt["workspace"]["mutation_monitor"]["changed"] is True
    assert receipt["verdict"] == "indeterminate"
    assert "workspace_mutation_observed_during_review" in receipt["reason_codes"]


def test_invalid_reviewer_output_leaves_goal_pending(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries, invalid=True)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Make answer() return 42.",
        worker_agent="unknown",
        state_root=state,
    )

    with pytest.raises(DelegationError, match="strict UTF-8 JSON"):
        review_goal(
            workspace,
            goal,
            reviewer="codex",
            timeout_seconds=30,
            state_root=state,
        )

    inbox = delegation_inbox(workspace, state_root=state)
    assert inbox["counts"]["pending"] == 1


def test_pass_without_evidence_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries, empty_evidence=True)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Make answer() return 42.",
        state_root=state,
    )

    with pytest.raises(DelegationError, match="must cite concrete evidence"):
        review_goal(
            workspace,
            goal,
            reviewer="codex",
            timeout_seconds=30,
            state_root=state,
        )


def test_inbox_fails_closed_on_tampered_goal_state(tmp_path: Path) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    create_goal(
        workspace,
        objective="Make answer() return 42.",
        state_root=state,
    )
    goal_path = next(state.rglob("goal.json"))
    value = json.loads(goal_path.read_text(encoding="utf-8"))
    value["title"] = "tampered"
    goal_path.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(DelegationError, match="delegation state is invalid"):
        delegation_inbox(workspace, state_root=state)


def test_inbox_classifies_all_follow_up_states(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _prepend_path(monkeypatch, binaries)

    for verdict in ("pass", "fail", "indeterminate"):
        _fake_codex(binaries, verdict=verdict)
        goal = create_goal(
            workspace,
            objective=f"Produce a {verdict} review.",
            state_root=state,
        )
        review_goal(
            workspace,
            goal,
            reviewer="codex",
            timeout_seconds=30,
            state_root=state,
        )
    create_goal(
        workspace,
        objective="Keep this goal pending.",
        state_root=state,
    )

    inbox = delegation_inbox(workspace, state_root=state)

    assert inbox["counts"] == {
        "verified": 1,
        "failed": 1,
        "needs_review": 1,
        "pending": 1,
    }
    assert {item["status"] for item in inbox["items"]} == set(inbox["counts"])


def test_goal_file_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "goal.txt"
    target.write_text("private objective", encoding="utf-8")
    link = tmp_path / "linked-goal.txt"
    link.symlink_to(target)

    with pytest.raises(DelegationError, match="regular non-symlink"):
        read_goal_file(link)


def test_claude_adapter_extracts_structured_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_claude(binaries)
    _prepend_path(monkeypatch, binaries)
    goal = {
        "objective": "Make answer return 42.",
        "criteria": [{"id": "C1", "text": "answer returns 42"}],
        "constraints": [],
    }
    prompt = build_review_prompt(
        goal,
        repository_evidence="app.py changed",
        workspace_sha256="a" * 64,
        gate_evidence=None,
    )

    result = run_reviewer(
        "claude-code",
        workspace=workspace,
        prompt=prompt,
        criterion_ids=["C1"],
        timeout_seconds=30,
        model=None,
        max_budget_usd=1.0,
    )

    assert result.output["overall_verdict"] == "indeterminate"
    assert result.output["recommended_actions"] == ["Run the repository test suite."]


def test_review_prompt_includes_verified_completion_case_metadata() -> None:
    goal = {
        "objective": "Ship the release.",
        "criteria": [{"id": "C1", "text": "release evidence is present"}],
        "constraints": [],
    }
    prompt = build_review_prompt(
        goal,
        repository_evidence="release.py changed",
        workspace_sha256="a" * 64,
        gate_evidence=None,
        completion_case_evidence={
            "available": True,
            "case_sha256": "b" * 64,
            "artifacts": [
                {"role": "wheel", "sha256": "c" * 64, "size_bytes": 42}
            ],
        },
    ).decode("utf-8")

    assert (
        '<completion_evidence_case trust="deterministically-verified-integrity-metadata">'
        in prompt
    )
    assert '"case_sha256": "' + ("b" * 64) + '"' in prompt
    assert '"role": "wheel"' in prompt
    assert "test scope are semantically accurate or adequate" in prompt


def test_auto_reviewer_falls_back_when_preferred_agent_is_not_authenticated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries)
    _fake_claude(binaries, auth_failure=True)
    _prepend_path(monkeypatch, binaries)
    goal = create_goal(
        workspace,
        objective="Make answer() return 42.",
        worker_agent="codex",
        state_root=state,
    )

    receipt = review_goal(
        workspace,
        goal,
        reviewer="auto",
        timeout_seconds=30,
        state_root=state,
    )

    assert receipt["verdict"] == "pass"
    assert receipt["reviewer"]["agent"] == "codex"
    assert receipt["reviewer"]["cross_vendor"] is False
    assert "reviewer_authentication_required" in receipt["reason_codes"]
    assert "preferred_reviewer_unavailable" in receipt["reason_codes"]


def test_review_and_inbox_cli_exit_semantics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workspace = _workspace(tmp_path)
    state = tmp_path / "state"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    _fake_codex(binaries)
    _prepend_path(monkeypatch, binaries)
    monkeypatch.chdir(workspace)

    assert (
        main(
            [
                "review",
                "--goal",
                "Make answer() return 42.",
                "--criterion",
                "answer() returns 42 and has a test.",
                "--worker",
                "claude",
                "--reviewer",
                "codex",
                "--timeout",
                "30",
                "--state-dir",
                str(state),
            ]
        )
        == EXIT_OK
    )
    assert "Delegation review: PASS" in capsys.readouterr().out
    assert main(["inbox", "--state-dir", str(state)]) == EXIT_OK
    assert "Verified: 1" in capsys.readouterr().out

    _fake_claude(binaries)
    assert (
        main(
            [
                "review",
                "--goal",
                "Prove runtime deployment health.",
                "--reviewer",
                "claude",
                "--timeout",
                "30",
                "--state-dir",
                str(state),
            ]
        )
        == EXIT_FINDINGS
    )
