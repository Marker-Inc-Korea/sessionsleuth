import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.ci_evidence import (
    create_ci_evidence,
    hmac_key_id,
    verify_and_store_ci_evidence,
)
from sessionsleuth.ci_trust import (
    load_ci_trust,
    make_ci_trust_issuer,
    write_ci_trust,
)
from sessionsleuth.cli import EXIT_FINDINGS, main
from sessionsleuth.contracts import load_schema
from sessionsleuth.gate_policy import (
    PolicyError,
    load_policy_file,
    write_suggested_policy,
)
from sessionsleuth.gate_state import StateError, load_evidence_ledger
from sessionsleuth.hooks import handle_hook
from sessionsleuth.policy_replay import PolicyReplayError, replay_gate_policy


def _git(workspace: Path, *arguments: str) -> None:
    executable = shutil.which("git")
    assert executable is not None
    subprocess.run(  # noqa: S603 - fixed test executable and controlled argv
        [executable, *arguments],
        cwd=workspace,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _workspace(tmp_path: Path) -> tuple[Path, Path, Path]:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    _git(workspace, "init", "--quiet")
    _git(workspace, "config", "user.email", "replay@example.com")
    _git(workspace, "config", "user.name", "Replay Test")
    (workspace / "pyproject.toml").write_text(
        "[project]\nname='replay-demo'\n",
        encoding="utf-8",
    )
    (workspace / "src").mkdir()
    (workspace / "src" / "demo.py").write_text("VALUE = 1\n", encoding="utf-8")
    (workspace / "tests").mkdir()
    (workspace / "tests" / "test_demo.py").write_text(
        "def test_ok(): assert True\n",
        encoding="utf-8",
    )
    write_suggested_policy(workspace, mode="enforce")
    _git(workspace, "add", ".")
    _git(workspace, "commit", "-m", "fixture", "--quiet")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        (workspace / ".sessionsleuth" / "policy.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    state = tmp_path / "state"
    return workspace, baseline, state


def _payload(workspace: Path, event: str) -> dict[str, object]:
    return {
        "session_id": "policy-replay-session",
        "transcript_path": "/private/transcript.jsonl",
        "cwd": str(workspace),
        "hook_event_name": event,
    }


def _blocked_ledger(
    workspace: Path,
    state: Path,
    *,
    stop_count: int = 1,
) -> Path:
    start = _payload(workspace, "SessionStart")
    start["source"] = "startup"
    assert handle_hook(start, agent="claude-code", state_root=state) is None
    (workspace / "src" / "demo.py").write_text("VALUE = 2\n", encoding="utf-8")
    write = _payload(workspace, "PostToolUse")
    write.update(
        {
            "tool_name": "Write",
            "tool_use_id": "write-1",
            "tool_input": {
                "file_path": str(workspace / "src" / "demo.py"),
                "content": "private source",
            },
            "tool_response": {"success": True},
        }
    )
    assert handle_hook(write, agent="claude-code", state_root=state) is None
    for _index in range(stop_count):
        stop = _payload(workspace, "Stop")
        stop["background_tasks"] = []
        handle_hook(stop, agent="claude-code", state_root=state)
    return next(state.rglob("events.jsonl"))


def _candidate(baseline: Path, output: Path, **changes: object) -> Path:
    value = json.loads(baseline.read_text(encoding="utf-8"))
    value.update(changes)
    output.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return output


def test_policy_replay_is_exact_for_identity_and_mode_change(tmp_path: Path) -> None:
    workspace, baseline_path, state = _workspace(tmp_path)
    ledger = _blocked_ledger(workspace, state)
    baseline = load_policy_file(baseline_path)

    identity = replay_gate_policy(baseline, baseline, (ledger,))
    assert identity["status"] == "unchanged"
    assert identity["summary"]["unchanged_decision_count"] == 1

    advisory_path = _candidate(
        baseline_path,
        tmp_path / "advisory.json",
        mode="advisory",
    )
    report = replay_gate_policy(
        baseline,
        load_policy_file(advisory_path),
        (ledger,),
    )

    assert report["status"] == "changed"
    assert report["policy_delta"]["replayability"] == "exact"
    decision = report["ledgers"][0]["decisions"][0]
    assert decision["observed_verdict"] == "block"
    assert decision["candidate_verdict"] == "advisory"
    assert decision["candidate_retry_count"] == 0
    Draft202012Validator(load_schema("gate-policy-replay")).validate(report)
    serialized = json.dumps(report, ensure_ascii=False)
    assert "src/demo.py" not in serialized
    assert "python3 -m pytest" not in serialized
    assert str(ledger) not in serialized


def test_policy_replay_recalculates_bounded_retry_outcomes(tmp_path: Path) -> None:
    workspace, baseline_path, state = _workspace(tmp_path)
    ledger = _blocked_ledger(workspace, state, stop_count=4)
    candidate_path = _candidate(
        baseline_path,
        tmp_path / "one-retry.json",
        max_retries=1,
    )

    report = replay_gate_policy(
        load_policy_file(baseline_path),
        load_policy_file(candidate_path),
        (ledger,),
    )

    decisions = report["ledgers"][0]["decisions"]
    assert [item["observed_verdict"] for item in decisions] == [
        "block",
        "block",
        "block",
        "needs_review",
    ]
    assert [item["candidate_verdict"] for item in decisions] == [
        "block",
        "needs_review",
        "needs_review",
        "needs_review",
    ]
    assert report["summary"]["changed_decision_count"] == 2


@pytest.mark.parametrize("change", ["paths", "command"])
def test_policy_replay_marks_raw_dependent_changes_indeterminate(
    tmp_path: Path,
    change: str,
) -> None:
    workspace, baseline_path, state = _workspace(tmp_path)
    ledger = _blocked_ledger(workspace, state)
    candidate = json.loads(baseline_path.read_text(encoding="utf-8"))
    if change == "paths":
        candidate["allow_unverified_paths"].append("src/**")
        expected = "path_mapping_not_replayable"
    else:
        candidate["checks"][0]["command"] = "python3 -m unittest"
        expected = "command_mapping_not_replayable"
    candidate_path = tmp_path / f"candidate-{change}.json"
    candidate_path.write_text(json.dumps(candidate), encoding="utf-8")

    report = replay_gate_policy(
        load_policy_file(baseline_path),
        load_policy_file(candidate_path),
        (ledger,),
    )

    decision = report["ledgers"][0]["decisions"][0]
    assert report["status"] == "indeterminate"
    assert decision["candidate_verdict"] is None
    assert expected in decision["reason_codes"]


def test_policy_replay_does_not_invent_semantic_audit_outcomes(
    tmp_path: Path,
) -> None:
    workspace, baseline_path, state = _workspace(tmp_path)
    ledger = _blocked_ledger(workspace, state)
    candidate_path = _candidate(
        baseline_path,
        tmp_path / "semantic.json",
        session_audit={
            "mode": "enforce",
            "max_retries": 2,
            "timeout_seconds": 300,
            "max_budget_usd": 2.0,
            "extractor": "auto",
            "reviewer": "auto",
        },
    )

    report = replay_gate_policy(
        load_policy_file(baseline_path),
        load_policy_file(candidate_path),
        (ledger,),
    )

    assert report["status"] == "indeterminate"
    assert report["policy_delta"]["session_audit_changed"] is True
    assert "session_audit_not_replayable" in report["policy_delta"]["reason_codes"]


def test_policy_replay_cli_exit_and_unsafe_ledger_handling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workspace, baseline_path, state = _workspace(tmp_path)
    ledger = _blocked_ledger(workspace, state)
    advisory_path = _candidate(
        baseline_path,
        tmp_path / "advisory.json",
        mode="advisory",
    )

    assert main(
        [
            "policy",
            "replay",
            "--baseline",
            str(baseline_path),
            "--candidate",
            str(advisory_path),
            "--ledger",
            str(ledger),
            "--format",
            "json",
            "--fail-on-change",
        ]
    ) == EXIT_FINDINGS
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["changed_decision_count"] == 1

    monkeypatch.chdir(workspace)
    assert main(
        [
            "policy",
            "replay",
            "--baseline",
            str(baseline_path),
            "--candidate",
            str(advisory_path),
            "--state-dir",
            str(state),
            "--format",
            "json",
            "--fail-on-change",
        ]
    ) == EXIT_FINDINGS
    discovered = json.loads(capsys.readouterr().out)
    assert discovered["summary"]["ledger_count"] == 1

    linked = tmp_path / "linked-events.jsonl"
    linked.symlink_to(ledger)
    with pytest.raises(StateError, match="non-symlink"):
        load_evidence_ledger(linked)


def test_policy_replay_does_not_invent_missing_external_ci_evidence(
    tmp_path: Path,
) -> None:
    workspace, baseline_path, state = _workspace(tmp_path)
    key = b"c" * 32
    issuer = make_ci_trust_issuer(
        issuer_id="trusted-ci",
        kind="hmac-sha256",
        provider="generic",
        repository="marker/replay-demo",
        check_ids=("python-tests",),
        max_age_seconds=3600,
        key_id=hmac_key_id(key),
        signer_workflow=None,
        source_ref=None,
        require_protected_ref=False,
        deny_self_hosted_runners=False,
    )
    write_ci_trust(workspace, issuer)
    _git(workspace, "add", ".sessionsleuth/ci-trust.json")
    _git(workspace, "commit", "-m", "CI trust", "--quiet")

    start = _payload(workspace, "SessionStart")
    start["source"] = "startup"
    handle_hook(start, agent="claude-code", state_root=state)
    (workspace / "src" / "demo.py").write_text("VALUE = 3\n", encoding="utf-8")
    write = _payload(workspace, "PostToolUse")
    write.update(
        {
            "tool_name": "Write",
            "tool_input": {"file_path": str(workspace / "src" / "demo.py")},
            "tool_response": {"success": True},
        }
    )
    handle_hook(write, agent="claude-code", state_root=state)
    _git(workspace, "add", "src/demo.py")
    _git(workspace, "commit", "-m", "agent change", "--quiet")
    commit = _payload(workspace, "PostToolUse")
    commit.update(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -am 'agent change'"},
            "tool_response": {"success": True},
        }
    )
    handle_hook(commit, agent="claude-code", state_root=state)
    evidence = create_ci_evidence(
        workspace,
        checks=(("python-tests", "passed"),),
        provider="generic",
        repository="marker/replay-demo",
        key=key,
        environment={},
    )
    evidence_path = tmp_path / "ci-evidence.json"
    evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
    verify_and_store_ci_evidence(
        workspace,
        evidence_path,
        trust=load_ci_trust(workspace),
        issuer_id="trusted-ci",
        key=key,
        state_root=state,
    )
    stop = _payload(workspace, "Stop")
    stop["background_tasks"] = []
    assert handle_hook(stop, agent="claude-code", state_root=state) is None

    ledger = next(state.rglob("events.jsonl"))
    baseline = load_policy_file(baseline_path)
    report = replay_gate_policy(baseline, baseline, (ledger,))

    decision = report["ledgers"][0]["decisions"][0]
    assert decision["observed_verdict"] == "pass"
    assert decision["candidate_verdict"] is None
    assert "baseline_decision_not_reproducible" in decision["reason_codes"]


def test_policy_replay_enforces_work_bound_before_evaluation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, baseline_path, state = _workspace(tmp_path)
    ledger = _blocked_ledger(workspace, state)
    baseline = load_policy_file(baseline_path)
    monkeypatch.setattr("sessionsleuth.policy_replay.MAX_REPLAY_WORK_UNITS", 1)

    with pytest.raises(PolicyReplayError, match="bounded evaluation workload"):
        replay_gate_policy(baseline, baseline, (ledger,))


def test_explicit_policy_rejects_change_between_lstat_and_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _workspace_path, baseline_path, _state = _workspace(tmp_path)
    real_open = os.open
    changed = False

    def racing_open(path: str | bytes | Path, flags: int, mode: int = 0o777) -> int:
        nonlocal changed
        if not changed:
            baseline_path.write_text(
                baseline_path.read_text(encoding="utf-8") + " ",
                encoding="utf-8",
            )
            changed = True
        return real_open(path, flags, mode)

    monkeypatch.setattr("sessionsleuth.gate_policy.os.open", racing_open)
    with pytest.raises(PolicyError, match="changed while it was read"):
        load_policy_file(baseline_path)
