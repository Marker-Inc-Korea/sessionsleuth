import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.cli import main
from sessionsleuth.contracts import load_schema
from sessionsleuth.delegation import create_goal, delegation_inbox
from sessionsleuth.evidence_case import (
    EvidenceCaseError,
    build_evidence_case,
    evidence_case_review_summary,
    verify_evidence_case,
)
from sessionsleuth.gate_state import EvidenceLedger, workspace_snapshot


def test_case_builds_and_verifies_workspace_records_artifacts_and_hmac(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    artifact = workspace / "package.whl"
    artifact.write_bytes(b"release-wheel")
    state = tmp_path / "state"
    create_goal(
        workspace,
        objective="Ship the bounded release",
        criteria=("The release artifact is present",),
        state_root=state,
    )
    output = tmp_path / "case"
    key = b"case-test-key-material-32-bytes!!"

    case = build_evidence_case(
        workspace,
        output,
        state_root=state,
        artifacts=(("wheel", artifact),),
        hmac_key=key,
    )
    verification = verify_evidence_case(output, workspace=workspace, hmac_key=key)

    Draft202012Validator(load_schema("completion-evidence-case")).validate(case)
    Draft202012Validator(load_schema("completion-evidence-verification")).validate(
        verification
    )
    assert verification["verified"] is True
    assert verification["authenticated"] is True
    assert case["counts"] == {
        "records": 1,
        "artifacts": 1,
        "artifact_bytes": len(b"release-wheel"),
        "omitted_legacy_gate_receipts": 0,
    }
    assert case["records"][0]["kind"] == "goal"
    encoded = json.dumps(case)
    assert str(workspace) not in encoded

    summary = evidence_case_review_summary(output, workspace=workspace, hmac_key=key)
    assert summary["available"] is True
    assert summary["authenticated"] is True
    assert summary["artifacts"] == [
        {
            "role": "wheel",
            "sha256": case["artifacts"][0]["sha256"],
            "size_bytes": len(b"release-wheel"),
        }
    ]
    encoded_summary = json.dumps(summary)
    assert str(workspace) not in encoded_summary
    assert str(artifact) not in encoded_summary


def test_sealed_case_review_summary_requires_key(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    output = tmp_path / "case"
    build_evidence_case(workspace, output, hmac_key=b"case-secret")

    with pytest.raises(EvidenceCaseError, match="did not verify"):
        evidence_case_review_summary(output, workspace=workspace)


def test_case_review_summary_exposes_current_verified_check_scope(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "result.txt").write_text("ready", encoding="utf-8")
    state = tmp_path / "state"
    snapshot = workspace_snapshot(workspace, allow_filesystem=True)
    ledger = EvidenceLedger(
        workspace=workspace,
        session_id="release-session",
        agent="codex",
        root=state,
    )
    ledger.record_decision(
        candidate_block=False,
        cycle_sha256="a" * 64,
        max_retries=3,
        policy_sha256="b" * 64,
        reasons=(),
        missing_checks=(),
        snapshot=snapshot,
        evidence={
            "mutation_count": 1,
            "validation_count": 1,
            "successful_validation_count": 1,
            "successful_check_ids": ["python-tests"],
            "last_mutation_sequence": 1,
            "validation_evidence_sha256": ["c" * 64],
            "security_observation_codes": [],
            "state_binding": "ledger-only",
        },
        advisory=False,
        expected_head=None,
    )
    output = tmp_path / "case"
    build_evidence_case(workspace, output, state_root=state)

    summary = evidence_case_review_summary(output, workspace=workspace)

    assert summary["current_gate_receipts"] == [
        {
            "status": "pass",
            "successful_check_ids": ["python-tests"],
            "missing_check_ids": [],
            "reason_codes": [],
        }
    ]
    assert summary["stale_evidence_count"] == 0
    assert summary["reverification_required"] is False
    assert summary["actionable_stale_evidence_count"] == 0
    assert all(
        item["status"] == "pass" for item in summary["verification_checks"]
    )


def test_case_verification_detects_artifact_and_workspace_changes(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    source = workspace / "release.tar.gz"
    source.write_bytes(b"release")
    output = tmp_path / "case"
    case = build_evidence_case(
        workspace,
        output,
        state_root=tmp_path / "state",
        artifacts=(("sdist", source),),
    )
    copied = output / case["artifacts"][0]["stored_as"]
    copied.write_bytes(b"tampered")

    artifact_result = verify_evidence_case(output)
    assert artifact_result["verified"] is False
    assert next(
        check for check in artifact_result["checks"] if check["id"] == "artifacts"
    )["status"] == "fail"

    copied.write_bytes(b"release")
    (workspace / "later.txt").write_text("changed", encoding="utf-8")
    workspace_result = verify_evidence_case(output, workspace=workspace)
    assert workspace_result["verified"] is False
    assert workspace_result["workspace_bound"] is False


def test_case_verification_rejects_hmac_downgrade_and_extra_file(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "result.txt").write_text("ready", encoding="utf-8")
    output = tmp_path / "case"
    key = b"case-test-key-material-32-bytes!!"
    case = build_evidence_case(workspace, output, hmac_key=key)
    case["integrity"]["hmac_key_id"] = None
    case["integrity"]["hmac_sha256"] = None
    (output / "case.json").write_text(json.dumps(case), encoding="utf-8")

    downgrade = verify_evidence_case(output, hmac_key=key)
    assert downgrade["verified"] is False
    assert downgrade["seal_status"] == "failed"

    unsealed = tmp_path / "unsealed"
    build_evidence_case(workspace, unsealed)
    (unsealed / "unexpected.txt").write_text("not registered", encoding="utf-8")
    inventory = verify_evidence_case(unsealed)
    assert inventory["verified"] is False
    assert next(
        check
        for check in inventory["checks"]
        if check["id"] == "artifact_inventory"
    )["status"] == "fail"


def test_case_cli_build_and_verify(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "result.txt").write_text("ready", encoding="utf-8")
    output = tmp_path / "case"

    assert main(
        [
            "case",
            "build",
            "--workspace",
            str(workspace),
            "--state-dir",
            str(tmp_path / "state"),
            "--output",
            str(output),
        ]
    ) == 0
    capsys.readouterr()
    assert main(
        [
            "case",
            "verify",
            str(output),
            "--workspace",
            str(workspace),
        ]
    ) == 0
    assert "Status: VERIFIED" in capsys.readouterr().out


def test_review_rejects_stale_case_before_creating_goal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "result.txt"
    target.write_text("ready", encoding="utf-8")
    state = tmp_path / "state"
    output = tmp_path / "case"
    build_evidence_case(workspace, output, state_root=state)
    target.write_text("changed", encoding="utf-8")
    monkeypatch.chdir(workspace)

    assert main(
        [
            "review",
            "--goal",
            "Verify the result",
            "--evidence-case",
            str(output),
            "--state-dir",
            str(state),
            "--reviewer",
            "codex",
        ]
    ) == 2

    assert "evidence_case_verification_failed" in capsys.readouterr().err
    assert delegation_inbox(workspace, state_root=state)["counts"]["pending"] == 0
