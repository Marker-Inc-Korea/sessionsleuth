import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

import sessionsleuth.requirement_proof as requirement_proof_module
from sessionsleuth.contracts import load_schema
from sessionsleuth.mutation_monitor import MutationObservation
from sessionsleuth.requirement_proof import (
    RequirementProofError,
    build_proof_plan,
    build_proof_plan_from_audit,
    load_proof_plan,
    load_proof_receipt,
    validate_plan_source_audit,
    validate_proof_plan,
    verify_proof_plan,
    verify_proof_receipt,
)


def _requirement(*proofs: dict[str, object]) -> dict[str, object]:
    return {
        "id": "R1",
        "text": "Ship a reproducible verification path",
        "acceptance_criteria": ["README documents verification"],
        "proofs": list(proofs),
    }


def test_file_proofs_produce_workspace_bound_receipt(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("run sessionsleuth demo\n", encoding="utf-8")
    plan = build_proof_plan(
        [
            _requirement(
                {
                    "id": "P1",
                    "kind": "file_exists",
                    "path": "README.md",
                },
                {
                    "id": "P2",
                    "kind": "file_contains",
                    "path": "README.md",
                    "literal": "sessionsleuth demo",
                },
                {
                    "id": "P3",
                    "kind": "file_absent",
                    "path": "secrets.txt",
                },
            )
        ],
        workspace=tmp_path,
    )

    receipt = verify_proof_plan(plan, workspace=tmp_path)

    assert receipt["verdict"] == "pass"
    assert receipt["workspace"]["stable"] is True
    assert set(receipt["workspace"]) == {"stable", "snapshot", "mutation_monitor"}
    assert receipt["policy"]["trusted_checks_executed"] is False
    Draft202012Validator(load_schema("requirement-proof-plan")).validate(plan)
    Draft202012Validator(load_schema("requirement-proof-receipt")).validate(receipt)


def test_missing_and_unproven_requirements_fail_closed(tmp_path: Path) -> None:
    plan = build_proof_plan(
        [
            _requirement(
                {"id": "P1", "kind": "file_exists", "path": "missing.txt"}
            ),
            {
                "id": "R2",
                "text": "Obtain release approval",
                "acceptance_criteria": [],
                "proofs": [],
            },
        ],
        workspace=tmp_path,
    )

    receipt = verify_proof_plan(plan, workspace=tmp_path)

    assert receipt["verdict"] == "fail"
    assert receipt["summary"] == {
        "pass": 0,
        "fail": 1,
        "indeterminate": 1,
        "total": 2,
    }


def test_plan_rejects_workspace_escape_and_symlink_target(tmp_path: Path) -> None:
    with pytest.raises(RequirementProofError, match="workspace-relative"):
        build_proof_plan(
            [_requirement({"id": "P1", "kind": "file_exists", "path": "../outside"})],
            workspace=tmp_path,
        )

    outside = tmp_path.parent / "outside-proof.txt"
    outside.write_text("secret", encoding="utf-8")
    (tmp_path / "linked.txt").symlink_to(outside)
    plan = build_proof_plan(
        [_requirement({"id": "P1", "kind": "file_exists", "path": "linked.txt"})],
        workspace=tmp_path,
    )
    receipt = verify_proof_plan(plan, workspace=tmp_path)
    assert receipt["verdict"] == "indeterminate"
    assert receipt["requirements"]["R1"]["proofs"]["P1"]["reason_code"] == (
        "unsafe_path_symlink"
    )


def test_policy_check_is_resolved_by_id_and_requires_explicit_execution(
    tmp_path: Path,
) -> None:
    policy_dir = tmp_path / ".sessionsleuth"
    policy_dir.mkdir()
    (policy_dir / "policy.json").write_text(
        json.dumps(
            {
                "schema": "sessionsleuth.gate-policy.v1",
                "mode": "advisory",
                "max_retries": 3,
                "allow_unverified_paths": [],
                "checks": [
                    {
                        "id": "smoke",
                        "command": "python3 -c 'print(42)'",
                        "paths": ["**/*.py"],
                        "required": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    plan = build_proof_plan(
        [_requirement({"id": "P1", "kind": "policy_check", "check_id": "smoke"})],
        workspace=tmp_path,
    )

    disabled = verify_proof_plan(plan, workspace=tmp_path)
    executed = verify_proof_plan(
        plan,
        workspace=tmp_path,
        run_trusted_policy_checks=True,
    )

    assert disabled["verdict"] == "indeterminate"
    assert executed["verdict"] == "pass"
    proof = executed["requirements"]["R1"]["proofs"]["P1"]
    assert proof["target"] == "smoke"
    assert "command" not in proof
    assert proof["evidence"]["returncode"] == 0


def test_plan_is_bound_to_workspace_and_symlink_plan_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "source"
    other = tmp_path / "other"
    source.mkdir()
    other.mkdir()
    plan = build_proof_plan([_requirement()], workspace=source)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")

    with pytest.raises(RequirementProofError, match="another workspace"):
        load_proof_plan(path, workspace=other)

    linked = tmp_path / "linked-plan.json"
    linked.symlink_to(path)
    with pytest.raises(RequirementProofError, match="read safely"):
        load_proof_plan(linked, workspace=source)


def test_build_plan_filters_superseded_and_attaches_safe_specs(tmp_path: Path) -> None:
    audit = {
        "audit_id": "audit-1",
        "audit_sha256": "a" * 64,
        "ledger": {
            "requirements": [
                {
                    "id": "R1",
                    "status": "active",
                    "text": "Document verification",
                    "acceptance_criteria": ["README exists"],
                },
                {
                    "id": "R2",
                    "status": "superseded",
                    "text": "Use the old command",
                    "acceptance_criteria": [],
                },
            ]
        },
    }

    plan = build_proof_plan_from_audit(
        audit,
        workspace=tmp_path,
        proof_specs=["R1=file_exists:README.md"],
    )

    assert list(plan["requirements"]) == ["R1"]
    assert plan["requirements"]["R1"]["proofs"]["P1"]["kind"] == "file_exists"

    with pytest.raises(RequirementProofError, match="require their integrity-checked"):
        verify_proof_plan(plan, workspace=tmp_path)

    receipt = verify_proof_plan(plan, workspace=tmp_path, source_audit=audit)
    assert receipt["verdict"] == "fail"


def test_audit_plan_cannot_omit_or_rewrite_active_requirement(tmp_path: Path) -> None:
    audit = {
        "audit_id": "audit-2",
        "audit_sha256": "b" * 64,
        "ledger": {
            "requirements": [
                {
                    "id": "R1",
                    "status": "active",
                    "text": "Keep the security regression test",
                    "acceptance_criteria": ["test exists"],
                }
            ]
        },
    }
    plan = build_proof_plan_from_audit(audit, workspace=tmp_path)
    plan["requirements"]["R1"]["text"] = "Only update documentation"

    with pytest.raises(RequirementProofError, match="changed or omitted"):
        validate_plan_source_audit(plan, audit)


def test_non_normalized_proof_path_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(RequirementProofError, match="normalized"):
        build_proof_plan(
            [_requirement({"id": "P1", "kind": "file_exists", "path": "docs//runbook.md"})],
            workspace=tmp_path,
        )


def test_parent_replacement_race_cannot_redirect_file_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    docs = workspace / "docs"
    outside = tmp_path / "outside"
    docs.mkdir(parents=True)
    outside.mkdir()
    (docs / "target.txt").write_text("inside", encoding="utf-8")
    (outside / "target.txt").write_text("outside", encoding="utf-8")
    original_open = requirement_proof_module.os.open
    replaced = False

    def racing_open(
        path: object,
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        nonlocal replaced
        if path == "target.txt" and dir_fd is not None and not replaced:
            replaced = True
            docs.rename(workspace / "docs-original")
            docs.symlink_to(outside, target_is_directory=True)
        return original_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(requirement_proof_module.os, "open", racing_open)
    result = requirement_proof_module._file_proof(
        workspace,
        {
            "id": "P1",
            "kind": "file_contains",
            "path": "docs/target.txt",
            "literal": "inside",
        },
    )

    assert replaced is True
    assert result["verdict"] == "pass"
    assert result["evidence"]["content_sha256"] != hashlib.sha256(b"outside").hexdigest()


def test_unavailable_mutation_monitor_forces_indeterminate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "README.md").write_text("proof", encoding="utf-8")
    plan = build_proof_plan(
        [_requirement({"id": "P1", "kind": "file_exists", "path": "README.md"})],
        workspace=tmp_path,
    )

    class UnavailableMonitor:
        def __init__(self, _workspace: Path) -> None:
            pass

        def __enter__(self) -> "UnavailableMonitor":
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def observation(self) -> MutationObservation:
            return MutationObservation(False, False, 0, "synthetic-unavailable")

    monkeypatch.setattr(
        requirement_proof_module,
        "WorkspaceMutationMonitor",
        UnavailableMonitor,
    )
    receipt = verify_proof_plan(plan, workspace=tmp_path)

    assert receipt["verdict"] == "indeterminate"
    assert receipt["workspace"]["stable"] is False
    assert receipt["requirements"]["R1"]["proofs"]["P1"]["reason_code"] == (
        "mutation_monitor_unavailable_during_proof"
    )


def test_plan_schema_and_runtime_share_path_and_proof_bounds(tmp_path: Path) -> None:
    schema = load_schema("requirement-proof-plan")
    plan = build_proof_plan([_requirement()], workspace=tmp_path)
    plan["requirements"]["R1"]["proofs"]["P1"] = {
        "kind": "file_exists",
        "path": "../outside",
    }

    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(plan)
    with pytest.raises(RequirementProofError, match="workspace-relative"):
        validate_proof_plan(plan, workspace=tmp_path)

    plan["requirements"]["R1"]["proofs"] = {
        f"P{index}": {"kind": "file_exists", "path": f"file-{index}.txt"}
        for index in range(1, 130)
    }
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(plan)
    with pytest.raises(RequirementProofError, match="bounded object"):
        validate_proof_plan(plan, workspace=tmp_path)


def test_receipt_verifier_checks_digest_plan_and_current_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "README.md").write_text("proof", encoding="utf-8")
    plan = build_proof_plan(
        [_requirement({"id": "P1", "kind": "file_exists", "path": "README.md"})],
        workspace=workspace,
    )
    receipt = verify_proof_plan(plan, workspace=workspace)

    verified = verify_proof_receipt(receipt, plan=plan, workspace=workspace)
    Draft202012Validator(load_schema("requirement-proof-verification")).validate(
        verified
    )
    assert verified["verified"] is True
    assert verified["receipt_digest_verified"] is True
    assert verified["plan_binding_verified"] is True
    assert verified["workspace_binding_verified"] is True

    (workspace / "README.md").write_text("changed", encoding="utf-8")
    stale = verify_proof_receipt(receipt, plan=plan, workspace=workspace)
    assert stale["verified"] is False
    assert "workspace_binding_stale_or_mismatched" in stale["issues"]

    tampered = json.loads(json.dumps(receipt))
    tampered["summary"]["pass"] = 0
    invalid = verify_proof_receipt(tampered)
    assert invalid["verified"] is False
    assert "receipt_digest_mismatch" in invalid["issues"]
    assert "receipt_summary_mismatch" in invalid["issues"]


def test_receipt_loader_rejects_duplicate_json_ids(tmp_path: Path) -> None:
    receipt = tmp_path / "receipt.json"
    receipt.write_text(
        '{"schema":"sessionsleuth.requirement-proof-receipt.v1",'
        '"requirements":{"R1":{},"R1":{}}}',
        encoding="utf-8",
    )

    with pytest.raises(RequirementProofError, match="read safely"):
        load_proof_receipt(receipt)


def test_receipt_schema_uses_structurally_unique_id_keys(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("proof", encoding="utf-8")
    plan = build_proof_plan(
        [_requirement({"id": "P1", "kind": "file_exists", "path": "README.md"})],
        workspace=tmp_path,
    )
    receipt = verify_proof_plan(plan, workspace=tmp_path)

    Draft202012Validator(load_schema("requirement-proof-receipt")).validate(receipt)
    assert list(receipt["requirements"]) == ["R1"]
    assert list(receipt["requirements"]["R1"]["proofs"]) == ["P1"]


def test_receipt_verifier_rejects_recomputed_malformed_contracts(
    tmp_path: Path,
) -> None:
    (tmp_path / "README.md").write_text("proof", encoding="utf-8")
    plan = build_proof_plan(
        [_requirement({"id": "P1", "kind": "file_exists", "path": "README.md"})],
        workspace=tmp_path,
    )
    receipt = verify_proof_plan(plan, workspace=tmp_path)
    schema = Draft202012Validator(load_schema("requirement-proof-receipt"))

    nested_evidence = json.loads(json.dumps(receipt))
    nested_evidence["requirements"]["R1"]["proofs"]["P1"]["evidence"] = {
        "nested": {"not": "a scalar"}
    }
    nested_evidence["receipt_sha256"] = requirement_proof_module._receipt_sha256(
        nested_evidence
    )
    with pytest.raises(ValidationError):
        schema.validate(nested_evidence)
    nested_result = verify_proof_receipt(nested_evidence)
    assert nested_result["receipt_digest_verified"] is True
    assert nested_result["verified"] is False
    assert "invalid_receipt_evidence" in nested_result["issues"]

    malformed_time = json.loads(json.dumps(receipt))
    malformed_time["created_at"] = "2026-08-13T12:30Z"
    malformed_time["receipt_sha256"] = requirement_proof_module._receipt_sha256(
        malformed_time
    )
    with pytest.raises(ValidationError):
        schema.validate(malformed_time)
    malformed_result = verify_proof_receipt(malformed_time)
    assert malformed_result["receipt_digest_verified"] is True
    assert "invalid_created_at" in malformed_result["issues"]

    contradictory_monitor = json.loads(json.dumps(receipt))
    contradictory_monitor["workspace"]["mutation_monitor"]["available"] = False
    contradictory_monitor["receipt_sha256"] = (
        requirement_proof_module._receipt_sha256(contradictory_monitor)
    )
    with pytest.raises(ValidationError):
        schema.validate(contradictory_monitor)
    monitor_result = verify_proof_receipt(contradictory_monitor)
    assert monitor_result["receipt_digest_verified"] is True
    assert "contradictory_stable_workspace" in monitor_result["issues"]

    contradictory_snapshot = json.loads(json.dumps(receipt))
    snapshot = contradictory_snapshot["workspace"].pop("snapshot")
    contradictory_snapshot["workspace"]["before"] = snapshot
    contradictory_snapshot["workspace"]["after"] = {
        **snapshot,
        "sha256": "f" * 64,
    }
    contradictory_snapshot["receipt_sha256"] = (
        requirement_proof_module._receipt_sha256(contradictory_snapshot)
    )
    with pytest.raises(ValidationError):
        schema.validate(contradictory_snapshot)
    snapshot_result = verify_proof_receipt(contradictory_snapshot)
    assert snapshot_result["receipt_digest_verified"] is True
    assert "invalid_receipt_workspace" in snapshot_result["issues"]


def test_unknown_fields_are_rejected() -> None:
    with pytest.raises(RequirementProofError, match="complete v1 field set"):
        validate_proof_plan({"schema": "sessionsleuth.requirement-proof-plan.v1"})
