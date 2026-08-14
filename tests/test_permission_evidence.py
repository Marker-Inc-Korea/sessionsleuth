import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sessionsleuth.cli import main
from sessionsleuth.contracts import load_schema
from sessionsleuth.permission_evidence import (
    PermissionEvidenceError,
    verify_permission_receipt,
    verify_permission_regression,
)


def _canonical_sha256(value: object) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _artifacts(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    binding = hashlib.sha256(str(workspace.resolve()).encode()).hexdigest()
    policy = {
        "schema": "agentperm.policy.v1",
        "status": "proposal",
        "observed_lower_bound": True,
        "proposal_mode": {"filesystem": "exact"},
        "workspace": {"binding_sha256": binding, "label": "workspace"},
        "source_session_sha256": ["1" * 64],
        "grants": [],
        "generalizations": [],
        "review_requirements": ["review"],
        "limitations": ["observed lower bound"],
    }
    policy_sha256 = _canonical_sha256(policy)
    simulation = {
        "schema": "agentperm.simulation.v1",
        "policy_sha256": policy_sha256,
        "observations_sha256": "2" * 64,
        "workspace_binding_match": True,
        "verdict": "compatible",
        "summary": {
            "allowed_capabilities": 0,
            "allowed_occurrences": 0,
            "blocked_capabilities": 0,
            "blocked_occurrences": 0,
            "indeterminate_occurrences": 0,
            "deterministic_coverage": 1.0,
            "unused_grants": 0,
        },
        "allowed": [],
        "blocked": [],
        "indeterminate": [],
        "unused_grants": [],
        "findings": [],
    }
    case = {
        "schema": "agentperm.regression-case.v1",
        "policy_sha256": policy_sha256,
        "baseline_simulation_sha256": _canonical_sha256(simulation),
        "workspace_binding_sha256": binding,
        "expectation": {
            "maximum_blocked_occurrences": 0,
            "maximum_indeterminate_occurrences": 0,
            "minimum_deterministic_coverage": 1.0,
        },
        "content_minimized": True,
    }
    paths = []
    for name, value in (
        ("case.json", case),
        ("policy.json", policy),
        ("simulation.json", simulation),
    ):
        path = tmp_path / name
        path.write_text(json.dumps(value), encoding="utf-8")
        paths.append(path)
    return workspace, paths[0], paths[1], paths[2]


def test_verifies_external_regression_without_authorizing_policy(
    tmp_path: Path,
) -> None:
    workspace, case, policy, simulation = _artifacts(tmp_path)

    receipt = verify_permission_regression(
        case, policy, simulation, workspace=workspace
    )

    assert receipt["status"] == "verified"
    assert receipt["authorization_ready"] is False
    assert {
        "id": "content_minimized_declaration",
        "status": "passed",
    } in receipt["checks"]
    assert verify_permission_receipt(receipt)
    Draft202012Validator(load_schema("permission-evidence")).validate(receipt)


def test_regression_failure_produces_integrity_valid_failed_receipt(
    tmp_path: Path,
) -> None:
    workspace, case, policy, simulation = _artifacts(tmp_path)
    value = json.loads(simulation.read_text(encoding="utf-8"))
    changed = deepcopy(value)
    changed["summary"]["blocked_occurrences"] = 1
    simulation.write_text(json.dumps(changed), encoding="utf-8")

    receipt = verify_permission_regression(
        case, policy, simulation, workspace=workspace
    )

    assert receipt["status"] == "failed"
    assert verify_permission_receipt(receipt)
    assert any(
        item == {"id": "blocked_regression", "status": "failed"}
        for item in receipt["checks"]
    )


def test_cli_writes_receipt_and_returns_integrity_status(tmp_path: Path) -> None:
    workspace, case, policy, simulation = _artifacts(tmp_path)
    output = tmp_path / "permission-receipt.json"

    result = main(
        [
            "permission-evidence",
            "verify",
            "--case",
            str(case),
            "--policy",
            str(policy),
            "--simulation",
            str(simulation),
            "--workspace",
            str(workspace),
            "--output",
            str(output),
        ]
    )

    assert result == 0
    assert json.loads(output.read_text(encoding="utf-8"))["status"] == "verified"


def test_rejects_schema_confusion_fields(tmp_path: Path) -> None:
    workspace, case, policy, simulation = _artifacts(tmp_path)
    value = json.loads(policy.read_text(encoding="utf-8"))
    value["authorization_ready"] = True
    policy.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(PermissionEvidenceError, match="expected agentperm.policy"):
        verify_permission_regression(case, policy, simulation, workspace=workspace)
