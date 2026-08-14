"""Verify external Agent Permission Profiler regression evidence."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .gate_state import read_bounded_json, resolve_workspace, workspace_locator_sha256

PERMISSION_EVIDENCE_SCHEMA = "sessionsleuth.permission-evidence.v1"
MAX_PERMISSION_ARTIFACT_BYTES = 16 * 1024 * 1024
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_RECEIPT_DOMAIN = b"sessionsleuth-permission-evidence-v1\0"
_ARTIFACT_KEYS = {
    "agentperm.regression-case.v1": {
        "schema",
        "policy_sha256",
        "baseline_simulation_sha256",
        "workspace_binding_sha256",
        "expectation",
        "content_minimized",
    },
    "agentperm.policy.v1": {
        "schema",
        "status",
        "observed_lower_bound",
        "proposal_mode",
        "workspace",
        "source_session_sha256",
        "grants",
        "generalizations",
        "review_requirements",
        "limitations",
    },
    "agentperm.simulation.v1": {
        "schema",
        "policy_sha256",
        "observations_sha256",
        "workspace_binding_match",
        "verdict",
        "summary",
        "allowed",
        "blocked",
        "indeterminate",
        "unused_grants",
        "findings",
    },
}


class PermissionEvidenceError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _canonical(value: object) -> bytes:
    # Match Agent Permission Profiler's public canonical digest contract.
    return json.dumps(
        value,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _receipt_sha256(value: Mapping[str, Any]) -> str:
    body = dict(value)
    body.pop("receipt_sha256", None)
    return hashlib.sha256(_RECEIPT_DOMAIN + _canonical(body)).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _load(path: str | Path, schema: str) -> dict[str, Any]:
    try:
        value = read_bounded_json(path, maximum=MAX_PERMISSION_ARTIFACT_BYTES)
    except ValueError as exc:
        raise PermissionEvidenceError(
            getattr(exc, "code", "invalid_permission_evidence"),
            "permission evidence input is invalid",
        ) from exc
    if (
        not isinstance(value, Mapping)
        or value.get("schema") != schema
        or set(value) != _ARTIFACT_KEYS[schema]
    ):
        raise PermissionEvidenceError(
            "unsupported_permission_evidence", f"expected {schema}"
        )
    return {str(key): item for key, item in value.items()}


def _digest(value: object, name: str) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise PermissionEvidenceError(
            "invalid_permission_evidence", f"{name} digest is invalid"
        )
    return value


def _integer(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise PermissionEvidenceError(
            "invalid_permission_evidence", f"{name} is invalid"
        )
    return value


def _number_or_none(value: object, name: str) -> float | None:
    if value is None:
        return None
    if (
        not isinstance(value, int | float)
        or isinstance(value, bool)
        or not 0 <= value <= 1
    ):
        raise PermissionEvidenceError(
            "invalid_permission_evidence", f"{name} is invalid"
        )
    return float(value)


def verify_permission_regression(
    case_path: str | Path,
    policy_path: str | Path,
    simulation_path: str | Path,
    *,
    workspace: str | Path,
) -> dict[str, Any]:
    """Verify an external regression case and current replay."""

    case = _load(case_path, "agentperm.regression-case.v1")
    policy = _load(policy_path, "agentperm.policy.v1")
    simulation = _load(simulation_path, "agentperm.simulation.v1")
    root = resolve_workspace(workspace)
    explicit = Path(workspace).expanduser().resolve(strict=True)
    if not explicit.is_dir():
        raise PermissionEvidenceError(
            "invalid_workspace", "permission evidence workspace must be a directory"
        )
    app_workspace_sha256 = hashlib.sha256(str(explicit).encode("utf-8")).hexdigest()

    policy_workspace = policy.get("workspace")
    expectation = case.get("expectation")
    summary = simulation.get("summary")
    if not isinstance(policy_workspace, Mapping):
        raise PermissionEvidenceError(
            "invalid_permission_evidence", "policy workspace binding is invalid"
        )
    if set(policy_workspace) != {"binding_sha256", "label"}:
        raise PermissionEvidenceError(
            "invalid_permission_evidence", "policy workspace fields are invalid"
        )
    if not isinstance(expectation, Mapping) or not isinstance(summary, Mapping):
        raise PermissionEvidenceError(
            "invalid_permission_evidence", "regression metrics are invalid"
        )
    if set(expectation) != {
        "maximum_blocked_occurrences",
        "maximum_indeterminate_occurrences",
        "minimum_deterministic_coverage",
    } or set(summary) != {
        "allowed_capabilities",
        "allowed_occurrences",
        "blocked_capabilities",
        "blocked_occurrences",
        "deterministic_coverage",
        "indeterminate_occurrences",
        "unused_grants",
    }:
        raise PermissionEvidenceError(
            "invalid_permission_evidence", "regression metric fields are invalid"
        )

    policy_sha256 = _sha256(policy)
    simulation_sha256 = _sha256(simulation)
    case_sha256 = _sha256(case)
    expected_policy = _digest(case.get("policy_sha256"), "case policy")
    _digest(case.get("baseline_simulation_sha256"), "baseline simulation")
    simulation_policy = _digest(simulation.get("policy_sha256"), "simulation policy")
    _digest(simulation.get("observations_sha256"), "simulation observations")
    expected_workspace = _digest(case.get("workspace_binding_sha256"), "case workspace")
    policy_workspace_sha256 = _digest(
        policy_workspace.get("binding_sha256"), "policy workspace"
    )
    blocked = _integer(summary.get("blocked_occurrences"), "blocked occurrences")
    unknown = _integer(
        summary.get("indeterminate_occurrences"), "indeterminate occurrences"
    )
    maximum_blocked = _integer(
        expectation.get("maximum_blocked_occurrences"),
        "maximum blocked occurrences",
    )
    maximum_unknown = _integer(
        expectation.get("maximum_indeterminate_occurrences"),
        "maximum indeterminate occurrences",
    )
    coverage = _number_or_none(
        summary.get("deterministic_coverage"), "deterministic coverage"
    )
    minimum_coverage = _number_or_none(
        expectation.get("minimum_deterministic_coverage"),
        "minimum deterministic coverage",
    )

    checks = [
        _check("content_minimized_declaration", case.get("content_minimized") is True),
        _check(
            "observed_lower_bound",
            policy.get("observed_lower_bound") is True
            and policy.get("status") == "proposal",
        ),
        _check(
            "policy_digest",
            hmac.compare_digest(policy_sha256, expected_policy)
            and hmac.compare_digest(policy_sha256, simulation_policy),
        ),
        _check(
            "workspace_binding",
            hmac.compare_digest(expected_workspace, policy_workspace_sha256)
            and hmac.compare_digest(expected_workspace, app_workspace_sha256)
            and simulation.get("workspace_binding_match") is True,
        ),
        _check("blocked_regression", blocked <= maximum_blocked),
        _check("indeterminate_regression", unknown <= maximum_unknown),
        _check(
            "coverage_regression",
            minimum_coverage is None
            or (coverage is not None and coverage >= minimum_coverage),
        ),
    ]
    status = (
        "verified" if all(item["status"] == "passed" for item in checks) else "failed"
    )
    receipt: dict[str, Any] = {
        "schema": PERMISSION_EVIDENCE_SCHEMA,
        "verified_at": _utc_now(),
        "status": status,
        "evidence_type": "agent-permission-profiler-regression",
        "authorization_ready": False,
        "workspace_locator_sha256": workspace_locator_sha256(root),
        "inputs": {
            "case_sha256": case_sha256,
            "policy_sha256": policy_sha256,
            "simulation_sha256": simulation_sha256,
        },
        "measurements": {
            "blocked_occurrences": blocked,
            "indeterminate_occurrences": unknown,
            "deterministic_coverage": coverage,
        },
        "checks": checks,
    }
    receipt["receipt_sha256"] = _receipt_sha256(receipt)
    return receipt


def verify_permission_receipt(value: Mapping[str, Any]) -> bool:
    digest = value.get("receipt_sha256")
    if not isinstance(digest, str) or _SHA256_RE.fullmatch(digest) is None:
        return False
    return hmac.compare_digest(digest, _receipt_sha256(value))


def _check(check_id: str, passed: bool) -> dict[str, str]:
    return {"id": check_id, "status": "passed" if passed else "failed"}


def render_permission_evidence_text(value: Mapping[str, Any]) -> str:
    measurements = value.get("measurements")
    if not isinstance(measurements, Mapping):
        measurements = {}
    return (
        f"Permission evidence: {str(value.get('status')).upper()}\n"
        f"Coverage: {measurements.get('deterministic_coverage')}\n"
        f"Blocked occurrences: {measurements.get('blocked_occurrences')}\n"
        f"Indeterminate occurrences: {measurements.get('indeterminate_occurrences')}\n"
        "Authorization ready: false\n"
        f"Receipt SHA-256: {value.get('receipt_sha256')}\n"
    )
