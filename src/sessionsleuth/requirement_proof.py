"""Deterministic, workspace-bound proof checks for recovered requirements."""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import math
import os
import re
import shlex
import stat
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from .gate_policy import GatePolicy, load_policy
from .gate_state import (
    read_bounded_json,
    resolve_workspace,
    workspace_locator_sha256,
    workspace_snapshot,
)
from .mutation_monitor import WorkspaceMutationMonitor
from .process import BoundedProcessError, run_bounded

PROOF_PLAN_SCHEMA = "sessionsleuth.requirement-proof-plan.v1"
PROOF_RECEIPT_SCHEMA = "sessionsleuth.requirement-proof-receipt.v1"
MAX_PLAN_BYTES = 2 * 1024 * 1024
MAX_RECEIPT_BYTES = 4 * 1024 * 1024
MAX_PROOF_FILE_BYTES = 2 * 1024 * 1024
MAX_REQUIREMENTS = 32
MAX_PROOFS = 128
MAX_PROCESS_OUTPUT_BYTES = 1024 * 1024
_REQUIREMENT_ID_RE = re.compile(r"R[1-9][0-9]?")
_PROOF_ID_RE = re.compile(r"P[1-9][0-9]{0,2}")
_CHECK_ID_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_UTC_TIMESTAMP_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z"
)
ProofVerdict = Literal["pass", "fail", "indeterminate"]


class RequirementProofError(ValueError):
    """A proof plan or its bounded execution is invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _digest(domain: bytes, value: Mapping[str, Any]) -> str:
    return hashlib.sha256(domain + _canonical(value)).hexdigest()


def proof_plan_sha256(plan: Mapping[str, Any]) -> str:
    return _digest(b"sessionsleuth-requirement-proof-plan-v1\0", plan)


def _receipt_sha256(receipt: Mapping[str, Any]) -> str:
    body = dict(receipt)
    body.pop("receipt_sha256", None)
    return _digest(b"sessionsleuth-requirement-proof-receipt-v1\0", body)


def _bounded_text(value: Any, name: str, *, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
        or "\x00" in value
    ):
        raise RequirementProofError("invalid_proof_plan", f"{name} is invalid")
    return value.strip()


def _relative_path(value: Any) -> str:
    text = _bounded_text(value, "proof path", maximum=512)
    if "\\" in text:
        raise RequirementProofError(
            "unsafe_proof_path", "proof paths must use portable forward slashes"
        )
    path = PurePosixPath(text)
    if path.is_absolute() or text in {".", ".."} or any(
        part in {"", ".", ".."} for part in path.parts
    ) or path.as_posix() != text:
        raise RequirementProofError(
            "unsafe_proof_path", "proof paths must be normalized workspace-relative paths"
        )
    return path.as_posix()


def _validate_proof(value: Any, *, proof_id: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise RequirementProofError("invalid_proof_plan", "one proof is not an object")
    kind = value.get("kind")
    if not isinstance(proof_id, str) or not _PROOF_ID_RE.fullmatch(proof_id):
        raise RequirementProofError("invalid_proof_plan", "proof ID must match P1..P999")
    if kind in {"file_exists", "file_absent"}:
        if set(value) != {"kind", "path"}:
            raise RequirementProofError(
                "invalid_proof_plan", f"{kind} proof has unsupported fields"
            )
        return {"kind": kind, "path": _relative_path(value.get("path"))}
    if kind == "file_contains":
        if set(value) != {"kind", "path", "literal"}:
            raise RequirementProofError(
                "invalid_proof_plan", "file_contains proof has unsupported fields"
            )
        return {
            "kind": kind,
            "path": _relative_path(value.get("path")),
            "literal": _bounded_text(value.get("literal"), "proof literal", maximum=4096),
        }
    if kind == "policy_check":
        if set(value) != {"kind", "check_id"}:
            raise RequirementProofError(
                "invalid_proof_plan", "policy_check proof has unsupported fields"
            )
        check_id = value.get("check_id")
        if not isinstance(check_id, str) or not _CHECK_ID_RE.fullmatch(check_id):
            raise RequirementProofError("invalid_proof_plan", "policy check ID is invalid")
        return {"kind": kind, "check_id": check_id}
    raise RequirementProofError("invalid_proof_plan", f"unsupported proof kind: {kind}")


def validate_proof_plan(
    value: Any,
    *,
    workspace: str | Path | None = None,
) -> dict[str, Any]:
    """Validate and normalize a v1 proof plan without executing it."""

    if not isinstance(value, Mapping) or set(value) != {
        "schema",
        "source_audit",
        "workspace_locator_sha256",
        "requirements",
    }:
        raise RequirementProofError(
            "invalid_proof_plan", "proof plan must contain the complete v1 field set"
        )
    if value.get("schema") != PROOF_PLAN_SCHEMA:
        raise RequirementProofError("unsupported_proof_plan", "proof plan schema is unsupported")
    locator = value.get("workspace_locator_sha256")
    if not isinstance(locator, str) or not _SHA256_RE.fullmatch(locator):
        raise RequirementProofError("invalid_proof_plan", "workspace locator digest is invalid")
    if workspace is not None and locator != workspace_locator_sha256(resolve_workspace(workspace)):
        raise RequirementProofError(
            "proof_workspace_mismatch", "proof plan is bound to another workspace"
        )
    source = value.get("source_audit")
    source_document: dict[str, str] | None = None
    if source is not None:
        if not isinstance(source, Mapping) or set(source) != {"audit_id", "audit_sha256"}:
            raise RequirementProofError("invalid_proof_plan", "source audit reference is invalid")
        audit_id = _bounded_text(source.get("audit_id"), "audit ID", maximum=128)
        audit_sha256 = source.get("audit_sha256")
        if not isinstance(audit_sha256, str) or not _SHA256_RE.fullmatch(audit_sha256):
            raise RequirementProofError("invalid_proof_plan", "source audit digest is invalid")
        source_document = {"audit_id": audit_id, "audit_sha256": audit_sha256}
    raw_requirements = value.get("requirements")
    if (
        not isinstance(raw_requirements, Mapping)
        or not raw_requirements
        or len(raw_requirements) > MAX_REQUIREMENTS
    ):
        raise RequirementProofError(
            "invalid_proof_plan", "proof plan needs 1 to 32 active requirements"
        )
    requirements: dict[str, dict[str, Any]] = {}
    for requirement_id, item in raw_requirements.items():
        if not isinstance(item, Mapping) or set(item) != {
            "text",
            "acceptance_criteria",
            "proofs",
        }:
            raise RequirementProofError(
                "invalid_proof_plan", "one requirement has unsupported fields"
            )
        if not isinstance(requirement_id, str) or not _REQUIREMENT_ID_RE.fullmatch(
            requirement_id
        ):
            raise RequirementProofError(
                "invalid_proof_plan", "requirement IDs must match R1..R99"
            )
        criteria = item.get("acceptance_criteria")
        if not isinstance(criteria, list) or len(criteria) > 8:
            raise RequirementProofError(
                "invalid_proof_plan", "acceptance criteria must be a bounded array"
            )
        normalized_criteria = [
            _bounded_text(criterion, "acceptance criterion", maximum=1000)
            for criterion in criteria
        ]
        raw_proofs = item.get("proofs")
        if not isinstance(raw_proofs, Mapping) or len(raw_proofs) > MAX_PROOFS:
            raise RequirementProofError(
                "invalid_proof_plan", "requirement proofs must be a bounded object"
            )
        normalized_proofs = {
            proof_id: _validate_proof(proof, proof_id=proof_id)
            for proof_id, proof in raw_proofs.items()
        }
        requirements[requirement_id] = {
                "text": _bounded_text(item.get("text"), "requirement text", maximum=4000),
                "acceptance_criteria": normalized_criteria,
                "proofs": normalized_proofs,
        }
    return {
        "schema": PROOF_PLAN_SCHEMA,
        "source_audit": source_document,
        "workspace_locator_sha256": locator,
        "requirements": requirements,
    }


def load_proof_plan(path: str | Path, *, workspace: str | Path) -> dict[str, Any]:
    try:
        value = read_bounded_json(path, maximum=MAX_PLAN_BYTES)
    except ValueError as exc:
        raise RequirementProofError(
            getattr(exc, "code", "invalid_proof_plan"),
            "proof plan could not be read safely",
        ) from exc
    return validate_proof_plan(value, workspace=workspace)


def load_proof_receipt(path: str | Path) -> dict[str, Any]:
    """Load one bounded strict-JSON proof receipt without trusting its digest."""

    try:
        return read_bounded_json(path, maximum=MAX_RECEIPT_BYTES)
    except ValueError as exc:
        raise RequirementProofError(
            getattr(exc, "code", "invalid_proof_receipt"),
            "proof receipt could not be read safely",
        ) from exc


def _proof_spec(value: str, *, proof_id: str) -> tuple[str, dict[str, Any]]:
    if "=" not in value:
        raise RequirementProofError(
            "invalid_proof_spec", "proof must use REQUIREMENT=KIND:TARGET"
        )
    requirement_id, raw = value.split("=", 1)
    if not _REQUIREMENT_ID_RE.fullmatch(requirement_id):
        raise RequirementProofError("invalid_proof_spec", "proof requirement ID is invalid")
    if ":" not in raw:
        raise RequirementProofError(
            "invalid_proof_spec", "proof must include a kind and target"
        )
    kind, target = raw.split(":", 1)
    if kind in {"file_exists", "file_absent"}:
        proof = {"kind": kind, "path": target}
    elif kind == "file_contains":
        if "::" not in target:
            raise RequirementProofError(
                "invalid_proof_spec", "file_contains target must use PATH::LITERAL"
            )
        path, literal = target.split("::", 1)
        proof = {"kind": kind, "path": path, "literal": literal}
    elif kind == "policy_check":
        proof = {"kind": kind, "check_id": target}
    else:
        raise RequirementProofError("invalid_proof_spec", f"unsupported proof kind: {kind}")
    return requirement_id, proof


def build_proof_plan_from_audit(
    audit: Mapping[str, Any],
    *,
    workspace: str | Path,
    proof_specs: Sequence[str] = (),
) -> dict[str, Any]:
    """Create an editable proof plan from integrity-checked session-audit output."""

    root = resolve_workspace(workspace)
    ledger = audit.get("ledger")
    requirements = ledger.get("requirements") if isinstance(ledger, Mapping) else None
    if not isinstance(requirements, list):
        raise RequirementProofError("invalid_session_audit", "audit requirement ledger is missing")
    active: dict[str, dict[str, Any]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    for item in requirements:
        if not isinstance(item, Mapping) or item.get("status") != "active":
            continue
        requirement_id = item.get("id")
        if (
            not isinstance(requirement_id, str)
            or requirement_id in active
        ):
            raise RequirementProofError("invalid_session_audit", "active requirement ID is invalid")
        document = {
            "text": item.get("text"),
            "acceptance_criteria": item.get("acceptance_criteria", []),
            "proofs": {},
        }
        active[requirement_id] = document
        by_id[requirement_id] = document
    if not active:
        raise RequirementProofError("no_active_requirements", "audit has no active requirements")
    for index, spec in enumerate(proof_specs, start=1):
        requirement_id, proof = _proof_spec(spec, proof_id=f"P{index}")
        try:
            by_id[requirement_id]["proofs"][f"P{index}"] = proof
        except KeyError as exc:
            raise RequirementProofError(
                "unknown_proof_requirement",
                f"proof references a non-active requirement: {requirement_id}",
            ) from exc
    audit_id = audit.get("audit_id")
    audit_sha256 = audit.get("audit_sha256")
    if not isinstance(audit_id, str) or not isinstance(audit_sha256, str):
        raise RequirementProofError("invalid_session_audit", "audit identity is invalid")
    return validate_proof_plan(
        {
            "schema": PROOF_PLAN_SCHEMA,
            "source_audit": {"audit_id": audit_id, "audit_sha256": audit_sha256},
            "workspace_locator_sha256": workspace_locator_sha256(root),
            "requirements": active,
        },
        workspace=root,
    )


def build_proof_plan(
    requirements: Sequence[Mapping[str, Any]],
    *,
    workspace: str | Path,
) -> dict[str, Any]:
    """Build a source-less plan for deterministic examples and integrations."""

    root = resolve_workspace(workspace)
    normalized_requirements: dict[str, dict[str, Any]] = {}
    for requirement in requirements:
        requirement_id = requirement.get("id")
        raw_proofs = requirement.get("proofs")
        if not isinstance(requirement_id, str) or requirement_id in normalized_requirements:
            raise RequirementProofError(
                "invalid_proof_plan", "requirement IDs must be unique strings"
            )
        if not isinstance(raw_proofs, Sequence) or isinstance(raw_proofs, str | bytes):
            raise RequirementProofError(
                "invalid_proof_plan", "requirement proofs must be a sequence"
            )
        proofs: dict[str, dict[str, Any]] = {}
        for proof in raw_proofs:
            if not isinstance(proof, Mapping):
                raise RequirementProofError("invalid_proof_plan", "one proof is invalid")
            proof_id = proof.get("id")
            if not isinstance(proof_id, str) or proof_id in proofs:
                raise RequirementProofError(
                    "invalid_proof_plan", "proof IDs must be unique strings per requirement"
                )
            proofs[proof_id] = {key: item for key, item in proof.items() if key != "id"}
        normalized_requirements[requirement_id] = {
            "text": requirement.get("text"),
            "acceptance_criteria": requirement.get("acceptance_criteria"),
            "proofs": proofs,
        }
    return validate_proof_plan(
        {
            "schema": PROOF_PLAN_SCHEMA,
            "source_audit": None,
            "workspace_locator_sha256": workspace_locator_sha256(root),
            "requirements": normalized_requirements,
        },
        workspace=root,
    )


def validate_plan_source_audit(
    plan: Mapping[str, Any],
    audit: Mapping[str, Any] | None,
) -> None:
    """Ensure an audit-derived plan still contains its exact active requirement set."""

    source = plan.get("source_audit")
    if source is None:
        if audit is not None:
            raise RequirementProofError(
                "unexpected_source_audit", "source-less proof plan does not accept an audit"
            )
        return
    if not isinstance(source, Mapping):
        raise RequirementProofError("invalid_proof_plan", "source audit reference is invalid")
    if audit is None:
        raise RequirementProofError(
            "source_audit_required",
            "audit-derived proof plans require their integrity-checked source audit",
        )
    if (
        audit.get("audit_id") != source.get("audit_id")
        or audit.get("audit_sha256") != source.get("audit_sha256")
    ):
        raise RequirementProofError(
            "source_audit_mismatch", "proof plan source audit identity does not match"
        )
    ledger = audit.get("ledger")
    raw_requirements = ledger.get("requirements") if isinstance(ledger, Mapping) else None
    if not isinstance(raw_requirements, list):
        raise RequirementProofError("invalid_session_audit", "source audit ledger is invalid")
    expected = {
        str(item.get("id")): {
            "text": item.get("text"),
            "acceptance_criteria": item.get("acceptance_criteria", []),
        }
        for item in raw_requirements
        if isinstance(item, Mapping) and item.get("status") == "active"
    }
    actual = {
        str(requirement_id): {
            "text": item.get("text"),
            "acceptance_criteria": item.get("acceptance_criteria", []),
        }
        for requirement_id, item in plan["requirements"].items()
    }
    if actual != expected:
        raise RequirementProofError(
            "source_requirements_changed",
            "proof plan changed or omitted an active source-audit requirement",
        )


def _open_parent_directory(
    root: Path,
    relative: str,
) -> tuple[int | None, str, str | None]:
    """Open every parent component descriptor-relatively without following links."""

    parts = PurePosixPath(relative).parts
    leaf = parts[-1]
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor: int | None = None
    try:
        descriptor = os.open(root, flags)
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
    except FileNotFoundError:
        if descriptor is not None:
            os.close(descriptor)
        return None, leaf, "missing"
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        issue = (
            "symlink"
            if exc.errno == errno.ELOOP
            else "invalid_parent"
            if exc.errno == errno.ENOTDIR
            else "unavailable"
        )
        return None, leaf, issue
    return descriptor, leaf, None


def _read_regular_file_at(
    parent_descriptor: int,
    leaf: str,
) -> tuple[bytes | None, str | None]:
    descriptor: int | None = None
    try:
        descriptor = os.open(
            leaf,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=parent_descriptor,
        )
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            os.close(descriptor)
            return None, "not_regular"
        if opened.st_size > MAX_PROOF_FILE_BYTES:
            os.close(descriptor)
            return None, "too_large"
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(MAX_PROOF_FILE_BYTES + 1)
            after = os.fstat(handle.fileno())
    except FileNotFoundError:
        if descriptor is not None:
            os.close(descriptor)
        return None, "missing"
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        return None, "symlink" if exc.errno == errno.ELOOP else "unavailable"
    if (
        len(raw) > MAX_PROOF_FILE_BYTES
        or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
        or after.st_size != opened.st_size
        or after.st_mtime_ns != opened.st_mtime_ns
    ):
        return None, "changed"
    return raw, None


def _file_proof(root: Path, proof: Mapping[str, Any]) -> dict[str, Any]:
    kind = str(proof["kind"])
    relative = str(proof["path"])
    parent_descriptor, leaf, issue = _open_parent_directory(root, relative)
    base = {"id": proof["id"], "kind": kind, "target": relative}
    if issue == "missing":
        if kind == "file_absent":
            return {**base, "verdict": "pass", "reason_code": "path_absent"}
        return {**base, "verdict": "fail", "reason_code": "file_missing"}
    if issue is not None or parent_descriptor is None:
        return {**base, "verdict": "indeterminate", "reason_code": f"unsafe_path_{issue}"}
    try:
        if kind == "file_absent":
            try:
                metadata = os.stat(
                    leaf,
                    dir_fd=parent_descriptor,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                return {**base, "verdict": "pass", "reason_code": "path_absent"}
            except OSError:
                return {
                    **base,
                    "verdict": "indeterminate",
                    "reason_code": "unsafe_path_unavailable",
                }
            if stat.S_ISLNK(metadata.st_mode):
                return {
                    **base,
                    "verdict": "indeterminate",
                    "reason_code": "unsafe_path_symlink",
                }
            return {**base, "verdict": "fail", "reason_code": "path_present"}
        raw, read_issue = _read_regular_file_at(parent_descriptor, leaf)
    finally:
        os.close(parent_descriptor)
    if read_issue == "missing":
        return {**base, "verdict": "fail", "reason_code": "file_missing"}
    if read_issue in {"symlink", "unavailable"}:
        return {
            **base,
            "verdict": "indeterminate",
            "reason_code": f"unsafe_path_{read_issue}",
        }
    if read_issue is not None or raw is None:
        verdict = "fail" if read_issue == "not_regular" else "indeterminate"
        return {**base, "verdict": verdict, "reason_code": f"file_{read_issue}"}
    evidence = {
        "content_sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
    }
    if kind == "file_exists":
        return {
            **base,
            "verdict": "pass",
            "reason_code": "regular_file_present",
            "evidence": evidence,
        }
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {**base, "verdict": "indeterminate", "reason_code": "file_not_utf8"}
    literal = str(proof["literal"])
    matched = literal in text
    evidence["literal_sha256"] = hashlib.sha256(literal.encode("utf-8")).hexdigest()
    return {
        **base,
        "verdict": "pass" if matched else "fail",
        "reason_code": "literal_present" if matched else "literal_missing",
        "evidence": evidence,
    }


def _policy_proof(
    root: Path,
    policy: GatePolicy,
    proof: Mapping[str, Any],
    *,
    execute: bool,
    timeout_seconds: float,
) -> dict[str, Any]:
    check_id = str(proof["check_id"])
    base = {"id": proof["id"], "kind": "policy_check", "target": check_id}
    checks = {item.check_id: item for item in policy.checks}
    check = checks.get(check_id)
    if check is None:
        return {**base, "verdict": "fail", "reason_code": "policy_check_missing"}
    command_sha256 = hashlib.sha256(check.command.encode("utf-8")).hexdigest()
    if not execute:
        return {
            **base,
            "verdict": "indeterminate",
            "reason_code": "trusted_policy_execution_disabled",
            "evidence": {"command_sha256": command_sha256},
        }
    try:
        argv = shlex.split(check.command, posix=True)
    except ValueError:
        argv = []
    if not argv:
        return {**base, "verdict": "indeterminate", "reason_code": "invalid_policy_command"}
    environment = dict(os.environ)
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    normalized_executable = Path(argv[0]).name
    if normalized_executable == "pytest" or (
        len(argv) >= 3
        and re.fullmatch(r"python(?:3(?:\.\d+)*)?", normalized_executable)
        and argv[1:3] == ["-m", "pytest"]
    ):
        existing = environment.get("PYTEST_ADDOPTS", "").strip()
        environment["PYTEST_ADDOPTS"] = f"{existing} -p no:cacheprovider".strip()
    try:
        result = run_bounded(
            argv,
            cwd=root,
            environment=environment,
            max_stdout_bytes=MAX_PROCESS_OUTPUT_BYTES,
            timeout_seconds=timeout_seconds,
        )
    except (BoundedProcessError, OSError) as exc:
        return {
            **base,
            "verdict": "indeterminate",
            "reason_code": getattr(exc, "code", "policy_check_process_error"),
            "evidence": {"command_sha256": command_sha256},
        }
    return {
        **base,
        "verdict": "pass" if result.returncode == 0 else "fail",
        "reason_code": "policy_check_passed" if result.returncode == 0 else "policy_check_failed",
        "evidence": {
            "command_sha256": command_sha256,
            "returncode": result.returncode,
            "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
            "stdout_bytes": len(result.stdout),
        },
    }


def _aggregate(proofs: Sequence[Mapping[str, Any]]) -> ProofVerdict:
    verdicts = {item.get("verdict") for item in proofs}
    if "fail" in verdicts:
        return "fail"
    if not proofs or "indeterminate" in verdicts:
        return "indeterminate"
    return "pass"


def verify_proof_plan(
    plan: Mapping[str, Any],
    *,
    workspace: str | Path,
    run_trusted_policy_checks: bool = False,
    timeout_seconds: float = 300,
    source_audit: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a plan and bind the receipt to a stable workspace snapshot."""

    if not 1 <= timeout_seconds <= 1800:
        raise RequirementProofError(
            "invalid_proof_timeout", "proof timeout must be between 1 and 1800 seconds"
        )
    root = resolve_workspace(workspace)
    normalized = validate_proof_plan(plan, workspace=root)
    validate_plan_source_audit(normalized, source_audit)
    before = workspace_snapshot(root, command_timeout_seconds=180, allow_filesystem=True)
    if not before.complete or before.sha256 is None:
        raise RequirementProofError(
            "incomplete_workspace_snapshot",
            "proof verification requires a complete bounded workspace snapshot",
        )
    policy = load_policy(root)
    requirement_results: dict[str, dict[str, Any]] = {}
    with WorkspaceMutationMonitor(root) as monitor:
        for requirement_id, requirement in normalized["requirements"].items():
            proof_results: dict[str, dict[str, Any]] = {}
            for proof_id, proof_value in requirement["proofs"].items():
                proof = {"id": proof_id, **proof_value}
                if proof["kind"] == "policy_check":
                    result = _policy_proof(
                        root,
                        policy,
                        proof,
                        execute=run_trusted_policy_checks,
                        timeout_seconds=timeout_seconds,
                    )
                else:
                    result = _file_proof(root, proof)
                result.pop("id", None)
                proof_results[proof_id] = result
            requirement_results[requirement_id] = {
                "verdict": _aggregate(tuple(proof_results.values())),
                "proofs": proof_results,
            }
    mutation = monitor.observation()
    after = workspace_snapshot(root, command_timeout_seconds=180, allow_filesystem=True)
    stable = (
        after.complete
        and after.sha256 is not None
        and before.sha256 == after.sha256
        and mutation.available
        and not mutation.changed
    )
    if not stable:
        reason = (
            "mutation_monitor_unavailable_during_proof"
            if not mutation.available
            else "workspace_changed_during_proof"
        )
        for requirement in requirement_results.values():
            requirement["verdict"] = "indeterminate"
            for proof in requirement["proofs"].values():
                proof["verdict"] = "indeterminate"
                proof["reason_code"] = reason
    verdict = _aggregate(tuple(requirement_results.values()))
    counts = {status: 0 for status in ("pass", "fail", "indeterminate")}
    for requirement in requirement_results.values():
        counts[str(requirement["verdict"])] += 1
    workspace_receipt: dict[str, Any] = {
        "stable": stable,
        "mutation_monitor": mutation.to_dict(),
    }
    if stable:
        workspace_receipt["snapshot"] = after.to_dict()
    else:
        workspace_receipt["before"] = before.to_dict()
        workspace_receipt["after"] = after.to_dict()
    receipt: dict[str, Any] = {
        "schema": PROOF_RECEIPT_SCHEMA,
        "created_at": _utc_now(),
        "plan_sha256": proof_plan_sha256(normalized),
        "workspace_locator_sha256": workspace_locator_sha256(root),
        "workspace": workspace_receipt,
        "policy": {
            "sha256": policy.sha256,
            "source": policy.source,
            "trusted_checks_executed": run_trusted_policy_checks,
        },
        "requirements": requirement_results,
        "summary": {**counts, "total": len(requirement_results)},
        "verdict": verdict,
    }
    receipt["receipt_sha256"] = _receipt_sha256(receipt)
    return receipt


def _receipt_structure_issues(receipt: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    required = {
        "schema",
        "created_at",
        "plan_sha256",
        "workspace_locator_sha256",
        "workspace",
        "policy",
        "requirements",
        "summary",
        "verdict",
        "receipt_sha256",
    }
    if set(receipt) != required or receipt.get("schema") != PROOF_RECEIPT_SCHEMA:
        return ["unsupported_receipt_contract"]
    for name in ("plan_sha256", "workspace_locator_sha256", "receipt_sha256"):
        if not isinstance(receipt.get(name), str) or not _SHA256_RE.fullmatch(
            str(receipt.get(name))
        ):
            issues.append(f"invalid_{name}")
    created_at = receipt.get("created_at")
    parsed_created_at: datetime | None = None
    if isinstance(created_at, str) and _UTC_TIMESTAMP_RE.fullmatch(created_at):
        try:
            parsed_created_at = datetime.fromisoformat(
                created_at.removesuffix("Z") + "+00:00"
            )
        except ValueError:
            pass
    if parsed_created_at is None:
        issues.append("invalid_created_at")
    requirements = receipt.get("requirements")
    if (
        not isinstance(requirements, Mapping)
        or not requirements
        or len(requirements) > MAX_REQUIREMENTS
    ):
        return [*issues, "invalid_receipt_requirements"]
    counts = {status: 0 for status in ("pass", "fail", "indeterminate")}
    for requirement_id, requirement in requirements.items():
        if (
            not isinstance(requirement_id, str)
            or not _REQUIREMENT_ID_RE.fullmatch(requirement_id)
            or not isinstance(requirement, Mapping)
            or set(requirement) != {"verdict", "proofs"}
            or requirement.get("verdict") not in counts
        ):
            issues.append("invalid_receipt_requirement")
            continue
        counts[str(requirement["verdict"])] += 1
        proofs = requirement.get("proofs")
        if not isinstance(proofs, Mapping) or len(proofs) > MAX_PROOFS:
            issues.append("invalid_receipt_proofs")
            continue
        proof_verdicts: list[Mapping[str, Any]] = []
        for proof_id, proof in proofs.items():
            if (
                not isinstance(proof_id, str)
                or not _PROOF_ID_RE.fullmatch(proof_id)
                or not isinstance(proof, Mapping)
                or set(proof) not in (
                    {"kind", "target", "verdict", "reason_code"},
                    {"kind", "target", "verdict", "reason_code", "evidence"},
                )
                or proof.get("kind")
                not in {"file_exists", "file_absent", "file_contains", "policy_check"}
                or proof.get("verdict") not in counts
                or not isinstance(proof.get("target"), str)
                or not proof.get("target")
                or len(str(proof.get("target"))) > 512
                or not isinstance(proof.get("reason_code"), str)
                or not proof.get("reason_code")
                or len(str(proof.get("reason_code"))) > 128
                or ("evidence" in proof and not isinstance(proof.get("evidence"), Mapping))
            ):
                issues.append("invalid_receipt_proof")
                continue
            evidence = proof.get("evidence")
            if isinstance(evidence, Mapping) and any(
                not isinstance(key, str)
                or not isinstance(value, str | int | float | bool | None)
                or (isinstance(value, float) and not math.isfinite(value))
                for key, value in evidence.items()
            ):
                issues.append("invalid_receipt_evidence")
            proof_verdicts.append(proof)
        if requirement.get("verdict") != _aggregate(proof_verdicts):
            issues.append("requirement_verdict_mismatch")
    expected_summary = {**counts, "total": len(requirements)}
    if receipt.get("summary") != expected_summary:
        issues.append("receipt_summary_mismatch")
    if receipt.get("verdict") != _aggregate(tuple(requirements.values())):
        issues.append("receipt_verdict_mismatch")
    workspace = receipt.get("workspace")
    policy = receipt.get("policy")
    if not isinstance(workspace, Mapping):
        issues.append("invalid_receipt_workspace")
    else:
        stable = workspace.get("stable")
        snapshot_names: tuple[str, ...]
        if stable is True and set(workspace) == {
            "stable",
            "snapshot",
            "mutation_monitor",
        }:
            snapshot_names = ("snapshot",)
        elif stable is False and set(workspace) == {
            "stable",
            "before",
            "after",
            "mutation_monitor",
        }:
            snapshot_names = ("before", "after")
        else:
            snapshot_names = ()
            issues.append("invalid_receipt_workspace")
        valid_snapshots: dict[str, Mapping[str, Any]] = {}
        for name in snapshot_names:
            snapshot = workspace.get(name)
            if (
                not isinstance(snapshot, Mapping)
                or set(snapshot) != {"kind", "sha256", "complete", "changed_entries"}
                or not isinstance(snapshot.get("kind"), str)
                or not isinstance(snapshot.get("complete"), bool)
                or (
                    snapshot.get("sha256") is not None
                    and (
                        not isinstance(snapshot.get("sha256"), str)
                        or not _SHA256_RE.fullmatch(str(snapshot.get("sha256")))
                    )
                )
                or (
                    snapshot.get("changed_entries") is not None
                    and (
                        not isinstance(snapshot.get("changed_entries"), int)
                        or isinstance(snapshot.get("changed_entries"), bool)
                        or int(snapshot["changed_entries"]) < 0
                    )
                )
            ):
                issues.append("invalid_receipt_snapshot")
            else:
                valid_snapshots[name] = snapshot
        monitor = workspace.get("mutation_monitor")
        if (
            not isinstance(monitor, Mapping)
            or set(monitor) != {
                "available",
                "changed",
                "watched_directories",
                "reason",
            }
            or not isinstance(monitor.get("available"), bool)
            or not isinstance(monitor.get("changed"), bool)
            or not isinstance(monitor.get("watched_directories"), int)
            or isinstance(monitor.get("watched_directories"), bool)
            or int(monitor["watched_directories"]) < 0
            or (monitor.get("reason") is not None and not isinstance(monitor.get("reason"), str))
        ):
            issues.append("invalid_receipt_mutation_monitor")
        if stable is True and (
            len(valid_snapshots) != 1
            or valid_snapshots["snapshot"].get("complete") is not True
            or valid_snapshots["snapshot"].get("sha256") is None
            or not isinstance(monitor, Mapping)
            or monitor.get("available") is not True
            or monitor.get("changed") is not False
        ):
            issues.append("contradictory_stable_workspace")
    if not isinstance(policy, Mapping) or set(policy) != {
        "sha256",
        "source",
        "trusted_checks_executed",
    }:
        issues.append("invalid_receipt_policy")
    elif (
        not isinstance(policy.get("sha256"), str)
        or not _SHA256_RE.fullmatch(str(policy.get("sha256")))
        or policy.get("source") not in {"file", "default"}
        or not isinstance(policy.get("trusted_checks_executed"), bool)
    ):
        issues.append("invalid_receipt_policy")
    return sorted(set(issues))


def verify_proof_receipt(
    receipt: Mapping[str, Any],
    *,
    plan: Mapping[str, Any] | None = None,
    workspace: str | Path | None = None,
) -> dict[str, Any]:
    """Verify receipt structure, digest, optional plan binding, and freshness."""

    issues = _receipt_structure_issues(receipt)
    digest = receipt.get("receipt_sha256")
    digest_verified = (
        isinstance(digest, str)
        and _SHA256_RE.fullmatch(digest) is not None
        and hmac.compare_digest(digest, _receipt_sha256(receipt))
    )
    if not digest_verified:
        issues.append("receipt_digest_mismatch")
    plan_verified: bool | None = None
    if plan is not None:
        plan_verified = receipt.get("plan_sha256") == proof_plan_sha256(plan)
        if not plan_verified:
            issues.append("plan_binding_mismatch")
    workspace_verified: bool | None = None
    current_snapshot: dict[str, Any] | None = None
    if workspace is not None:
        root = resolve_workspace(workspace)
        current = workspace_snapshot(
            root,
            command_timeout_seconds=180,
            allow_filesystem=True,
        )
        current_snapshot = current.to_dict()
        bound_workspace = receipt.get("workspace")
        bound_after: object = None
        if isinstance(bound_workspace, Mapping):
            bound_after = (
                bound_workspace.get("snapshot")
                if bound_workspace.get("stable") is True
                else bound_workspace.get("after")
            )
        workspace_verified = (
            current.complete
            and current.sha256 is not None
            and receipt.get("workspace_locator_sha256")
            == workspace_locator_sha256(root)
            and isinstance(bound_after, Mapping)
            and bound_after.get("sha256") == current.sha256
        )
        if not workspace_verified:
            issues.append("workspace_binding_stale_or_mismatched")
    unique_issues = sorted(set(issues))
    return {
        "schema": "sessionsleuth.requirement-proof-verification.v1",
        "verified": not unique_issues,
        "issues": unique_issues,
        "receipt_digest_verified": digest_verified,
        "plan_binding_verified": plan_verified,
        "workspace_binding_verified": workspace_verified,
        "current_workspace_snapshot": current_snapshot,
    }


def render_proof_plan_text(plan: Mapping[str, Any]) -> str:
    lines = ["Requirement proof plan"]
    for requirement_id, requirement in plan["requirements"].items():
        lines.append(
            f"[{requirement_id}] {len(requirement['proofs'])} proof(s): {requirement['text']}"
        )
    lines.append(
        "Edit or regenerate the plan until every active requirement has explicit proofs."
    )
    return "\n".join(lines) + "\n"


def render_proof_receipt_text(receipt: Mapping[str, Any]) -> str:
    lines = [f"Requirement proof: {str(receipt['verdict']).upper()}"]
    for requirement_id, requirement in receipt["requirements"].items():
        lines.append(f"[{str(requirement['verdict']).upper()}] {requirement_id}")
        for proof_id, proof in requirement["proofs"].items():
            lines.append(
                f"  {proof_id} {proof['kind']} {proof['target']}: "
                f"{str(proof['verdict']).upper()} ({proof['reason_code']})"
            )
    summary = receipt["summary"]
    lines.append(
        f"Requirements: {summary['pass']} pass, {summary['fail']} fail, "
        f"{summary['indeterminate']} indeterminate"
    )
    lines.append(f"Receipt SHA-256: {receipt['receipt_sha256']}")
    return "\n".join(lines) + "\n"


def render_proof_verification_text(result: Mapping[str, Any]) -> str:
    status = "VERIFIED" if result["verified"] else "FAILED"
    lines = [f"Requirement proof receipt: {status}"]
    if result["issues"]:
        lines.extend(f"- {issue}" for issue in result["issues"])
    lines.append(f"Receipt digest: {result['receipt_digest_verified']}")
    if result["plan_binding_verified"] is not None:
        lines.append(f"Plan binding: {result['plan_binding_verified']}")
    if result["workspace_binding_verified"] is not None:
        lines.append(f"Current workspace binding: {result['workspace_binding_verified']}")
    return "\n".join(lines) + "\n"
