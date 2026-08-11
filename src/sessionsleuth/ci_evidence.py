"""Commit-bound CI evidence creation, verification, and private import."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import shutil
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .ci_trust import CITrustIssuer, CITrustPolicy
from .gate_policy import GatePolicy, load_policy
from .gate_state import (
    ensure_private_directory,
    git_head,
    read_bounded_json,
    resolve_workspace,
    state_home,
    workspace_locator_sha256,
    workspace_snapshot,
    write_private_json,
)
from .integrity import canonical_json_bytes, sha256_bytes
from .jsonutil import StrictJsonError, loads_strict
from .process import BoundedProcessError, run_bounded

CI_EVIDENCE_SCHEMA = "sessionsleuth.ci-evidence.v1"
CI_RECEIPT_SCHEMA = "sessionsleuth.ci-verification-receipt.v1"
MAX_CI_EVIDENCE_BYTES = 1024 * 1024
MAX_CI_RECEIPT_BYTES = 256 * 1024
MAX_CI_RECEIPTS = 256
MAX_GH_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ATTESTATION_BUNDLE_BYTES = 32 * 1024 * 1024
GH_TIMEOUT_SECONDS = 30.0
_ID_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_COMMIT_RE = re.compile(r"[0-9a-f]{40,64}")
_REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+")
_PROVIDERS = frozenset({"generic", "github-actions", "gitlab-ci"})
_STATUSES = frozenset({"passed", "failed", "cancelled"})
_EVIDENCE_KEYS = frozenset(
    {
        "schema",
        "created_at",
        "provider",
        "repository",
        "commit_sha",
        "policy_sha256",
        "run",
        "checks",
        "privacy",
        "integrity",
    }
)
_RUN_KEYS = frozenset({"id", "attempt", "ref", "protected"})
_CHECK_KEYS = frozenset({"id", "status"})
_INTEGRITY_KEYS = frozenset(
    {"algorithm", "body_sha256", "hmac_key_id", "hmac_sha256"}
)
_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "verified_at",
        "expires_at",
        "workspace_sha256",
        "issuer_id",
        "trust_policy_sha256",
        "artifact_sha256",
        "evidence_body_sha256",
        "provider",
        "commit_sha",
        "policy_sha256",
        "successful_check_ids",
        "verification_kind",
        "verification_proof_sha256",
        "receipt_sha256",
    }
)
_BODY_DOMAIN = b"sessionsleuth-ci-evidence-body-v1\0"
_HMAC_DOMAIN = b"sessionsleuth-ci-evidence-hmac-v1\0"
_GH_PROOF_DOMAIN = b"sessionsleuth-github-attestation-proof-v1\0"
_HMAC_PROOF_DOMAIN = b"sessionsleuth-ci-hmac-proof-v1\0"
_RECEIPT_DOMAIN = b"sessionsleuth-ci-verification-receipt-v1\0"


class CIEvidenceError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class TrustedCIValidation:
    issuer_id: str
    check_ids: tuple[str, ...]
    receipt_sha256: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise CIEvidenceError("invalid_ci_evidence", f"{name} timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CIEvidenceError("invalid_ci_evidence", f"{name} timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise CIEvidenceError("invalid_ci_evidence", f"{name} timestamp needs a timezone")
    return parsed.astimezone(timezone.utc)


def _plain_string(value: Any, name: str, *, maximum: int = 512) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise CIEvidenceError("invalid_ci_evidence", f"{name} is invalid")
    return value


def _optional_string(value: Any, name: str, *, maximum: int = 512) -> str | None:
    return None if value is None else _plain_string(value, name, maximum=maximum)


def _evidence_body(value: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key): item for key, item in value.items() if key != "integrity"}


def _body_sha256(value: Mapping[str, Any]) -> str:
    return sha256_bytes(_BODY_DOMAIN + canonical_json_bytes(_evidence_body(value)))


def _hmac_payload(body_sha256: str, key_id: str) -> bytes:
    return _HMAC_DOMAIN + canonical_json_bytes(
        {"body_sha256": body_sha256, "hmac_key_id": key_id}
    )


def hmac_key_id(key: bytes) -> str:
    if len(key) < 32:
        raise CIEvidenceError("weak_ci_key", "CI HMAC key must contain at least 32 bytes")
    return sha256_bytes(key)[:16]


def parse_check_specs(values: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    checks: list[tuple[str, str]] = []
    seen: set[str] = set()
    for value in values:
        check_id, separator, status = value.partition("=")
        if not separator or not _ID_RE.fullmatch(check_id) or status not in _STATUSES:
            raise CIEvidenceError(
                "invalid_ci_check",
                "CI checks must use check-id=passed|failed|cancelled",
            )
        if check_id in seen:
            raise CIEvidenceError("duplicate_ci_check", f"duplicate CI check: {check_id}")
        checks.append((check_id, status))
        seen.add(check_id)
    if not checks or len(checks) > 64:
        raise CIEvidenceError("invalid_ci_check", "CI evidence needs 1 to 64 checks")
    return tuple(checks)


def _context_value(
    explicit: str | None,
    environment: Mapping[str, str],
    variable: str,
) -> str | None:
    return explicit if explicit is not None else environment.get(variable)


def _ci_context(
    workspace: Path,
    *,
    provider: str,
    repository: str | None,
    commit_sha: str | None,
    run_id: str | None,
    run_attempt: str | None,
    ref: str | None,
    environment: Mapping[str, str],
) -> dict[str, Any]:
    selected = provider
    if selected == "auto":
        if environment.get("GITHUB_ACTIONS", "").casefold() == "true":
            selected = "github-actions"
        elif environment.get("GITLAB_CI", "").casefold() == "true":
            selected = "gitlab-ci"
        else:
            selected = "generic"
    if selected not in _PROVIDERS:
        raise CIEvidenceError("invalid_ci_provider", "unsupported CI provider")
    if selected == "github-actions":
        repository = _context_value(repository, environment, "GITHUB_REPOSITORY")
        commit_sha = _context_value(commit_sha, environment, "GITHUB_SHA")
        run_id = _context_value(run_id, environment, "GITHUB_RUN_ID")
        run_attempt = _context_value(run_attempt, environment, "GITHUB_RUN_ATTEMPT")
        ref = _context_value(ref, environment, "GITHUB_REF")
        protected_raw = environment.get("GITHUB_REF_PROTECTED")
    elif selected == "gitlab-ci":
        repository = _context_value(repository, environment, "CI_PROJECT_PATH")
        commit_sha = _context_value(commit_sha, environment, "CI_COMMIT_SHA")
        run_id = _context_value(run_id, environment, "CI_PIPELINE_ID")
        run_attempt = _context_value(run_attempt, environment, "CI_JOB_ID")
        ref = _context_value(ref, environment, "CI_COMMIT_REF_NAME")
        protected_raw = environment.get("CI_COMMIT_REF_PROTECTED")
    else:
        protected_raw = None
    repository = _plain_string(repository, "repository")
    if not _REPOSITORY_RE.fullmatch(repository):
        raise CIEvidenceError("invalid_ci_evidence", "repository locator is invalid")
    revision = (commit_sha or git_head(workspace) or "").casefold()
    if not _COMMIT_RE.fullmatch(revision):
        raise CIEvidenceError("invalid_ci_commit", "CI evidence needs a full Git commit SHA")
    run_id = _plain_string(run_id or "manual", "run id", maximum=256)
    attempt = _optional_string(run_attempt, "run attempt", maximum=128)
    run_ref = _optional_string(ref, "run ref")
    protected = None
    if protected_raw is not None:
        if protected_raw.casefold() not in {"true", "false"}:
            raise CIEvidenceError("invalid_ci_evidence", "protected-ref value is invalid")
        protected = protected_raw.casefold() == "true"
    return {
        "provider": selected,
        "repository": repository,
        "commit_sha": revision,
        "run": {
            "id": run_id,
            "attempt": attempt,
            "ref": run_ref,
            "protected": protected,
        },
    }


def create_ci_evidence(
    workspace: str | Path,
    *,
    checks: tuple[tuple[str, str], ...],
    provider: str = "auto",
    repository: str | None = None,
    commit_sha: str | None = None,
    run_id: str | None = None,
    run_attempt: str | None = None,
    ref: str | None = None,
    key: bytes | None = None,
    environment: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    root = resolve_workspace(workspace)
    policy = load_policy(root)
    allowed_checks = set(policy.check_commands())
    if not checks or any(check_id not in allowed_checks for check_id, _status in checks):
        raise CIEvidenceError(
            "ci_check_not_in_policy",
            "every CI check id must be a required check in the current gate policy",
        )
    context = _ci_context(
        root,
        provider=provider,
        repository=repository,
        commit_sha=commit_sha,
        run_id=run_id,
        run_attempt=run_attempt,
        ref=ref,
        environment=dict(os.environ) if environment is None else environment,
    )
    evidence: dict[str, Any] = {
        "schema": CI_EVIDENCE_SCHEMA,
        "created_at": _timestamp(_utc_now()),
        **context,
        "policy_sha256": policy.sha256,
        "checks": [
            {"id": check_id, "status": status}
            for check_id, status in checks
        ],
        "privacy": {
            "raw_logs_included": False,
            "commands_included": False,
        },
    }
    body_sha256 = _body_sha256(evidence)
    key_id = hmac_key_id(key) if key is not None else None
    evidence["integrity"] = {
        "algorithm": "hmac-sha256" if key is not None else "digest-only",
        "body_sha256": body_sha256,
        "hmac_key_id": key_id,
        "hmac_sha256": (
            hmac.new(key, _hmac_payload(body_sha256, str(key_id)), hashlib.sha256).hexdigest()
            if key is not None
            else None
        ),
    }
    return _validate_evidence(evidence)


def _validate_evidence(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != _EVIDENCE_KEYS:
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence fields are incomplete or unknown")
    if value.get("schema") != CI_EVIDENCE_SCHEMA:
        raise CIEvidenceError("unsupported_ci_evidence", f"schema must be {CI_EVIDENCE_SCHEMA}")
    _parse_timestamp(value.get("created_at"), "created_at")
    provider = value.get("provider")
    repository = value.get("repository")
    commit_sha = value.get("commit_sha")
    policy_sha256 = value.get("policy_sha256")
    if provider not in _PROVIDERS:
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence provider is invalid")
    if not isinstance(repository, str) or not _REPOSITORY_RE.fullmatch(repository):
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence repository is invalid")
    if not isinstance(commit_sha, str) or not _COMMIT_RE.fullmatch(commit_sha):
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence commit is invalid")
    if not isinstance(policy_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", policy_sha256):
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence policy digest is invalid")
    run = value.get("run")
    if not isinstance(run, dict) or set(run) != _RUN_KEYS:
        raise CIEvidenceError("invalid_ci_evidence", "CI run metadata is invalid")
    _plain_string(run.get("id"), "run id", maximum=256)
    _optional_string(run.get("attempt"), "run attempt", maximum=128)
    _optional_string(run.get("ref"), "run ref")
    if run.get("protected") is not None and not isinstance(run.get("protected"), bool):
        raise CIEvidenceError("invalid_ci_evidence", "CI run protected flag is invalid")
    checks = value.get("checks")
    if not isinstance(checks, list) or not 1 <= len(checks) <= 64:
        raise CIEvidenceError("invalid_ci_evidence", "CI checks are invalid")
    check_ids: list[str] = []
    for check in checks:
        if not isinstance(check, dict) or set(check) != _CHECK_KEYS:
            raise CIEvidenceError("invalid_ci_evidence", "CI check fields are invalid")
        check_id = check.get("id")
        if not isinstance(check_id, str) or not _ID_RE.fullmatch(check_id):
            raise CIEvidenceError("invalid_ci_evidence", "CI check id is invalid")
        if check.get("status") not in _STATUSES:
            raise CIEvidenceError("invalid_ci_evidence", "CI check status is invalid")
        check_ids.append(check_id)
    if len(set(check_ids)) != len(check_ids):
        raise CIEvidenceError("invalid_ci_evidence", "CI check ids repeat")
    privacy = value.get("privacy")
    if privacy != {"raw_logs_included": False, "commands_included": False}:
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence privacy claim is invalid")
    integrity = value.get("integrity")
    if not isinstance(integrity, dict) or set(integrity) != _INTEGRITY_KEYS:
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence integrity is invalid")
    algorithm = integrity.get("algorithm")
    body_sha256 = integrity.get("body_sha256")
    key_id = integrity.get("hmac_key_id")
    signature = integrity.get("hmac_sha256")
    if algorithm not in {"digest-only", "hmac-sha256"}:
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence algorithm is invalid")
    if not isinstance(body_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", body_sha256):
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence body digest is invalid")
    if algorithm == "hmac-sha256":
        if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{16}", key_id):
            raise CIEvidenceError("invalid_ci_evidence", "CI evidence HMAC key id is invalid")
        if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
            raise CIEvidenceError("invalid_ci_evidence", "CI evidence HMAC is invalid")
    elif key_id is not None or signature is not None:
        raise CIEvidenceError("invalid_ci_evidence", "digest-only CI evidence has HMAC fields")
    expected_body = _body_sha256(value)
    if not hmac.compare_digest(body_sha256, expected_body):
        raise CIEvidenceError("ci_evidence_digest_mismatch", "CI evidence body digest does not match")
    return value


def load_ci_evidence(path: str | Path) -> tuple[dict[str, Any], str]:
    candidate = Path(path).expanduser()
    try:
        metadata = candidate.lstat()
    except FileNotFoundError as exc:
        raise CIEvidenceError("ci_evidence_missing", "CI evidence file does not exist") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise CIEvidenceError("unsafe_ci_evidence", "CI evidence must be a regular non-symlink file")
    if metadata.st_size > MAX_CI_EVIDENCE_BYTES:
        raise CIEvidenceError("ci_evidence_too_large", "CI evidence exceeds its size bound")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(candidate, flags)
        opened = os.fstat(descriptor)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(MAX_CI_EVIDENCE_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_CI_EVIDENCE_BYTES:
            raise CIEvidenceError("ci_evidence_too_large", "CI evidence exceeds its size bound")
        if (
            (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or opened.st_size != metadata.st_size
            or opened.st_mtime_ns != metadata.st_mtime_ns
            or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
        ):
            raise CIEvidenceError("ci_evidence_changed", "CI evidence changed while read")
        value = loads_strict(raw.decode("utf-8"))
    except CIEvidenceError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except (OSError, UnicodeDecodeError, StrictJsonError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence is not strict UTF-8 JSON") from exc
    return _validate_evidence(value), sha256_bytes(raw)


def _verify_hmac(evidence: Mapping[str, Any], issuer: CITrustIssuer, key: bytes | None) -> str:
    if key is None:
        raise CIEvidenceError("ci_hmac_key_required", "trusted HMAC CI evidence needs a key")
    expected_key_id = hmac_key_id(key)
    if issuer.key_id != expected_key_id:
        raise CIEvidenceError("ci_hmac_key_id_mismatch", "CI HMAC key is not trusted by this issuer")
    integrity = evidence.get("integrity")
    if not isinstance(integrity, Mapping) or integrity.get("algorithm") != "hmac-sha256":
        raise CIEvidenceError("ci_hmac_required", "CI evidence is not HMAC authenticated")
    body_sha256 = str(integrity.get("body_sha256", ""))
    signature = str(integrity.get("hmac_sha256", ""))
    expected = hmac.new(
        key,
        _hmac_payload(body_sha256, expected_key_id),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise CIEvidenceError("ci_hmac_mismatch", "CI evidence HMAC does not match")
    return sha256_bytes(_HMAC_PROOF_DOMAIN + bytes.fromhex(expected))


def _verify_github(
    evidence_path: Path,
    evidence: Mapping[str, Any],
    issuer: CITrustIssuer,
    *,
    bundle: str | Path | None,
) -> str:
    integrity = evidence.get("integrity")
    if not isinstance(integrity, Mapping) or integrity.get("algorithm") != "digest-only":
        raise CIEvidenceError(
            "invalid_github_ci_evidence",
            "GitHub-attested evidence must use digest-only internal integrity",
        )
    executable = shutil.which("gh")
    if executable is None:
        raise CIEvidenceError(
            "github_cli_unavailable",
            "GitHub CLI is required to verify artifact attestations",
        )
    command = [
        executable,
        "attestation",
        "verify",
        str(evidence_path),
        "--repo",
        issuer.repository,
        "--signer-workflow",
        str(issuer.signer_workflow),
        "--source-digest",
        str(evidence.get("commit_sha")),
        "--format",
        "json",
    ]
    if issuer.source_ref is not None:
        command.extend(("--source-ref", issuer.source_ref))
    if issuer.deny_self_hosted_runners:
        command.append("--deny-self-hosted-runners")
    if bundle is not None:
        bundle_path = Path(bundle).expanduser()
        try:
            metadata = bundle_path.lstat()
        except FileNotFoundError as exc:
            raise CIEvidenceError("attestation_bundle_missing", "attestation bundle is missing") from exc
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size > MAX_ATTESTATION_BUNDLE_BYTES
        ):
            raise CIEvidenceError("unsafe_attestation_bundle", "attestation bundle is unsafe")
        command.extend(("--bundle", str(bundle_path)))
    environment = dict(os.environ)
    environment["GH_NO_UPDATE_NOTIFIER"] = "1"
    environment["NO_COLOR"] = "1"
    environment["LC_ALL"] = "C"
    try:
        result = run_bounded(
            command,
            cwd=evidence_path.parent,
            environment=environment,
            max_stdout_bytes=MAX_GH_OUTPUT_BYTES,
            timeout_seconds=GH_TIMEOUT_SECONDS,
        )
    except BoundedProcessError as exc:
        raise CIEvidenceError("github_attestation_failed", str(exc)) from exc
    except OSError as exc:
        raise CIEvidenceError("github_attestation_failed", "GitHub CLI could not run") from exc
    if result.returncode != 0:
        raise CIEvidenceError("github_attestation_failed", "GitHub attestation verification failed")
    try:
        verified = loads_strict(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, StrictJsonError) as exc:
        raise CIEvidenceError("invalid_github_verification", "GitHub CLI returned invalid JSON") from exc
    if not isinstance(verified, list) or not verified or any(
        not isinstance(item, Mapping) or not isinstance(item.get("verificationResult"), Mapping)
        for item in verified
    ):
        raise CIEvidenceError(
            "invalid_github_verification",
            "GitHub CLI returned no structured verification result",
        )
    return sha256_bytes(_GH_PROOF_DOMAIN + result.stdout)


def _receipt_body(value: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key): item for key, item in value.items() if key != "receipt_sha256"}


def _validate_receipt(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != _RECEIPT_KEYS:
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt fields are incomplete or unknown")
    if value.get("schema") != CI_RECEIPT_SCHEMA:
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt schema is unsupported")
    _parse_timestamp(value.get("verified_at"), "verified_at")
    _parse_timestamp(value.get("expires_at"), "expires_at")
    digest_fields = (
        "workspace_sha256",
        "trust_policy_sha256",
        "artifact_sha256",
        "evidence_body_sha256",
        "policy_sha256",
        "verification_proof_sha256",
        "receipt_sha256",
    )
    if any(
        not isinstance(value.get(name), str)
        or not re.fullmatch(r"[0-9a-f]{64}", str(value.get(name)))
        for name in digest_fields
    ):
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt digest is invalid")
    issuer_id = value.get("issuer_id")
    provider = value.get("provider")
    commit_sha = value.get("commit_sha")
    kind = value.get("verification_kind")
    checks = value.get("successful_check_ids")
    if not isinstance(issuer_id, str) or not _ID_RE.fullmatch(issuer_id):
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt issuer is invalid")
    if provider not in _PROVIDERS or kind not in {"github-attestation", "hmac-sha256"}:
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt verification metadata is invalid")
    if not isinstance(commit_sha, str) or not _COMMIT_RE.fullmatch(commit_sha):
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt commit is invalid")
    if not isinstance(checks, list) or not 1 <= len(checks) <= 64:
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt checks are invalid")
    if any(not isinstance(item, str) or not _ID_RE.fullmatch(item) for item in checks):
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt check id is invalid")
    if len(set(checks)) != len(checks):
        raise CIEvidenceError("invalid_ci_receipt", "CI receipt check ids repeat")
    expected = sha256_bytes(_RECEIPT_DOMAIN + canonical_json_bytes(_receipt_body(value)))
    if not hmac.compare_digest(str(value.get("receipt_sha256")), expected):
        raise CIEvidenceError("ci_receipt_digest_mismatch", "CI receipt digest does not match")
    return value


def verify_and_store_ci_evidence(
    workspace: str | Path,
    evidence_path: str | Path,
    *,
    trust: CITrustPolicy,
    issuer_id: str,
    key: bytes | None = None,
    bundle: str | Path | None = None,
    state_root: str | Path | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], Path]:
    root = resolve_workspace(workspace)
    policy = load_policy(root)
    issuer = trust.issuer(issuer_id)
    evidence_file = Path(evidence_path).expanduser()
    if not evidence_file.is_absolute():
        evidence_file = Path.cwd() / evidence_file
    evidence, artifact_sha256 = load_ci_evidence(evidence_file)
    if evidence.get("provider") != issuer.provider or evidence.get("repository") != issuer.repository:
        raise CIEvidenceError("ci_issuer_mismatch", "CI evidence does not match the trusted issuer")
    run = evidence.get("run")
    if not isinstance(run, Mapping):
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence run metadata is missing")
    if issuer.source_ref is not None and run.get("ref") != issuer.source_ref:
        raise CIEvidenceError("ci_source_ref_mismatch", "CI evidence source ref is not trusted")
    if issuer.require_protected_ref and run.get("protected") is not True:
        raise CIEvidenceError("ci_ref_not_protected", "CI evidence is not from a protected ref")
    if evidence.get("policy_sha256") != policy.sha256:
        raise CIEvidenceError("ci_policy_mismatch", "CI evidence targets a different gate policy")
    raw_checks = evidence.get("checks")
    if not isinstance(raw_checks, list):
        raise CIEvidenceError("invalid_ci_evidence", "CI evidence checks are missing")
    check_ids = tuple(str(item.get("id")) for item in raw_checks if isinstance(item, Mapping))
    if any(check_id not in issuer.check_ids for check_id in check_ids):
        raise CIEvidenceError("ci_check_not_trusted", "CI evidence contains an untrusted check id")
    policy_check_ids = set(policy.check_commands())
    if any(check_id not in policy_check_ids for check_id in check_ids):
        raise CIEvidenceError(
            "ci_check_not_in_policy",
            "CI evidence contains a check absent from the current gate policy",
        )
    successful = tuple(
        str(item.get("id"))
        for item in raw_checks
        if isinstance(item, Mapping) and item.get("status") == "passed"
    )
    if not successful:
        raise CIEvidenceError("ci_checks_not_passed", "CI evidence contains no successful checks")
    current_time = (_utc_now() if now is None else now).astimezone(timezone.utc)
    created_at = _parse_timestamp(evidence.get("created_at"), "created_at")
    expires_at = created_at + timedelta(seconds=issuer.max_age_seconds)
    if created_at > current_time + timedelta(minutes=5) or current_time > expires_at:
        raise CIEvidenceError("ci_evidence_expired", "CI evidence is expired or from the future")
    if issuer.kind == "hmac-sha256":
        proof_sha256 = _verify_hmac(evidence, issuer, key)
    else:
        proof_sha256 = _verify_github(evidence_file, evidence, issuer, bundle=bundle)
    verified_at = _timestamp(current_time)
    receipt: dict[str, Any] = {
        "schema": CI_RECEIPT_SCHEMA,
        "verified_at": verified_at,
        "expires_at": _timestamp(expires_at),
        "workspace_sha256": workspace_locator_sha256(root),
        "issuer_id": issuer.issuer_id,
        "trust_policy_sha256": trust.sha256,
        "artifact_sha256": artifact_sha256,
        "evidence_body_sha256": str(evidence["integrity"]["body_sha256"]),
        "provider": issuer.provider,
        "commit_sha": str(evidence["commit_sha"]),
        "policy_sha256": policy.sha256,
        "successful_check_ids": list(successful),
        "verification_kind": issuer.kind,
        "verification_proof_sha256": proof_sha256,
    }
    receipt["receipt_sha256"] = sha256_bytes(
        _RECEIPT_DOMAIN + canonical_json_bytes(receipt)
    )
    receipt = _validate_receipt(receipt)
    base = state_home(state_root)
    ensure_private_directory(base)
    workspace_directory = ensure_private_directory(base / workspace_locator_sha256(root))
    ci_directory = ensure_private_directory(workspace_directory / "ci")
    output = ci_directory / f"{receipt['receipt_sha256']}.json"
    if output.exists() or output.is_symlink():
        existing = _validate_receipt(read_bounded_json(output, maximum=MAX_CI_RECEIPT_BYTES))
        if existing != receipt:
            raise CIEvidenceError("ci_receipt_collision", "existing CI receipt differs")
        return receipt, output
    write_private_json(output, receipt)
    return receipt, output


def discover_ci_receipts(
    workspace: str | Path,
    *,
    state_root: str | Path | None = None,
) -> tuple[dict[str, Any], ...]:
    """Return every integrity-checked CI verification receipt for a workspace."""

    root = resolve_workspace(workspace)
    workspace_sha256 = workspace_locator_sha256(root)
    directory = state_home(state_root) / workspace_sha256 / "ci"
    try:
        metadata = directory.lstat()
    except FileNotFoundError:
        return ()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise CIEvidenceError("unsafe_ci_state", "CI state directory is unsafe")
    candidates = sorted(directory.iterdir(), key=lambda item: item.name)
    if len(candidates) > MAX_CI_RECEIPTS:
        raise CIEvidenceError("too_many_ci_receipts", "CI receipt count exceeds its bound")
    receipts: list[dict[str, Any]] = []
    for path in candidates:
        try:
            item = path.lstat()
        except OSError as exc:
            raise CIEvidenceError("unsafe_ci_state", "CI state changed during discovery") from exc
        if (
            stat.S_ISLNK(item.st_mode)
            or not stat.S_ISREG(item.st_mode)
            or path.suffix != ".json"
        ):
            raise CIEvidenceError("unexpected_ci_state", "CI state contains an unexpected file")
        receipt = _validate_receipt(read_bounded_json(path, maximum=MAX_CI_RECEIPT_BYTES))
        if receipt.get("workspace_sha256") != workspace_sha256:
            raise CIEvidenceError("ci_receipt_workspace_mismatch", "CI receipt workspace differs")
        receipts.append(dict(receipt))
    receipts.sort(
        key=lambda item: (str(item.get("verified_at")), str(item.get("receipt_sha256")))
    )
    return tuple(receipts)


def load_trusted_ci_validations(
    workspace: str | Path,
    *,
    policy: GatePolicy,
    trust: CITrustPolicy,
    commit_sha: str | None,
    state_root: str | Path | None = None,
    now: datetime | None = None,
) -> tuple[TrustedCIValidation, ...]:
    if not trust.issuers or commit_sha is None:
        return ()
    root = resolve_workspace(workspace)
    directory = state_home(state_root) / workspace_locator_sha256(root) / "ci"
    if not directory.exists():
        return ()
    metadata = directory.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise CIEvidenceError("unsafe_ci_state", "CI state directory is unsafe")
    candidates = sorted(directory.iterdir(), key=lambda item: item.name)
    if len(candidates) > MAX_CI_RECEIPTS:
        raise CIEvidenceError("too_many_ci_receipts", "CI receipt count exceeds its bound")
    current_time = (_utc_now() if now is None else now).astimezone(timezone.utc)
    issuers = {item.issuer_id: item for item in trust.issuers}
    validations: list[TrustedCIValidation] = []
    for path in candidates:
        if path.suffix != ".json":
            raise CIEvidenceError("unexpected_ci_state", "CI state contains an unexpected file")
        receipt = _validate_receipt(read_bounded_json(path, maximum=MAX_CI_RECEIPT_BYTES))
        if receipt.get("workspace_sha256") != workspace_locator_sha256(root):
            raise CIEvidenceError("ci_receipt_workspace_mismatch", "CI receipt workspace differs")
        issuer = issuers.get(str(receipt.get("issuer_id")))
        if issuer is None:
            continue
        if (
            receipt.get("trust_policy_sha256") != trust.sha256
            or receipt.get("policy_sha256") != policy.sha256
            or receipt.get("commit_sha") != commit_sha
            or receipt.get("provider") != issuer.provider
            or receipt.get("verification_kind") != issuer.kind
            or _parse_timestamp(receipt.get("expires_at"), "expires_at") < current_time
        ):
            continue
        check_ids = tuple(str(item) for item in receipt["successful_check_ids"])
        if any(check_id not in issuer.check_ids for check_id in check_ids):
            raise CIEvidenceError("ci_receipt_check_mismatch", "CI receipt contains untrusted checks")
        policy_check_ids = set(policy.check_commands())
        if any(check_id not in policy_check_ids for check_id in check_ids):
            raise CIEvidenceError(
                "ci_receipt_check_mismatch",
                "CI receipt contains checks absent from the current gate policy",
            )
        validations.append(
            TrustedCIValidation(
                issuer_id=issuer.issuer_id,
                check_ids=check_ids,
                receipt_sha256=str(receipt["receipt_sha256"]),
            )
        )
    return tuple(validations)


def ci_status_document(
    workspace: str | Path,
    *,
    policy: GatePolicy,
    trust: CITrustPolicy,
    commit_sha: str | None,
    state_root: str | Path | None = None,
) -> dict[str, Any]:
    snapshot = workspace_snapshot(workspace)
    workspace_clean = (
        snapshot.complete
        and snapshot.changed_entries == 0
        and git_head(workspace) == commit_sha
    )
    validations = load_trusted_ci_validations(
        workspace,
        policy=policy,
        trust=trust,
        commit_sha=commit_sha,
        state_root=state_root,
    )
    return {
        "schema": "sessionsleuth.ci-status.v1",
        "commit_sha": commit_sha,
        "policy_sha256": policy.sha256,
        "trust_policy_sha256": trust.sha256,
        "trusted_issuer_count": len(trust.issuers),
        "workspace_clean": workspace_clean,
        "gate_eligible": workspace_clean and bool(validations),
        "valid_receipts": [
            {
                "issuer_id": item.issuer_id,
                "check_ids": list(item.check_ids),
                "receipt_sha256": item.receipt_sha256,
            }
            for item in validations
        ],
    }


def render_ci_status_text(value: Mapping[str, Any]) -> str:
    receipts = value.get("valid_receipts")
    lines = [
        f"CI trust issuers: {value.get('trusted_issuer_count')}",
        f"Current commit: {value.get('commit_sha') or 'unavailable'}",
        f"Workspace clean: {'yes' if value.get('workspace_clean') else 'no'}",
        f"Gate eligible: {'yes' if value.get('gate_eligible') else 'no'}",
        f"Valid CI receipts: {len(receipts) if isinstance(receipts, list) else 0}",
    ]
    if isinstance(receipts, list):
        for item in receipts:
            if isinstance(item, Mapping):
                checks = item.get("check_ids")
                rendered = ", ".join(str(check) for check in checks) if isinstance(checks, list) else ""
                lines.append(f"  {item.get('issuer_id')}: {rendered}")
    return "\n".join(lines) + "\n"
