"""Strict trust policy for externally verified CI evidence."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .jsonutil import StrictJsonError, loads_strict

CI_TRUST_SCHEMA = "sessionsleuth.ci-trust-policy.v1"
CI_TRUST_RELATIVE_PATH = Path(".sessionsleuth/ci-trust.json")
MAX_CI_TRUST_BYTES = 256 * 1024
_ID_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_KEY_ID_RE = re.compile(r"[0-9a-f]{16}")
_REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+")
_PROVIDERS = frozenset({"generic", "github-actions", "gitlab-ci"})
_KINDS = frozenset({"github-attestation", "hmac-sha256"})
_TOP_LEVEL_KEYS = frozenset({"schema", "issuers"})
_ISSUER_KEYS = frozenset(
    {
        "id",
        "kind",
        "provider",
        "repository",
        "check_ids",
        "max_age_seconds",
        "key_id",
        "signer_workflow",
        "source_ref",
        "require_protected_ref",
        "deny_self_hosted_runners",
    }
)


class CITrustError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CITrustIssuer:
    issuer_id: str
    kind: Literal["github-attestation", "hmac-sha256"]
    provider: Literal["generic", "github-actions", "gitlab-ci"]
    repository: str
    check_ids: tuple[str, ...]
    max_age_seconds: int
    key_id: str | None
    signer_workflow: str | None
    source_ref: str | None
    require_protected_ref: bool
    deny_self_hosted_runners: bool


@dataclass(frozen=True)
class CITrustPolicy:
    issuers: tuple[CITrustIssuer, ...]
    source: Literal["file", "default"]
    path: Path | None
    sha256: str

    def issuer(self, issuer_id: str) -> CITrustIssuer:
        for item in self.issuers:
            if item.issuer_id == issuer_id:
                return item
        raise CITrustError("unknown_ci_issuer", f"CI issuer is not trusted: {issuer_id}")


def _canonical_digest(value: dict[str, Any]) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(b"sessionsleuth-ci-trust-policy-v1\0" + encoded).hexdigest()


def _optional_string(value: Any, name: str, *, maximum: int = 512) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise CITrustError("invalid_ci_trust", f"{name} is invalid")
    return value


def _validate_issuer(value: Any) -> CITrustIssuer:
    if not isinstance(value, dict) or set(value) != _ISSUER_KEYS:
        raise CITrustError("invalid_ci_trust", "CI issuer fields are incomplete or unknown")
    issuer_id = value.get("id")
    kind = value.get("kind")
    provider = value.get("provider")
    repository = value.get("repository")
    check_ids = value.get("check_ids")
    max_age = value.get("max_age_seconds")
    deny_self_hosted = value.get("deny_self_hosted_runners")
    require_protected = value.get("require_protected_ref")
    if not isinstance(issuer_id, str) or not _ID_RE.fullmatch(issuer_id):
        raise CITrustError("invalid_ci_trust", "CI issuer id is invalid")
    if kind not in _KINDS:
        raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} kind is invalid")
    if provider not in _PROVIDERS:
        raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} provider is invalid")
    if (
        not isinstance(repository, str)
        or len(repository) > 512
        or not _REPOSITORY_RE.fullmatch(repository)
    ):
        raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} repository is invalid")
    if not isinstance(check_ids, list) or not 1 <= len(check_ids) <= 64:
        raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} check_ids are invalid")
    normalized_checks: list[str] = []
    for check_id in check_ids:
        if not isinstance(check_id, str) or not _ID_RE.fullmatch(check_id):
            raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} check id is invalid")
        normalized_checks.append(check_id)
    if len(set(normalized_checks)) != len(normalized_checks):
        raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} check ids repeat")
    if (
        not isinstance(max_age, int)
        or isinstance(max_age, bool)
        or not 60 <= max_age <= 604_800
    ):
        raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} max age is invalid")
    if not isinstance(deny_self_hosted, bool):
        raise CITrustError(
            "invalid_ci_trust",
            f"CI issuer {issuer_id} deny_self_hosted_runners must be boolean",
        )
    if not isinstance(require_protected, bool):
        raise CITrustError(
            "invalid_ci_trust",
            f"CI issuer {issuer_id} require_protected_ref must be boolean",
        )
    key_id = _optional_string(value.get("key_id"), f"CI issuer {issuer_id} key_id", maximum=16)
    signer = _optional_string(
        value.get("signer_workflow"),
        f"CI issuer {issuer_id} signer_workflow",
    )
    source_ref = _optional_string(value.get("source_ref"), f"CI issuer {issuer_id} source_ref")
    if kind == "github-attestation":
        if provider != "github-actions" or key_id is not None:
            raise CITrustError(
                "invalid_ci_trust",
                f"CI issuer {issuer_id} GitHub attestation fields are inconsistent",
            )
        if repository.count("/") != 1 or signer is None or "/.github/workflows/" not in signer:
            raise CITrustError(
                "invalid_ci_trust",
                f"CI issuer {issuer_id} needs an exact GitHub signer workflow",
            )
        if source_ref is not None and not source_ref.startswith("refs/"):
            raise CITrustError("invalid_ci_trust", f"CI issuer {issuer_id} source_ref is invalid")
    else:
        if key_id is None or not _KEY_ID_RE.fullmatch(key_id):
            raise CITrustError(
                "invalid_ci_trust",
                f"CI issuer {issuer_id} needs a 16-hex HMAC key id",
            )
        if signer is not None or deny_self_hosted:
            raise CITrustError(
                "invalid_ci_trust",
                f"CI issuer {issuer_id} HMAC fields are inconsistent",
            )
    return CITrustIssuer(
        issuer_id=issuer_id,
        kind=kind,
        provider=provider,
        repository=repository,
        check_ids=tuple(normalized_checks),
        max_age_seconds=max_age,
        key_id=key_id,
        signer_workflow=signer,
        source_ref=source_ref,
        require_protected_ref=require_protected,
        deny_self_hosted_runners=deny_self_hosted,
    )


def trust_policy_document(policy: CITrustPolicy) -> dict[str, Any]:
    return {
        "schema": CI_TRUST_SCHEMA,
        "issuers": [
            {
                "id": item.issuer_id,
                "kind": item.kind,
                "provider": item.provider,
                "repository": item.repository,
                "check_ids": list(item.check_ids),
                "max_age_seconds": item.max_age_seconds,
                "key_id": item.key_id,
                "signer_workflow": item.signer_workflow,
                "source_ref": item.source_ref,
                "require_protected_ref": item.require_protected_ref,
                "deny_self_hosted_runners": item.deny_self_hosted_runners,
            }
            for item in policy.issuers
        ],
    }


def _validate_policy(value: Any, *, path: Path | None, source: str) -> CITrustPolicy:
    if not isinstance(value, dict) or set(value) != _TOP_LEVEL_KEYS:
        raise CITrustError("invalid_ci_trust", "CI trust policy fields are incomplete or unknown")
    if value.get("schema") != CI_TRUST_SCHEMA:
        raise CITrustError("unsupported_ci_trust", f"schema must be {CI_TRUST_SCHEMA}")
    raw_issuers = value.get("issuers")
    if not isinstance(raw_issuers, list) or len(raw_issuers) > 32:
        raise CITrustError("invalid_ci_trust", "CI trust issuers must be a bounded array")
    issuers = tuple(_validate_issuer(item) for item in raw_issuers)
    ids = [item.issuer_id for item in issuers]
    if len(set(ids)) != len(ids):
        raise CITrustError("invalid_ci_trust", "CI issuer ids must be unique")
    document = {
        "schema": CI_TRUST_SCHEMA,
        "issuers": [
            {
                "id": item.issuer_id,
                "kind": item.kind,
                "provider": item.provider,
                "repository": item.repository,
                "check_ids": list(item.check_ids),
                "max_age_seconds": item.max_age_seconds,
                "key_id": item.key_id,
                "signer_workflow": item.signer_workflow,
                "source_ref": item.source_ref,
                "require_protected_ref": item.require_protected_ref,
                "deny_self_hosted_runners": item.deny_self_hosted_runners,
            }
            for item in issuers
        ],
    }
    return CITrustPolicy(
        issuers=issuers,
        source="file" if source == "file" else "default",
        path=path,
        sha256=_canonical_digest(document),
    )


def default_ci_trust() -> CITrustPolicy:
    return _validate_policy(
        {"schema": CI_TRUST_SCHEMA, "issuers": []},
        path=None,
        source="default",
    )


def _read_policy(path: Path) -> Any:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        raise
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise CITrustError("unsafe_ci_trust", "CI trust policy must be a regular non-symlink file")
    if metadata.st_size > MAX_CI_TRUST_BYTES:
        raise CITrustError("ci_trust_too_large", "CI trust policy exceeds its size bound")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(MAX_CI_TRUST_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_CI_TRUST_BYTES:
            raise CITrustError("ci_trust_too_large", "CI trust policy exceeds its size bound")
        if (
            (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or opened.st_size != metadata.st_size
            or opened.st_mtime_ns != metadata.st_mtime_ns
            or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
        ):
            raise CITrustError("ci_trust_changed", "CI trust policy changed while read")
        return loads_strict(raw.decode("utf-8"))
    except CITrustError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except (OSError, UnicodeDecodeError, StrictJsonError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise CITrustError("invalid_ci_trust", "CI trust policy is not strict UTF-8 JSON") from exc


def load_ci_trust(workspace: str | Path) -> CITrustPolicy:
    path = Path(workspace) / CI_TRUST_RELATIVE_PATH
    if path.parent.is_symlink():
        raise CITrustError("unsafe_ci_trust_directory", "CI trust directory must not be a symlink")
    try:
        value = _read_policy(path)
    except FileNotFoundError:
        return default_ci_trust()
    return _validate_policy(value, path=path, source="file")


def write_ci_trust(
    workspace: str | Path,
    issuer: CITrustIssuer,
    *,
    dry_run: bool = False,
) -> tuple[Path, CITrustPolicy, bool]:
    root = Path(workspace).resolve(strict=True)
    path = root / CI_TRUST_RELATIVE_PATH
    if path.exists() or path.is_symlink():
        return path, load_ci_trust(root), False
    provisional = CITrustPolicy((issuer,), "file", path, "")
    policy = _validate_policy(trust_policy_document(provisional), path=path, source="file")
    if dry_run:
        return path, policy, True
    directory = path.parent
    directory.mkdir(mode=0o755, parents=False, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise CITrustError("unsafe_ci_trust_directory", "CI trust directory is unsafe")
    content = json.dumps(trust_policy_document(policy), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o644)
        with os.fdopen(descriptor, "w", encoding="utf-8", closefd=True) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise CITrustError("ci_trust_write_failed", "CI trust policy could not be created") from exc
    return path, policy, True


def make_ci_trust_issuer(
    *,
    issuer_id: str,
    kind: str,
    provider: str,
    repository: str,
    check_ids: tuple[str, ...],
    max_age_seconds: int,
    key_id: str | None,
    signer_workflow: str | None,
    source_ref: str | None,
    require_protected_ref: bool,
    deny_self_hosted_runners: bool,
) -> CITrustIssuer:
    return _validate_issuer(
        {
            "id": issuer_id,
            "kind": kind,
            "provider": provider,
            "repository": repository,
            "check_ids": list(check_ids),
            "max_age_seconds": max_age_seconds,
            "key_id": key_id,
            "signer_workflow": signer_workflow,
            "source_ref": source_ref,
            "require_protected_ref": require_protected_ref,
            "deny_self_hosted_runners": deny_self_hosted_runners,
        }
    )
