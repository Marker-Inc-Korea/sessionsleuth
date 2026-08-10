"""Bounded, read-only coverage audit for completion-gate policies."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .gate_policy import GatePolicy, classify_policy_path, load_policy
from .gate_state import resolve_workspace
from .process import BoundedProcessError, run_bounded

POLICY_AUDIT_SCHEMA = "sessionsleuth.gate-policy-audit.v1"
DEFAULT_MAX_TRACKED_FILES = 100_000
MAX_TRACKED_FILES = 100_000
MAX_TRACKED_PATH_BYTES = 8 * 1024 * 1024
MAX_FALLBACK_SAMPLES = 50
GIT_TIMEOUT_SECONDS = 5.0
_WORKSPACE_DOMAIN = b"sessionsleuth-policy-audit-workspace-v1\0"
_PATH_DOMAIN = b"sessionsleuth-policy-audit-path-v1\0"


class PolicyAuditError(ValueError):
    """A repository cannot be audited within the declared safety bounds."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _digest(value: str, domain: bytes) -> str:
    return hashlib.sha256(domain + value.encode("utf-8")).hexdigest()


def _path_digest(path: str, workspace_sha256: str) -> str:
    return hashlib.sha256(
        _PATH_DOMAIN + bytes.fromhex(workspace_sha256) + path.encode("utf-8")
    ).hexdigest()


def _tracked_paths(workspace: Path, *, max_files: int) -> tuple[str, ...]:
    if (
        not isinstance(max_files, int)
        or isinstance(max_files, bool)
        or not 1 <= max_files <= MAX_TRACKED_FILES
    ):
        raise PolicyAuditError(
            "invalid_audit_limit",
            f"max_files must be an integer from 1 to {MAX_TRACKED_FILES}",
        )
    git = shutil.which("git")
    if git is None:
        raise PolicyAuditError("git_unavailable", "git is required for policy audit")
    environment = dict(os.environ)
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    environment["LC_ALL"] = "C"
    try:
        result = run_bounded(
            [
                git,
                "-c",
                "core.fsmonitor=false",
                "ls-files",
                "-z",
                "--cached",
                "--full-name",
            ],
            cwd=workspace,
            environment=environment,
            max_stdout_bytes=MAX_TRACKED_PATH_BYTES,
            timeout_seconds=GIT_TIMEOUT_SECONDS,
        )
    except BoundedProcessError as exc:
        if exc.code == "process_output_too_large":
            raise PolicyAuditError(
                "tracked_paths_too_large",
                "Git tracked-path output exceeds the bounded input size",
            ) from exc
        if exc.code == "process_timeout":
            raise PolicyAuditError(
                "git_audit_timeout",
                "Git tracked-path discovery exceeded five seconds",
            ) from exc
        raise PolicyAuditError(
            "git_audit_failed",
            "Git tracked-path discovery could not run",
        ) from exc
    except OSError as exc:
        raise PolicyAuditError(
            "git_audit_failed",
            "Git tracked-path discovery could not run",
        ) from exc
    raw = result.stdout
    if result.returncode != 0:
        raise PolicyAuditError(
            "not_git_repository",
            "policy audit requires a Git worktree",
        )
    if len(raw) > MAX_TRACKED_PATH_BYTES or (raw and not raw.endswith(b"\0")):
        raise PolicyAuditError(
            "invalid_git_output",
            "Git returned malformed or oversized tracked-path output",
        )
    encoded_paths = raw[:-1].split(b"\0") if raw else []
    if len(encoded_paths) > max_files:
        raise PolicyAuditError(
            "too_many_tracked_files",
            f"repository exceeds the configured {max_files} tracked-file limit",
        )
    paths: list[str] = []
    seen: set[str] = set()
    for encoded in encoded_paths:
        try:
            path = encoded.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PolicyAuditError(
                "non_utf8_git_path",
                "policy audit requires UTF-8 Git paths",
            ) from exc
        if (
            not path
            or path.startswith("/")
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise PolicyAuditError(
                "unsafe_git_path",
                "Git returned an unsafe repository-relative path",
            )
        if path not in seen:
            paths.append(path)
            seen.add(path)
    return tuple(paths)


def audit_policy_coverage(
    workspace: str | Path,
    *,
    policy: GatePolicy | None = None,
    show_paths: bool = False,
    max_files: int = DEFAULT_MAX_TRACKED_FILES,
) -> dict[str, Any]:
    """Classify tracked paths without reading files or executing policy commands."""

    candidate = Path(workspace).expanduser().resolve(strict=True)
    if not candidate.is_dir():
        raise PolicyAuditError("invalid_workspace", "policy audit workspace must be a directory")
    root = resolve_workspace(candidate)
    active_policy = policy if policy is not None else load_policy(root)
    paths = _tracked_paths(root, max_files=max_files)
    workspace_sha256 = _digest(str(root), _WORKSPACE_DOMAIN)
    counts = {
        "explicit_required": 0,
        "exempt": 0,
        "generic_fallback": 0,
    }
    required_checks = tuple(item for item in active_policy.checks if item.required)
    check_counts = {item.check_id: 0 for item in required_checks}
    fallback_samples: list[dict[str, str]] = []
    for path in paths:
        category, check_ids = classify_policy_path(active_policy, path)
        counts[category] += 1
        for check_id in check_ids:
            check_counts[check_id] += 1
        if category == "generic_fallback" and len(fallback_samples) < MAX_FALLBACK_SAMPLES:
            sample = {"path_sha256": _path_digest(path, workspace_sha256)}
            if show_paths:
                sample["path"] = path
            fallback_samples.append(sample)
    nonexempt = counts["explicit_required"] + counts["generic_fallback"]
    coverage_percent = (
        round(100 * counts["explicit_required"] / nonexempt, 2)
        if nonexempt
        else 100.0
    )
    return {
        "schema": POLICY_AUDIT_SCHEMA,
        "generated_at": _utc_now(),
        "status": "pass" if counts["generic_fallback"] == 0 else "warn",
        "policy_sha256": active_policy.sha256,
        "policy_source": active_policy.source,
        "workspace_sha256": workspace_sha256,
        "tracked_file_count": len(paths),
        "coverage": {
            **counts,
            "explicit_coverage_percent": coverage_percent,
        },
        "checks": [
            {
                "check_id": item.check_id,
                "matched_file_count": check_counts[item.check_id],
            }
            for item in required_checks
        ],
        "generic_fallback_samples": fallback_samples,
        "limits": {
            "max_files": max_files,
            "max_path_bytes": MAX_TRACKED_PATH_BYTES,
            "max_samples": MAX_FALLBACK_SAMPLES,
            "git_timeout_seconds": GIT_TIMEOUT_SECONDS,
        },
        "privacy": {"raw_paths_included": bool(show_paths)},
    }


def render_policy_audit_text(report: Mapping[str, Any]) -> str:
    """Render a compact local operator view of a policy audit report."""

    coverage = report.get("coverage")
    if not isinstance(coverage, Mapping):
        raise PolicyAuditError("invalid_audit_report", "audit report has no coverage object")
    lines = [
        f"Policy coverage audit: {str(report.get('status', 'unknown')).upper()}",
        f"Tracked files: {report.get('tracked_file_count')}",
        f"Explicit required checks: {coverage.get('explicit_required')}",
        f"Policy-exempt files: {coverage.get('exempt')}",
        f"Generic fallback files: {coverage.get('generic_fallback')}",
        f"Explicit coverage: {coverage.get('explicit_coverage_percent')}%",
    ]
    checks = report.get("checks")
    if isinstance(checks, list) and checks:
        lines.append("Required check coverage:")
        for item in checks:
            if isinstance(item, Mapping):
                lines.append(f"  {item.get('check_id')}: {item.get('matched_file_count')} files")
    samples = report.get("generic_fallback_samples")
    privacy = report.get("privacy")
    if (
        isinstance(samples, list)
        and samples
        and isinstance(privacy, Mapping)
        and privacy.get("raw_paths_included") is True
    ):
        lines.append("Generic fallback samples:")
        for item in samples:
            if isinstance(item, Mapping) and isinstance(item.get("path"), str):
                lines.append(f"  {json.dumps(item['path'], ensure_ascii=False)}")
    if coverage.get("generic_fallback"):
        lines.append("Action: map fallback paths to an explicit check or a reviewed exemption.")
    return "\n".join(lines) + "\n"
