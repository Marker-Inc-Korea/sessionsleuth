"""Strict, zero-dependency policy contracts for the completion gate."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shlex
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

from .jsonutil import StrictJsonError, loads_strict

POLICY_SCHEMA = "sessionsleuth.gate-policy.v1"
POLICY_RELATIVE_PATH = Path(".sessionsleuth/policy.json")
MAX_POLICY_BYTES = 256 * 1024
_ID_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_MODES = frozenset({"advisory", "enforce"})
_SESSION_AUDIT_MODES = frozenset({"off", "advisory", "enforce"})
_SESSION_AUDIT_EXTRACTORS = frozenset({"auto", "codex", "claude-code"})
_SESSION_AUDIT_REVIEWERS = frozenset(
    {"auto", "codex", "claude-code", "consensus"}
)
_TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "mode",
        "max_retries",
        "allow_unverified_paths",
        "checks",
        "session_audit",
    }
)
_CHECK_KEYS = frozenset({"id", "command", "paths", "required"})
_SESSION_AUDIT_KEYS = frozenset(
    {
        "mode",
        "max_retries",
        "timeout_seconds",
        "max_budget_usd",
        "extractor",
        "reviewer",
    }
)
PathCoverage = Literal["explicit_required", "exempt", "generic_fallback"]


class PolicyError(ValueError):
    """A policy is missing, unsafe, or violates the versioned contract."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CheckPolicy:
    check_id: str
    command: str
    paths: tuple[str, ...]
    required: bool = True


@dataclass(frozen=True)
class SessionAuditGatePolicy:
    mode: Literal["off", "advisory", "enforce"]
    max_retries: int
    timeout_seconds: int
    max_budget_usd: float
    extractor: Literal["auto", "codex", "claude-code"]
    reviewer: Literal["auto", "codex", "claude-code", "consensus"]
    configured: bool

    @property
    def enabled(self) -> bool:
        return self.mode != "off"


@dataclass(frozen=True)
class GatePolicy:
    mode: Literal["advisory", "enforce"]
    max_retries: int
    allow_unverified_paths: tuple[str, ...]
    checks: tuple[CheckPolicy, ...]
    session_audit: SessionAuditGatePolicy
    source: Literal["file", "default"]
    path: Path | None
    sha256: str

    def check_commands(self) -> dict[str, str]:
        return {item.check_id: item.command for item in self.checks if item.required}


def _canonical_digest(value: dict[str, Any]) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(b"sessionsleuth-gate-policy-v1\0" + encoded).hexdigest()


def _string_list(value: Any, name: str, *, maximum: int = 128) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum:
        raise PolicyError("invalid_policy", f"{name} must be a bounded JSON array")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 512 or "\x00" in item:
            raise PolicyError("invalid_policy", f"{name} contains an invalid string")
        result.append(item.replace("\\", "/"))
    return tuple(dict.fromkeys(result))


def _session_audit_policy(value: Any) -> SessionAuditGatePolicy:
    if value is None:
        return SessionAuditGatePolicy(
            mode="off",
            max_retries=2,
            timeout_seconds=300,
            max_budget_usd=2.0,
            extractor="auto",
            reviewer="auto",
            configured=False,
        )
    if not isinstance(value, dict) or set(value) != _SESSION_AUDIT_KEYS:
        raise PolicyError(
            "invalid_policy",
            "session_audit must contain only the complete supported field set",
        )
    mode = value.get("mode")
    max_retries = value.get("max_retries")
    timeout_seconds = value.get("timeout_seconds")
    max_budget_usd = value.get("max_budget_usd")
    extractor = value.get("extractor")
    reviewer = value.get("reviewer")
    if mode not in _SESSION_AUDIT_MODES:
        raise PolicyError(
            "invalid_policy",
            "session_audit mode must be off, advisory, or enforce",
        )
    if (
        not isinstance(max_retries, int)
        or isinstance(max_retries, bool)
        or not 1 <= max_retries <= 4
    ):
        raise PolicyError(
            "invalid_policy",
            "session_audit max_retries must be an integer from 1 to 4",
        )
    if (
        not isinstance(timeout_seconds, int)
        or isinstance(timeout_seconds, bool)
        or not 30 <= timeout_seconds <= 900
    ):
        raise PolicyError(
            "invalid_policy",
            "session_audit timeout_seconds must be an integer from 30 to 900",
        )
    if (
        not isinstance(max_budget_usd, int | float)
        or isinstance(max_budget_usd, bool)
        or not 0 < float(max_budget_usd) <= 20
    ):
        raise PolicyError(
            "invalid_policy",
            "session_audit max_budget_usd must be greater than 0 and at most 20",
        )
    normalized_extractor = (
        "claude-code" if extractor == "claude" else extractor
    )
    normalized_reviewer = "claude-code" if reviewer == "claude" else reviewer
    if normalized_extractor not in _SESSION_AUDIT_EXTRACTORS:
        raise PolicyError(
            "invalid_policy",
            "session_audit extractor must be auto, codex, or claude-code",
        )
    if normalized_reviewer not in _SESSION_AUDIT_REVIEWERS:
        raise PolicyError(
            "invalid_policy",
            "session_audit reviewer must be auto, codex, claude-code, or consensus",
        )
    return SessionAuditGatePolicy(
        mode=mode,
        max_retries=max_retries,
        timeout_seconds=timeout_seconds,
        max_budget_usd=float(max_budget_usd),
        extractor=cast(
            Literal["auto", "codex", "claude-code"], normalized_extractor
        ),
        reviewer=cast(
            Literal["auto", "codex", "claude-code", "consensus"],
            normalized_reviewer,
        ),
        configured=True,
    )


def _validate_policy(value: Any, *, path: Path | None, source: str) -> GatePolicy:
    if not isinstance(value, dict):
        raise PolicyError("invalid_policy", "gate policy must be a JSON object")
    unknown = set(value) - _TOP_LEVEL_KEYS
    if unknown:
        raise PolicyError(
            "invalid_policy",
            f"gate policy contains unknown fields: {', '.join(sorted(unknown))}",
        )
    if value.get("schema") != POLICY_SCHEMA:
        raise PolicyError("unsupported_policy", f"policy schema must be {POLICY_SCHEMA}")
    mode = value.get("mode")
    if mode not in _MODES:
        raise PolicyError("invalid_policy", "mode must be advisory or enforce")
    max_retries = value.get("max_retries")
    if not isinstance(max_retries, int) or isinstance(max_retries, bool) or not 1 <= max_retries <= 8:
        raise PolicyError("invalid_policy", "max_retries must be an integer from 1 to 8")
    allow = _string_list(value.get("allow_unverified_paths"), "allow_unverified_paths")
    session_audit = _session_audit_policy(value.get("session_audit"))
    raw_checks = value.get("checks")
    if not isinstance(raw_checks, list) or len(raw_checks) > 64:
        raise PolicyError("invalid_policy", "checks must be a bounded JSON array")
    checks: list[CheckPolicy] = []
    seen: set[str] = set()
    for raw in raw_checks:
        if not isinstance(raw, dict) or set(raw) - _CHECK_KEYS:
            raise PolicyError("invalid_policy", "a check contains unknown or invalid fields")
        check_id = raw.get("id")
        command = raw.get("command")
        required = raw.get("required", True)
        if not isinstance(check_id, str) or not _ID_RE.fullmatch(check_id):
            raise PolicyError("invalid_policy", "check id must use lowercase letters, digits, _ or -")
        if check_id in seen:
            raise PolicyError("invalid_policy", f"duplicate check id: {check_id}")
        if not isinstance(command, str) or not command.strip() or len(command) > 2048 or "\x00" in command:
            raise PolicyError("invalid_policy", f"check {check_id} has an invalid command")
        if not _tokens(command.strip()):
            raise PolicyError(
                "invalid_policy",
                f"check {check_id} command contains shell control operators or invalid quoting",
            )
        if not isinstance(required, bool):
            raise PolicyError("invalid_policy", f"check {check_id} required must be boolean")
        paths = _string_list(raw.get("paths"), f"check {check_id} paths")
        if not paths:
            raise PolicyError("invalid_policy", f"check {check_id} needs at least one path pattern")
        checks.append(CheckPolicy(check_id, command.strip(), paths, required))
        seen.add(check_id)
    normalized = {
        "schema": POLICY_SCHEMA,
        "mode": mode,
        "max_retries": max_retries,
        "allow_unverified_paths": list(allow),
        "checks": [
            {
                "id": item.check_id,
                "command": item.command,
                "paths": list(item.paths),
                "required": item.required,
            }
            for item in checks
        ],
    }
    if session_audit.configured:
        normalized["session_audit"] = {
            "mode": session_audit.mode,
            "max_retries": session_audit.max_retries,
            "timeout_seconds": session_audit.timeout_seconds,
            "max_budget_usd": session_audit.max_budget_usd,
            "extractor": session_audit.extractor,
            "reviewer": session_audit.reviewer,
        }
    return GatePolicy(
        mode=mode,
        max_retries=max_retries,
        allow_unverified_paths=allow,
        checks=tuple(checks),
        session_audit=session_audit,
        source="file" if source == "file" else "default",
        path=path,
        sha256=_canonical_digest(normalized),
    )


def default_policy(*, mode: str = "advisory") -> GatePolicy:
    """Return a safe fallback. Missing policy files never enable enforcement."""

    value = {
        "schema": POLICY_SCHEMA,
        "mode": mode,
        "max_retries": 3,
        "allow_unverified_paths": [
            "**/*.md",
            "**/*.mdx",
            "LICENSE",
            "CODE_OF_CONDUCT.md",
            "SECURITY.md",
            "SUPPORT.md",
        ],
        "checks": [],
    }
    return _validate_policy(value, path=None, source="default")


def _read_policy_file(path: Path) -> Any:
    try:
        metadata = path.lstat()
    except FileNotFoundError as exc:
        raise PolicyError("policy_missing", "policy file does not exist") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise PolicyError("unsafe_policy", "policy must be a regular non-symlink file")
    if metadata.st_size > MAX_POLICY_BYTES:
        raise PolicyError("policy_too_large", "policy exceeds the bounded input size")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(MAX_POLICY_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_POLICY_BYTES:
            raise PolicyError("policy_too_large", "policy exceeds the bounded input size")
        if (
            (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or opened.st_size != metadata.st_size
            or opened.st_mtime_ns != metadata.st_mtime_ns
            or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
        ):
            raise PolicyError("policy_changed", "policy changed while it was read")
        value = loads_strict(raw.decode("utf-8"))
    except PolicyError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except (OSError, UnicodeDecodeError, StrictJsonError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise PolicyError("invalid_policy", "policy is not valid UTF-8 JSON") from exc
    return value


def load_policy_file(path: str | Path) -> GatePolicy:
    """Load an explicit policy with the same safety checks as the live gate."""

    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    return _validate_policy(
        _read_policy_file(candidate),
        path=candidate,
        source="file",
    )


def load_policy(workspace: str | Path) -> GatePolicy:
    path = Path(workspace) / POLICY_RELATIVE_PATH
    if path.parent.is_symlink():
        raise PolicyError(
            "unsafe_policy_directory",
            "policy directory must be a non-symlink directory",
        )
    try:
        value = _read_policy_file(path)
    except PolicyError as exc:
        if exc.code == "policy_missing":
            return default_policy()
        raise
    return _validate_policy(value, path=path, source="file")


def _path_matches(path: str, pattern: str) -> bool:
    normalized = path.replace("\\", "/")
    candidate = pattern.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    while candidate.startswith("./"):
        candidate = candidate[2:]
    if fnmatch.fnmatchcase(normalized, candidate):
        return True
    return candidate.startswith("**/") and fnmatch.fnmatchcase(normalized, candidate[3:])


def classify_policy_path(
    policy: GatePolicy,
    path: str,
) -> tuple[PathCoverage, tuple[str, ...]]:
    """Classify one path using the same precedence as the live completion gate."""

    if any(_path_matches(path, pattern) for pattern in policy.allow_unverified_paths):
        return "exempt", ()
    matched = tuple(
        sorted(
            item.check_id
            for item in policy.checks
            if item.required
            and any(_path_matches(path, pattern) for pattern in item.paths)
        )
    )
    if matched:
        return "explicit_required", matched
    return "generic_fallback", ()


def requirements_for_paths(
    policy: GatePolicy,
    paths: tuple[str, ...],
    *,
    unknown_paths: bool,
) -> tuple[tuple[str, ...], bool]:
    """Return required check IDs and whether the mutation is fully exempt."""

    required_checks = tuple(item for item in policy.checks if item.required)
    if unknown_paths or not paths:
        return tuple(item.check_id for item in required_checks), False
    classifications = tuple(classify_policy_path(policy, path) for path in paths)
    exempt = all(category == "exempt" for category, _check_ids in classifications)
    if exempt:
        return (), True
    matched = {
        check_id
        for category, check_ids in classifications
        if category == "explicit_required"
        for check_id in check_ids
    }
    return tuple(sorted(matched)), False


def _tokens(command: str) -> tuple[str, ...]:
    if "\n" in command or "\r" in command:
        return ()
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
        lexer.whitespace_split = True
        lexer.commenters = ""
        values = list(lexer)
    except ValueError:
        return ()
    if not values or any(value and set(value) <= set(";&|<>") for value in values):
        return ()
    values = _strip_nice_wrapper(values)
    if not values:
        return ()
    executable = Path(values[0]).name
    values[0] = "python" if re.fullmatch(r"python(?:3(?:\.\d+)*)?", executable) else executable
    return tuple(values)


def _strip_nice_wrapper(values: list[str]) -> list[str]:
    """Ignore a bounded scheduling wrapper without weakening command semantics."""

    if Path(values[0]).name != "nice":
        return values
    index = 1
    while index < len(values):
        value = values[index]
        if value == "--":
            index += 1
            break
        if value in {"-n", "--adjustment"}:
            if index + 1 >= len(values) or not re.fullmatch(
                r"[+-]?\d+", values[index + 1]
            ):
                return values
            index += 2
            continue
        if re.fullmatch(r"--adjustment=[+-]?\d+", value) or re.fullmatch(
            r"-\d+", value
        ):
            index += 1
            continue
        if value.startswith("-"):
            return values
        break
    return values[index:]


def normalized_command_argv(command: str) -> tuple[str, ...]:
    """Return the normalized argv contract used by gate command matching."""

    return _tokens(command)


def command_matches(observed: str, configured: str) -> bool:
    """Match a configured argv prefix without evaluating project-controlled regex."""

    actual = _tokens(observed)
    expected = _tokens(configured)
    return bool(expected) and len(actual) >= len(expected) and actual[: len(expected)] == expected


def matched_checks(policy: GatePolicy, command: str) -> tuple[str, ...]:
    return tuple(
        item.check_id
        for item in policy.checks
        if item.required and command_matches(command, item.command)
    )


def policy_document(policy: GatePolicy) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema": POLICY_SCHEMA,
        "mode": policy.mode,
        "max_retries": policy.max_retries,
        "allow_unverified_paths": list(policy.allow_unverified_paths),
        "checks": [
            {
                "id": item.check_id,
                "command": item.command,
                "paths": list(item.paths),
                "required": item.required,
            }
            for item in policy.checks
        ],
    }
    if policy.session_audit.configured:
        document["session_audit"] = {
            "mode": policy.session_audit.mode,
            "max_retries": policy.session_audit.max_retries,
            "timeout_seconds": policy.session_audit.timeout_seconds,
            "max_budget_usd": policy.session_audit.max_budget_usd,
            "extractor": policy.session_audit.extractor,
            "reviewer": policy.session_audit.reviewer,
        }
    return document


def suggested_policy(
    workspace: str | Path,
    *,
    mode: str,
    session_audit_mode: str = "off",
    session_audit_reviewer: str = "auto",
    session_audit_max_retries: int = 2,
) -> GatePolicy:
    root = Path(workspace)
    checks: list[dict[str, Any]] = []
    if (root / "pyproject.toml").is_file() and (root / "tests").is_dir():
        checks.append(
            {
                "id": "python-tests",
                "command": "python3 -m pytest",
                "paths": ["**/*.py", "pyproject.toml", "tests/**"],
                "required": True,
            }
        )
    package_json = root / "package.json"
    if package_json.is_file():
        try:
            package = loads_strict(package_json.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, StrictJsonError):
            package = None
        scripts = package.get("scripts") if isinstance(package, dict) else None
        if isinstance(scripts, dict) and isinstance(scripts.get("test"), str):
            checks.append(
                {
                    "id": "javascript-tests",
                    "command": "npm test",
                    "paths": ["**/*.js", "**/*.jsx", "**/*.ts", "**/*.tsx", "package*.json"],
                    "required": True,
                }
            )
    if (root / "Cargo.toml").is_file():
        checks.append(
            {
                "id": "rust-tests",
                "command": "cargo test",
                "paths": ["**/*.rs", "Cargo.toml", "Cargo.lock"],
                "required": True,
            }
        )
    if (root / "go.mod").is_file():
        checks.append(
            {
                "id": "go-tests",
                "command": "go test ./...",
                "paths": ["**/*.go", "go.mod", "go.sum"],
                "required": True,
            }
        )
    value = policy_document(default_policy(mode=mode))
    value["checks"] = checks
    if session_audit_mode != "off":
        value["session_audit"] = {
            "mode": session_audit_mode,
            "max_retries": session_audit_max_retries,
            "timeout_seconds": 300,
            "max_budget_usd": 2.0,
            "extractor": "auto",
            "reviewer": session_audit_reviewer,
        }
    return _validate_policy(value, path=root / POLICY_RELATIVE_PATH, source="file")


def write_suggested_policy(
    workspace: str | Path,
    *,
    mode: str,
    session_audit_mode: str = "off",
    session_audit_reviewer: str = "auto",
    session_audit_max_retries: int = 2,
    dry_run: bool = False,
) -> tuple[Path, GatePolicy, bool]:
    root = Path(workspace).resolve(strict=True)
    policy = suggested_policy(
        root,
        mode=mode,
        session_audit_mode=session_audit_mode,
        session_audit_reviewer=session_audit_reviewer,
        session_audit_max_retries=session_audit_max_retries,
    )
    path = root / POLICY_RELATIVE_PATH
    if path.exists() or path.is_symlink():
        return path, load_policy(root), False
    if dry_run:
        return path, policy, True
    directory = path.parent
    directory.mkdir(mode=0o755, parents=False, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise PolicyError("unsafe_policy_directory", "policy directory must be a regular directory")
    content = json.dumps(policy_document(policy), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o644)
        with os.fdopen(descriptor, "w", encoding="utf-8", closefd=True) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise PolicyError("policy_write_failed", "policy could not be created") from exc
    return path, policy, True
