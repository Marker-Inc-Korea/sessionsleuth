"""Private hash-chained evidence state for native agent hooks."""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .jsonutil import StrictJsonError, loads_strict

LEDGER_SCHEMA = "sessionsleuth.gate-event.v1"
RECEIPT_SCHEMA = "sessionsleuth.gate-receipt.v1"
MAX_LEDGER_BYTES = 16 * 1024 * 1024
MAX_EVENT_BYTES = 256 * 1024
MAX_LEDGER_EVENTS = 100_000
MAX_STATE_ENTRIES = 1024
MAX_GIT_STATUS_BYTES = 4 * 1024 * 1024
MAX_GIT_DIFF_BYTES = 16 * 1024 * 1024
MAX_UNTRACKED_BYTES = 32 * 1024 * 1024
MAX_UNTRACKED_FILE_BYTES = 8 * 1024 * 1024
MAX_UNTRACKED_FILES = 10_000
MAX_FILESYSTEM_PATH_BYTES = 8 * 1024 * 1024
MAX_FILESYSTEM_DEPTH = 256
_DOMAIN = b"sessionsleuth-gate-event-v1\0"
_GIT_COMMIT_RE = re.compile(r"[0-9a-f]{40,64}")


class StateError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class WorkspaceSnapshot:
    kind: str
    sha256: str | None
    complete: bool
    changed_entries: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "sha256": self.sha256,
            "complete": self.complete,
            "changed_entries": self.changed_entries,
        }


@dataclass(frozen=True)
class WorkspaceCapture:
    snapshot: WorkspaceSnapshot
    tracked_diff: bytes
    untracked_paths: bytes


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_text(value: str, domain: bytes) -> str:
    return hashlib.sha256(domain + value.encode("utf-8", errors="replace")).hexdigest()


def workspace_locator_sha256(workspace: str | Path) -> str:
    resolved = Path(workspace).expanduser().resolve(strict=True)
    return _sha256_text(
        str(resolved),
        b"sessionsleuth-workspace-locator-v1\0",
    )


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _gate_receipt_sha256(value: Mapping[str, Any]) -> str:
    body = dict(value)
    body.pop("receipt_sha256", None)
    return hashlib.sha256(
        b"sessionsleuth-gate-receipt-v1\0" + _canonical(body)
    ).hexdigest()


def gate_receipt_integrity(value: Mapping[str, Any]) -> str:
    """Classify a receipt as verified, legacy-unverified, or invalid."""

    digest = value.get("receipt_sha256")
    if digest is None:
        return "legacy_unverified"
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return "invalid"
    return "verified" if hmac.compare_digest(digest, _gate_receipt_sha256(value)) else "invalid"


def resolve_workspace(cwd: str | Path) -> Path:
    candidate = Path(cwd).expanduser().resolve(strict=True)
    if not candidate.is_dir():
        raise StateError("invalid_workspace", "hook cwd must be an existing directory")
    environment = dict(os.environ)
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    environment["LC_ALL"] = "C"
    git = shutil.which("git")
    if git is None:
        return candidate
    try:
        result = subprocess.run(  # noqa: S603 - fixed argv via resolved executable
            [git, "-c", "core.fsmonitor=false", "rev-parse", "--show-toplevel"],
            cwd=candidate,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return candidate
    if result.returncode != 0 or len(result.stdout) > 16 * 1024:
        return candidate
    try:
        root = Path(result.stdout.decode("utf-8").strip()).resolve(strict=True)
    except (OSError, UnicodeDecodeError, ValueError):
        return candidate
    return root if root.is_dir() else candidate


def filesystem_path_inventory(workspace: str | Path) -> bytes:
    """Return a bounded, stable, NUL-delimited non-Git path inventory."""
    root = Path(workspace).expanduser().resolve(strict=True)
    try:
        root_metadata = root.lstat()
    except OSError as exc:
        raise StateError(
            "filesystem_workspace_unavailable",
            "filesystem workspace could not be inspected",
        ) from exc
    if stat.S_ISLNK(root_metadata.st_mode) or not stat.S_ISDIR(root_metadata.st_mode):
        raise StateError(
            "unsafe_filesystem_workspace",
            "filesystem workspace must be a non-symlink directory",
        )

    pending: list[tuple[Path, bytes, int]] = [(root, b"", 0)]
    raw_paths: list[bytes] = []
    inventory_bytes = 0
    while pending:
        directory, prefix, depth = pending.pop()
        try:
            before = directory.lstat()
            if stat.S_ISLNK(before.st_mode) or not stat.S_ISDIR(before.st_mode):
                raise StateError(
                    "unsafe_filesystem_directory",
                    "filesystem inventory encountered an unsafe directory",
                )
            with os.scandir(directory) as iterator:
                entries = sorted(iterator, key=lambda item: os.fsencode(item.name))
            after = directory.lstat()
        except OSError as exc:
            raise StateError(
                "filesystem_inventory_failed",
                "filesystem inventory could not be completed",
            ) from exc
        if (
            before.st_dev,
            before.st_ino,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise StateError(
                "filesystem_inventory_changed",
                "filesystem directory changed during inventory",
            )

        child_directories: list[tuple[Path, bytes, int]] = []
        for entry in entries:
            raw_name = os.fsencode(entry.name)
            if raw_name in {b"", b".", b".."} or b"/" in raw_name:
                raise StateError(
                    "unsafe_filesystem_path",
                    "filesystem inventory encountered an unsafe path",
                )
            raw_path = raw_name if not prefix else prefix + b"/" + raw_name
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise StateError(
                    "filesystem_inventory_failed",
                    "filesystem entry could not be inspected",
                ) from exc
            is_directory = stat.S_ISDIR(metadata.st_mode)
            if is_directory and raw_name == b".git":
                continue
            if not (
                is_directory
                or stat.S_ISREG(metadata.st_mode)
                or stat.S_ISLNK(metadata.st_mode)
            ):
                raise StateError(
                    "unsupported_filesystem_entry",
                    "filesystem snapshot supports only directories, regular files, and symlinks",
                )
            raw_paths.append(raw_path)
            inventory_bytes += len(raw_path) + 1
            if (
                len(raw_paths) > MAX_UNTRACKED_FILES
                or inventory_bytes > MAX_FILESYSTEM_PATH_BYTES
            ):
                raise StateError(
                    "filesystem_inventory_limit_exceeded",
                    "filesystem path inventory exceeds its bound",
                )
            if is_directory:
                if depth >= MAX_FILESYSTEM_DEPTH:
                    raise StateError(
                        "filesystem_depth_limit_exceeded",
                        "filesystem directory depth exceeds its bound",
                    )
                child_directories.append(
                    (directory / os.fsdecode(raw_name), raw_path, depth + 1)
                )
        pending.extend(reversed(child_directories))

    ordered = sorted(raw_paths)
    return b"" if not ordered else b"\0".join(ordered) + b"\0"


def _read_untracked_digest(
    root: Path,
    paths: bytes,
    *,
    domain: bytes = b"sessionsleuth-untracked-content-v1\0",
) -> bytes | None:
    raw_paths = [item for item in paths.split(b"\0") if item]
    if len(raw_paths) > MAX_UNTRACKED_FILES:
        return None
    digest = hashlib.sha256(domain)
    total = 0
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    for raw_path in sorted(raw_paths):
        parts = raw_path.split(b"/")
        if raw_path.startswith(b"/") or any(part in {b"", b".."} for part in parts):
            return None
        parent = root
        for raw_part in parts[:-1]:
            parent /= os.fsdecode(raw_part)
            try:
                parent_metadata = parent.lstat()
            except OSError:
                return None
            if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(
                parent_metadata.st_mode
            ):
                return None
        candidate = root / os.fsdecode(raw_path)
        try:
            before = candidate.lstat()
        except OSError:
            return None
        digest.update(len(raw_path).to_bytes(8, "big"))
        digest.update(raw_path)
        digest.update(stat.S_IMODE(before.st_mode).to_bytes(4, "big"))
        if stat.S_ISDIR(before.st_mode):
            try:
                after = candidate.lstat()
            except OSError:
                return None
            if (before.st_dev, before.st_ino, before.st_mtime_ns) != (
                after.st_dev,
                after.st_ino,
                after.st_mtime_ns,
            ):
                return None
            digest.update(b"D")
            continue
        if stat.S_ISLNK(before.st_mode):
            try:
                target = os.fsencode(os.readlink(candidate))
                after = candidate.lstat()
            except OSError:
                return None
            if (before.st_dev, before.st_ino, before.st_mtime_ns) != (
                after.st_dev,
                after.st_ino,
                after.st_mtime_ns,
            ):
                return None
            digest.update(b"L")
            digest.update(len(target).to_bytes(8, "big"))
            digest.update(target)
            total += len(target)
            if total > MAX_UNTRACKED_BYTES:
                return None
            continue
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_UNTRACKED_FILE_BYTES:
            return None
        try:
            descriptor = os.open(candidate, flags)
        except OSError:
            return None
        try:
            opened = os.fstat(descriptor)
            if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                return None
            digest.update(b"F")
            digest.update(opened.st_size.to_bytes(8, "big"))
            file_size = 0
            while True:
                chunk = os.read(descriptor, min(64 * 1024, MAX_UNTRACKED_BYTES - total + 1))
                if not chunk:
                    break
                digest.update(chunk)
                file_size += len(chunk)
                total += len(chunk)
                if file_size > MAX_UNTRACKED_FILE_BYTES or total > MAX_UNTRACKED_BYTES:
                    return None
            after = os.fstat(descriptor)
            if (
                opened.st_size,
                opened.st_mtime_ns,
                opened.st_ctime_ns,
            ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                return None
        finally:
            os.close(descriptor)
    return digest.digest()


def _filesystem_capture(root: Path) -> WorkspaceCapture:
    try:
        metadata = root.lstat()
        inventory = filesystem_path_inventory(root)
    except (OSError, StateError):
        return WorkspaceCapture(
            WorkspaceSnapshot("filesystem", None, False, None),
            b"",
            b"",
        )
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        return WorkspaceCapture(
            WorkspaceSnapshot("filesystem", None, False, None),
            b"",
            b"",
        )
    content_digest = _read_untracked_digest(
        root,
        inventory,
        domain=b"sessionsleuth-filesystem-content-v1\0",
    )
    if content_digest is None:
        return WorkspaceCapture(
            WorkspaceSnapshot("filesystem", None, False, None),
            b"",
            b"",
        )
    digest = hashlib.sha256(
        b"sessionsleuth-filesystem-workspace-v1\0"
        + stat.S_IMODE(metadata.st_mode).to_bytes(4, "big")
        + content_digest
    ).hexdigest()
    entry_count = len([item for item in inventory.split(b"\0") if item])
    return WorkspaceCapture(
        snapshot=WorkspaceSnapshot("filesystem", digest, True, entry_count),
        tracked_diff=b"",
        untracked_paths=inventory,
    )


def workspace_capture(
    workspace: str | Path,
    *,
    command_timeout_seconds: float | None = None,
    allow_filesystem: bool = False,
) -> WorkspaceCapture:
    root = Path(workspace)
    if command_timeout_seconds is not None and not 1 <= command_timeout_seconds <= 300:
        return WorkspaceCapture(
            WorkspaceSnapshot("unavailable", None, False, None),
            b"",
            b"",
        )
    head_timeout = command_timeout_seconds or 2
    diff_timeout = command_timeout_seconds or 5
    untracked_timeout = command_timeout_seconds or 3
    environment = dict(os.environ)
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    environment["LC_ALL"] = "C"
    git = shutil.which("git")
    if git is None:
        if allow_filesystem:
            return _filesystem_capture(root)
        return WorkspaceCapture(
            WorkspaceSnapshot("unavailable", None, False, None),
            b"",
            b"",
        )
    try:
        repository = subprocess.run(  # noqa: S603 - fixed argv via resolved executable
            [
                git,
                "-c",
                "core.fsmonitor=false",
                "rev-parse",
                "--is-inside-work-tree",
            ],
            cwd=root,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=head_timeout,
        )
        if repository.returncode != 0 or repository.stdout.strip() != b"true":
            if allow_filesystem:
                return _filesystem_capture(root)
            return WorkspaceCapture(
                WorkspaceSnapshot("non-git", None, False, None),
                b"",
                b"",
            )
        head = subprocess.run(  # noqa: S603 - fixed argv via resolved executable
            [git, "-c", "core.fsmonitor=false", "rev-parse", "--verify", "HEAD"],
            cwd=root,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=head_timeout,
        )
        diff_base = ["HEAD"] if head.returncode == 0 else ["--cached"]
        with tempfile.TemporaryFile() as diff_output:
            diff_result = subprocess.run(  # noqa: S603 - fixed git argv
                [
                    git,
                    "-c",
                    "core.fsmonitor=false",
                    "diff",
                    "--binary",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-renames",
                    *diff_base,
                    "--",
                ],
                cwd=root,
                env=environment,
                stdout=diff_output,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=diff_timeout,
            )
            if diff_output.tell() > MAX_GIT_DIFF_BYTES:
                return WorkspaceCapture(
                    WorkspaceSnapshot("git", None, False, None),
                    b"",
                    b"",
                )
            diff_output.seek(0)
            diff_bytes = diff_output.read(MAX_GIT_DIFF_BYTES + 1)
        with tempfile.TemporaryFile() as untracked_output:
            untracked_result = subprocess.run(  # noqa: S603 - fixed git argv
                [
                    git,
                    "-c",
                    "core.fsmonitor=false",
                    "ls-files",
                    "-z",
                    "--others",
                    "--exclude-standard",
                ],
                cwd=root,
                env=environment,
                stdout=untracked_output,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=untracked_timeout,
            )
            if untracked_output.tell() > MAX_GIT_STATUS_BYTES:
                return WorkspaceCapture(
                    WorkspaceSnapshot("git", None, False, None),
                    b"",
                    b"",
                )
            untracked_output.seek(0)
            untracked_paths = untracked_output.read(MAX_GIT_STATUS_BYTES + 1)
    except (OSError, subprocess.TimeoutExpired):
        return WorkspaceCapture(
            WorkspaceSnapshot("unavailable", None, False, None),
            b"",
            b"",
        )
    if (
        diff_result.returncode != 0
        or untracked_result.returncode != 0
        or len(head.stdout) > 16 * 1024
        or len(diff_bytes) > MAX_GIT_DIFF_BYTES
        or len(untracked_paths) > MAX_GIT_STATUS_BYTES
    ):
        kind = "non-git" if diff_result.returncode == 129 else "git"
        return WorkspaceCapture(
            WorkspaceSnapshot(kind, None, False, None),
            b"",
            b"",
        )
    untracked_digest = _read_untracked_digest(root, untracked_paths)
    if untracked_digest is None:
        return WorkspaceCapture(
            WorkspaceSnapshot("git", None, False, None),
            b"",
            b"",
        )
    head_bytes = head.stdout.strip() if head.returncode == 0 else b"unborn"
    diff_digest = hashlib.sha256(
        b"sessionsleuth-git-diff-v1\0" + diff_bytes
    ).digest()
    digest = hashlib.sha256(
        b"sessionsleuth-workspace-v2\0"
        + len(head_bytes).to_bytes(2, "big")
        + head_bytes
        + diff_digest
        + untracked_digest
    ).hexdigest()
    untracked_count = len([item for item in untracked_paths.split(b"\0") if item])
    snapshot = WorkspaceSnapshot(
        "git", digest, True, untracked_count + (1 if diff_bytes else 0)
    )
    return WorkspaceCapture(
        snapshot=snapshot,
        tracked_diff=diff_bytes,
        untracked_paths=untracked_paths,
    )


def workspace_snapshot(
    workspace: str | Path,
    *,
    command_timeout_seconds: float | None = None,
    allow_filesystem: bool = False,
) -> WorkspaceSnapshot:
    return workspace_capture(
        workspace,
        command_timeout_seconds=command_timeout_seconds,
        allow_filesystem=allow_filesystem,
    ).snapshot


def git_head(workspace: str | Path) -> str | None:
    root = Path(workspace)
    git = shutil.which("git")
    if git is None:
        return None
    environment = dict(os.environ)
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    environment["LC_ALL"] = "C"
    try:
        result = subprocess.run(  # noqa: S603 - fixed argv via resolved executable
            [git, "-c", "core.fsmonitor=false", "rev-parse", "--verify", "HEAD"],
            cwd=root,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or len(result.stdout) > 128:
        return None
    try:
        revision = result.stdout.decode("ascii").strip().casefold()
    except UnicodeDecodeError:
        return None
    return revision if _GIT_COMMIT_RE.fullmatch(revision) else None


def state_home(override: str | Path | None = None) -> Path:
    if override is not None:
        return Path(override).expanduser().resolve(strict=False)
    configured = os.environ.get("SESSIONSLEUTH_STATE_HOME")
    if configured:
        return Path(configured).expanduser().resolve(strict=False)
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return (Path(xdg).expanduser() / "sessionsleuth").resolve(strict=False)
    return (Path.home() / ".local" / "state" / "sessionsleuth").resolve(strict=False)


def _ensure_private_directory(path: Path) -> None:
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise StateError("unsafe_state_directory", "state path must be a non-symlink directory")
        if metadata.st_uid != os.getuid():
            raise StateError("unsafe_state_owner", "state directory must be owned by the current user")
        if stat.S_IMODE(metadata.st_mode) & 0o077:
            path.chmod(0o700)
        return
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
    except OSError as exc:
        raise StateError("state_create_failed", "private state directory could not be created") from exc


def ensure_private_directory(path: str | Path) -> Path:
    directory = Path(path)
    _ensure_private_directory(directory)
    return directory


def _atomic_private_json(path: Path, value: Mapping[str, Any]) -> None:
    content = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=path.parent,
        text=True,
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", closefd=True) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def write_private_json(path: str | Path, value: Mapping[str, Any]) -> Path:
    output = Path(path)
    _atomic_private_json(output, value)
    return output


def _read_json_file(path: Path, *, maximum: int) -> dict[str, Any]:
    try:
        metadata = path.lstat()
    except FileNotFoundError as exc:
        raise StateError("state_missing", "state file does not exist") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise StateError("unsafe_state_file", "state file must be a regular non-symlink file")
    if metadata.st_size > maximum:
        raise StateError("state_too_large", "state file exceeds its bounded size")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(maximum + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > maximum:
            raise StateError("state_too_large", "state file exceeds its bounded size")
        if (
            (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or opened.st_size != metadata.st_size
            or opened.st_mtime_ns != metadata.st_mtime_ns
            or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or len(raw) != opened.st_size
        ):
            raise StateError("state_changed", "state file changed while it was read")
        value = loads_strict(raw.decode("utf-8"))
    except StateError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except (OSError, UnicodeDecodeError, StrictJsonError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise StateError("invalid_state", "state file is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise StateError("invalid_state", "state file must contain a JSON object")
    return value


def read_bounded_json(path: str | Path, *, maximum: int) -> dict[str, Any]:
    return _read_json_file(Path(path), maximum=maximum)


def _parse_ledger(raw: bytes) -> tuple[dict[str, Any], ...]:
    raw_lines = raw.splitlines()
    if len(raw_lines) > MAX_LEDGER_EVENTS:
        raise StateError("too_many_ledger_events", "evidence ledger exceeds the event limit")
    events: list[dict[str, Any]] = []
    previous: str | None = None
    identity: tuple[str, str, str] | None = None
    for sequence, encoded in enumerate(raw_lines, start=1):
        if not encoded or len(encoded) > MAX_EVENT_BYTES:
            raise StateError("invalid_ledger", "evidence ledger contains an invalid event size")
        try:
            value = loads_strict(encoded.decode("utf-8"))
        except (UnicodeDecodeError, StrictJsonError) as exc:
            raise StateError("invalid_ledger", "evidence ledger contains invalid JSON") from exc
        if not isinstance(value, dict) or value.get("schema") != LEDGER_SCHEMA:
            raise StateError("invalid_ledger", "evidence ledger contains an unsupported event")
        if value.get("sequence") != sequence or value.get("previous_entry_sha256") != previous:
            raise StateError("ledger_chain_mismatch", "evidence ledger sequence or chain is broken")
        agent = value.get("agent")
        workspace_sha256 = value.get("workspace_sha256")
        session_sha256 = value.get("session_sha256")
        if (
            agent not in {"claude-code", "codex"}
            or not isinstance(workspace_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", workspace_sha256)
            or not isinstance(session_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", session_sha256)
            or not isinstance(value.get("event_type"), str)
            or not isinstance(value.get("recorded_at"), str)
            or not isinstance(value.get("data"), dict)
        ):
            raise StateError("invalid_ledger", "evidence ledger event fields are invalid")
        current_identity = (agent, workspace_sha256, session_sha256)
        if identity is None:
            identity = current_identity
        elif current_identity != identity:
            raise StateError("ledger_identity_mismatch", "evidence ledger identity changed")
        supplied = value.get("entry_sha256")
        body = {key: item for key, item in value.items() if key != "entry_sha256"}
        expected = hashlib.sha256(_DOMAIN + _canonical(body)).hexdigest()
        if supplied != expected:
            raise StateError("ledger_digest_mismatch", "evidence ledger digest does not match")
        previous = expected
        events.append(value)
    return tuple(events)


def load_evidence_ledger(path: str | Path) -> tuple[tuple[dict[str, Any], ...], str]:
    """Read and verify an explicit private ledger without exposing its path."""

    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    try:
        metadata = candidate.lstat()
    except FileNotFoundError as exc:
        raise StateError("ledger_missing", "evidence ledger does not exist") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise StateError("unsafe_ledger", "evidence ledger must be a regular non-symlink file")
    if metadata.st_size > MAX_LEDGER_BYTES:
        raise StateError("ledger_too_large", "evidence ledger exceeds the bounded size")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(candidate, flags)
        opened = os.fstat(descriptor)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(MAX_LEDGER_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_LEDGER_BYTES:
            raise StateError("ledger_too_large", "evidence ledger exceeds the bounded size")
        if (
            (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or opened.st_size != metadata.st_size
            or opened.st_mtime_ns != metadata.st_mtime_ns
            or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
        ):
            raise StateError("ledger_changed", "evidence ledger changed while read")
    except StateError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise StateError("invalid_ledger", "evidence ledger could not be read") from exc
    return _parse_ledger(raw), hashlib.sha256(raw).hexdigest()


def discover_evidence_ledgers(
    workspace: str | Path,
    *,
    root: str | Path | None = None,
    maximum: int = 64,
) -> tuple[Path, ...]:
    """Find bounded per-session ledgers for one workspace without reading them."""

    if (
        not isinstance(maximum, int)
        or isinstance(maximum, bool)
        or not 1 <= maximum <= MAX_STATE_ENTRIES
    ):
        raise StateError("invalid_ledger_limit", "ledger discovery limit is invalid")
    resolved = Path(workspace).expanduser().resolve(strict=True)
    directory = state_home(root) / workspace_locator_sha256(resolved)
    try:
        metadata = directory.lstat()
    except FileNotFoundError:
        return ()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise StateError("unsafe_state_directory", "workspace state directory is unsafe")
    try:
        children = sorted(directory.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise StateError(
            "state_discovery_failed",
            "workspace state could not be enumerated",
        ) from exc
    if len(children) > MAX_STATE_ENTRIES:
        raise StateError("too_many_state_entries", "workspace state entry count exceeds its bound")
    ledgers: list[Path] = []
    for child in children:
        try:
            child_metadata = child.lstat()
        except OSError as exc:
            raise StateError(
                "state_changed",
                "workspace state changed during discovery",
            ) from exc
        if stat.S_ISLNK(child_metadata.st_mode):
            raise StateError("unsafe_state_entry", "workspace state contains a symlink")
        if not stat.S_ISDIR(child_metadata.st_mode):
            continue
        ledger = child / "events.jsonl"
        try:
            ledger_metadata = ledger.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise StateError(
                "state_changed",
                "workspace state changed during discovery",
            ) from exc
        if stat.S_ISLNK(ledger_metadata.st_mode) or not stat.S_ISREG(ledger_metadata.st_mode):
            raise StateError("unsafe_ledger", "discovered ledger is not a regular file")
        ledgers.append(ledger)
        if len(ledgers) > maximum:
            raise StateError("too_many_ledgers", "workspace ledger count exceeds its bound")
    return tuple(ledgers)


class EvidenceLedger:
    """A per-workspace, per-session private append-only evidence chain."""

    def __init__(
        self,
        *,
        workspace: Path,
        session_id: str,
        agent: str,
        root: str | Path | None = None,
    ) -> None:
        self.workspace = workspace
        self.agent = agent
        self.workspace_sha256 = workspace_locator_sha256(workspace)
        self.session_sha256 = _sha256_text(
            f"{agent}\0{session_id}", b"sessionsleuth-session-locator-v1\0"
        )
        self.root = state_home(root)
        self.directory = self.root / self.workspace_sha256 / self.session_sha256
        self.ledger_path = self.directory / "events.jsonl"
        self.lock_path = self.directory / ".lock"
        self.receipt_path = self.directory / "latest-receipt.json"
        _ensure_private_directory(self.root)
        _ensure_private_directory(self.root / self.workspace_sha256)
        _ensure_private_directory(self.directory)

    def _lock(self) -> Any:
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise StateError("state_lock_failed", "evidence ledger lock could not be opened") from exc
        handle = os.fdopen(descriptor, "a+", encoding="utf-8", closefd=True)
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        except OSError as exc:
            handle.close()
            raise StateError("state_lock_failed", "evidence ledger could not be locked") from exc
        return handle

    def _read_events_unlocked(self) -> list[dict[str, Any]]:
        try:
            events, _digest = load_evidence_ledger(self.ledger_path)
        except StateError as exc:
            if exc.code == "ledger_missing":
                return []
            raise
        return list(events)

    def _last_event_unlocked(self) -> dict[str, Any] | None:
        if not self.ledger_path.exists():
            return None
        metadata = self.ledger_path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise StateError("unsafe_ledger", "evidence ledger must be a regular non-symlink file")
        if metadata.st_size > MAX_LEDGER_BYTES:
            raise StateError("ledger_too_large", "evidence ledger exceeds the bounded size")
        if metadata.st_size == 0:
            return None
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.ledger_path, flags)
            with os.fdopen(descriptor, "rb", closefd=True) as handle:
                position = metadata.st_size
                buffer = b""
                while position > 0 and len(buffer) <= MAX_EVENT_BYTES:
                    amount = min(8192, position)
                    position -= amount
                    handle.seek(position)
                    buffer = handle.read(amount) + buffer
                    lines = buffer.rstrip(b"\n").splitlines()
                    if len(lines) > 1 or position == 0:
                        raw = lines[-1] if lines else b""
                        break
                else:
                    raw = b""
        except OSError as exc:
            raise StateError("invalid_ledger", "evidence ledger could not be read") from exc
        if not raw or len(raw) > MAX_EVENT_BYTES:
            raise StateError("invalid_ledger", "evidence ledger contains an invalid final event")
        try:
            value = loads_strict(raw.decode("utf-8"))
        except (UnicodeDecodeError, StrictJsonError) as exc:
            raise StateError("invalid_ledger", "evidence ledger final event is invalid") from exc
        if not isinstance(value, dict) or value.get("schema") != LEDGER_SCHEMA:
            raise StateError("invalid_ledger", "evidence ledger final event is unsupported")
        supplied = value.get("entry_sha256")
        body = {key: item for key, item in value.items() if key != "entry_sha256"}
        expected = hashlib.sha256(_DOMAIN + _canonical(body)).hexdigest()
        if supplied != expected or not isinstance(value.get("sequence"), int):
            raise StateError("ledger_digest_mismatch", "evidence ledger final digest does not match")
        return value

    def read_events(self) -> tuple[dict[str, Any], ...]:
        with self._lock():
            return tuple(self._read_events_unlocked())

    def _append_unlocked(self, event_type: str, data: Mapping[str, Any]) -> dict[str, Any]:
        last = self._last_event_unlocked()
        previous = last["entry_sha256"] if last else None
        sequence = int(last["sequence"]) + 1 if last else 1
        body: dict[str, Any] = {
            "schema": LEDGER_SCHEMA,
            "sequence": sequence,
            "recorded_at": _utc_now(),
            "event_type": event_type,
            "agent": self.agent,
            "workspace_sha256": self.workspace_sha256,
            "session_sha256": self.session_sha256,
            "previous_entry_sha256": previous,
            "data": dict(data),
        }
        body["entry_sha256"] = hashlib.sha256(_DOMAIN + _canonical(body)).hexdigest()
        encoded = _canonical(body) + b"\n"
        if len(encoded) > MAX_EVENT_BYTES:
            raise StateError("event_too_large", "evidence event exceeds the bounded size")
        if self.ledger_path.exists() and self.ledger_path.stat().st_size + len(encoded) > MAX_LEDGER_BYTES:
            raise StateError("ledger_too_large", "evidence ledger exceeds the bounded size")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.ledger_path, flags, 0o600)
            try:
                offset = 0
                while offset < len(encoded):
                    written = os.write(descriptor, encoded[offset:])
                    if written <= 0:
                        raise OSError("short ledger write")
                    offset += written
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise StateError("ledger_write_failed", "evidence event could not be recorded") from exc
        return body

    def append(self, event_type: str, data: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock():
            return self._append_unlocked(event_type, data)

    def record_decision(
        self,
        *,
        candidate_block: bool,
        cycle_sha256: str,
        max_retries: int,
        policy_sha256: str,
        reasons: tuple[str, ...],
        missing_checks: tuple[str, ...],
        snapshot: WorkspaceSnapshot,
        evidence: Mapping[str, Any],
        advisory: bool,
        expected_head: str | None,
    ) -> tuple[str, int, dict[str, Any]]:
        """Atomically bound retries, decision history, and the latest receipt."""

        with self._lock():
            events = self._read_events_unlocked()
            current_head = events[-1]["entry_sha256"] if events else None
            if current_head != expected_head:
                raise StateError("ledger_changed", "evidence changed while the gate was evaluated")
            previous_count = 0
            for event in reversed(events):
                if event.get("event_type") != "gate_decision":
                    continue
                data = event.get("data")
                if not isinstance(data, Mapping) or data.get("cycle_sha256") != cycle_sha256:
                    break
                count = data.get("retry_count")
                if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                    previous_count = count
                break
            if not candidate_block:
                verdict = "advisory" if advisory and reasons else "pass"
                block_count = 0
            elif advisory:
                verdict = "advisory"
                block_count = 0
            else:
                block_count = previous_count + 1
                verdict = "block" if block_count <= max_retries else "needs_review"
            gate_event = self._append_unlocked(
                "gate_decision",
                {
                    "verdict": verdict,
                    "cycle_sha256": cycle_sha256,
                    "reason_codes": list(reasons),
                    "missing_check_ids": list(missing_checks),
                    "policy_sha256": policy_sha256,
                    "workspace_state_sha256": snapshot.sha256,
                    "retry_count": block_count,
                },
            )
            receipt = {
                "schema": RECEIPT_SCHEMA,
                "created_at": _utc_now(),
                "agent": self.agent,
                "workspace_sha256": self.workspace_sha256,
                "session_sha256": self.session_sha256,
                "verdict": verdict,
                "reason_codes": list(reasons),
                "missing_check_ids": list(missing_checks),
                "policy_sha256": policy_sha256,
                "evidence_cycle_sha256": cycle_sha256,
                "retry_count": block_count,
                "evidence": {
                    **dict(evidence),
                    "ledger_event_count": gate_event["sequence"],
                    "ledger_head_sha256": gate_event["entry_sha256"],
                    "workspace_state": snapshot.to_dict(),
                },
                "privacy": {
                    "raw_prompts_stored": False,
                    "raw_tool_input_stored": False,
                    "raw_tool_output_stored": False,
                    "commands_stored": False,
                },
            }
            receipt["receipt_sha256"] = _gate_receipt_sha256(receipt)
            _atomic_private_json(self.receipt_path, receipt)
            return verdict, block_count, receipt


def _load_gate_receipt(
    path: Path,
    *,
    workspace_sha256: str,
) -> dict[str, Any]:
    value = _read_json_file(path, maximum=512 * 1024)
    if value.get("schema") != RECEIPT_SCHEMA:
        raise StateError("invalid_receipt", "latest receipt schema is unsupported")
    if (
        value.get("verdict") not in {"pass", "advisory", "block", "needs_review"}
        or value.get("agent") not in {"claude-code", "codex"}
        or not isinstance(value.get("created_at"), str)
        or not isinstance(value.get("reason_codes"), list)
        or any(not isinstance(item, str) for item in value.get("reason_codes", []))
        or not isinstance(value.get("missing_check_ids"), list)
        or any(not isinstance(item, str) for item in value.get("missing_check_ids", []))
        or not isinstance(value.get("evidence"), Mapping)
        or not isinstance(value.get("privacy"), Mapping)
    ):
        raise StateError("invalid_receipt", "latest receipt values are invalid")
    hash_fields = (
        "workspace_sha256",
        "session_sha256",
        "policy_sha256",
        "evidence_cycle_sha256",
    )
    if any(
        not isinstance(value.get(field), str)
        or re.fullmatch(r"[0-9a-f]{64}", str(value.get(field))) is None
        for field in hash_fields
    ):
        raise StateError("invalid_receipt", "latest receipt hashes are invalid")
    if value["workspace_sha256"] != workspace_sha256 or value["session_sha256"] != path.parent.name:
        raise StateError("invalid_receipt", "latest receipt is bound to another state directory")
    successful_check_ids = value["evidence"].get("successful_check_ids", [])
    if not isinstance(successful_check_ids, list) or any(
        not isinstance(item, str) for item in successful_check_ids
    ):
        raise StateError("invalid_receipt", "latest receipt check IDs are invalid")
    if gate_receipt_integrity(value) == "invalid":
        raise StateError("invalid_receipt", "latest receipt digest verification failed")
    return value


def discover_gate_receipts(
    workspace: str | Path,
    *,
    root: str | Path | None = None,
) -> tuple[dict[str, Any], ...]:
    """Return every per-session latest receipt retained for one workspace."""

    resolved = Path(workspace).expanduser().resolve(strict=True)
    workspace_sha256 = workspace_locator_sha256(resolved)
    directory = state_home(root) / workspace_sha256
    try:
        metadata = directory.lstat()
    except FileNotFoundError:
        return ()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise StateError("unsafe_state_directory", "workspace state directory is unsafe")
    candidates: list[Path] = []
    for child in directory.iterdir():
        try:
            child_metadata = child.lstat()
        except OSError as exc:
            raise StateError("state_changed", "workspace state changed during discovery") from exc
        if stat.S_ISLNK(child_metadata.st_mode):
            raise StateError("unsafe_state_entry", "workspace state contains a symlink")
        if not stat.S_ISDIR(child_metadata.st_mode):
            continue
        path = child / "latest-receipt.json"
        try:
            receipt_metadata = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(receipt_metadata.st_mode) or not stat.S_ISREG(receipt_metadata.st_mode):
            raise StateError("invalid_receipt", "latest receipt is not a regular file")
        candidates.append(path)
        if len(candidates) > MAX_STATE_ENTRIES:
            raise StateError("too_many_receipts", "gate receipt count exceeds its bound")
    receipts = [
        _load_gate_receipt(path, workspace_sha256=workspace_sha256)
        for path in candidates
    ]
    receipts.sort(
        key=lambda item: (str(item.get("created_at")), str(item.get("session_sha256")))
    )
    return tuple(receipts)


def latest_receipt(
    workspace: str | Path,
    *,
    root: str | Path | None = None,
) -> dict[str, Any] | None:
    receipts = discover_gate_receipts(workspace, root=root)
    return dict(receipts[-1]) if receipts else None
