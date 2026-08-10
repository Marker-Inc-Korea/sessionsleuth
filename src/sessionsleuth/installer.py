"""Idempotent native-hook installation that preserves existing agent settings."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .hooks import HOOK_INTEGRATION_ID
from .jsonutil import StrictJsonError, loads_strict

MAX_CONFIG_BYTES = 2 * 1024 * 1024
_AGENTS = frozenset({"claude-code", "codex"})
_CLAUDE_TOOL_MATCHER = "Bash|Edit|Write|MultiEdit|NotebookEdit"
_CODEX_TOOL_MATCHER = "Bash|apply_patch|Edit|Write"


class InstallError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class InstallResult:
    agent: str
    scope: str
    config_path: Path
    changed: bool
    action: str
    backup_path: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "scope": self.scope,
            "config_path": str(self.config_path),
            "changed": self.changed,
            "action": self.action,
            "backup_path": str(self.backup_path) if self.backup_path else None,
        }


def normalize_agent(agent: str) -> str:
    aliases = {"claude": "claude-code", "claude-code": "claude-code", "codex": "codex"}
    try:
        return aliases[agent]
    except KeyError as exc:
        raise InstallError("unsupported_agent", f"unsupported hook agent: {agent}") from exc


def detected_agents() -> tuple[str, ...]:
    result: list[str] = []
    if shutil.which("claude"):
        result.append("claude-code")
    if shutil.which("codex"):
        result.append("codex")
    return tuple(result)


def config_path(
    agent: str,
    *,
    scope: str,
    workspace: str | Path,
    home: str | Path | None = None,
) -> Path:
    normalized = normalize_agent(agent)
    if scope not in {"project", "user"}:
        raise InstallError("invalid_scope", "hook scope must be project or user")
    if scope == "project":
        root = Path(workspace).expanduser().resolve(strict=True)
        return root / (".claude/settings.json" if normalized == "claude-code" else ".codex/hooks.json")
    user_home = Path(home).expanduser() if home is not None else Path.home()
    if normalized == "claude-code":
        configured = os.environ.get("CLAUDE_CONFIG_DIR") if home is None else None
        base = Path(configured).expanduser() if configured else user_home / ".claude"
        return base / "settings.json"
    configured = os.environ.get("CODEX_HOME") if home is None else None
    base = Path(configured).expanduser() if configured else user_home / ".codex"
    return base / "hooks.json"


def _hook_command(agent: str, *, scope: str) -> str:
    prefix = ["sessionsleuth"] if scope == "project" else [sys.executable, "-m", "sessionsleuth"]
    return shlex.join(
        prefix
        + ["hook", "--agent", agent, "--integration", HOOK_INTEGRATION_ID]
    )


def _handler(
    command: str,
    *,
    timeout: int = 10,
    status_message: str = "SessionSleuth evidence gate",
) -> dict[str, Any]:
    return {
        "type": "command",
        "command": command,
        "timeout": timeout,
        "statusMessage": status_message,
    }


def _required_groups(agent: str, command: str) -> dict[str, list[dict[str, Any]]]:
    matcher = _CLAUDE_TOOL_MATCHER if agent == "claude-code" else _CODEX_TOOL_MATCHER
    result: dict[str, list[dict[str, Any]]] = {
        "SessionStart": [{"hooks": [_handler(command)]}],
        "UserPromptSubmit": [{"hooks": [_handler(command)]}],
        "SubagentStart": [{"hooks": [_handler(command)]}],
        "SubagentStop": [{"hooks": [_handler(command)]}],
        "PostToolUse": [{"matcher": matcher, "hooks": [_handler(command)]}],
        "Stop": [
            {
                "hooks": [
                    _handler(
                        command,
                        timeout=1900,
                        status_message="SessionSleuth completion assurance",
                    )
                ]
            }
        ],
    }
    if agent == "claude-code":
        result["PostToolUseFailure"] = [
            {"matcher": matcher, "hooks": [_handler(command)]}
        ]
    return result


def _is_ours(handler: Any) -> bool:
    return (
        isinstance(handler, dict)
        and isinstance(handler.get("command"), str)
        and f"--integration {HOOK_INTEGRATION_ID}" in handler["command"]
    )


def _read_config(path: Path) -> tuple[dict[str, Any], bytes | None, int]:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return {}, None, 0o600
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise InstallError("unsafe_config", "agent config must be a regular non-symlink file")
    if metadata.st_size > MAX_CONFIG_BYTES:
        raise InstallError("config_too_large", "agent config exceeds the bounded input size")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(MAX_CONFIG_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_CONFIG_BYTES:
            raise InstallError("config_too_large", "agent config exceeds the bounded input size")
        if (
            (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
            or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or len(raw) != opened.st_size
        ):
            raise InstallError("config_changed", "agent config changed while it was read")
        value = loads_strict(raw.decode("utf-8"))
    except InstallError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except (OSError, UnicodeDecodeError, StrictJsonError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise InstallError("invalid_config", "agent config is not valid strict UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise InstallError("invalid_config", "agent config must contain a JSON object")
    return value, raw, stat.S_IMODE(metadata.st_mode)


def _ensure_parent(path: Path, *, dry_run: bool) -> None:
    parent = path.parent
    if parent.exists() or parent.is_symlink():
        metadata = parent.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise InstallError("unsafe_config_directory", "agent config directory must not be a symlink")
        return
    if not dry_run:
        try:
            parent.mkdir(mode=0o700, parents=False, exist_ok=False)
        except OSError as exc:
            raise InstallError("config_directory_failed", "agent config directory could not be created") from exc


def _backup(path: Path, raw: bytes) -> Path:
    suffix = f".sessionsleuth.{time.time_ns()}.bak"
    backup = path.with_name(path.name + suffix)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(backup, flags, 0o600)
        try:
            offset = 0
            while offset < len(raw):
                written = os.write(descriptor, raw[offset:])
                if written <= 0:
                    raise OSError("short config backup write")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise InstallError("config_backup_failed", "agent config backup could not be written") from exc
    return backup


def _write_config(
    path: Path,
    value: dict[str, Any],
    *,
    mode: int,
    expected: bytes | None,
) -> None:
    content = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=path.parent,
        text=True,
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, mode & 0o666)
        with os.fdopen(descriptor, "w", encoding="utf-8", closefd=True) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if expected is None:
            if path.exists() or path.is_symlink():
                raise InstallError("config_changed", "agent config appeared during setup")
        else:
            _current, current_raw, _current_mode = _read_config(path)
            if current_raw != expected:
                raise InstallError("config_changed", "agent config changed during setup")
        os.replace(temporary, path)
    except InstallError:
        temporary.unlink(missing_ok=True)
        raise
    except Exception as exc:
        temporary.unlink(missing_ok=True)
        raise InstallError("config_write_failed", "agent config could not be updated") from exc


def _hooks_object(config: dict[str, Any]) -> dict[str, Any]:
    hooks = config.get("hooks")
    if hooks is None:
        hooks = {}
        config["hooks"] = hooks
    if not isinstance(hooks, dict):
        raise InstallError("invalid_config", "agent config hooks field must be an object")
    return hooks


def _event_has_ours(groups: Any) -> bool:
    if not isinstance(groups, list):
        return False
    for group in groups:
        if not isinstance(group, dict):
            continue
        handlers = group.get("hooks")
        if isinstance(handlers, list) and any(_is_ours(handler) for handler in handlers):
            return True
    return False


def install_hooks(
    agent: str,
    *,
    scope: str,
    workspace: str | Path,
    home: str | Path | None = None,
    dry_run: bool = False,
) -> InstallResult:
    normalized = normalize_agent(agent)
    path = config_path(normalized, scope=scope, workspace=workspace, home=home)
    config, original, original_mode = _read_config(path)
    hooks = _hooks_object(config)
    changed = False
    command = _hook_command(normalized, scope=scope)
    for event, groups in _required_groups(normalized, command).items():
        current = hooks.get(event)
        if current is not None and not isinstance(current, list):
            raise InstallError("invalid_config", f"hooks.{event} must be an array")
        if _event_has_ours(current):
            continue
        hooks.setdefault(event, []).extend(groups)
        changed = True
    backup: Path | None = None
    if changed and not dry_run:
        _ensure_parent(path, dry_run=False)
        if original is not None:
            backup = _backup(path, original)
        mode = original_mode if original is not None else (0o644 if scope == "project" else 0o600)
        _write_config(path, config, mode=mode, expected=original)
    return InstallResult(normalized, scope, path, changed, "install", backup)


def uninstall_hooks(
    agent: str,
    *,
    scope: str,
    workspace: str | Path,
    home: str | Path | None = None,
    dry_run: bool = False,
) -> InstallResult:
    normalized = normalize_agent(agent)
    path = config_path(normalized, scope=scope, workspace=workspace, home=home)
    config, original, original_mode = _read_config(path)
    hooks = config.get("hooks")
    changed = False
    if isinstance(hooks, dict):
        for event in list(hooks):
            groups = hooks[event]
            if not isinstance(groups, list):
                continue
            retained_groups: list[Any] = []
            for group in groups:
                if not isinstance(group, dict):
                    retained_groups.append(group)
                    continue
                handlers = group.get("hooks")
                if not isinstance(handlers, list):
                    retained_groups.append(group)
                    continue
                retained_handlers = [handler for handler in handlers if not _is_ours(handler)]
                if len(retained_handlers) != len(handlers):
                    changed = True
                if retained_handlers:
                    updated = dict(group)
                    updated["hooks"] = retained_handlers
                    retained_groups.append(updated)
            if retained_groups:
                hooks[event] = retained_groups
            else:
                hooks.pop(event, None)
        if not hooks:
            config.pop("hooks", None)
    backup: Path | None = None
    if changed and not dry_run and original is not None:
        backup = _backup(path, original)
        _write_config(path, config, mode=original_mode, expected=original)
    return InstallResult(normalized, scope, path, changed, "uninstall", backup)


def hook_status(
    agent: str,
    *,
    scope: str,
    workspace: str | Path,
    home: str | Path | None = None,
) -> dict[str, Any]:
    normalized = normalize_agent(agent)
    path = config_path(normalized, scope=scope, workspace=workspace, home=home)
    if not path.exists() and not path.is_symlink():
        return {
            "agent": normalized,
            "scope": scope,
            "config_path": str(path),
            "installed": False,
            "events": [],
        }
    config, _raw, _mode = _read_config(path)
    hooks = config.get("hooks")
    events = (
        sorted(event for event, groups in hooks.items() if _event_has_ours(groups))
        if isinstance(hooks, dict)
        else []
    )
    required = set(_required_groups(normalized, "unused"))
    return {
        "agent": normalized,
        "scope": scope,
        "config_path": str(path),
        "installed": required.issubset(events),
        "events": events,
    }
