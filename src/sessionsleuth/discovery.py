"""Bounded discovery of local coding-agent session artifacts."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .jsonutil import StrictJsonError, loads_strict
from .models import AgentKind

_CODEX_THREAD_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}")
_MAX_METADATA_SCAN_BYTES = 1024 * 1024
_MAX_METADATA_SCAN_LINES = 512


class DiscoveryError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class SessionCandidate:
    path: Path
    agent: AgentKind
    modified_at: float
    size_bytes: int
    subagent: bool = False


def default_roots() -> dict[AgentKind, Path]:
    claude_home = Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude"))
    codex_home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
    return {
        "claude-code": claude_home.expanduser() / "projects",
        "codex": codex_home.expanduser() / "sessions",
    }


def discover_sessions(
    *,
    agent: Literal["auto", "claude-code", "codex"] = "auto",
    include_subagents: bool = False,
    roots: Mapping[AgentKind, Path] | None = None,
    max_candidates: int = 20_000,
) -> tuple[SessionCandidate, ...]:
    if max_candidates < 1:
        raise DiscoveryError("invalid_limit", "max_candidates must be positive")
    selected = dict(roots or default_roots())
    if agent != "auto":
        root = selected.get(agent)
        if root is None:
            raise DiscoveryError(
                "root_missing", f"no discovery root was configured for {agent}"
            )
        selected = {agent: root}
    output: list[SessionCandidate] = []
    for agent_name, root in selected.items():
        if not root.exists() or not root.is_dir() or root.is_symlink():
            continue
        try:
            paths = root.rglob("*.jsonl")
            for path in paths:
                is_subagent = "subagents" in path.parts
                if is_subagent and not include_subagents:
                    continue
                try:
                    metadata = path.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                    continue
                output.append(
                    SessionCandidate(
                        path=path,
                        agent=agent_name,
                        modified_at=metadata.st_mtime,
                        size_bytes=metadata.st_size,
                        subagent=is_subagent,
                    )
                )
                if len(output) > max_candidates:
                    raise DiscoveryError(
                        "candidate_limit_exceeded",
                        f"session discovery exceeded {max_candidates} candidates",
                    )
        except OSError as exc:
            raise DiscoveryError("root_scan_failed", "a session root could not be scanned") from exc
    output.sort(key=lambda item: (item.modified_at, item.path.name), reverse=True)
    return tuple(output)


def latest_session(
    *,
    agent: Literal["auto", "claude-code", "codex"] = "auto",
    include_subagents: bool = False,
    roots: Mapping[AgentKind, Path] | None = None,
) -> SessionCandidate:
    candidates = discover_sessions(
        agent=agent,
        include_subagents=include_subagents,
        roots=roots,
    )
    if not candidates:
        raise DiscoveryError("session_not_found", "no supported local session was discovered")
    return candidates[0]


def current_codex_session(
    *,
    roots: Mapping[AgentKind, Path] | None = None,
    environ: Mapping[str, str] | None = None,
) -> SessionCandidate:
    """Resolve the exact active Codex artifact without global newest-file guessing."""

    environment = os.environ if environ is None else environ
    thread_id = environment.get("CODEX_THREAD_ID", "")
    if not _CODEX_THREAD_ID_RE.fullmatch(thread_id):
        raise DiscoveryError(
            "current_session_unavailable",
            "CODEX_THREAD_ID is unavailable; provide the exact session JSONL path",
        )
    candidates = discover_sessions(agent="codex", roots=roots)
    suffix = f"-{thread_id}"
    matches = [
        candidate
        for candidate in candidates
        if candidate.path.stem.endswith(suffix)
    ]
    if not matches:
        raise DiscoveryError(
            "current_session_not_found",
            "no Codex session artifact matched CODEX_THREAD_ID",
        )
    if len(matches) != 1:
        raise DiscoveryError(
            "current_session_ambiguous",
            "multiple Codex artifacts matched CODEX_THREAD_ID; provide an exact path",
        )
    return matches[0]


def _session_cwd(candidate: SessionCandidate) -> Path | None:
    """Read only enough leading JSONL metadata to identify the session workspace."""

    try:
        metadata = candidate.path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        return None
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(candidate.path, flags)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            total = 0
            for _index in range(_MAX_METADATA_SCAN_LINES):
                raw = handle.readline(_MAX_METADATA_SCAN_BYTES - total + 1)
                if not raw:
                    break
                total += len(raw)
                if total > _MAX_METADATA_SCAN_BYTES or len(raw) > _MAX_METADATA_SCAN_BYTES:
                    break
                try:
                    value = loads_strict(raw.decode("utf-8"))
                except (UnicodeDecodeError, StrictJsonError):
                    continue
                if not isinstance(value, Mapping):
                    continue
                cwd: object = value.get("cwd")
                if candidate.agent == "codex":
                    payload = value.get("payload")
                    if isinstance(payload, Mapping):
                        cwd = payload.get("cwd")
                if isinstance(cwd, str) and cwd and "\x00" not in cwd:
                    return Path(cwd).expanduser().resolve(strict=False)
    except OSError:
        return None
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return None


def sessions_for_workspace(
    workspace: str | Path,
    *,
    agent: Literal["auto", "claude-code", "codex"] = "auto",
    roots: Mapping[AgentKind, Path] | None = None,
    max_scan: int = 200,
) -> tuple[SessionCandidate, ...]:
    """Return recent sessions whose recorded cwd is the workspace or a child."""

    if not 1 <= max_scan <= 2000:
        raise DiscoveryError("invalid_limit", "max_scan must be within 1-2000")
    try:
        target = Path(workspace).expanduser().resolve(strict=True)
    except OSError as exc:
        raise DiscoveryError("workspace_missing", "workspace does not exist") from exc
    candidates = discover_sessions(agent=agent, roots=roots)
    exact: list[SessionCandidate] = []
    descendants: list[SessionCandidate] = []
    for candidate in candidates[:max_scan]:
        cwd = _session_cwd(candidate)
        if cwd is None:
            continue
        if cwd == target:
            exact.append(candidate)
            continue
        try:
            cwd.relative_to(target)
        except ValueError:
            continue
        descendants.append(candidate)
    return tuple((*exact, *descendants))
