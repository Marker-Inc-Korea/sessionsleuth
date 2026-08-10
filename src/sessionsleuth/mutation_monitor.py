"""Best-effort sticky workspace mutation observation for semantic review."""

from __future__ import annotations

import ctypes
import os
import shutil
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .gate_state import StateError, filesystem_path_inventory
from .process import BoundedProcessError, run_bounded

MAX_TRACKED_PATH_BYTES = 8 * 1024 * 1024
MAX_TRACKED_PATHS = 100_000
MAX_WATCH_DIRECTORIES = 20_000
_IN_MODIFY = 0x00000002
_IN_ATTRIB = 0x00000004
_IN_CLOSE_WRITE = 0x00000008
_IN_MOVED_FROM = 0x00000040
_IN_MOVED_TO = 0x00000080
_IN_CREATE = 0x00000100
_IN_DELETE = 0x00000200
_IN_DELETE_SELF = 0x00000400
_IN_MOVE_SELF = 0x00000800
_IN_ONLYDIR = 0x01000000
_IN_DONT_FOLLOW = 0x02000000
_WATCH_MASK = (
    _IN_MODIFY
    | _IN_ATTRIB
    | _IN_CLOSE_WRITE
    | _IN_MOVED_FROM
    | _IN_MOVED_TO
    | _IN_CREATE
    | _IN_DELETE
    | _IN_DELETE_SELF
    | _IN_MOVE_SELF
    | _IN_ONLYDIR
    | _IN_DONT_FOLLOW
)


@dataclass(frozen=True)
class MutationObservation:
    available: bool
    changed: bool
    watched_directories: int
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "changed": self.changed,
            "watched_directories": self.watched_directories,
            "reason": self.reason,
        }


class WorkspaceMutationMonitor:
    """Queue sticky mutation events without polling or retaining file names."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace
        self._descriptor: int | None = None
        self._available = False
        self._changed = False
        self._watch_count = 0
        self._reason: str | None = "not_started"

    def __enter__(self) -> WorkspaceMutationMonitor:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    def _tracked_parent_directories(self) -> tuple[Path, ...]:
        git = shutil.which("git")
        inventory: bytes | None = None
        if git is not None:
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
                        "--others",
                        "--exclude-standard",
                    ],
                    cwd=self.workspace,
                    environment=environment,
                    max_stdout_bytes=MAX_TRACKED_PATH_BYTES,
                    timeout_seconds=30,
                )
            except BoundedProcessError as exc:
                raise ValueError(exc.code) from exc
            if result.returncode == 0:
                inventory = result.stdout
        if inventory is None:
            try:
                inventory = filesystem_path_inventory(self.workspace)
            except StateError as exc:
                raise ValueError(exc.code) from exc

        paths = [item for item in inventory.split(b"\0") if item]
        if len(paths) > MAX_TRACKED_PATHS:
            raise ValueError("tracked_path_limit_exceeded")
        directories = {self.workspace}
        for raw_path in paths:
            parts = raw_path.split(b"/")
            if raw_path.startswith(b"/") or any(part in {b"", b".."} for part in parts):
                raise ValueError("unsafe_tracked_path")
            parent = self.workspace
            for raw_part in parts[:-1]:
                parent /= os.fsdecode(raw_part)
            try:
                metadata = parent.lstat()
            except OSError as exc:
                raise ValueError("tracked_parent_unavailable") from exc
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                raise ValueError("unsafe_tracked_parent")
            directories.add(parent)
            candidate = self.workspace / os.fsdecode(raw_path)
            try:
                candidate_metadata = candidate.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise ValueError("tracked_path_unavailable") from exc
            if stat.S_ISDIR(candidate_metadata.st_mode):
                directories.add(candidate)
        if len(directories) > MAX_WATCH_DIRECTORIES:
            raise ValueError("watch_directory_limit_exceeded")
        return tuple(sorted(directories, key=lambda path: os.fsencode(path)))

    def start(self) -> None:
        if self._descriptor is not None:
            return
        if not sys.platform.startswith("linux"):
            self._reason = "unsupported_platform"
            return
        try:
            directories = self._tracked_parent_directories()
            library = ctypes.CDLL(None, use_errno=True)
            initialize: Any = library.inotify_init1
            add_watch: Any = library.inotify_add_watch
            initialize.argtypes = [ctypes.c_int]
            initialize.restype = ctypes.c_int
            add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            add_watch.restype = ctypes.c_int
            descriptor = int(initialize(os.O_NONBLOCK | os.O_CLOEXEC))
            if descriptor < 0:
                raise OSError(ctypes.get_errno(), "inotify_init1 failed")
            self._descriptor = descriptor
            for directory in directories:
                watch = int(add_watch(descriptor, os.fsencode(directory), _WATCH_MASK))
                if watch < 0:
                    raise OSError(ctypes.get_errno(), "inotify_add_watch failed")
                self._watch_count += 1
        except (AttributeError, OSError, ValueError) as exc:
            if self._descriptor is not None:
                os.close(self._descriptor)
                self._descriptor = None
            self._available = False
            self._reason = str(exc)[:128] or type(exc).__name__
            return
        self._available = True
        self._reason = None

    def stop(self) -> None:
        descriptor = self._descriptor
        if descriptor is None:
            return
        try:
            while True:
                try:
                    data = os.read(descriptor, 64 * 1024)
                except BlockingIOError:
                    break
                if not data:
                    break
                self._changed = True
        finally:
            os.close(descriptor)
            self._descriptor = None

    def observation(self) -> MutationObservation:
        return MutationObservation(
            available=self._available,
            changed=self._changed,
            watched_directories=self._watch_count,
            reason=self._reason,
        )
