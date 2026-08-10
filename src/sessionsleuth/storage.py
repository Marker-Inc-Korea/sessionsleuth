"""No-overwrite report storage and bounded report loading."""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .jsonutil import StrictJsonError, loads_strict
from .models import REPORT_SCHEMA, ForensicReport
from .reporting import render_html, render_json, render_markdown

MAX_REPORT_BYTES = 512 * 1024 * 1024


class StorageError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _write_exclusive(path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", closefd=True) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError as exc:
        raise StorageError("output_exists", "refusing to overwrite an existing report file") from exc
    except OSError as exc:
        raise StorageError("output_write_failed", "report file could not be written") from exc


def write_report_bundle(output: str | Path, report: ForensicReport) -> Path:
    directory = Path(output).expanduser()
    if directory.exists() or directory.is_symlink():
        raise StorageError("output_exists", "report output directory already exists")
    try:
        directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    except OSError as exc:
        raise StorageError("output_create_failed", "report output directory could not be created") from exc
    try:
        _write_exclusive(directory / "report.json", render_json(report))
        _write_exclusive(directory / "report.md", render_markdown(report))
        _write_exclusive(directory / "report.html", render_html(report))
    except Exception:
        # Preserve any already-written evidence files. Partial bundle state is explicit.
        raise
    return directory


def write_output(path: str | Path, content: str) -> Path:
    output = Path(path).expanduser()
    if output.parent != Path(".") and not output.parent.exists():
        raise StorageError("output_parent_missing", "output parent directory does not exist")
    _write_exclusive(output, content)
    return output


def load_report(path: str | Path) -> dict[str, Any]:
    report_path = Path(path).expanduser()
    try:
        metadata = report_path.lstat()
    except FileNotFoundError as exc:
        raise StorageError("report_missing", "report does not exist") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise StorageError("unsafe_report", "report must be a regular non-symlink file")
    if metadata.st_size > MAX_REPORT_BYTES:
        raise StorageError("report_too_large", "report exceeds the bounded input size")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(report_path, flags)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            metadata.st_dev,
            metadata.st_ino,
        ):
            raise StorageError("report_changed", "report changed while it was opened")
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = None
            raw = handle.read(MAX_REPORT_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_REPORT_BYTES:
            raise StorageError("report_too_large", "report exceeds the bounded input size")
        if (
            (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
            or after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or len(raw) != opened.st_size
        ):
            raise StorageError("report_changed", "report changed while it was read")
        value = loads_strict(raw.decode("utf-8"))
    except StorageError:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except (OSError, UnicodeDecodeError, StrictJsonError, RecursionError) as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise StorageError("invalid_report", "report is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict) or value.get("schema") != REPORT_SCHEMA:
        raise StorageError("unsupported_report", "JSON is not a supported SessionSleuth report")
    return value


def looks_like_report(path: str | Path) -> bool:
    candidate = Path(path)
    if candidate.suffix.casefold() != ".json":
        return False
    try:
        value = load_report(candidate)
    except StorageError:
        return False
    return isinstance(value, Mapping)
