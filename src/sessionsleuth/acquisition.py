"""Bounded, read-only acquisition of local JSONL session artifacts."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .jsonutil import StrictJsonError, loads_strict
from .models import AcquisitionWarning

DEFAULT_MAX_FILE_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_LINE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_RECORDS = 100_000


class AcquisitionError(ValueError):
    """Unsafe or unsupported evidence input with a stable machine code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class JsonlRecord:
    line_number: int
    value: Mapping[str, Any]
    record_sha256: str
    raw_bytes: int


@dataclass(frozen=True)
class AcquiredJsonl:
    path: Path
    source_name: str
    source_size: int
    source_sha256: str
    source_mtime: str
    acquired_at: str
    records: tuple[JsonlRecord, ...]
    warnings: tuple[AcquisitionWarning, ...]

    @property
    def complete(self) -> bool:
        return not self.warnings


def _iso_timestamp(value: float) -> str:
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()


def _open_regular_file(path: Path, *, max_file_bytes: int) -> tuple[int, os.stat_result]:
    try:
        linked_stat = path.lstat()
    except FileNotFoundError as exc:
        raise AcquisitionError("source_missing", "session source does not exist") from exc
    if stat.S_ISLNK(linked_stat.st_mode):
        raise AcquisitionError("source_symlink", "session source must not be a symlink")
    if not stat.S_ISREG(linked_stat.st_mode):
        raise AcquisitionError("source_not_regular", "session source must be a regular file")
    if linked_stat.st_size > max_file_bytes:
        raise AcquisitionError(
            "source_too_large",
            f"session source exceeds {max_file_bytes} bytes",
        )

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise AcquisitionError("source_open_failed", "session source could not be opened") from exc
    try:
        opened_stat = os.fstat(descriptor)
        if not stat.S_ISREG(opened_stat.st_mode):
            raise AcquisitionError("source_not_regular", "session source must be a regular file")
        if (opened_stat.st_dev, opened_stat.st_ino) != (
            linked_stat.st_dev,
            linked_stat.st_ino,
        ):
            raise AcquisitionError("source_changed", "session source changed while it was opened")
        if opened_stat.st_size > max_file_bytes:
            raise AcquisitionError(
                "source_too_large",
                f"session source exceeds {max_file_bytes} bytes",
            )
    except Exception:
        os.close(descriptor)
        raise
    return descriptor, opened_stat


def _assert_stable(
    descriptor: int,
    before: os.stat_result,
    *,
    bytes_read: int,
) -> None:
    try:
        after = os.fstat(descriptor)
    except OSError as exc:
        raise AcquisitionError("source_stat_failed", "session source could not be verified") from exc
    stable = (
        (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
        and after.st_size == before.st_size
        and after.st_mtime_ns == before.st_mtime_ns
        and bytes_read == before.st_size
    )
    if not stable:
        raise AcquisitionError("source_changed", "session source changed during acquisition")


def hash_regular_file(
    source: str | Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> str:
    """Hash one stable regular file through a bounded, non-symlink descriptor."""

    if max_file_bytes < 1:
        raise AcquisitionError("invalid_limit", "acquisition limits must be positive")
    path = Path(source).expanduser()
    descriptor, metadata = _open_regular_file(path, max_file_bytes=max_file_bytes)
    digest = hashlib.sha256()
    bytes_read = 0
    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                bytes_read += len(chunk)
                if bytes_read > max_file_bytes:
                    raise AcquisitionError(
                        "source_too_large",
                        f"session source exceeds {max_file_bytes} bytes",
                    )
                digest.update(chunk)
            _assert_stable(handle.fileno(), metadata, bytes_read=bytes_read)
    except OSError as exc:
        raise AcquisitionError("source_read_failed", "session source could not be read") from exc
    return digest.hexdigest()


def acquire_jsonl(
    source: str | Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> AcquiredJsonl:
    """Acquire a regular, non-symlink JSONL file without retaining raw lines."""

    if max_line_bytes < 1 or max_records < 1 or max_file_bytes < 1:
        raise AcquisitionError("invalid_limit", "acquisition limits must be positive")

    path = Path(source).expanduser()
    descriptor, metadata = _open_regular_file(path, max_file_bytes=max_file_bytes)
    digest = hashlib.sha256()
    records: list[JsonlRecord] = []
    warnings: list[AcquisitionWarning] = []
    bytes_read = 0
    line_number = 0

    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            while raw := handle.readline(max_line_bytes + 1):
                line_number += 1
                bytes_read += len(raw)
                digest.update(raw)
                oversized = len(raw) > max_line_bytes
                while oversized and not raw.endswith(b"\n"):
                    continuation = handle.readline(max_line_bytes + 1)
                    if not continuation:
                        break
                    bytes_read += len(continuation)
                    digest.update(continuation)
                    raw = continuation
                if bytes_read > max_file_bytes:
                    raise AcquisitionError(
                        "source_too_large",
                        f"session source exceeds {max_file_bytes} bytes",
                    )
                if line_number > max_records:
                    raise AcquisitionError(
                        "record_limit_exceeded",
                        f"session source exceeds {max_records} records",
                    )
                if oversized:
                    warnings.append(
                        AcquisitionWarning(
                            code="line_too_large",
                            message=f"record exceeded {max_line_bytes} bytes and was skipped",
                            source_line=line_number,
                        )
                    )
                    continue
                record_digest = hashlib.sha256(raw).hexdigest()
                if not raw.strip():
                    continue
                try:
                    decoded = raw.decode("utf-8")
                except UnicodeDecodeError:
                    warnings.append(
                        AcquisitionWarning(
                            code="invalid_utf8",
                            message="record was not valid UTF-8 and was skipped",
                            source_line=line_number,
                        )
                    )
                    continue
                try:
                    value = loads_strict(decoded)
                except StrictJsonError as exc:
                    warnings.append(
                        AcquisitionWarning(
                            code=exc.code,
                            message=f"record was rejected by strict JSON decoding: {exc}",
                            source_line=line_number,
                        )
                    )
                    continue
                if not isinstance(value, dict):
                    warnings.append(
                        AcquisitionWarning(
                            code="non_object_record",
                            message="record root was not an object and was skipped",
                            source_line=line_number,
                        )
                    )
                    continue
                records.append(
                    JsonlRecord(
                        line_number=line_number,
                        value=value,
                        record_sha256=record_digest,
                        raw_bytes=len(raw),
                    )
                )
            _assert_stable(handle.fileno(), metadata, bytes_read=bytes_read)
    except OSError as exc:
        raise AcquisitionError("source_read_failed", "session source could not be read") from exc

    return AcquiredJsonl(
        path=path.absolute(),
        source_name=path.name,
        source_size=metadata.st_size,
        source_sha256=digest.hexdigest(),
        source_mtime=_iso_timestamp(metadata.st_mtime),
        acquired_at=datetime.now(timezone.utc).isoformat(),
        records=tuple(records),
        warnings=tuple(warnings),
    )
