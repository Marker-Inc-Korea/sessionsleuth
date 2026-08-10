"""Shell-free subprocess execution with strict time and stdout bounds."""

from __future__ import annotations

import os
import select
import signal
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


class BoundedProcessError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class BoundedProcessResult:
    stdout: bytes
    returncode: int


def run_bounded(
    command: Sequence[str],
    *,
    cwd: str | Path,
    environment: Mapping[str, str],
    max_stdout_bytes: int,
    timeout_seconds: float,
    stdin_bytes: bytes | None = None,
) -> BoundedProcessResult:
    """Run fixed argv without a shell and stop at the first declared bound."""

    argv = list(command)
    if not argv or max_stdout_bytes < 1 or timeout_seconds <= 0:
        raise BoundedProcessError("invalid_process_bound", "invalid subprocess bound")
    stdin_file = tempfile.TemporaryFile() if stdin_bytes is not None else None
    if stdin_file is not None and stdin_bytes is not None:
        stdin_file.write(stdin_bytes)
        stdin_file.seek(0)
    try:
        process = subprocess.Popen(  # noqa: S603 - fixed argv, never a shell
            argv,
            cwd=cwd,
            env=dict(environment),
            stdin=stdin_file,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        if stdin_file is not None:
            stdin_file.close()
        raise
    stream = process.stdout
    if stream is None:
        process.kill()
        process.wait()
        raise BoundedProcessError("process_pipe_failed", "stdout pipe was not created")
    chunks: list[bytes] = []
    size = 0
    deadline = time.monotonic() + timeout_seconds
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BoundedProcessError("process_timeout", "subprocess timed out")
            ready, _write, _error = select.select((stream,), (), (), remaining)
            if not ready:
                raise BoundedProcessError("process_timeout", "subprocess timed out")
            chunk = os.read(
                stream.fileno(),
                min(64 * 1024, max_stdout_bytes - size + 1),
            )
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > max_stdout_bytes:
                raise BoundedProcessError(
                    "process_output_too_large",
                    "subprocess stdout exceeded its bound",
                )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BoundedProcessError("process_timeout", "subprocess timed out")
        return BoundedProcessResult(
            stdout=b"".join(chunks),
            returncode=process.wait(timeout=remaining),
        )
    except subprocess.TimeoutExpired as exc:
        raise BoundedProcessError("process_timeout", "subprocess timed out") from exc
    finally:
        stream.close()
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
        if process.poll() is None:
            process.wait()
        if stdin_file is not None:
            stdin_file.close()
