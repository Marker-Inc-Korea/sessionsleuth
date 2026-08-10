#!/usr/bin/env python3
"""Build a release artifact manifest and portable SHA-256 checksum file."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


def _digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def _artifact(path: Path) -> dict[str, str | int]:
    return {"name": path.name, "sha256": _digest(path), "size_bytes": path.stat().st_size}


def _timestamp() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    value = int(epoch) if epoch is not None else int(datetime.now(timezone.utc).timestamp())
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--checksums", default="SHA256SUMS")
    args = parser.parse_args()
    directory = Path(args.directory)
    output = Path(args.output)
    checksums = directory / args.checksums
    if directory.is_symlink() or not directory.is_dir():
        print("release-manifest: artifact directory must be a regular directory", file=sys.stderr)
        return 1
    if output.is_symlink() or checksums.is_symlink():
        print("release-manifest: output files must not be symlinks", file=sys.stderr)
        return 1
    excluded = {output.resolve(), checksums.resolve()}
    candidates: list[Path] = []
    for path in sorted(directory.iterdir()):
        if path.is_symlink():
            print(f"release-manifest: refusing symlink artifact {path.name!r}", file=sys.stderr)
            return 1
        if path.resolve() in excluded:
            continue
        if path.is_file():
            candidates.append(path)
    manifest = {
        "schema": "sessionsleuth.release-manifest.v1",
        "generated_at": _timestamp(),
        "artifacts": [_artifact(path) for path in candidates],
    }
    output.write_text(
        json.dumps(manifest, ensure_ascii=True, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    checksum_candidates = sorted([*candidates, output], key=lambda path: path.name)
    checksums.write_text(
        "".join(f"{_digest(path)}  {path.name}\n" for path in checksum_candidates),
        encoding="ascii",
    )
    print(output)
    print(checksums)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
