#!/usr/bin/env python3
"""Verify that a release tag and package version agree."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sessionsleuth import __version__  # noqa: E402

_PROJECT_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"\s*$', re.MULTILINE)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    args = parser.parse_args()
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = _PROJECT_VERSION_RE.search(pyproject)
    if match is None or match.group(1) != __version__:
        package_version = match.group(1) if match is not None else "missing"
        print(
            f"source version mismatch: package={package_version!r}, runtime={__version__!r}",
            file=sys.stderr,
        )
        return 1
    expected = f"v{__version__}"
    if args.tag != expected:
        print(f"version mismatch: tag={args.tag!r}, expected={expected!r}", file=sys.stderr)
        return 1
    print(f"version: {__version__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
