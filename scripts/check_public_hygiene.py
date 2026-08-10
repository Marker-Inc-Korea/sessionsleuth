#!/usr/bin/env python3
"""Fail when a public source tree contains likely private or generated evidence."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

EXCLUDED_DIRECTORIES = {
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
}
TEXT_LIMIT = 2 * 1024 * 1024
FILE_LIMIT = 5 * 1024 * 1024
ALLOWED_JSONL_ROOT = Path("tests/fixtures")
FORBIDDEN_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".sqlite", ".sqlite3"}
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "local-user-path",
        re.compile(r"/(?:data\d+|home|Users)/(?:home/)?[A-Za-z0-9._-]+/"),
    ),
    (
        "private-ipv4",
        re.compile(
            r"(?<!\d)(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?!\d)"
        ),
    ),
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "likely-token",
        re.compile(
            r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|"
            r"github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})(?![A-Za-z0-9])"
        ),
    ),
    ("real-email", re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
)
ACTION_USE_RE = re.compile(r"^\s*uses:\s+[^./\s][^@\s]*@([^\s#]+)", re.MULTILINE)
SHA_RE = re.compile(r"[0-9a-f]{40}")


def _files(root: Path) -> list[Path]:
    output: list[Path] = []
    for directory, names, files in os.walk(root, followlinks=False):
        traversable: list[str] = []
        for name in sorted(names):
            if name in EXCLUDED_DIRECTORIES or name.endswith(".egg-info"):
                continue
            candidate = Path(directory) / name
            if candidate.is_symlink():
                output.append(candidate)
            else:
                traversable.append(name)
        names[:] = traversable
        output.extend(Path(directory) / name for name in files)
    return sorted(output)


def scan(root: Path) -> list[str]:
    issues: list[str] = []
    for path in _files(root):
        relative = path.relative_to(root)
        if path.is_symlink():
            issues.append(f"symlink:{relative}")
            continue
        size = path.stat().st_size
        if size > FILE_LIMIT:
            issues.append(f"oversized-file:{relative}:{size}")
        if path.suffix.casefold() in FORBIDDEN_SUFFIXES:
            issues.append(f"forbidden-suffix:{relative}")
        if path.suffix.casefold() == ".jsonl" and ALLOWED_JSONL_ROOT not in relative.parents:
            issues.append(f"session-artifact-outside-fixtures:{relative}")
        if size > TEXT_LIMIT:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for name, pattern in PATTERNS:
            matches = list(pattern.finditer(text))
            if name == "real-email":
                matches = [
                    match
                    for match in matches
                    if not match.group(0).casefold().endswith(
                        (".test", ".example", ".invalid", "@example.com")
                    )
                ]
            if matches:
                issues.append(f"{name}:{relative}")
        if relative.parts[:2] == (".github", "workflows"):
            for match in ACTION_USE_RE.finditer(text):
                if not SHA_RE.fullmatch(match.group(1)):
                    issues.append(f"unpinned-action:{relative}:{match.group(1)}")
    return issues


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default=".")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    issues = scan(root)
    if issues:
        for issue in issues:
            print(f"public-hygiene: {issue}", file=sys.stderr)
        return 1
    print(f"public-hygiene: PASS ({len(_files(root))} files scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
