# Contributing

## Setup

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
```

## Quality Gate

```bash
ruff check src tests scripts
mypy src
pytest
python -m build
python scripts/check_public_hygiene.py
```

## Evidence Safety

Never commit real session logs, prompts, tool results, credentials, private
keys, home/workspace paths, internal hosts, or generated incident reports.
Fixtures must be synthetic, minimal, and visibly non-production.

## Pull Requests

- Explain the behavior and trust-boundary change, not only the files changed.
- Add positive and close-negative tests for parser and rule changes.
- Keep raw content out of public dataclasses and report contracts.
- Document rule basis, confidence, severity, and known boundary.
- Update schemas and changelog for public-contract changes.
- Do not add runtime network calls or model dependencies without an explicit
  architecture and privacy review.

Security vulnerabilities follow [SECURITY.md](SECURITY.md), not public issues.
