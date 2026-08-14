#!/usr/bin/env python3
"""Inspect a wheel for required contracts and forbidden development content."""

from __future__ import annotations

import argparse
import email
import sys
import zipfile
from pathlib import Path

REQUIRED = {
    "sessionsleuth/ontology.py",
    "sessionsleuth/calibration.py",
    "sessionsleuth/compatibility.py",
    "sessionsleuth/evidence_case.py",
    "sessionsleuth/requirement_proof.py",
    "sessionsleuth/current_workflow.py",
    "sessionsleuth/dashboard.py",
    "sessionsleuth/py.typed",
    "sessionsleuth/schemas/calibration-report-v1.schema.json",
    "sessionsleuth/schemas/agent-forensics-ontology-v1.schema.json",
    "sessionsleuth/schemas/agent-forensics-query-v1.schema.json",
    "sessionsleuth/schemas/calibration-suite-v1.schema.json",
    "sessionsleuth/schemas/ci-evidence-v1.schema.json",
    "sessionsleuth/schemas/ci-status-v1.schema.json",
    "sessionsleuth/schemas/ci-trust-policy-v1.schema.json",
    "sessionsleuth/schemas/ci-verification-receipt-v1.schema.json",
    "sessionsleuth/schemas/compatibility-v1.schema.json",
    "sessionsleuth/schemas/completion-evidence-case-v1.schema.json",
    "sessionsleuth/schemas/completion-evidence-verification-v1.schema.json",
    "sessionsleuth/schemas/dashboard-v1.schema.json",
    "sessionsleuth/schemas/delegation-goal-v1.schema.json",
    "sessionsleuth/schemas/delegation-inbox-v1.schema.json",
    "sessionsleuth/schemas/delegation-review-v1.schema.json",
    "sessionsleuth/schemas/event-v1.schema.json",
    "sessionsleuth/schemas/gate-policy-v1.schema.json",
    "sessionsleuth/schemas/gate-policy-audit-v1.schema.json",
    "sessionsleuth/schemas/gate-policy-replay-v1.schema.json",
    "sessionsleuth/schemas/gate-receipt-v1.schema.json",
    "sessionsleuth/schemas/permission-evidence-v1.schema.json",
    "sessionsleuth/schemas/report-v1.schema.json",
    "sessionsleuth/schemas/requirement-proof-plan-v1.schema.json",
    "sessionsleuth/schemas/requirement-proof-receipt-v1.schema.json",
    "sessionsleuth/schemas/requirement-proof-verification-v1.schema.json",
    "sessionsleuth/schemas/session-audit-v1.schema.json",
    "sessionsleuth/schemas/verify-current-v1.schema.json",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("wheel")
    args = parser.parse_args()
    wheel = Path(args.wheel)
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        missing = REQUIRED - names
        forbidden = sorted(
            name
            for name in names
            if name.startswith(("tests/", "scripts/", ".github/"))
            or name.endswith((".pyc", ".jsonl", ".key", ".pem"))
            or "__pycache__" in name
        )
        metadata_name = next(name for name in names if name.endswith(".dist-info/METADATA"))
        metadata = email.message_from_bytes(archive.read(metadata_name))
    unconditional = [
        item
        for item in metadata.get_all("Requires-Dist", [])
        if "extra ==" not in item and "extra==" not in item
    ]
    if missing or forbidden or unconditional:
        print(f"missing={sorted(missing)}", file=sys.stderr)
        print(f"forbidden={forbidden}", file=sys.stderr)
        print(f"unconditional_dependencies={unconditional}", file=sys.stderr)
        return 1
    print(f"wheel-check: PASS ({wheel.name}, {len(names)} entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
